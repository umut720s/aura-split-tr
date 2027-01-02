package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"aurasplit/internal/profile"
)

// State is the tunnel state reported through RunOptions.OnState.
type State string

const (
	// StateStarting: the service process is up and about to start the
	// tunnel. Written by the service itself, not by Run.
	StateStarting State = "starting"
	// StateTunnelStarted: the normal configuration was started without an
	// error, so Discord is routed to the WireGuard endpoint. This means
	// "configured", not "verified": sing-box v1.14.4 does not expose the
	// WireGuard handshake time, so whether the peer actually answers is not
	// known here.
	StateTunnelStarted State = "tunnel-started"
	// StateBlocking: the tunnel could not start; the fail-closed fallback
	// is running, so Discord traffic is rejected while Run retries.
	StateBlocking State = "blocking"
	// StateError: neither the tunnel nor the fallback could start (for
	// example the TUN device failed). Discord uses the direct connection.
	StateError State = "error"
	// StateStopped: Run returned after cancellation.
	StateStopped State = "stopped"
)

const (
	defaultRetryDelay = 10 * time.Second
	maxRetryDelay     = 60 * time.Second
	// probeTimeout bounds the endpoint name lookup done before the
	// fallback is closed for a retry.
	probeTimeout = 5 * time.Second
	// logSentinel is the log "file name" our file manager turns into a pipe
	// to RunOptions.LogWriter. It is never opened on disk.
	logSentinel = "aurasplit-log-writer"
)

// RunOptions configures Run.
type RunOptions struct {
	// OnEgress reports only the physical interface alias and selection health.
	OnEgress func(EgressStatus)
	// LogWriter receives sing-box and engine log lines through a bounded,
	// non-blocking queue (lines are dropped and counted when the writer
	// cannot keep up). nil writes to the console (stderr) directly.
	LogWriter io.Writer
	// Debug selects LogLevelDebug ("info": every connection is logged)
	// instead of LogLevelDefault ("warn").
	Debug bool
	// OnState is called on every state change. detail is already
	// stripped of key material.
	OnState func(state State, detail string)
	// RetryDelay is the initial delay between tunnel start attempts while
	// the fallback is active (default 10s, doubling up to 60s).
	RetryDelay time.Duration
	// OnTunnelUp is called right after the normal tunnel has started and
	// before StateTunnelStarted is reported; the service uses it to open
	// the dynamic WFP permit for Discord on the TUN. If it fails, the
	// tunnel is closed and treated as a failed start (Discord stays
	// blocked). The returned closer (may be nil) is closed before the
	// tunnel instance is closed. Never called for ModeBlock.
	OnTunnelUp func() (io.Closer, error)
	// OnConnectivity receives tunnel probe results (see probe.go). nil
	// disables the probe.
	OnConnectivity func(ProbeResult)
	// ProbeURL overrides ProbeURL (tests).
	ProbeURL string
}

// parseOptions decodes cfg with sing-box's own (strict) option parser.
func parseOptions(ctx context.Context, cfg []byte) (option.Options, error) {
	return json.UnmarshalExtendedContext[option.Options](ctx, cfg)
}

// logRedirect is a sing-box file manager that hands sing-box a pipe into
// our log pump instead of a log file, so the service controls where and how
// the log is written (verified handle, size-bounded rotation) and sing-box
// never waits for the disk. Every other file operation is delegated to the
// default manager.
type logRedirect struct {
	filemanager.Manager
	pump *logPump
}

func (m *logRedirect) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	if name != logSentinel {
		return m.Manager.OpenFile(name, flag, perm)
	}
	return m.pump.Pipe()
}

func withLogRedirect(ctx context.Context, pump *logPump) context.Context {
	base := service.FromContext[filemanager.Manager](filemanager.WithDefault(context.Background(), "", "", os.Getuid(), os.Getgid()))
	return service.ContextWith[filemanager.Manager](ctx, &logRedirect{Manager: base, pump: pump})
}

// runner is a created (not yet started) sing-box instance.
type runner interface {
	Start() error
	Close() error
}

type instance struct {
	p          *profile.Profile
	box        *box.Box
	cancel     context.CancelFunc
	env        netEnv
	pump       *logPump
	diagCancel context.CancelFunc
	diagDone   chan struct{}
	egressWake chan struct{}
}

// builtHostIPv6 is the host IPv6 capability the instance was built for.
func (i *instance) builtHostIPv6() bool { return i.env.hostIPv6 }

// hostIPv6Builder is implemented by runners that know the host IPv6
// capability they were built for (the real instance).
type hostIPv6Builder interface{ builtHostIPv6() bool }

// Start opens the TUN device and starts every component. On failure the
// instance is closed.
func (i *instance) Start() error {
	if err := i.box.Start(); err != nil {
		startErr := redact(i.p, fmt.Errorf("start sing-box: %w", err))
		if cerr := closeBounded(i); errors.Is(cerr, ErrCloseTimeout) {
			return fmt.Errorf("%w (after: %v)", cerr, startErr)
		}
		return startErr
	}
	i.startNICDiagnostics()
	return nil
}

func (i *instance) Close() error {
	if i.diagCancel != nil {
		i.diagCancel()
		<-i.diagDone
	}
	err := i.box.Close()
	i.cancel()
	return redact(i.p, err)
}

// dialWG dials addr through the WireGuard endpoint only.
func (i *instance) dialWG(ctx context.Context, network, addr string) (net.Conn, error) {
	ep, ok := i.box.Endpoint().Get(TagWG)
	if !ok {
		return nil, errors.New("wireguard endpoint not found")
	}
	return ep.DialContext(ctx, network, M.ParseSocksaddr(addr))
}

// closeTimeout bounds how long one instance may take to close, so service
// shutdown stays ordered and finishes within the SCM stop wait.
var closeTimeout = 10 * time.Second

// ErrCloseTimeout is returned (wrapped) by Run when a sing-box instance
// did not close within closeTimeout. It is terminal for the process: the
// hanging Close keeps running and may still own the TUN interface, routes
// and strict-route filters, so Run never starts another instance after it.
// The service exits and lets the SCM restart it in a fresh process; the
// persistent WFP blocks keep Discord fail-closed in between.
var ErrCloseTimeout = errors.New("sing-box instance did not close in time")

// ErrPermitClose is returned (wrapped) by Run when the Discord permit of a
// replaced tunnel could not be closed. Its dynamic WFP session can survive
// as long as this process, and the next Run gets a guard that does not know
// it and rejects it as foreign. Only the end of the process removes it.
var ErrPermitClose = errors.New("close Discord tunnel permit before rebuild")

// NeedsProcessRestart reports whether Run ended with an error after which
// this process must not start another tunnel.
func NeedsProcessRestart(err error) bool {
	return errors.Is(err, ErrCloseTimeout) || errors.Is(err, ErrPermitClose)
}

// closeBounded closes r but gives up waiting after closeTimeout. A close
// that hangs keeps running in the background; only the process exit ends
// it (and removes the TUN and sing-tun's dynamic WFP session).
func closeBounded(r runner) error {
	done := make(chan error, 1)
	go func() { done <- r.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(closeTimeout):
		return fmt.Errorf("%w: close did not finish within %s", ErrCloseTimeout, closeTimeout)
	}
}

func newBox(ctx context.Context, p *profile.Profile, logOpts logOptions, mode Mode, env netEnv) (*box.Box, error) {
	cfg, err := buildConfig(p, logOpts, mode, env)
	if err != nil {
		return nil, err
	}
	opts, err := parseOptions(ctx, cfg)
	if err != nil {
		return nil, redact(p, fmt.Errorf("parse sing-box config: %w", err))
	}
	if opts.Log != nil {
		// Plain text: neither files nor the Windows console want ANSI codes.
		opts.Log.DisableColor = true
	}
	b, err := box.New(box.Options{Options: opts, Context: ctx})
	if err != nil {
		return nil, redact(p, fmt.Errorf("create sing-box: %w", err))
	}
	return b, nil
}

// Check builds both configurations and instantiates sing-box without
// starting it (no TUN device is opened). A host-name endpoint is resolved
// if possible; if not, the name is kept for this check only, because the
// checked configuration is never started (Run refuses to start a tunnel
// whose endpoint does not resolve).
func Check(p *profile.Profile) error {
	if !tagsOK {
		return ErrMissingBuildTags
	}
	for _, mode := range []Mode{ModeTunnel, ModeBlock} {
		env, _ := resolveNetEnv(p, mode, false)
		ctx, cancel := context.WithCancel(include.Context(context.Background()))
		b, err := newBox(ctx, p, logOptions{Disabled: true}, mode, env)
		if err != nil {
			cancel()
			return err
		}
		err = b.Close()
		cancel()
		if err != nil {
			return redact(p, fmt.Errorf("close sing-box: %w", err))
		}
	}
	return nil
}

// prepareBox creates (but does not start) a sing-box instance. Creating
// opens no device, so it can be done while another instance still owns the
// TUN. For ModeTunnel it resolves a host-name endpoint first (system
// resolver, outside any tunnel); an unresolvable name is a preparation
// error wrapping ErrEndpointUnresolved, so Run keeps (or starts) the
// fail-closed fallback and retries. pump nil logs to stderr. It is a
// variable so the retry logic can be tested without a TUN device.
var prepareBox = func(p *profile.Profile, mode Mode, level string, pump *logPump) (runner, error) {
	env, err := resolveNetEnv(p, mode, true)
	if err != nil {
		return nil, err
	}
	return prepareBoxEnv(p, mode, level, pump, env)
}

func prepareBoxEnv(p *profile.Profile, mode Mode, level string, pump *logPump, env netEnv) (runner, error) {
	logOpts := logOptions{Level: level, Timestamp: true, Output: logSentinel}
	// sing-box gets its own context so shutdown is ordered by Close rather
	// than by an abrupt cancellation of the caller's context.
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	if pump == nil {
		logOpts.Output = "stderr"
	} else {
		ctx = withLogRedirect(ctx, pump)
	}
	b, err := newBox(ctx, p, logOpts, mode, env)
	if err != nil {
		cancel()
		return nil, err
	}
	return &instance{p: p, box: b, cancel: cancel, env: env, pump: pump, egressWake: make(chan struct{}, 1)}, nil
}

func startBox(p *profile.Profile, mode Mode, level string, pump *logPump) (runner, error) {
	r, err := prepareBox(p, mode, level, pump)
	if err != nil {
		return nil, err
	}
	if err := r.Start(); err != nil {
		return nil, err
	}
	return r, nil
}

// lookupHost resolves the WireGuard endpoint name before a retry; a
// variable for tests.
var lookupHost = net.DefaultResolver.LookupHost

// probeEndpoint checks that the endpoint host resolves. An unresolvable
// name is the usual reason the tunnel cannot start at boot; checking first
// avoids tearing the fallback down for an attempt that cannot succeed.
func probeEndpoint(ctx context.Context, p *profile.Profile) error {
	host, _, err := net.SplitHostPort(p.WireGuard.Endpoint)
	if err != nil {
		return err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	_, err = lookupHost(ctx, host)
	return err
}

// Rebuild parameters (variables so tests can shorten them).
var (
	// hostCheckInterval is how often a running tunnel re-checks the host
	// IPv6 capability it was built for.
	hostCheckInterval = 60 * time.Second
	// minRebuildInterval bounds tunnel rebuilds: at most one attempt per
	// interval; health failover has one bounded bypass (egressRebuildWait).
	minRebuildInterval = 2 * time.Minute
)

// rebuildWait is how long a rebuild triggered at now has to wait after the
// previous attempt at last (zero: none yet).
func rebuildWait(last, now time.Time, min time.Duration) time.Duration {
	if last.IsZero() {
		return 0
	}
	if d := last.Add(min).Sub(now); d > 0 {
		return d
	}
	return 0
}

// startProbe starts the connectivity probe for a started instance and
// returns false if the instance cannot be probed (it does not dial through
// the WireGuard endpoint, or there is no consumer). A variable for tests.
var startProbe = func(ctx context.Context, inst runner, p *profile.Profile, url string, report func(ProbeResult)) bool {
	d, ok := inst.(wgDialer)
	if !ok {
		return false
	}
	// Name lookup and connection both go through the tunnel (in-tunnel DNS
	// server of the profile), never the local resolver.
	client := newProbeClient(tunnelDial(d.dialWG, tunnelDNSServer(p)), nil)
	runProber(ctx, client, url, p.Provider == profile.ProviderWARP, defaultProbeSchedule, report)
	return true
}

// needsIPv6Rebuild is checked both after any rate limit and immediately
// before teardown. A transient address/route change or an unreadable table
// must not tear down a working instance. If the staged instance sampled a
// different value during preparation, it is already stale too.
func needsIPv6Rebuild(pin egressPin, builtV6 bool, staged runner) bool {
	current, err := hostIPv6ForEgress(pin)
	if err != nil || current == builtV6 {
		return false
	}
	if b, ok := staged.(hostIPv6Builder); ok {
		return b.builtHostIPv6() == current
	}
	return true
}

// Run starts the tunnel and blocks until ctx is cancelled, then shuts it
// down and returns nil.
//
// If the tunnel cannot start (for example the WireGuard peer name cannot
// be resolved at boot: ErrEndpointUnresolved), Run starts the fail-closed
// fallback (ModeBlock: same TUN, Discord rejected) and retries the tunnel
// with a growing delay. Each retry first creates the new tunnel instance
// and resolves the endpoint while the fallback still runs; only then is the
// fallback closed and the prepared tunnel started, so the unprotected gap
// is just the time the new instance needs to open the TUN device. The two
// cannot run side by side: both use the same interface name, routes and
// strict-route filters. If the prepared tunnel fails to start, the
// fallback is started again at once.
//
// A running tunnel is rebuilt (new configuration, endpoint resolved again)
// when the connectivity probe reports ConnDisconnected or when the host
// IPv6 capability (checked every hostCheckInterval) no longer matches the
// one the configuration was built for; at most one rebuild attempt per
// minRebuildInterval, with one bounded health failover bypass per interval.
// The replacement is prepared while the old tunnel
// still runs; if that fails the old tunnel is kept and the rebuild is
// retried later. Otherwise the Discord permit and the old tunnel are
// closed and the replacement is started like a retry from the fallback
// (persistent WFP policy blocks Discord in the gap; a failed start enters
// the fallback).
//
// After every successful tunnel start opts.OnTunnelUp opens the Discord
// permit (service: dynamic WFP filters on the TUN); a failure there is
// handled like a failed start. The permit is closed before the tunnel.
//
// If the fallback cannot start either (typically because the TUN device
// itself failed), nothing can hold Discord back: Run reports StateError and
// returns the error, and the caller (the service supervisor) retries later.
func Run(ctx context.Context, p *profile.Profile, opts RunOptions) error {
	if !tagsOK {
		return ErrMissingBuildTags
	}
	var pump *logPump
	logf := func(level, msg string) { _, _ = os.Stderr.Write(formatLine(level, msg)) }
	if opts.LogWriter != nil {
		pump = newLogPump(opts.LogWriter, logQueueSize)
		pump.redact = lineRedactor(p)
		// Every instance is closed before Run returns, so this only waits
		// for the queued lines.
		defer pump.Close(logDrainTimeout)
		logf = pump.Log
	}
	level := LogLevelDefault
	if opts.Debug {
		level = LogLevelDebug
	}
	report := func(s State, detail string) {
		if opts.OnState != nil {
			opts.OnState(s, detail)
		}
	}
	initialDelay := opts.RetryDelay
	if initialDelay <= 0 {
		initialDelay = defaultRetryDelay
	}
	delay := initialDelay
	// lastRebuild is the time of the last rebuild attempt (rate limit).
	var lastRebuild time.Time
	var lastEgressAttempt, lastFailoverBypass time.Time
	var activePin egressPin
	var health egressHealth

	// up runs OnTunnelUp for a started tunnel; on failure the tunnel is
	// closed and the error is handled like a failed start.
	up := func(inst runner) (io.Closer, error) {
		if opts.OnTunnelUp == nil {
			return nil, nil
		}
		c, err := opts.OnTunnelUp()
		if err != nil {
			err = fmt.Errorf("allow Discord on the tunnel: %w", err)
			if cerr := closeBounded(inst); cerr != nil && errors.Is(cerr, ErrCloseTimeout) {
				return nil, fmt.Errorf("%w (after: %v)", cerr, err)
			}
			return nil, err
		}
		return c, nil
	}
	// terminal reports and returns a close timeout: no further instance is
	// started in this process.
	terminal := func(err error) error {
		logf("ERROR", "sing-box did not close; no new instance is started in this process (Discord stays blocked by the persistent WFP policy): "+err.Error())
		report(StateError, err.Error())
		return err
	}
	// prepareTunnel resolves the endpoint and creates (does not start) a
	// tunnel instance; used while another instance still runs.
	prepareTunnel := func(pin egressPin) (runner, error) {
		if perr := probeEndpointForEgress(ctx, p, pin); perr != nil {
			return nil, fmt.Errorf("%w: %v", ErrEndpointUnresolved, redact(p, perr))
		}
		return prepareEgressBox(p, ModeTunnel, level, pump, pin)
	}

	// serve reports the started tunnel and holds it until cancellation
	// (returns nil and the shutdown error) or until a rebuild is due and
	// its replacement was prepared (returns the prepared, not yet started
	// instance after the permit and inst were closed). Shutdown order: stop
	// the probe and the IPv6 monitor, close the Discord permit (Discord is
	// blocked again by the persistent filters), then close sing-box.
	serve := func(inst runner, permit io.Closer) (runner, error) {
		var builtV6 bool
		if b, ok := inst.(hostIPv6Builder); ok {
			builtV6 = b.builtHostIPv6()
		} else {
			builtV6 = hostHasIPv6()
		}
		logf("INFO", "tunnel started (configuration applied; WireGuard handshake not verified)")
		report(StateTunnelStarted, "")
		delay = initialDelay

		type rebuildRequest struct {
			reason       string
			connectivity bool
			ipv6         bool
			egress       *egressPin
		}
		var connectivityLost atomic.Bool
		rebuild := make(chan rebuildRequest, 1)
		trigger := func(request rebuildRequest) {
			select {
			case rebuild <- request:
			default: // one pending trigger is enough
			}
		}
		watchCtx, stopWatch := context.WithCancel(ctx)
		healthWake := make(chan struct{}, 1)
		ipv6Wake := make(chan struct{}, 1)
		egressRebuild := make(chan egressPin, 1)
		var wantedEgress atomic.Pointer[egressChoice]
		healthDone := make(chan struct{})
		if source, ok := inst.(egressSource); ok {
			go func() {
				defer close(healthDone)
				t := time.NewTicker(egressCheckInterval)
				defer t.Stop()
				var lastCheck time.Time
				for {
					// Immediate requests are coalesced and limited to one cycle
					// per five seconds, including default-interface callbacks.
					if d := rebuildWait(lastCheck, time.Now(), 5*time.Second); d > 0 {
						select {
						case <-watchCtx.Done():
							return
						case <-time.After(d):
						}
					}
					idx, nics, err := source.egressSnapshot()
					if err == nil {
						lastCheck = time.Now()
						pin, change, status := health.check(watchCtx, activePin, idx, nics, func(c context.Context, n diagnosticNIC) EgressSample { return checkEgress(c, n, logf) })
						if watchCtx.Err() != nil {
							return
						}
						if opts.OnEgress != nil {
							opts.OnEgress(status)
						}
						wantedEgress.Store(nil)
						if change {
							wantedEgress.Store(&egressChoice{pin: pin, automatic: idx})
							select {
							case egressRebuild <- pin:
							default:
							}
						}
					}
					select {
					case <-watchCtx.Done():
						return
					case <-t.C:
					case <-healthWake:
					case <-source.egressChanges():
						select {
						case ipv6Wake <- struct{}{}:
						default:
						}
					}
				}
			}()
		} else {
			close(healthDone)
		}
		probeDone := make(chan struct{})
		if opts.OnConnectivity != nil {
			url := opts.ProbeURL
			if url == "" {
				url = ProbeURL
			}
			onResult := func(r ProbeResult) {
				opts.OnConnectivity(r)
				if r.Failures > 0 || (r.State == ConnConnecting && r.Detail != "") {
					select {
					case healthWake <- struct{}{}:
					default:
					}
				}
				lost := r.State == ConnDisconnected && r.Failures >= ProbeDisconnectedAfter
				connectivityLost.Store(lost)
				if lost {
					trigger(rebuildRequest{reason: fmt.Sprintf("VPN connectivity lost (%d consecutive probe failures)", r.Failures), connectivity: true})
				}
			}
			go func() {
				defer close(probeDone)
				startProbe(watchCtx, inst, p, url, onResult)
			}()
		} else {
			close(probeDone)
		}
		monitorDone := make(chan struct{})
		monitorPin := activePin
		go func() {
			defer close(monitorDone)
			t := time.NewTicker(hostCheckInterval)
			defer t.Stop()
			var readFailed bool
			for {
				select {
				case <-watchCtx.Done():
					return
				case <-t.C:
				case <-ipv6Wake:
				}
				v6, err := hostIPv6ForEgress(monitorPin)
				if watchCtx.Err() != nil {
					return
				}
				if err != nil {
					if !readFailed {
						logf("WARN", "IPv6 capability unavailable; keeping current tunnel and retrying")
					}
					readFailed = true
					continue
				}
				readFailed = false
				if v6 != builtV6 {
					trigger(rebuildRequest{reason: fmt.Sprintf("host IPv6 capability changed (built for %v, now %v)", builtV6, v6), ipv6: true})
				}
			}
		}()
		stopWatchers := func() {
			stopWatch()
			// Health checks use cancellation-aware sockets and must join before
			// activePin or the persistent state machine is used by a successor.
			<-healthDone
			for _, done := range []chan struct{}{probeDone, monitorDone} {
				select {
				case <-done:
				case <-time.After(2 * time.Second): // cancellation aborts the request
				}
			}
		}
		// closeCurrent closes the permit, then the instance.
		closeCurrent := func() (permitErr, closeErr error) {
			if permit != nil {
				permitErr = permit.Close()
			}
			return permitErr, closeBounded(inst)
		}
		shutdown := func() error {
			stopWatchers()
			permitErr, closeErr := closeCurrent()
			report(StateStopped, "")
			if closeErr != nil {
				return fmt.Errorf("stop sing-box: %w", closeErr)
			}
			if permitErr != nil {
				return fmt.Errorf("close Discord tunnel permit: %w", permitErr)
			}
			return nil
		}

		for {
			var request rebuildRequest
			select {
			case <-ctx.Done():
				return nil, shutdown()
			case request = <-rebuild:
			case pin := <-egressRebuild:
				request = rebuildRequest{reason: "Çıkış arayüzü sağlık seçimi", egress: &pin}
			}
			for {
				wait := egressRebuildWait(lastRebuild, lastEgressAttempt, lastFailoverBypass, time.Now(), request.egress != nil && request.egress.index != 0)
				if wait <= 0 {
					break
				}
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return nil, shutdown()
				case <-t.C:
				case pin := <-egressRebuild:
					t.Stop()
					request = rebuildRequest{reason: "Çıkış arayüzü sağlık seçimi", egress: &pin}
				}
			}
			// Discard a queued probe rebuild if connectivity recovered while
			// waiting for the rate limit, or the physical link went down.
			obsolete := func(staged runner) bool {
				return ctx.Err() != nil || !canRebuild() ||
					(request.connectivity && !connectivityLost.Load()) ||
					(request.ipv6 && !needsIPv6Rebuild(activePin, builtV6, staged))
			}
			if obsolete(nil) {
				continue
			}
			reason := request.reason
			desired := activePin
			requestedDefault := 0
			if request.egress != nil {
				desired = *request.egress
				latest := wantedEgress.Load()
				if latest == nil || latest.pin != desired {
					continue
				}
				requestedDefault = latest.automatic
				// Revalidate a queued selection after any rate-limit wait.
				if source, ok := inst.(egressSource); ok {
					idx, nics, err := source.egressSnapshot()
					if desired.index == 0 && idx != requestedDefault {
						continue
					}
					if desired.index != 0 {
						idx = desired.index
					}
					valid := false
					if err == nil {
						for _, n := range egressCandidates(nics) {
							if n.Index == idx && (desired.index == 0 || n.Name == desired.alias) {
								valid = checkEgress(ctx, n, logf).TCP
								break
							}
						}
					}
					if !valid {
						continue
					}
				}
				if desired.index != 0 && rebuildWait(lastRebuild, time.Now(), minRebuildInterval) > 0 {
					lastFailoverBypass = time.Now()
				}
				lastEgressAttempt = time.Now()
			}
			lastRebuild = time.Now()
			logf("WARN", "rebuilding the tunnel: "+reason)
			next, err := prepareTunnel(desired)
			if err != nil {
				// The running tunnel still confines Discord (persistent WFP
				// policy off the TUN): keep it and try again later.
				logf("ERROR", "tunnel rebuild preparation failed, keeping the current tunnel: "+err.Error())
				continue
			}
			// Preparation can resolve DNS and build the configuration while
			// probes and link monitoring continue. Revalidate before teardown.
			latest := wantedEgress.Load()
			obsoleteEgress := request.egress != nil && (latest == nil || latest.pin != desired || (desired.index == 0 && latest.automatic != requestedDefault))
			if obsoleteEgress || obsolete(next) {
				if cerr := closeBounded(next); errors.Is(cerr, ErrCloseTimeout) {
					stopWatchers()
					_, _ = closeCurrent()
					return nil, terminal(cerr)
				}
				continue
			}
			stopWatchers()
			permitErr, closeErr := closeCurrent()
			if errors.Is(closeErr, ErrCloseTimeout) {
				// The old instance may still own the TUN: never start the
				// replacement next to it. The prepared one opened nothing.
				_ = closeBounded(next)
				return nil, terminal(closeErr)
			}
			if permitErr != nil {
				// Do not reuse a tunnel identity while a stale permit may
				// survive; see ErrPermitClose.
				err := fmt.Errorf("%w: %w", ErrPermitClose, permitErr)
				if cerr := closeBounded(next); cerr != nil {
					err = errors.Join(err, cerr)
				}
				logf("ERROR", err.Error())
				report(StateError, err.Error())
				return nil, err
			}
			if closeErr != nil {
				logf("WARN", "close tunnel before rebuild: "+closeErr.Error())
			}
			report(StateStarting, "rebuilding the tunnel: "+reason)
			activePin = desired
			return next, nil
		}
	}

	// block runs the fail-closed fallback after cause until a tunnel
	// instance is prepared; it returns that instance (not started, the
	// fallback already closed), or nil and Run's result.
	block := func(cause error) (runner, error) {
		logf("ERROR", "tunnel start failed, blocking Discord until it works: "+cause.Error())
		fallback, fbErr := prepareEgressBox(p, ModeBlock, level, pump, activePin)
		if fbErr == nil {
			fbErr = fallback.Start()
		}
		if errors.Is(fbErr, ErrCloseTimeout) {
			return nil, terminal(fbErr)
		}
		if fbErr != nil {
			detail := "tunnel: " + cause.Error() + "; block fallback: " + fbErr.Error()
			logf("ERROR", "block fallback failed, Discord is NOT protected: "+fbErr.Error())
			report(StateError, detail)
			return nil, errors.New(detail)
		}
		report(StateBlocking, cause.Error())

		// Wait, then prepare the next attempt while the fallback runs.
		var next runner
		retry := time.NewTimer(delay)
		defer retry.Stop()
		healthTick := time.NewTicker(egressCheckInterval)
		defer healthTick.Stop()
		var lastHealth time.Time
		for next == nil {
			var changes <-chan struct{}
			if source, ok := fallback.(egressSource); ok {
				changes = source.egressChanges()
			}
			retryDue := false
			select {
			case <-ctx.Done():
				cerr := closeBounded(fallback)
				report(StateStopped, "")
				if cerr != nil && errors.Is(cerr, ErrCloseTimeout) {
					return nil, cerr
				}
				return nil, nil
			case <-retry.C:
				retryDue = true
			case <-healthTick.C:
			case <-changes:
			}
			if retryDue {
				if delay *= 2; delay > maxRetryDelay {
					delay = maxRetryDelay
				}
				retry.Reset(delay)
			}
			if source, ok := fallback.(egressSource); ok && rebuildWait(lastHealth, time.Now(), 5*time.Second) == 0 {
				lastHealth = time.Now()
				idx, nics, err := source.egressSnapshot()
				if err == nil {
					pin, change, status := health.check(ctx, activePin, idx, nics, func(c context.Context, n diagnosticNIC) EgressSample { return checkEgress(c, n, logf) })
					if opts.OnEgress != nil {
						opts.OnEgress(status)
					}
					// A long-lived block instance also owns TUN addresses and
					// DNS rules. Its NIC can stay up while IPv6 appears or
					// disappears. Refresh in block mode, never opening a permit.
					built, hasCapability := fallback.(hostIPv6Builder)
					refreshV6 := !change && hasCapability && canRebuild() &&
						needsIPv6Rebuild(activePin, built.builtHostIPv6(), nil)
					failover := change && pin.index != 0
					if (change || refreshV6) && egressRebuildWait(lastRebuild, lastEgressAttempt, lastFailoverBypass, time.Now(), failover) == 0 {
						replacement, err := prepareEgressBox(p, ModeBlock, level, pump, pin)
						if err != nil {
							continue
						}
						if ctx.Err() != nil || (refreshV6 && (!canRebuild() || !needsIPv6Rebuild(activePin, built.builtHostIPv6(), replacement))) {
							if cerr := closeBounded(replacement); errors.Is(cerr, ErrCloseTimeout) {
								_ = closeBounded(fallback)
								return nil, terminal(cerr)
							}
							continue
						}
						if failover && rebuildWait(lastRebuild, time.Now(), minRebuildInterval) > 0 {
							lastFailoverBypass = time.Now()
						}
						lastRebuild, lastEgressAttempt = time.Now(), time.Now()
						if cerr := closeBounded(fallback); errors.Is(cerr, ErrCloseTimeout) {
							_ = closeBounded(replacement)
							return nil, terminal(cerr)
						}
						fallback = replacement
						if err := fallback.Start(); err != nil {
							report(StateError, err.Error())
							return nil, err
						}
						activePin = pin
						if opts.OnEgress != nil {
							alias := pin.alias
							if pin.index == 0 {
								for _, n := range nics {
									if n.Index == idx {
										alias = n.Name
										break
									}
								}
							}
							opts.OnEgress(EgressStatus{Alias: alias, Failover: pin.index != 0})
						}
					}
				}
			}
			if !retryDue {
				continue
			}
			if perr := probeEndpointForEgress(ctx, p, activePin); perr != nil {
				logf("WARN", "WireGuard endpoint still does not resolve, keeping Discord blocked: "+redact(p, perr).Error())
				continue
			}
			var err error
			if next, err = prepareEgressBox(p, ModeTunnel, level, pump, activePin); err != nil {
				logf("ERROR", "tunnel preparation failed, keeping Discord blocked: "+err.Error())
				next = nil
			}
		}

		// Gap without sing-box: from here until next.Start returns (or the
		// fallback is started again). The persistent WFP policy keeps the
		// discovered Discord executables blocked meanwhile.
		if cerr := closeBounded(fallback); errors.Is(cerr, ErrCloseTimeout) {
			// The fallback may still own the TUN: never start the prepared
			// tunnel next to it. The prepared instance opened nothing yet.
			_ = closeBounded(next)
			return nil, terminal(cerr)
		}
		return next, nil
	}

	inst, err := startBox(p, ModeTunnel, level, pump)
	for {
		if err == nil {
			var permit io.Closer
			if permit, err = up(inst); err == nil {
				next, serr := serve(inst, permit)
				if next == nil {
					return serr
				}
				// Rebuild: same gap as a retry from the fallback.
				inst, err = next, next.Start()
				if err == nil {
					continue
				}
			}
		}
		if errors.Is(err, ErrCloseTimeout) {
			return terminal(err)
		}
		if ctx.Err() != nil {
			report(StateStopped, "")
			return nil
		}
		next, berr := block(err)
		if next == nil {
			return berr
		}
		inst, err = next, next.Start()
	}
}

// redact removes every secret value of p from err's message.
func redact(p *profile.Profile, err error) error {
	if err == nil || p == nil {
		return err
	}
	msg := err.Error()
	changed := false
	for _, s := range secretForms(p) {
		if s != "" && strings.Contains(msg, s) {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
			changed = true
		}
	}
	if !changed {
		return err
	}
	// The original error is intentionally not wrapped: unwrapping it would
	// expose the secret again.
	return errors.New(msg)
}

// lineRedactor returns a function that removes the profile secrets from a
// log line (sing-box and wireguard-go lines do not pass through redact).
func lineRedactor(p *profile.Profile) func([]byte) []byte {
	var forms [][]byte
	for _, s := range secretForms(p) {
		if s != "" {
			forms = append(forms, []byte(s))
		}
	}
	return func(line []byte) []byte {
		for _, f := range forms {
			if bytes.Contains(line, f) {
				line = bytes.ReplaceAll(line, f, []byte("[redacted]"))
			}
		}
		return line
	}
}

// secretForms returns the base64 and hex spellings of the profile secrets
// (wireguard-go uses hex internally).
func secretForms(p *profile.Profile) []string {
	var out []string
	for _, k := range []string{p.WireGuard.PrivateKey, p.WireGuard.PresharedKey} {
		if k == "" {
			continue
		}
		out = append(out, k)
		if raw, err := base64.StdEncoding.DecodeString(k); err == nil && len(raw) > 0 {
			h := hex.EncodeToString(raw)
			out = append(out, h, strings.ToUpper(h))
		}
	}
	return out
}
