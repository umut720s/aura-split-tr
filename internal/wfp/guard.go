package wfp

import (
	"aurasplit/internal/manifest"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRescanInterval is how often Guard.Run rediscovers Discord
	// executables when nothing else triggers it (backstop for the
	// directory watcher). Discovery is a handful of directory listings.
	DefaultRescanInterval = 60 * time.Second
	// DefaultRetryInterval is used instead while protection is incomplete
	// (discovery error, unresolved app IDs, permit missing or failed).
	DefaultRetryInterval = 10 * time.Second
	// WatchDebounce is how long Run waits after a watcher event before it
	// reconciles, so a burst of file operations costs one reconcile.
	WatchDebounce = 300 * time.Millisecond
	// MaxPermitSessions bounds how many dynamic permit sessions may be
	// open at once. More than one exists only while a replacement is
	// partial: an old session is closed only when the others permit every
	// still-relevant path it permitted.
	// Failed closures remain tracked even above this bound; no further
	// session is opened until their closure has been confirmed.
	MaxPermitSessions = 2
)

// Status is a snapshot of what Guard has established.
type Status struct {
	PendingEnrollment bool
	Ready             bool
	OldFlowsComplete  bool
	OldFlowsReason    string
	Classes           []ClassStatus
	// Applied: the persistent policy was written successfully at least
	// once by this Guard (provider, sublayer and blocks are in place).
	Applied bool
	// Apps is the number of executables with a persistent block.
	Apps int
	// Complete: the last discovery finished without error, every
	// executable was resolved and stale blocks were pruned. When false,
	// Incomplete says why; protection covers only the Apps listed.
	Complete   bool
	Incomplete string
	// Unresolved is the number of executables whose app ID could not be
	// read (their existing blocks were kept; retried every reconcile).
	Unresolved int
	// OverBudget is the number of executables left out because the policy
	// budget (MaxPolicyApps / MaxPolicyAppsPerProfile) is exhausted.
	OverBudget int
	// Permit: a dynamic tunnel permit session is open. PermitApps is the
	// number of executables the open sessions cover together;
	// PermitSessions how many sessions are open (more than one while a
	// partial replacement keeps the old session). PermitComplete is true
	// only if one session covers every canonical blocked executable and no retry is
	// pending.
	Permit         bool
	PermitApps     int
	PermitSessions int
	PermitComplete bool
	// PendingPermitClosure means a session may still grant legacy permissions.
	PendingPermitClosure bool
	// Err is the last hard error, empty after a successful write.
	Err string
}

// Guard owns the policy for one service run: it reconciles the persistent
// set with the discovered executables and keeps the dynamic tunnel permit
// in step with the blocked set.
//
// Deletion rule: only a reconcile whose discovery returned no error (no
// cap hit, every directory readable) is authoritative, and Policy.Apply
// additionally refuses to delete when an app ID is unresolved or when the
// recorded executable still exists. Every other reconcile is add-only, so
// the filters already in WFP (also those of a previous process) are the
// baseline that is never shrunk by an incomplete inventory.
type Guard struct {
	// CheckOldFlows is injected by the Windows owner; nil never grants readiness.
	// An empty path set retires verified enrollment generations without sampling.
	CheckOldFlows    func([]string) (bool, string)
	oldFlowsComplete bool
	oldFlowsReason   string
	policy           Policy
	discover         func() ([]string, error)
	logf             func(level, msg string)
	onChange         func(Status)

	mu       sync.Mutex
	applied  bool
	complete bool
	// admitted: nothing in the last pass speaks against Discord's tunnel.
	// Unlike complete it ignores problems of the opt-in browser.
	admitted   bool
	incomplete string
	unresolved int
	overBudget int
	inventory  []string // last discovered set
	covered    []string // executables with a persistent block
	tunnel     bool
	luid       uint64
	// permits are the open dynamic permit sessions, oldest first. Failed
	// closures remain owned until success, even above MaxPermitSessions.
	permits []Permit
	// permitDirty: the permit failed, is partial or is split over several
	// sessions and must be retried even if the inventory does not change.
	permitDirty        bool
	permitClosePending bool
	lastErr            string
}

// NewGuard returns a Guard. discover returns the current Discord
// executables (partial results with an error are allowed; the error makes
// the pass add-only). logf and onChange may be nil.
func NewGuard(p Policy, discover func() ([]string, error), logf func(level, msg string), onChange func(Status)) *Guard {
	return &Guard{policy: p, discover: discover, logf: logf, onChange: onChange}
}

func (g *Guard) log(level, msg string) {
	if g.logf != nil {
		g.logf(level, msg)
	}
}

func equalPaths(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// permitPathsLocked is the union of the paths of every open permit.
func (g *Guard) permitPathsLocked() []string {
	var all []string
	for _, p := range g.permits {
		all = append(all, p.Paths()...)
	}
	return normalizePaths(all)
}

func (g *Guard) permitCompleteLocked() bool {
	return g.permitSettledLocked() && containsAll(g.permits[0].Paths(), canonicalPaths(g.inventory))
}

// permitSettledLocked: one session permits every covered executable. The
// inventory can be larger (an untrusted browser, an unreadable file).
func (g *Guard) permitSettledLocked() bool {
	return g.tunnel && g.luid != 0 && len(g.permits) == 1 && !g.permitDirty && !g.permitClosePending && containsAll(g.permits[0].Paths(), canonicalPaths(g.covered))
}

// canonicalPaths bounds permits by the engine's manifest classification.
// Retained legacy blocks are deliberately not removed here.
func canonicalPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if manifest.Accepts(p) {
			out = append(out, p)
		}
	}
	return normalizePaths(out)
}

// A retained browser block is never proof that the opt-in directory, ACLs
// and resolver policy still pass discovery. Keep desktop permissions
// independent of a browser outage, including during an add-only pass.
func trustedBrowserSubset(paths, discovered []string, complete bool) []string {
	trusted := make(map[string]bool)
	if complete {
		for _, path := range discovered {
			trusted[strings.ToLower(path)] = true
		}
	}
	out := make([]string, 0, len(paths))
	for _, path := range paths {
		if manifest.Class(path) != manifest.BrowserClass || trusted[strings.ToLower(path)] {
			out = append(out, path)
		}
	}
	return out
}

func withoutBrowser(paths []string) []string {
	var out []string
	for _, p := range paths {
		if manifest.Class(p) != manifest.BrowserClass {
			out = append(out, p)
		}
	}
	return out
}

// driftOnly drops a readback error that is no reason to close a permit. The
// type is compared directly: an error joined with a second one is drift.
func driftOnly(err error) error {
	if _, ok := err.(*UnreadableError); ok {
		return nil
	}
	return err
}

// discordError drops a readback error that only says that executables of
// the opt-in browser could not be identified.
func discordError(err error) error {
	if unreadable, ok := err.(*UnreadableError); ok && len(withoutBrowser(unreadable.Paths)) == 0 {
		return nil
	}
	return err
}

func (g *Guard) retireOldFlowsLocked() {
	g.oldFlowsComplete = false
	if g.CheckOldFlows != nil {
		_, g.oldFlowsReason = g.CheckOldFlows(nil)
	}
}

// closePermitsLocked closes every open permit session.
func (g *Guard) closePermitsLocked() error {
	var errs []error
	var retained []Permit
	for _, p := range g.permits {
		if err := p.Close(); err != nil {
			errs = append(errs, err)
			retained = append(retained, p)
		}
	}
	g.permits = retained
	g.permitClosePending = len(retained) > 0
	return errors.Join(errs...)
}

// statusLocked builds the snapshot; g.mu must be held.
func (g *Guard) statusLocked() Status {
	st := Status{
		Applied: g.applied, Apps: len(g.covered), Complete: g.applied && g.complete,
		Incomplete: g.incomplete, Unresolved: g.unresolved, OverBudget: g.overBudget,
		Permit: len(g.permits) > 0, PermitSessions: len(g.permits),
		PermitComplete: g.permitCompleteLocked(), Err: g.lastErr,
		PendingPermitClosure: g.permitClosePending,
	}
	if len(g.permits) > 0 {
		st.PermitApps = len(g.permitPathsLocked())
	}
	if !g.applied && st.Incomplete == "" {
		st.Incomplete = "policy not applied yet"
	}
	st.OldFlowsComplete, st.OldFlowsReason = g.oldFlowsComplete, g.oldFlowsReason
	st.PendingEnrollment = !st.Complete
	st.Ready = st.Complete && st.PermitComplete && st.OldFlowsComplete && st.Err == "" && len(canonicalPaths(g.inventory)) > 0
	reason := "Koruma hazır değil: kalıcı kapsam, tünel izni veya eski akış kapısı bekleniyor."
	if st.PendingPermitClosure {
		reason += " Legacy permit session closure pending; retrying."
	}
	if st.Incomplete != "" {
		reason += " " + st.Incomplete
	}
	if st.Err != "" {
		reason += " " + st.Err
	}
	if !st.OldFlowsComplete && st.OldFlowsReason != "" {
		reason += " " + st.OldFlowsReason
	}
	st.Classes = TrafficClasses(g.inventory, st.Ready, reason)
	return st
}

func (g *Guard) notifyLocked() {
	if g.onChange != nil {
		g.onChange(g.statusLocked())
	}
}

// Status returns the current snapshot.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.statusLocked()
}

// ReportFailure exposes owner failures without removing any existing blocks.
func (g *Guard) ReportFailure(reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastErr = reason
	g.retireOldFlowsLocked()
	g.notifyLocked()
}

// healthy: nothing needs a quick retry.
func (g *Guard) healthy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.applied && g.complete && g.oldFlowsComplete && !g.permitNeedsSyncLocked() && !g.permitClosePending && g.lastErr == ""
}

// permitNeedsSyncLocked: the tunnel runs and the permit is missing,
// failed, partial, split over several sessions or does not cover every
// canonical blocked executable.
func (g *Guard) permitNeedsSyncLocked() bool {
	if !g.tunnel || !g.applied {
		return false
	}
	return len(g.permits) != 1 || g.permitDirty || !equalPaths(g.permits[0].Paths(), canonicalPaths(g.covered))
}

// intersectPaths returns the paths of a that are also in b
// (case-insensitive).
func intersectPaths(a, b []string) []string {
	set := make(map[string]bool, len(b))
	for _, p := range b {
		set[strings.ToLower(p)] = true
	}
	var out []string
	for _, p := range a {
		if set[strings.ToLower(p)] {
			out = append(out, p)
		}
	}
	return out
}

// syncPermitLocked makes the permits cover set. The new session is opened
// before any old one is closed. An old session is closed when it permits a
// path outside set, or when the remaining sessions permit every path of it: a
// partial replacement (an executable's app ID failed transiently) extends
// coverage without retiring the old session, so a running Discord never
// loses a working permit. At most MaxPermitSessions stay open; a new
// session that cannot retire any old one beyond that bound is closed
// again (its new executables stay blocked, fail-closed). Anything but a
// single complete session marks the permit dirty, so it is retried.
func (g *Guard) syncPermitLocked(set []string) {
	// Failed retirements remain owned, including after tunnel shutdown.
	// Confirm closure before opening any further sessions.
	if g.permitClosePending {
		if err := g.closePermitsLocked(); err != nil {
			g.lastErr = "permit closure pending: " + err.Error()
			g.permitDirty = true
			return
		}
	}
	if !g.tunnel {
		return
	}
	set = canonicalPaths(set)
	// Excess permissions end in this pass, also if the replacement fails.
	// A path outside the manifest must go first. Everything else (a deleted
	// version, a browser that lost its trust) goes right after the
	// replacement is open: closing first would cut a running Discord, and
	// until then the permit is still bound to the tunnel interface.
	excess := false
	for _, p := range g.permits {
		if containsAll(set, p.Paths()) {
			continue
		}
		excess, g.permitDirty = true, true
		if !equalPaths(p.Paths(), canonicalPaths(p.Paths())) {
			if err := g.closePermitsLocked(); err != nil {
				g.lastErr = "permit closure pending: " + err.Error()
				return
			}
			break
		}
	}
	if len(g.permits) == 1 && !g.permitDirty && containsAll(g.permits[0].Paths(), set) {
		return
	}
	p, err := g.policy.PermitOnTunnel(g.luid, set)
	if p == nil {
		// Fail closed: the blocks stay; a new executable stays blocked
		// until the retry succeeds.
		g.permitDirty = true
		if excess {
			_ = g.closePermitsLocked()
		}
		if err == nil {
			err = errors.New("no permit returned")
		}
		g.lastErr = err.Error()
		g.log("ERROR", "wfp: cannot open the tunnel permit (retrying): "+err.Error())
		return
	}
	if err != nil {
		g.log("WARN", "wfp: tunnel permit incomplete (retrying): "+err.Error())
	}
	keep := append(append([]Permit(nil), g.permits...), p)
	for i := 0; i < len(keep)-1; { // the new session is never retired here
		var others []string
		for j, q := range keep {
			if j != i {
				others = append(others, q.Paths()...)
			}
		}
		if !containsAll(set, keep[i].Paths()) || containsAll(others, intersectPaths(keep[i].Paths(), set)) {
			if closeErr := keep[i].Close(); closeErr != nil {
				g.permitClosePending = true
				g.lastErr = "permit closure pending: " + closeErr.Error()
				i++
				continue
			}
			keep = append(keep[:i:i], keep[i+1:]...)
			continue
		}
		i++
	}
	dirty := err != nil
	if len(keep) > MaxPermitSessions {
		g.log("WARN", fmt.Sprintf("wfp: tunnel permit would need more than %d sessions; the old sessions are kept, the new executables stay blocked (retrying)", MaxPermitSessions))
		if closeErr := p.Close(); closeErr != nil {
			g.permitClosePending = true
			g.lastErr = "permit closure pending: " + closeErr.Error()
		} else {
			keep = keep[:len(keep)-1]
		}
		dirty = true
	}
	g.permits = keep
	g.permitDirty = dirty || len(keep) > 1 || g.permitClosePending
}

// Reconcile rediscovers the executables and applies them: authoritatively
// after a complete discovery, add-only otherwise. Every pass reads committed
// coverage, including unchanged inventories; failures remain pending for retry.
func (g *Guard) Reconcile() error {
	found, derr := g.discover()
	g.mu.Lock()
	defer g.mu.Unlock()
	want := normalizePaths(found)
	// Detect loss before Apply can repair it within this same reconcile.
	if g.applied {
		if err := VerifyPolicy(g.policy, canonicalPaths(g.covered)); err != nil {
			g.retireOldFlowsLocked()
		}
	}
	if !equalPaths(want, g.inventory) {
		g.oldFlowsComplete = false
	}
	g.inventory = want
	g.complete, g.admitted = false, false
	mode := Authoritative
	if derr != nil {
		mode = AddOnly
		g.log("WARN", "wfp: incomplete discovery, no persistent block will be pruned: "+derr.Error())
	}
	// Narrow a live permit before attempting any write. A later Apply
	// failure cannot leave a previously trusted browser enabled.
	if g.tunnel && len(g.permits) != 0 {
		active := g.permitPathsLocked()
		keep := trustedBrowserSubset(active, want, derr == nil)
		if len(keep) != len(active) {
			if err := driftOnly(VerifyPolicy(g.policy, keep)); err != nil {
				g.revokeUnverifiedLocked()
			} else {
				g.syncPermitLocked(keep)
			}
		}
	}

	// New paths must acquire a committed persistent block before a permit.
	// A failed Apply cannot silently extend the existing dynamic session.
	res, err := g.policy.Apply(want, mode)
	var inc *IncompleteError
	if err != nil && !errors.As(err, &inc) {
		g.retireOldFlowsLocked()
		g.lastErr = err.Error()
		g.notifyLocked()
		return err
	}
	g.applied = true
	g.inventory = want
	g.covered = trustedBrowserSubset(res.Covered, want, derr == nil)
	g.unresolved = len(res.Unresolved)
	g.overBudget = len(res.OverBudget)
	g.lastErr = ""
	var reasons []string
	admitted := true
	// Every reason withholds readiness. Those that concern Discord also
	// refuse a new tunnel; the opt-in browser alone does not.
	note := func(discord bool, reason string) {
		reasons = append(reasons, reason)
		admitted = admitted && !discord
	}
	desktopErr, browserErr := derr, error(nil)
	var split *DiscoveryError
	if errors.As(derr, &split) {
		desktopErr, browserErr = split.Desktop, split.Browser
	}
	if desktopErr != nil {
		note(true, "discovery: "+desktopErr.Error())
	}
	if browserErr != nil {
		note(false, "discovery: "+browserErr.Error())
	}
	if inc != nil && len(inc.Unresolved) > 0 {
		note(len(withoutBrowser(inc.Unresolved)) > 0, fmt.Sprintf("%d executable(s) unresolved", len(inc.Unresolved)))
	}
	if inc != nil && len(inc.OverBudget) > 0 {
		note(len(withoutBrowser(inc.OverBudget)) > 0, fmt.Sprintf("%d executable(s) over the policy budget (%d total, %d per profile)",
			len(inc.OverBudget), MaxPolicyApps, MaxPolicyAppsPerProfile))
	}
	all := normalizePaths(append(append([]string(nil), want...), g.covered...))
	permitErr := VerifyPolicy(g.policy, all)
	if permitErr != nil {
		note(VerifyPolicy(g.policy, withoutBrowser(all)) != nil, "Kalıcı politikanın dört ALE katmanı okunamadı: "+permitErr.Error())
		// An executable without coverage has no permit to lose. Only the
		// rules of the covered ones decide about the running tunnel.
		permitErr = driftOnly(VerifyPolicy(g.policy, g.covered))
	}
	if len(want) == 0 {
		note(true, "Executable manifesti boş")
	}
	if permitErr == nil {
		// Only canonical covered paths receive permits; legacy blocks stay blocked.
		g.syncPermitLocked(g.covered)
		if err := g.verifyPermitLocked(); err != nil {
			note(discordError(err) != nil, err.Error())
			permitErr = driftOnly(err)
		}
	}
	if permitErr != nil {
		g.revokeUnverifiedLocked()
	}
	g.complete, g.admitted = len(reasons) == 0, admitted
	if !g.complete {
		g.retireOldFlowsLocked()
	}
	g.incomplete = strings.Join(reasons, "; ")
	if g.complete && g.CheckOldFlows != nil {
		g.oldFlowsComplete, g.oldFlowsReason = g.CheckOldFlows(canonicalPaths(intersectPaths(want, g.covered)))
	}
	g.notifyLocked()
	if !g.complete {
		return fmt.Errorf("%w: %s", ErrIncomplete, g.incomplete)
	}
	return nil
}

// A live Firewall can attest the dynamic filters, including the actual
// interface LUID. A partial or split set already withholds readiness; what
// it permits is checked all the same. A set whose closure is pending is not:
// closing is the only remedy, and every pass already retries it.
func (g *Guard) verifyPermitLocked() error {
	f, ok := g.policy.(interface {
		VerifyTunnel([]string, uint64) error
		VerifyPermits([]string, uint64, int) error
	})
	if !ok || !g.tunnel || len(g.permits) == 0 || g.permitClosePending {
		return nil
	}
	if g.permitSettledLocked() {
		return f.VerifyTunnel(g.covered, g.luid)
	}
	return f.VerifyPermits(g.covered, g.luid, len(g.permits))
}

func (g *Guard) revokeUnverifiedLocked() {
	g.permitDirty = true
	if err := g.closePermitsLocked(); err != nil {
		g.lastErr = "permit closure pending: " + err.Error()
	}
}

type permitHandle struct {
	g    *Guard
	once sync.Once
}

func (h *permitHandle) Close() error {
	var err error
	h.once.Do(func() { err = h.g.tunnelDown() })
	return err
}

// TunnelUp records that the tunnel runs on interface luid and opens the
// dynamic permit for the blocked set. A policy that is unapplied or
// incomplete for Discord rejects activation (the opt-in browser alone does
// not); the engine retries after Reconcile. A permit that
// fails completely is returned as an error (the
// engine then treats the tunnel start as failed and keeps Discord
// blocked); a partial permit is kept and retried by Reconcile. Closing
// the returned handle closes the permit.
func (g *Guard) TunnelUp(luid uint64) (io.Closer, error) {
	if luid == 0 {
		g.ReportFailure("AURA TUN LUID sıfır; koruma hazır değil")
		return nil, errors.New("wfp: tunnel interface LUID is zero")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.applied || !g.admitted {
		g.lastErr = "Kalıcı politika ve dört ALE katmanı readback tamamlanmadı; yeniden deneniyor"
		g.notifyLocked()
		return nil, errors.New(g.lastErr)
	}
	// A previous successful reconcile does not prove the filters survived
	// until this activation (e.g. BFE restart during a TUN rebuild).
	if err := VerifyPolicy(g.policy, g.covered); err != nil {
		g.complete = false
		g.incomplete = err.Error()
		g.retireOldFlowsLocked()
		if err := discordError(err); err != nil {
			g.admitted = false
			g.revokeUnverifiedLocked()
			g.notifyLocked()
			return nil, err
		}
	}
	if err := g.closePermitsLocked(); err != nil {
		g.lastErr = err.Error()
		g.permitDirty = true
		g.notifyLocked()
		return nil, err
	}
	g.permitDirty = false
	if g.applied {
		p, err := g.policy.PermitOnTunnel(luid, canonicalPaths(g.covered))
		if p == nil {
			if err == nil {
				err = errors.New("no permit returned")
			}
			g.lastErr = err.Error()
			g.notifyLocked()
			return nil, err
		}
		g.permits = []Permit{p}
		if err != nil {
			g.permitDirty = true
			g.log("WARN", "wfp: tunnel permit incomplete (retrying): "+err.Error())
		}
	}
	g.tunnel, g.luid = true, luid
	if err := g.verifyPermitLocked(); err != nil {
		g.complete = false
		g.incomplete = err.Error()
		g.retireOldFlowsLocked()
		if err := discordError(err); err != nil {
			g.tunnel, g.luid = false, 0
			g.admitted = false
			g.revokeUnverifiedLocked()
			g.notifyLocked()
			return nil, err
		}
	}
	g.notifyLocked()
	return &permitHandle{g: g}, nil
}

func (g *Guard) tunnelDown() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tunnel, g.luid = false, 0
	g.permitDirty = false
	err := g.closePermitsLocked()
	g.notifyLocked()
	return err
}

// Run reconciles until ctx is cancelled: every interval, every
// DefaultRetryInterval (at most interval) while protection is incomplete,
// and WatchDebounce after each signal on kick (directory watcher; may be
// nil). The first reconcile is expected to have been done by the caller.
func (g *Guard) Run(ctx context.Context, interval time.Duration, kick <-chan struct{}) {
	if interval <= 0 {
		interval = DefaultRescanInterval
	}
	retry := DefaultRetryInterval
	if retry > interval {
		retry = interval
	}
	next := func() time.Duration {
		if g.healthy() {
			return interval
		}
		return retry
	}
	t := time.NewTimer(next())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			d := time.NewTimer(WatchDebounce)
			select {
			case <-ctx.Done():
				d.Stop()
				return
			case <-d.C:
			}
			select { // coalesce events that arrived meanwhile
			case <-kick:
			default:
			}
		case <-t.C:
		}
		if err := g.Reconcile(); err != nil {
			g.log("ERROR", "wfp: reconcile: "+err.Error())
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(next())
	}
}
