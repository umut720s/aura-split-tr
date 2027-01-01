//go:build windows && amd64 && aura_ci_wfp

// SPDX-License-Identifier: GPL-3.0-or-later
package wfp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"aurasplit/internal/browser"
	"aurasplit/internal/manifest"
	"aurasplit/internal/paths"

	"golang.org/x/sys/windows"
)

// TestHostedWFPSandbox uses real ALE filters, never user applications. The
// dedicated browser exercises the unchanged production block. The Discord
// fixture separately tests detection and repair of missing loopback permits.
// No inference about a real VPN, WAN traffic, DNS or browser follows.
func TestHostedWFPSandbox(t *testing.T) {
	const repo = "umut720s/aura-split-tr"
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" ||
		os.Getenv("GITHUB_REPOSITORY") != repo || os.Getenv("AURA_CI_SANDBOX") != repo ||
		os.Getenv("RUNNER_TEMP") == "" {
		t.Fatal("requires the project's disposable GitHub-hosted Windows runner")
	}
	// This path matches the application's installer manifest, inside an
	// isolated fixture, never the runner user's actual AppData tree.
	target := filepath.Join(os.Getenv("RUNNER_TEMP"), "aura-ci-fixture", "AppData", "Local", "SquirrelTemp", "DiscordSyntheticSetupCI.exe")
	control := filepath.Join(os.Getenv("RUNNER_TEMP"), "aura-ci-control.exe")
	endpoints := hostedReceivers(t)
	send := func(phase, exe string, blocked bool) {
		for _, ep := range endpoints {
			ep.probe(t, phase, exe, blocked)
		}
	}
	assertHostedNamespaceEmpty(t)
	browserProbe := hostedBrowserFixture(t, target)
	checkHostedBrowserDiscovery(t, browserProbe)
	// No parallel tests. Even on failure, only our random provider can
	// be removed. A terminated job discards the entire runner.
	oldProvider, oldSubLayer := providerKeyWin, subLayerKeyWin
	t.Cleanup(func() {
		providerKeyWin, subLayerKeyWin = oldProvider, oldSubLayer
		ProviderKey, SubLayerKey = Key(oldProvider), Key(oldSubLayer)
	})
	for _, id := range []*windows.GUID{&providerKeyWin, &subLayerKeyWin} {
		guid, err := windows.GenerateGUID()
		if err != nil {
			t.Fatal(err)
		}
		*id = guid
	}
	ProviderKey, SubLayerKey = Key(providerKeyWin), Key(subLayerKeyWin)
	assertHostedNamespaceEmpty(t)
	f := New()
	paths := []string{target, browserProbe}
	apply := func() {
		t.Helper()
		if _, err := f.Apply(paths, AddOnly); err != nil {
			logHostedFilterShape(t)
			t.Fatalf("apply: %v", err)
		}
		if err := f.Verify(paths); err != nil {
			logHostedFilterShape(t)
			t.Fatalf("persistent readback: %v", err)
		}
	}
	send("baseline", target, false)
	send("dedicated browser baseline", browserProbe, false)
	send("baseline", control, false)
	t.Cleanup(func() {
		if err := f.RemoveAll(); err != nil {
			t.Errorf("WFP teardown: %v", err)
		}
	})
	apply()
	// Retain a known-good native comparison for each runner image.
	logHostedFilterShape(t, LayerConnectV4)
	send("production loopback exception", target, false)
	send("dedicated browser production block", browserProbe, true)
	send("independent app under browser block", control, false)
	checkHostedDynamicSession(t, f, paths, func() {
		send("dedicated browser permitted on matching loopback LUID", browserProbe, false)
	})
	send("dedicated browser after permit closure", browserProbe, true)
	send("independent app after permit closure", control, false)
	// Only the subsequent Discord repair scenario modifies filters by hand.
	removeHostedLoopbackPermits(t, f, target)
	if err := f.Verify(paths); err == nil {
		t.Fatal("readback accepted missing loopback permits")
	}
	send("persistent block", target, true)
	send("independent app under block", control, false)
	apply()
	send("repaired policy", target, false)
	if err := f.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	assertHostedNamespaceEmpty(t)
	send("after teardown", target, false)
	send("dedicated browser after teardown", browserProbe, false)
}

// The copied probe matches the opt-in browser's production path. Never open
// an existing installation, overwrite files or recursively delete anything.
func hostedBrowserFixture(t *testing.T, source string) string {
	t.Helper()
	const name = "firefox.exe"
	dir := filepath.Join(filepath.Dir(paths.InstallDir()), browser.Directory)
	exe := filepath.Join(dir, name)
	if manifest.Class(exe) != manifest.BrowserClass {
		t.Fatal("dedicated browser fixture does not match the application manifest")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatalf("refusing pre-existing or inaccessible browser directory: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Errorf("remove empty browser fixture directory: %v", err)
		}
	})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	src, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Remove(name); err != nil {
			t.Errorf("remove synthetic browser probe: %v", err)
		}
	})
	_, copyErr := io.Copy(dst, src)
	if err := errors.Join(copyErr, dst.Close()); err != nil {
		t.Fatal(err)
	}
	return exe
}

// The production discovery must accept a folder that an administrator created
// in the real Program Files with its inherited ACL. Without the template the
// executable is found, so that it gets blocked, but reported as incomplete.
func checkHostedBrowserDiscovery(t *testing.T, exe string) {
	t.Helper()
	dir := filepath.Dir(exe)
	find := func() ([]string, error) {
		return browser.Discover(filepath.Dir(dir), paths.IsTrustedProgramDir, paths.IsTrustedFile)
	}
	if got, err := find(); err == nil || len(got) != 1 || !strings.EqualFold(got[0], exe) {
		t.Fatalf("browser folder without a template: %q, %v", got, err)
	}
	template, err := os.ReadFile(filepath.Join("..", "browser", "policies.json"))
	if err != nil {
		t.Fatal(err)
	}
	dist := filepath.Join(dir, "distribution")
	policy := filepath.Join(dist, "policies.json")
	if err := os.Mkdir(dist, 0700); err != nil {
		t.Fatal(err)
	}
	// Removed before the fixture's own cleanup expects an empty folder.
	defer func() {
		if err := errors.Join(os.Remove(policy), os.Remove(dist)); err != nil {
			t.Errorf("remove browser template: %v", err)
		}
	}()
	if err := os.WriteFile(policy, template, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := find(); err != nil || len(got) != 1 || !strings.EqualFold(got[0], exe) {
		t.Fatalf("complete browser folder rejected: %q, %v", got, err)
	}
	// Discover adds the runner's own profiles and registry policies, which
	// this test does not control. It must use the same folder rule.
	got, err := Discover()
	found := false
	for _, p := range got {
		found = found || strings.EqualFold(p, exe)
	}
	if !found {
		t.Fatalf("production discovery misses the dedicated browser: %v", err)
	}
	watched := false
	targets, _ := WatchTargets()
	for _, target := range targets {
		watched = watched || strings.EqualFold(target.Path, dir)
	}
	if !watched {
		t.Fatal("the dedicated browser folder is not watched")
	}
}

// Use the loopback LUID to exercise the same interface-scoped permit path
// as the tunnel. This checks native enforcement and dynamic session lifetime.
func checkHostedDynamicSession(t *testing.T, f *Firewall, paths []string, whilePermitted func()) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var luid uint64
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			luid, err = TunnelLUID(iface.Name)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if luid == 0 {
		t.Fatal("missing loopback LUID")
	}
	p, err := f.PermitOnTunnel(luid, paths)
	if p != nil {
		t.Cleanup(func() {
			if err := p.Close(); err != nil {
				t.Errorf("close dynamic session: %v", err)
			}
		})
	}
	if err != nil || p == nil {
		t.Fatalf("open dynamic permit: %v", err)
	}
	if err := f.VerifyTunnel(paths, luid); err != nil {
		logHostedFilterShape(t)
		t.Fatalf("dynamic readback: %v", err)
	}
	if err := f.VerifyTunnel(paths, luid+1); err == nil {
		t.Fatal("readback accepted the wrong interface")
	}
	whilePermitted()
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.VerifyTunnel(paths, luid); err == nil {
		t.Fatal("permit remained after closing the dynamic session")
	}
	if err := f.Verify(paths); err != nil {
		t.Fatal(err)
	}
	t.Log("dynamic LUID match, mismatch, session closure and persistent readback verified")
}

// Only inspect the freshly generated test provider. Record structural metadata
// before the production parser normalizes it, never pointers, AppIDs or paths.
func logHostedFilterShape(t *testing.T, layers ...Layer) {
	t.Helper()
	s, err := platformBackend().Open(false)
	if err != nil {
		t.Logf("cannot open BFE diagnostics: %v", err)
		return
	}
	defer s.Close()
	h := s.(*winSession).h
	if len(layers) == 0 {
		layers = Layers
	}
	for _, layer := range layers {
		if err := logHostedLayer(t, h, layer); err != nil {
			t.Logf("cannot inspect %s: %v", layer, err)
		}
	}
}

func logHostedLayer(t *testing.T, h uintptr, layer Layer) error {
	var pin runtime.Pinner
	defer pin.Unpin()
	guid, _ := layerGUID(layer)
	var enum uintptr
	if err := fwpmFilterCreateEnumHandle0(h, buildEnumTemplate(&pin, guid, false), &enum); err != nil {
		return err
	}
	defer fwpmFilterDestroyEnumHandle0(h, enum)
	var entries **fwpmFilter0
	var n uint32
	if err := fwpmFilterEnum0(h, enum, enumBatch, &entries, &n); err != nil {
		return err
	}
	defer fwpmFreeMemory0((*unsafe.Pointer)(unsafe.Pointer(&entries)))
	if n > enumBatch || entries == nil {
		return fmt.Errorf("unexpected enumeration result, count=%d", n)
	}
	weight := func(v *fwpValue0) string {
		if v.typ == fwpUint8 {
			return fmt.Sprintf("uint8:%d", uint8(v.value))
		}
		if v.typ == fwpUint64 && v.value != 0 {
			return fmt.Sprintf("uint64:%#x", *(*uint64)(unionPtr(v)))
		}
		return fmt.Sprintf("type:%d", v.typ)
	}
	for _, f := range unsafe.Slice(entries, n) {
		if f == nil || f.providerKey == nil || *f.providerKey != providerKeyWin {
			continue
		}
		t.Logf("BFE %s layerOK=%t sublayerOK=%t action=%#x flags=%#x weight=%s effective=%s dataBytes=%d conditions=%d",
			layer, f.layerKey == guid, f.subLayerKey == subLayerKeyWin, f.action.typ, f.flags,
			weight(&f.weight), weight(&f.effectiveWeight), f.providerData.size, f.numFilterConditions)
		if f.filterCondition == nil || f.numFilterConditions > 8 {
			continue
		}
		for _, c := range unsafe.Slice(f.filterCondition, f.numFilterConditions) {
			name, value := "unknown", ""
			switch c.fieldKey {
			case guidConditionALEAppID:
				name = "app"
			case guidConditionFlags:
				name = "flags"
				if c.conditionValue.typ == fwpUint32 {
					value = fmt.Sprintf(" mask=%#x", uint32(c.conditionValue.value))
				}
			case guidConditionIPLocalInterface:
				name = "interface"
			}
			t.Logf("  %s match=%d type=%d%s", name, c.matchType, c.conditionValue.typ, value)
		}
	}
	return nil
}

func assertHostedNamespaceEmpty(t *testing.T) {
	t.Helper()
	s, err := platformBackend().Open(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ok, err := s.HasProvider(); err != nil || ok {
		t.Fatalf("expected absent provider: present=%t err=%v", ok, err)
	}
	if ok, err := s.HasSubLayer(); err != nil || ok {
		t.Fatalf("expected absent sublayer: present=%t err=%v", ok, err)
	}
}

func removeHostedLoopbackPermits(t *testing.T, f *Firewall, path string) {
	t.Helper()
	id, err := f.b.AppID(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.b.Open(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := inTxn(s, func() error {
		recs, err := s.Filters()
		if err != nil {
			return err
		}
		n := 0
		for _, r := range recs {
			if r.Action == ActionPermit && r.Persistent && strings.EqualFold(r.Path, path) &&
				r.Key == filterKey("loopback-permit", r.Layer, id) {
				if err := s.DeleteFilter(r.ID); err != nil {
					return err
				}
				n++
			}
		}
		if n != 4 {
			return fmt.Errorf("expected exactly four loopback permits, found %d", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Keep the same four receivers open across all phases. Each probe is a fresh
// process/socket, so no already-authorized flow can satisfy the next check.
type hostedReceiver struct {
	addr net.Addr
	tcp  *net.TCPListener
	udp  *net.UDPConn
}

func hostedReceivers(t *testing.T) []hostedReceiver {
	t.Helper()
	var out []hostedReceiver
	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback} {
		tcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcp.Close() })
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		out = append(out, hostedReceiver{addr: tcp.Addr(), tcp: tcp}, hostedReceiver{addr: udp.LocalAddr(), udp: udp})
	}
	return out
}

func (r hostedReceiver) probe(t *testing.T, phase, exe string, blocked bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	network := r.addr.Network()
	t.Logf("%s: %s %s, expect block=%t", phase, network, r.addr, blocked)
	// A late packet from another phase cannot satisfy this positive check.
	payload := rand.Text()
	// A successful UDP Write only queues a datagram. Windows can drop it
	// after returning success. Check the bound receiver after the complete
	// burst, with working controls on the same socket before and after blocks.
	// Never discard delayed packets: a late delivery must fail the test.
	// Three independent processes use fresh sockets for negative UDP cases.
	attempts := 1
	if blocked && r.udp != nil {
		attempts = 3
	}
	var err error
	for attempt := 0; attempt < attempts; attempt++ {
		cmd := exec.CommandContext(ctx, exe, network, r.addr.String(), payload)
		cmd.Env = []string{"SystemRoot=" + os.Getenv("SystemRoot")}
		out, sendErr := cmd.CombinedOutput()
		var exit *exec.ExitError
		denied := errors.As(sendErr, &exit) && exit.ExitCode() == 10
		// A client timeout, reset, short write or crash never proves a block.
		if ctx.Err() != nil || (sendErr != nil && !(blocked && denied)) ||
			(blocked && r.tcp != nil && !denied) {
			t.Fatalf("%s: %s sender error=%v, WSAEACCES=%t: %s", phase, network, sendErr, denied, out)
		}
		if blocked && r.udp != nil {
			t.Logf("%s: UDP attempt %d WSAEACCES=%t", phase, attempt+1, denied)
		}
	}
	buf := make([]byte, len(payload)+1)
	deadline := time.Now().Add(time.Second)
	var n int
	if r.tcp != nil {
		if err := r.tcp.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		var conn *net.TCPConn
		conn, err = r.tcp.AcceptTCP()
		if err == nil {
			defer conn.Close()
			if blocked {
				t.Fatal("receiver accepted a blocked connection")
			}
			if err := conn.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			n, err = io.ReadFull(conn, buf[:len(payload)])
		}
	} else {
		if err := r.udp.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		n, _, err = r.udp.ReadFromUDP(buf)
	}
	if blocked {
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected no delivery: n=%d err=%v", n, err)
		}
		t.Logf("%s: %s receiver confirmed no delivery within the observation window", phase, network)
	} else if err != nil || string(buf[:n]) != payload {
		t.Fatalf("expected synthetic payload: n=%d err=%v", n, err)
	}
}
