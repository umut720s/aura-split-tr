//go:build windows && amd64 && aura_ci_wfp

// SPDX-License-Identifier: GPL-3.0-or-later
package wfp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestHostedWFPSandbox uses real ALE filters, never user applications. The
// unmodified product permits loopback, so the negative control intentionally
// removes only those permits in a fresh provider. No inference about a real
// VPN, WAN traffic, DNS or Discord follows from this loopback test.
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
	paths := []string{target}
	apply := func() {
		t.Helper()
		if _, err := f.Apply(paths, AddOnly); err != nil {
			t.Fatal(err)
		}
		if err := f.Verify(paths); err != nil {
			t.Fatal(err)
		}
	}
	send("baseline", target, false)
	send("baseline", control, false)
	t.Cleanup(func() {
		if err := f.RemoveAll(); err != nil {
			t.Errorf("WFP teardown: %v", err)
		}
	})
	apply()
	send("production loopback exception", target, false)
	checkHostedDynamicSession(t, f, paths)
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
}

// Use the real loopback LUID as a stand-in only for permit readback. This
// checks native condition encoding and dynamic session lifetime, not routing.
func checkHostedDynamicSession(t *testing.T, f *Firewall, paths []string) {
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
		t.Fatal(err)
	}
	if err := f.VerifyTunnel(paths, luid+1); err == nil {
		t.Fatal("readback accepted the wrong interface")
	}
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
	out, err := exec.CommandContext(ctx, exe, network, r.addr.String()).CombinedOutput()
	var exit *exec.ExitError
	denied := errors.As(err, &exit) && exit.ExitCode() == 10
	// A client timeout, reset or crash is never evidence of a block.
	if (blocked && !denied) || (!blocked && err != nil) {
		t.Fatalf("%s: %s sender error=%v, WSAEACCES=%t: %s", phase, network, err, denied, out)
	}
	const payload = "aura-loopback"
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
	} else if err != nil || string(buf[:n]) != payload {
		t.Fatalf("expected synthetic payload: n=%d err=%v", n, err)
	}
}
