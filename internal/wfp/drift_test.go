package wfp

import (
	"errors"
	"strings"
	"testing"
)

func changeRule(t *testing.T, b *fakeBackend, action Action, persistent bool, mutate func(*Filter)) {
	t.Helper()
	for id, rec := range b.bfe.filters {
		if rec.f.Layer == LayerRecvAcceptV6 && rec.f.Persistent == persistent && rec.f.Action == action {
			mutate(&rec.f)
			b.bfe.filters[id] = rec
			return
		}
	}
	t.Fatal("test rule not found")
}

func TestPersistentDriftSameKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action Action
		mutate func(*Filter)
	}{
		{"wrong action", ActionBlock, func(f *Filter) { f.Action = ActionPermit }},
		{"wrong weight", ActionBlock, func(f *Filter) { f.Weight++ }},
		{"wrong layer", ActionBlock, func(f *Filter) { f.Layer = LayerConnectV4 }},
		{"wrong app", ActionBlock, func(f *Filter) { f.AppID = []byte("other") }},
		{"wrong path", ActionBlock, func(f *Filter) { f.Path = "changed" }},
		{"narrow block", ActionBlock, func(f *Filter) { f.LocalInterface = 5 }},
		{"broad permit", ActionPermit, func(f *Filter) { f.Loopback = false }},
		{"other loopback owner", ActionPermit, func(f *Filter) { f.AppID = []byte("other") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFake()
			fw := &Firewall{b: b, lstat: existsAll}
			paths := []string{profilePath("fixture", 1)}
			mustApply(t, fw, paths, Authoritative)
			changeRule(t, b, tc.action, true, tc.mutate)
			if err := fw.Verify(paths); err == nil {
				t.Fatal("accepted same-key drift")
			}
			if _, n, _ := fw.Installed(); n != 0 {
				t.Fatalf("counted damaged policy as installed: %d", n)
			}
			b.bfe.failAdd = b.bfe.adds + 1
			if _, err := fw.Apply(paths, AddOnly); err == nil || len(b.bfe.filters) != 8 || fw.Verify(paths) == nil {
				t.Fatal("failed replacement did not preserve the previous policy")
			}
			b.bfe.log = nil
			mustApply(t, fw, paths, AddOnly)
			events := strings.Join(b.bfe.log, "|")
			if strings.Count(events, "delete filter") != 1 || strings.Count(events, "add filter") != 1 ||
				strings.Count(events, "commit") != 1 {
				t.Fatal("replacement was not a single atomic repair", events)
			}
			if err := fw.Verify(paths); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUnexpectedExtraPermitBlocksReadiness(t *testing.T) {
	b := newFake()
	fw := &Firewall{b: b, lstat: existsAll}
	paths := []string{profilePath("fixture", 1)}
	mustApply(t, fw, paths, Authoritative)
	id, _ := b.AppID(paths[0])
	b.bfe.nextID++
	b.bfe.filters[b.bfe.nextID] = fakeFilter{f: Filter{
		Key: Key{Data1: 1}, Layer: LayerConnectV4, Action: ActionPermit, Weight: WeightLoopbackPermit,
		Persistent: true, AppID: id, Path: paths[0],
	}}
	if fw.Verify(paths) == nil {
		t.Fatal("a second, broad permit could override a validated block")
	}
}

func TestGuardReadbackAtActivationAndDuringTunnel(t *testing.T) {
	b := newFake()
	fw := &Firewall{b: b, lstat: existsAll}
	paths := []string{profilePath("fixture", 1)}
	g := NewGuard(fw, func() ([]string, error) { return paths, nil }, nil, nil)
	g.CheckOldFlows = func(paths []string) (bool, string) { return len(paths) != 0, "" }
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	changeRule(t, b, ActionPermit, true, func(f *Filter) { f.Loopback = false })
	if h, err := g.TunnelUp(9); h != nil || err == nil || g.Status().Complete || g.Status().Permit {
		t.Fatal("stale protection admitted at activation")
	}
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	h, err := g.TunnelUp(9)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if !g.Status().Ready {
		t.Fatal("valid policy did not recover")
	}
	if fw.VerifyTunnel(paths, 0) == nil {
		t.Fatal("zero interface accepted")
	}
	changeRule(t, b, ActionPermit, false, func(f *Filter) { f.LocalInterface = 10 })
	if err := g.Reconcile(); !errors.Is(err, ErrIncomplete) || g.Status().Ready || g.Status().Permit {
		t.Fatal("wrong tunnel interface retained", err, g.Status())
	}
	if err := g.Reconcile(); err != nil || !g.Status().Ready {
		t.Fatal("interface permit not restored", err, g.Status())
	}
}

func TestGuardDeniedApplyCannotExtendPermit(t *testing.T) {
	p := &fakePolicy{}
	paths := []string{profilePath("fixture", 1)}
	g := NewGuard(p, func() ([]string, error) { return paths, nil }, nil, nil)
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	h, err := g.TunnelUp(42)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	p.reset()
	paths = append(paths, profilePath("fixture", 2))
	p.applyErr = errors.New("commit failed")
	if err := g.Reconcile(); err == nil || g.Status().Ready || strings.Contains(p.get(), "open permit") {
		t.Fatal("permit issued without committed persistent block", p.get())
	}
}
