package wfp

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"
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
	mustApply(t, fw, paths, AddOnly)
	if err := fw.Verify(paths); err != nil || len(b.bfe.filters) != 8 {
		t.Fatal("unexpected permit not revoked", err)
	}
}

func TestDedicatedBrowserNoLoopback(t *testing.T) {
	b := newFake()
	fw := &Firewall{b: b, lstat: existsAll}
	browser := "C:\\Program Files\\AuraSplitTR-Browser\\fixture.exe"
	discord := profilePath("fixture", 1)
	paths := []string{browser, discord}
	mustApply(t, fw, paths, Authoritative)
	if appFilters(b, browser) != 4 || appFilters(b, discord) != 8 {
		t.Fatal("loopback exception was not limited to Discord")
	}
	if err := fw.Verify(paths); err != nil {
		t.Fatal(err)
	}
	// A stale exception must fail readback even with misleading path
	// metadata, and be revoked without removing any blocks.
	id, _ := b.AppID(browser)
	b.bfe.nextID++
	b.bfe.filters[b.bfe.nextID] = fakeFilter{f: Filter{
		Key: filterKey("loopback-permit", LayerConnectV4, id), Layer: LayerConnectV4, Action: ActionPermit,
		Weight: WeightLoopbackPermit, Persistent: true, AppID: id, Path: discord, Loopback: true,
	}}
	if err := fw.Verify(paths); err == nil {
		t.Fatal("browser loopback exception accepted")
	}
	mustApply(t, fw, paths, AddOnly)
	p, err := fw.PermitOnTunnel(8, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := fw.VerifyTunnel(paths, 8); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserRequiresCurrentDiscovery(t *testing.T) {
	b := newFake()
	fw := &Firewall{b: b, lstat: existsAll}
	browser := "C:\\Program Files\\AuraSplitTR-Browser\\firefox.exe"
	discord := profilePath("fixture", 1)
	found := []string{browser, discord}
	var derr error
	g := NewGuard(fw, func() ([]string, error) { return found, derr }, nil, nil)
	g.CheckOldFlows = func(paths []string) (bool, string) { return len(paths) > 0, "" }
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	h, err := g.TunnelUp(21)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	for _, keepPath := range []bool{true, false} {
		derr = errors.New("browser policy invalid")
		if !keepPath {
			found = []string{discord}
		}
		if err := g.Reconcile(); !errors.Is(err, ErrIncomplete) || g.Status().Ready {
			t.Fatal("untrusted browser accepted", err, g.Status())
		}
		if err := fw.VerifyTunnel([]string{discord}, 21); err != nil || appFilters(b, browser) != 4 {
			t.Fatal("browser was not isolated independently", err)
		}
		derr, found = nil, []string{browser, discord}
		if err := g.Reconcile(); err != nil || !g.Status().Ready || fw.VerifyTunnel(found, 21) != nil {
			t.Fatal("trusted browser did not recover", err, g.Status())
		}
	}
	// A retained baseline with an existing path is still not an opt-in.
	found = []string{discord}
	if err := g.Reconcile(); err != nil || fw.VerifyTunnel(found, 21) != nil || appFilters(b, browser) != 4 {
		t.Fatal("previous browser still permitted after opt-out", err, g.Status())
	}
}

func TestBrowserPermitRevokedBeforeFailedApply(t *testing.T) {
	p := &fakePolicy{}
	browser := "C:\\Program Files\\AuraSplitTR-Browser\\firefox.exe"
	discord := profilePath("fixture", 1)
	var derr error
	g := NewGuard(p, func() ([]string, error) { return []string{discord, browser}, derr }, nil, nil)
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	h, err := g.TunnelUp(21)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	derr, p.applyErr = errors.New("invalid browser policy"), errors.New("apply failed")
	if err := g.Reconcile(); err == nil || !equalPaths(g.permitPathsLocked(), []string{discord}) {
		t.Fatal("browser still permitted across failed apply", err, g.Status())
	}
}

func TestPruneGraceResetsAndDoesNotGrantMissingPaths(t *testing.T) {
	b := newFake()
	old, current := profilePath("u", 1), profilePath("u", 2)
	now := time.Unix(1000, 0)
	missing := false
	fw := &Firewall{b: b, pruneGrace: defaultPruneGrace, now: func() time.Time { return now }, lstat: func(path string) error {
		if missing && path == old {
			return fs.ErrNotExist
		}
		return nil
	}}
	both := []string{old, current}
	mustApply(t, fw, both, Authoritative)
	probe := func() {
		t.Helper()
		got := mustApply(t, fw, []string{current}, Authoritative)
		if len(got.Covered) != 1 || got.Covered[0] != current || appFilters(b, old) != 8 {
			t.Fatal("missing path lost its block or gained permit eligibility", got)
		}
		if _, n, err := fw.Installed(); err != nil || n != 1 {
			t.Fatalf("missing application counted: %d %v", n, err)
		}
		now = now.Add(DefaultRescanInterval)
	}
	missing = true
	probe()
	probe()
	missing = false
	mustApply(t, fw, both, Authoritative)
	missing = true
	probe()
	probe()
	mustApply(t, fw, []string{current}, AddOnly)
	probe()
	probe()
	now = now.Add(defaultPruneGrace)
	probe()
	probe()
	probe()
	mustApply(t, fw, []string{current}, Authoritative)
	if appFilters(b, old) != 0 || appFilters(b, current) != 8 {
		t.Fatal("continuously absent path not retired or live blocks dropped")
	}
}

func TestRetainedDamagedPathStillCountsAgainstBudget(t *testing.T) {
	b := newFake()
	fw := &Firewall{b: b, lstat: existsAll}
	var paths []string
	for i := 0; i < MaxPolicyAppsPerProfile; i++ {
		paths = append(paths, profilePath("u", i))
	}
	mustApply(t, fw, paths, Authoritative)
	for id, r := range b.bfe.filters {
		if r.f.Path == paths[0] && r.f.Layer == LayerConnectV4 && r.f.Action == ActionBlock {
			delete(b.bfe.filters, id)
		}
	}
	newPath := profilePath("u", MaxPolicyAppsPerProfile)
	if _, err := fw.Apply([]string{newPath}, AddOnly); !errors.Is(err, ErrIncomplete) {
		t.Fatal("missing V4 block unexpectedly freed a budget slot", err)
	}
	if err := fw.Verify(paths); err != nil || appFilters(b, newPath) != 0 {
		t.Fatal("baseline not restored at capacity", err)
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
