package wfp

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

const testTunnelLUID = 21

const testFirefox = `C:\Program Files\AuraSplitTR-Browser\firefox.exe`

// liveGuard is a Guard on the real Firewall with a fake BFE. Files can
// become unreadable (the app ID fails) or disappear between two passes.
type liveGuard struct {
	b     *fakeBackend
	fw    *Firewall
	g     *Guard
	found []string
	derr  error
	gone  map[string]bool
}

func newLiveGuard(found ...string) *liveGuard {
	l := &liveGuard{b: newFake(), found: found, gone: map[string]bool{}}
	l.fw = &Firewall{b: l.b, pruneGrace: defaultPruneGrace, lstat: func(p string) error {
		if l.gone[p] {
			return fs.ErrNotExist
		}
		return nil
	}}
	l.g = NewGuard(l.fw, func() ([]string, error) { return append([]string(nil), l.found...), l.derr }, nil, nil)
	l.g.CheckOldFlows = func(paths []string) (bool, string) { return len(paths) > 0, "" }
	return l
}

func (l *liveGuard) remove(path string) { l.gone[path], l.b.appIDErr[path] = true, true }

// up opens the tunnel permit and forgets the events so far.
func (l *liveGuard) up(t *testing.T) {
	t.Helper()
	h, err := l.g.TunnelUp(testTunnelLUID)
	if err != nil {
		t.Fatalf("TunnelUp: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	l.b.bfe.log = nil
}

// permits counts the live tunnel permits of path (one per ALE layer).
func (l *liveGuard) permits(path string) int {
	id, _ := newFake().AppID(path)
	return l.b.bfe.count(func(f Filter) bool {
		return !f.Persistent && f.Action == ActionPermit && f.LocalInterface == testTunnelLUID && string(f.AppID) == string(id)
	})
}

// interrupted reports whether all permit sessions were closed at any moment
// since up, which drops every connection of a running Discord.
func (l *liveGuard) interrupted() bool {
	sessions := 1 // opened by up
	for _, event := range l.b.bfe.log {
		switch event {
		case "open dynamic=true":
			sessions++
		case "close dynamic=true":
			sessions--
		}
		if sessions == 0 {
			return true
		}
	}
	return false
}

// One executable that cannot be identified must not disconnect the others.
func TestUnreadableExecutableKeepsDiscordConnected(t *testing.T) {
	desktop, updater := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`
	installer := `C:\Users\u\AppData\Local\SquirrelTemp\DiscordSetup.exe`
	for _, tc := range []struct {
		name    string
		breaks  func(*liveGuard)
		restore func(*liveGuard)
	}{
		{"new file unreadable",
			func(l *liveGuard) { l.found = append(l.found, installer); l.b.appIDErr[installer] = true },
			func(l *liveGuard) { delete(l.b.appIDErr, installer) }},
		{"enrolled file unreadable",
			func(l *liveGuard) { l.b.appIDErr[updater] = true },
			func(l *liveGuard) { delete(l.b.appIDErr, updater) }},
		{"file vanished after discovery",
			func(l *liveGuard) { l.found = append(l.found, installer); l.remove(installer) },
			func(l *liveGuard) { l.found = l.found[:2] }},
		{"policy budget exhausted",
			func(l *liveGuard) {
				for i := 2; len(l.found) <= MaxPolicyAppsPerProfile; i++ {
					l.found = append(l.found, profilePath("u", i))
				}
			},
			func(l *liveGuard) { l.found = l.found[:MaxPolicyAppsPerProfile] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLiveGuard(desktop, updater)
			if err := l.g.Reconcile(); err != nil {
				t.Fatal(err)
			}
			l.up(t)
			tc.breaks(l)
			for pass := 1; pass <= 2; pass++ { // the retry must not disconnect either
				if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) || l.g.Status().Ready {
					t.Fatalf("pass %d: incomplete coverage reported as ready: %v", pass, err)
				}
				if l.permits(desktop) != 4 || l.permits(updater) != 4 || l.interrupted() {
					t.Fatalf("pass %d: Discord lost its tunnel permit (desktop %d/4, updater %d/4, interrupted %v)",
						pass, l.permits(desktop), l.permits(updater), l.interrupted())
				}
			}
			if tc.name == "policy budget exhausted" {
				return // the blocks of existing files stay: no recovery by rescan
			}
			tc.restore(l)
			if err := l.g.Reconcile(); err != nil || !l.g.Status().Ready {
				t.Fatalf("did not recover: %v %+v", err, l.g.Status())
			}
		})
	}
}

// Tolerating an unreadable file must not extend to a file whose persistent
// block is gone: that one loses its permit, and only that one.
func TestUnreadableExecutableWithoutBlockLosesOnlyItsPermit(t *testing.T) {
	desktop, updater := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`
	l := newLiveGuard(desktop, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.b.appIDErr[updater] = true
	for id, r := range l.b.bfe.filters {
		if r.f.Persistent && r.f.Path == updater && r.f.Layer == LayerConnectV4 && r.f.Action == ActionBlock {
			delete(l.b.bfe.filters, id)
		}
	}
	if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
	if l.permits(updater) != 0 || l.permits(desktop) != 4 {
		t.Fatalf("updater %d/0, desktop %d/4 permits", l.permits(updater), l.permits(desktop))
	}
}

// Discord deletes its old version while the scan is incomplete (for example
// an unreadable profile). The old block stays, the running version keeps
// its permit on every pass, and the deleted file is not reported as covered.
func TestDeletedVersionDuringPartialScan(t *testing.T) {
	old, current := profilePath("u", 1), profilePath("u", 2)
	l := newLiveGuard(old, current)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.derr = errors.New("access denied")
	l.found = []string{current}
	l.remove(old)
	for pass := 1; pass <= 3; pass++ {
		if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
			t.Fatal(err)
		}
		if l.permits(current) != 4 || l.permits(old) != 0 || appFilters(l.b, old) != 8 || l.interrupted() {
			t.Fatalf("pass %d: current %d/4, deleted %d/0 permits, %d/8 retained blocks, interrupted %v",
				pass, l.permits(current), l.permits(old), appFilters(l.b, old), l.interrupted())
		}
	}
	res := mustApply(t, l.fw, []string{current}, AddOnly)
	if fmt.Sprint(res.Covered) != fmt.Sprint([]string{current}) {
		t.Fatalf("deleted executable reported as covered: %q", res.Covered)
	}
}

// The opt-in Firefox is independent of Discord: whatever is wrong with it
// withholds its own permit and readiness, never Discord's tunnel.
func TestBrowserFailureDoesNotBlockDiscordTunnel(t *testing.T) {
	desktop := profilePath("u", 1)
	invalid := &DiscoveryError{Browser: errors.New("browser policy invalid")}
	for _, tc := range []struct {
		name  string
		found []string
		derr  error
		prep  func(*liveGuard)
	}{
		{"folder not trusted", []string{desktop}, invalid, nil},
		{"policy template invalid", []string{desktop, testFirefox}, invalid, nil},
		{"executable unreadable", []string{desktop, testFirefox}, nil, func(l *liveGuard) { l.b.appIDErr[testFirefox] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLiveGuard(tc.found...)
			l.derr = tc.derr
			if tc.prep != nil {
				tc.prep(l)
			}
			if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
				t.Fatalf("browser failure not reported: %v", err)
			}
			l.up(t)
			if l.permits(desktop) != 4 || l.permits(testFirefox) != 0 {
				t.Fatalf("permits: Discord %d/4, untrusted browser %d/0", l.permits(desktop), l.permits(testFirefox))
			}
			if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) || l.permits(desktop) != 4 || l.interrupted() {
				t.Fatalf("retry disconnected Discord: %v, %d/4 permits", err, l.permits(desktop))
			}
			if l.g.Status().Ready {
				t.Fatal("ready despite an unverified browser")
			}
		})
	}
}

// A problem with Discord's own inventory still refuses the tunnel, also
// when the browser fails at the same time.
func TestDesktopDiscoveryFailureStillRefusesTunnel(t *testing.T) {
	l := newLiveGuard(profilePath("u", 1))
	l.derr = &DiscoveryError{Desktop: errors.New("access denied"), Browser: errors.New("browser policy invalid")}
	if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
	if h, err := l.g.TunnelUp(testTunnelLUID); err == nil || h != nil {
		t.Fatal("incomplete Discord discovery accepted")
	}
}

func TestDiscoveryKeepsBrowserErrorsApart(t *testing.T) {
	desktop, denied, untrusted := profilePath("u", 1), errors.New("access denied"), errors.New("untrusted")
	full := make([]string, MaxPaths)
	for _, tc := range []struct {
		name             string
		found, dedicated []string
		desktopErr, berr error
		wantDesktop      error
		wantBrowser      bool
		wantFound        int
	}{
		{"both fine", []string{desktop}, []string{testFirefox}, nil, nil, nil, false, 2},
		{"browser untrusted", []string{desktop}, nil, nil, untrusted, nil, true, 1},
		{"desktop denied", []string{desktop}, nil, denied, nil, denied, false, 1},
		{"both", []string{desktop}, []string{testFirefox}, denied, untrusted, denied, true, 2},
		{"unsupported browser path", []string{desktop}, []string{`E:\Apps\firefox.exe`}, nil, nil, nil, true, 1},
		{"no room for the browser", full, []string{testFirefox}, nil, nil, nil, true, MaxPaths},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := addDedicated(tc.found, tc.desktopErr, tc.dedicated, tc.berr)
			if len(got) != tc.wantFound {
				t.Fatalf("%d executables, want %d", len(got), tc.wantFound)
			}
			if tc.wantDesktop == nil && !tc.wantBrowser {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var de *DiscoveryError
			if !errors.As(err, &de) || !errors.Is(de.Desktop, tc.wantDesktop) || (de.Browser != nil) != tc.wantBrowser {
				t.Fatalf("error not separated: %#v", err)
			}
		})
	}
}

// afterApply runs a hook between the commit of the blocks and the permit.
type afterApply struct {
	*Firewall
	hook func()
}

func (p *afterApply) Apply(paths []string, mode ApplyMode) (ApplyResult, error) {
	res, err := p.Firewall.Apply(paths, mode)
	p.hook()
	return res, err
}

// A new file is blocked and then deleted before the permit opens: the new
// permit has nothing to cover for it, which is not a damaged permit.
func TestFileDeletedBetweenBlockAndPermit(t *testing.T) {
	desktop, installer := profilePath("u", 1), `C:\Users\u\AppData\Local\SquirrelTemp\DiscordSetup.exe`
	l := newLiveGuard(desktop)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.found = append(l.found, installer)
	l.g.policy = &afterApply{l.fw, func() { l.remove(installer) }}
	if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("deleted file not reported: %v", err)
	}
	if l.permits(desktop) != 4 || l.permits(installer) != 0 || l.interrupted() {
		t.Fatalf("desktop %d/4, deleted %d/0 permits, interrupted %v", l.permits(desktop), l.permits(installer), l.interrupted())
	}
}

// An unreadable file does not hide a permit on the wrong interface.
func TestUnreadableExecutableDoesNotHidePermitDrift(t *testing.T) {
	desktop, updater := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`
	l := newLiveGuard(desktop, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.b.appIDErr[updater] = true
	for id, r := range l.b.bfe.filters {
		if !r.f.Persistent && r.f.Path == updater && r.f.Layer == LayerConnectV4 {
			r.f.LocalInterface++
			l.b.bfe.filters[id] = r
		}
	}
	var unreadable *UnreadableError
	if err := l.fw.VerifyTunnel([]string{desktop, updater}, testTunnelLUID); err == nil || errors.As(err, &unreadable) {
		t.Fatalf("drifted permit accepted as merely unreadable: %v", err)
	}
	if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) || l.b.bfe.count(func(f Filter) bool { return !f.Persistent }) != 0 {
		t.Fatalf("drifted permits kept: %v", err)
	}
}

// permitRule calls f for every live permit of path on layer.
func (l *liveGuard) permitRule(path string, layer Layer, f func(id uint64, r fakeFilter)) {
	for id, r := range l.b.bfe.filters {
		if !r.f.Persistent && r.f.Path == path && r.f.Layer == layer {
			f(id, r)
		}
	}
}

// A permit that lost one of its four layers is damaged, also while its file
// cannot be read: it is closed and only what can be verified is reopened.
func TestUnreadableExecutableWithMissingPermitLayerIsDrift(t *testing.T) {
	desktop, updater := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`
	l := newLiveGuard(desktop, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.b.appIDErr[updater] = true
	l.permitRule(updater, LayerConnectV4, func(id uint64, _ fakeFilter) { delete(l.b.bfe.filters, id) })
	var unreadable *UnreadableError
	if err := l.fw.VerifyTunnel([]string{desktop, updater}, testTunnelLUID); err == nil || errors.As(err, &unreadable) {
		t.Fatalf("damaged permit accepted as merely unreadable: %v", err)
	}
	_ = l.g.Reconcile() // closes the damaged session
	_ = l.g.Reconcile() // reopens what can be verified
	if l.permits(desktop) != 4 || l.permits(updater) != 0 {
		t.Fatalf("permits after repair: desktop %d/4, unreadable %d/0", l.permits(desktop), l.permits(updater))
	}
	delete(l.b.appIDErr, updater)
	if err := l.g.Reconcile(); err != nil || l.permits(updater) != 4 || !l.g.Status().Ready {
		t.Fatalf("did not recover: %v, %d/4 permits", err, l.permits(updater))
	}
}

// While a replacement is partial two sessions are open. They are checked on
// every pass: a healthy split stays, a permit on another interface does not.
func TestSplitPermitSessionsAreVerified(t *testing.T) {
	desktop, updater, added := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`, profilePath("u", 2)
	l := newLiveGuard(desktop, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.b.appIDErr[updater] = true
	l.found = append(l.found, added)
	for pass := 1; pass <= 3; pass++ {
		if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
			t.Fatal(err)
		}
		if st := l.g.Status(); st.PermitSessions != 2 || l.permits(updater) != 4 || l.permits(added) != 4 || l.permits(desktop) < 4 || l.interrupted() {
			t.Fatalf("pass %d: healthy split not kept: %d sessions, updater %d/4, added %d/4, desktop %d", pass, st.PermitSessions, l.permits(updater), l.permits(added), l.permits(desktop))
		}
	}
	l.permitRule(updater, LayerConnectV4, func(id uint64, r fakeFilter) {
		r.f.LocalInterface++
		l.b.bfe.filters[id] = r
	})
	if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
		t.Fatal(err)
	}
	if n := l.b.bfe.count(func(f Filter) bool { return !f.Persistent && f.LocalInterface != testTunnelLUID }); n != 0 {
		t.Fatalf("%d permit(s) on another interface kept", n)
	}
	_ = l.g.Reconcile()
	if l.permits(desktop) != 4 || l.permits(added) != 4 || l.permits(updater) != 0 {
		t.Fatalf("after repair: desktop %d/4, added %d/4, unreadable %d/0", l.permits(desktop), l.permits(added), l.permits(updater))
	}
}

// The opt-in Firefox was enrolled and then becomes unreadable or is deleted
// (for example by its own update). Discord keeps its tunnel and gets the next.
func TestEnrolledBrowserFailureDoesNotBlockDiscordTunnel(t *testing.T) {
	desktop := profilePath("u", 1)
	for _, tc := range []struct {
		name   string
		fail   func(*liveGuard)
		rescan bool // the guard has seen the failure before the tunnel starts
	}{
		{"unreadable", func(l *liveGuard) { l.b.appIDErr[testFirefox] = true }, true},
		{"unreadable since the last scan", func(l *liveGuard) { l.b.appIDErr[testFirefox] = true }, false},
		{"deleted since the last scan", func(l *liveGuard) { l.remove(testFirefox) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLiveGuard(desktop, testFirefox)
			if err := l.g.Reconcile(); err != nil {
				t.Fatal(err)
			}
			tc.fail(l)
			if tc.rescan {
				if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
					t.Fatal(err)
				}
			}
			l.up(t)
			if l.permits(desktop) != 4 || l.permits(testFirefox) != 0 || l.g.Status().Ready {
				t.Fatalf("new tunnel: Discord %d/4, browser %d/0 permits, ready %v", l.permits(desktop), l.permits(testFirefox), l.g.Status().Ready)
			}
		})
	}
	t.Run("while the tunnel is open", func(t *testing.T) {
		l := newLiveGuard(desktop, testFirefox)
		if err := l.g.Reconcile(); err != nil {
			t.Fatal(err)
		}
		l.up(t)
		l.b.appIDErr[testFirefox] = true
		if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) || l.permits(desktop) != 4 || l.interrupted() || l.g.Status().Ready {
			t.Fatalf("open tunnel: %v, Discord %d/4, interrupted %v", err, l.permits(desktop), l.interrupted())
		}
		if err := l.g.tunnelDown(); err != nil {
			t.Fatal(err)
		}
		l.up(t) // the rebuilt tunnel
		if l.permits(desktop) != 4 {
			t.Fatalf("rebuilt tunnel: Discord %d/4", l.permits(desktop))
		}
	})
}

// Discord's own unreadable file still refuses a new tunnel, also when the
// browser is unreadable at the same time.
func TestUnreadableDiscordFileStillRefusesNewTunnel(t *testing.T) {
	desktop := profilePath("u", 1)
	l := newLiveGuard(desktop, testFirefox)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.b.appIDErr[testFirefox], l.b.appIDErr[desktop] = true, true
	l.b.bfe.log = nil
	if h, err := l.g.TunnelUp(testTunnelLUID); err == nil || h != nil {
		t.Fatal("tunnel accepted without an identified Discord executable")
	}
	if strings.Contains(strings.Join(l.b.bfe.log, "|"), "open dynamic=true") {
		t.Fatal("a permit was opened before the refusal")
	}
}

// Only a pure "unreadable" result is tolerated, not one that hides a second
// failure such as an aborted transaction.
func TestOnlyPureUnreadableErrorIsTolerated(t *testing.T) {
	pure := &UnreadableError{Paths: []string{testFirefox}, Err: errors.New("locked")}
	if err := driftOnly(pure); err != nil {
		t.Fatal(err)
	}
	if err := driftOnly(errors.Join(pure, errors.New("abort failed"))); err == nil {
		t.Fatal("second failure hidden")
	}
}

// aroundPermit runs hooks directly before and after the permit is opened.
type aroundPermit struct {
	*Firewall
	before, after func()
}

func (p *aroundPermit) PermitOnTunnel(luid uint64, paths []string) (Permit, error) {
	p.before()
	permit, err := p.Firewall.PermitOnTunnel(luid, paths)
	p.after()
	return permit, err
}

// The opt-in Firefox fails while the tunnel permit is being opened, after
// the first readback. Discord gets its tunnel; readiness is withheld at
// once, not only by the next scan.
func TestBrowserFailureDuringActivationWithholdsReadiness(t *testing.T) {
	desktop, none := profilePath("u", 1), func() {}
	for _, tc := range []struct {
		name  string
		hooks func(*liveGuard) (before, after func())
		ready bool
	}{
		{"deleted before the permit", func(l *liveGuard) (func(), func()) { return func() { l.remove(testFirefox) }, none }, false},
		{"locked after the permit", func(l *liveGuard) (func(), func()) { return none, func() { l.b.appIDErr[testFirefox] = true } }, false},
		{"no failure", func(*liveGuard) (func(), func()) { return none, none }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLiveGuard(desktop, testFirefox)
			if err := l.g.Reconcile(); err != nil {
				t.Fatal(err)
			}
			before, after := tc.hooks(l)
			l.g.policy = &aroundPermit{l.fw, before, after}
			l.up(t)
			if st := l.g.Status(); l.permits(desktop) != 4 || st.Ready != tc.ready || st.Complete != tc.ready {
				t.Fatalf("Discord %d/4 permits, ready %v, complete %v, want %v", l.permits(desktop), st.Ready, st.Complete, tc.ready)
			}
		})
	}
}

// A copy of a permit that no session of the guard owns is foreign, also
// while the guard's own set is partial or split.
func TestForeignPermitCopyIsRejectedWhilePartial(t *testing.T) {
	desktop, updater, added := profilePath("u", 1), `C:\Users\u\AppData\Local\Discord\Update.exe`, profilePath("u", 2)
	l := newLiveGuard(desktop, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.b.appIDErr[updater] = true
	l.found = append(l.found, added)
	_ = l.g.Reconcile()
	if st := l.g.Status(); st.PermitSessions != 2 {
		t.Fatalf("no split set: %+v", st)
	}
	foreign, err := l.fw.PermitOnTunnel(testTunnelLUID, []string{desktop})
	if err != nil {
		t.Fatal(err)
	}
	_ = l.g.Reconcile()
	if st := l.g.Status(); st.PermitSessions != 0 {
		t.Fatalf("foreign copy accepted: %d own sessions still open", st.PermitSessions)
	}
	if err := foreign.Close(); err != nil {
		t.Fatal(err)
	}
	_ = l.g.Reconcile()
	if l.permits(desktop) != 4 || l.permits(added) != 4 {
		t.Fatalf("did not recover: desktop %d/4, added %d/4", l.permits(desktop), l.permits(added))
	}
}

func TestInterruptedSeesEveryGap(t *testing.T) {
	const open, closed = "open dynamic=true", "close dynamic=true"
	l := newLiveGuard()
	for _, tc := range []struct {
		log  []string
		want bool
	}{
		{nil, false},
		{[]string{open, closed, open, closed}, false},
		{[]string{closed, open}, true},
		{[]string{open, closed, closed, open}, true},
	} {
		l.b.bfe.log = tc.log
		if got := l.interrupted(); got != tc.want {
			t.Errorf("%q: interrupted = %v", tc.log, got)
		}
	}
}

// failPermit refuses new permit sessions while fail is set.
type failPermit struct {
	*Firewall
	fail bool
}

func (p *failPermit) PermitOnTunnel(luid uint64, paths []string) (Permit, error) {
	if p.fail {
		return nil, errors.New("no session available")
	}
	return p.Firewall.PermitOnTunnel(luid, paths)
}

// Discord deletes its old version after every update. The permit without
// that file opens before the old one closes, so a call is not cut.
func TestDeletedVersionReplacesPermitWithoutGap(t *testing.T) {
	old, current := profilePath("u", 1), profilePath("u", 2)
	l := newLiveGuard(old, current)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.found = []string{current}
	l.remove(old)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if st := l.g.Status(); l.permits(current) != 4 || l.permits(old) != 0 || l.interrupted() || !st.Ready || st.PermitSessions != 1 {
		t.Fatalf("current %d/4, deleted %d/0 permits, interrupted %v, ready %v, %d sessions",
			l.permits(current), l.permits(old), l.interrupted(), st.Ready, st.PermitSessions)
	}
}

// The same while another file cannot be read. That one cannot be permitted
// again and waits; the readable ones stay connected.
func TestDeletedVersionWhileAnotherFileIsUnreadable(t *testing.T) {
	old, current, updater := profilePath("u", 1), profilePath("u", 2), `C:\Users\u\AppData\Local\Discord\Update.exe`
	l := newLiveGuard(old, current, updater)
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.found = []string{current, updater}
	l.remove(old)
	l.b.appIDErr[updater] = true
	for pass := 1; pass <= 3; pass++ {
		if err := l.g.Reconcile(); !errors.Is(err, ErrIncomplete) {
			t.Fatal(err)
		}
		if l.permits(current) != 4 || l.permits(old) != 0 || l.interrupted() {
			t.Fatalf("pass %d: current %d/4, deleted %d/0 permits, interrupted %v", pass, l.permits(current), l.permits(old), l.interrupted())
		}
	}
	delete(l.b.appIDErr, updater)
	if err := l.g.Reconcile(); err != nil || l.permits(updater) != 4 || l.interrupted() || !l.g.Status().Ready {
		t.Fatalf("did not recover: %v, updater %d/4, interrupted %v", err, l.permits(updater), l.interrupted())
	}
}

// A Firefox that loses its trust loses its permit in the same pass, without
// a gap for Discord.
func TestBrowserLosesPermitWithoutInterruptingDiscord(t *testing.T) {
	desktop := profilePath("u", 1)
	for _, tc := range []struct {
		name string
		fail func(*liveGuard)
	}{
		{"policy invalid", func(l *liveGuard) { l.derr = &DiscoveryError{Browser: errors.New("policy invalid")} }},
		{"deleted", func(l *liveGuard) { l.found = l.found[:1]; l.remove(testFirefox) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLiveGuard(desktop, testFirefox)
			if err := l.g.Reconcile(); err != nil {
				t.Fatal(err)
			}
			l.up(t)
			tc.fail(l)
			_ = l.g.Reconcile()
			if l.permits(desktop) != 4 || l.permits(testFirefox) != 0 || l.interrupted() {
				t.Fatalf("Discord %d/4, browser %d/0 permits, interrupted %v", l.permits(desktop), l.permits(testFirefox), l.interrupted())
			}
		})
	}
}

// If the replacement cannot be opened, the old session still ends: what it
// permits beyond the verified set must not stay.
func TestExcessPermitEndsWithoutReplacement(t *testing.T) {
	old, current := profilePath("u", 1), profilePath("u", 2)
	l := newLiveGuard(old, current)
	policy := &failPermit{Firewall: l.fw}
	l.g.policy = policy
	if err := l.g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	l.up(t)
	l.found = []string{current}
	l.remove(old)
	policy.fail = true
	_ = l.g.Reconcile()
	if l.permits(old) != 0 || l.g.Status().Permit || l.g.Status().Ready {
		t.Fatalf("deleted file still has %d permits, %+v", l.permits(old), l.g.Status())
	}
	policy.fail = false
	if err := l.g.Reconcile(); err != nil || l.permits(current) != 4 || l.permits(old) != 0 {
		t.Fatalf("did not recover: %v, current %d/4, deleted %d/0", err, l.permits(current), l.permits(old))
	}
}

// The browser lost its trust, no new session can be opened and the policy
// cannot be written either, so the pass ends before the final readback. The
// browser's permit must be gone all the same.
func TestBrowserPermitEndsWhenNothingElseWorks(t *testing.T) {
	p, desktop := &fakePolicy{}, profilePath("u", 1)
	var derr error
	g := NewGuard(p, func() ([]string, error) { return []string{desktop, testFirefox}, derr }, nil, nil)
	if err := g.Reconcile(); err != nil {
		t.Fatal(err)
	}
	h, err := g.TunnelUp(testTunnelLUID)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	derr = &DiscoveryError{Browser: errors.New("policy invalid")}
	p.permitErr, p.applyErr = errors.New("no session available"), errors.New("apply failed")
	if err := g.Reconcile(); err == nil || len(g.permitPathsLocked()) != 0 {
		t.Fatalf("still permitted: %q, %v", g.permitPathsLocked(), err)
	}
}
