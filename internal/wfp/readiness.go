package wfp

import (
	"aurasplit/internal/manifest"
	"bytes"
	"fmt"
	"strings"
)

// ClassStatus describes configuration coverage, not measured packet isolation.
type ClassStatus struct {
	Class    string `json:"class"`
	Coverage string `json:"coverage"`
	Reason   string `json:"reason"`
}

// TrafficClasses keeps ordinary browsers and delegated DNS outside the executable claim.
func TrafficClasses(entries []string, ready bool, reason string) []ClassStatus {
	counts := map[string]int{}
	for _, p := range entries {
		c := manifest.Class(p)
		counts[c]++
	}
	var out []ClassStatus
	for _, c := range []string{"desktop", "updater", "helpers", "installers"} {
		s := ClassStatus{Class: c, Coverage: "not-covered", Reason: "Manifestte bu sınıf için program bulunamadı; özel konumlar kapsam dışı."}
		if counts[c] > 0 {
			s.Coverage, s.Reason = "partial", reason
			if ready {
				s.Coverage, s.Reason = "protected", "Manifest yolları: dört ALE katmanı okundu, tünel izni ve eski akış kapısı tamamlandı; paket izolasyonu ölçülmedi."
			}
		}
		out = append(out, s)
	}
	if counts[manifest.BrowserClass] > 0 {
		item := ClassStatus{Class: manifest.BrowserClass, Coverage: "partial", Reason: reason}
		if ready {
			item.Coverage = "protected"
			item.Reason = "Yalnızca özel dizindeki kayıtlı EXE yolları. DoH şablonu okundu. Etkin Firefox politikası ve paket izolasyonu doğrulanmadı."
		}
		out = append(out, item)
	}
	return append(out, ClassStatus{"routing fallbacks", "routed-not-fail-closed", "Desteklenen Discord kurulum dizinlerindeki tüm programlar, varsayılan süreç adları ve kurulum dosyaları tünel kipinde yönlendirilir, blok kipinde reddedilir; yalnızca yönlendirilen, kaydedilmemiş EXE'ler: routed, not fail-closed. Manifest dışı yollar doğrulanmış manifest kapsamı sayılmaz."}, ClassStatus{"browser Discord", "not-covered", "Normal tarayıcıda en iyi çaba (best-effort). Kalıcı engelleme yok."}, ClassStatus{"DNS", "not-covered", "En iyi çaba (best-effort); servis dışı ve şifreli/delege DNS için kalıcı fail-closed yok."})
}

// VerifyPolicy requires an independent readback; legacy implementations fail closed.
func VerifyPolicy(p Policy, paths []string) error {
	v, ok := p.(interface{ Verify([]string) error })
	if !ok {
		return fmt.Errorf("WFP readback desteklenmiyor")
	}
	return v.Verify(paths)
}

type persistentIndex map[Key]FilterRecord

func (r FilterRecord) validLoopback() bool {
	return r.Persistent && !r.Invalid && r.Action == ActionPermit && r.Loopback &&
		r.LocalInterface == 0 && r.Weight == WeightLoopbackPermit && len(r.AppID) != 0 &&
		r.Path != "" && manifest.Class(r.Path) != manifest.BrowserClass &&
		r.Key == filterKey("loopback-permit", r.Layer, r.AppID)
}

// An extra permit of our provider could override even a valid block. The
// only allowed persistent permits are exact-key loopback permits. Dynamic
// permits must be constrained to a specific interface and application.
func indexPersistent(recs []FilterRecord) (persistentIndex, error) {
	idx := make(persistentIndex, len(recs))
	for _, rec := range recs {
		if rec.Disabled {
			continue
		}
		if rec.Action != ActionBlock {
			if rec.Invalid || rec.Action != ActionPermit || len(rec.AppID) == 0 || rec.Path == "" {
				return nil, fmt.Errorf("wfp: unknown or malformed action on %s", rec.Layer)
			}
			if rec.Persistent {
				if !rec.validLoopback() {
					return nil, fmt.Errorf("wfp: unexpected persistent permit on %s", rec.Layer)
				}
			} else if rec.Loopback || rec.LocalInterface == 0 || rec.Weight != WeightTunnelPermit {
				return nil, fmt.Errorf("wfp: unconstrained tunnel permit on %s", rec.Layer)
			}
		}
		if !rec.Persistent {
			continue
		}
		if _, exists := idx[rec.Key]; exists {
			return nil, fmt.Errorf("wfp: duplicate filter key on %s", rec.Layer)
		}
		idx[rec.Key] = rec
	}
	return idx, nil
}

// recordedID returns the app ID under which path is blocked, nil if there
// is no block or if blocks of several identities carry the same path.
func (idx persistentIndex) recordedID(path string) []byte {
	var id []byte
	for key, rec := range idx {
		if rec.Action != ActionBlock || !strings.EqualFold(rec.Path, path) || key != filterKey("block", rec.Layer, rec.AppID) {
			continue
		}
		if id != nil && !bytes.Equal(id, rec.AppID) {
			return nil
		}
		id = rec.AppID
	}
	return id
}

// UnreadableError means that the committed rules are intact, but that some
// executables could not be identified independently of them: the file is
// locked, or was deleted after discovery. It withholds readiness. It is not
// evidence of drift, so it is no reason to disconnect other executables.
type UnreadableError struct {
	Paths []string
	Err   error
}

func (e *UnreadableError) Error() string {
	return fmt.Sprintf("wfp: %d executable(s) could not be identified: %v", len(e.Paths), e.Err)
}

func (e *UnreadableError) Unwrap() error { return e.Err }

func (idx persistentIndex) verify(a app) error {
	if manifest.Class(a.path) == manifest.BrowserClass {
		for _, layer := range Layers {
			if _, ok := idx[filterKey("loopback-permit", layer, a.id)]; ok {
				return fmt.Errorf("wfp: dedicated browser has a loopback permit on %s", layer)
			}
		}
	}
	for _, want := range persistentFilters([]app{a}) {
		if !idx[want.Key].matches(want) {
			return fmt.Errorf("wfp: missing or drifted persistent filter on %s", want.Layer)
		}
	}
	return nil
}

// Verify checks committed blocks and any allowed loopback permits on all four ALE
// layers. The expected AppID is resolved independently from each path; if
// that fails, the recorded rules are still checked and the result is an
// *UnreadableError unless they drifted.
func (f *Firewall) Verify(paths []string) error {
	return f.verify(paths, 0, 0)
}

// VerifyTunnel reads committed persistent rules plus all active permits
// and requires an exact match for the enrolled inventory and TUN LUID.
func (f *Firewall) VerifyTunnel(paths []string, luid uint64) error {
	if luid == 0 {
		return fmt.Errorf("wfp: tunnel interface LUID is zero")
	}
	return f.verify(paths, luid, 0)
}

// VerifyPermits checks the permits that are open now, also while they are
// partial or split over two sessions: each belongs to one of paths, has its
// persistent rules, covers all four layers, is bound to luid and exists at
// most once per open session. Unlike VerifyTunnel it does not require a
// permit for every path.
func (f *Firewall) VerifyPermits(paths []string, luid uint64, sessions int) error {
	if luid == 0 {
		return fmt.Errorf("wfp: tunnel interface LUID is zero")
	}
	if sessions < 1 {
		return fmt.Errorf("wfp: no permit session to check")
	}
	return f.verify(paths, luid, sessions)
}

// A nonzero luid additionally checks the tunnel permits for this interface.
// partial is 0 if exactly one is required for every canonical path, else the
// number of sessions that may hold a copy. BFE assigns the dynamic keys.
func (f *Firewall) verify(paths []string, luid uint64, partial int) error {
	s, err := f.b.Open(false)
	if err != nil {
		return err
	}
	defer s.Close()
	return inTxn(s, func() error {
		p, err := s.ProviderReady()
		if err != nil {
			return err
		}
		if !p {
			return fmt.Errorf("WFP provider eksik")
		}
		p, err = s.HasSubLayer()
		if err != nil {
			return err
		}
		if !p {
			return fmt.Errorf("WFP sublayer eksik")
		}
		recs, err := s.Filters()
		if err != nil {
			return err
		}
		idx, err := indexPersistent(recs)
		if err != nil {
			return err
		}
		permits := make(map[string]map[Layer][]FilterRecord)
		if luid != 0 {
			for _, rec := range recs {
				if rec.Persistent || rec.Disabled || rec.Action != ActionPermit {
					continue
				}
				key := strings.ToLower(rec.Path)
				if permits[key] == nil {
					permits[key] = make(map[Layer][]FilterRecord)
				}
				permits[key][rec.Layer] = append(permits[key][rec.Layer], rec)
			}
		}
		var unreadable *UnreadableError
		for _, path := range normalizePaths(paths) {
			id, err := f.b.AppID(path)
			if err != nil {
				if unreadable == nil {
					unreadable = &UnreadableError{Err: err}
				}
				unreadable.Paths = append(unreadable.Paths, path)
				if id = idx.recordedID(path); id == nil {
					continue // no rules to check; a permit for it is unexpected below
				}
			}
			a := app{path: path, id: id}
			if drift := idx.verify(a); drift != nil {
				return drift
			}
			if luid == 0 || !manifest.Accepts(path) {
				continue
			}
			key := strings.ToLower(path)
			open := permits[key]
			delete(permits, key)
			if len(open) == 0 && (err != nil || partial > 0) {
				continue // nothing is permitted, so nothing can be wrong
			}
			for _, want := range tunnelFilters([]app{a}, luid) {
				if n := len(open[want.Layer]); n == 0 || n > max(1, partial) {
					return fmt.Errorf("wfp: missing or duplicate tunnel permit on %s", want.Layer)
				}
				for _, rec := range open[want.Layer] {
					if !rec.matches(want) {
						return fmt.Errorf("wfp: drifted tunnel permit on %s", want.Layer)
					}
				}
			}
		}
		if len(permits) != 0 {
			return fmt.Errorf("wfp: unexpected tunnel permits")
		}
		if unreadable != nil {
			return unreadable
		}
		return nil
	})
}
