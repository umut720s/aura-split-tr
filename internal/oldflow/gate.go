// Package oldflow gates readiness on retirement of pre-protection processes.
package oldflow

import (
	"aurasplit/internal/manifest"
	"fmt"
	"strings"
	"time"
)

type Process struct {
	PID          uint32
	ParentPID    uint32
	Name         string
	Image        string
	Started      time.Time
	Unresolved   bool
	SessionID    uint32
	SessionKnown bool
}

type Source interface{ Processes() ([]Process, error) }

func Matches(image string, entries []string) bool { return manifest.Exact(image, entries) }

// Consent for closing Discord never extends to browser tabs or their helpers.
func CanCloseDiscord(image string, entries []string) bool {
	return manifest.Class(image) != manifest.BrowserClass && Matches(image, entries)
}

// Gate is owned by one protection session. Cutoffs are recorded only after
// policy readback. Unknown relevant identities are retained until absent.
// The caller serializes Check; no destructive operation is part of this API.
type Gate struct {
	cutoffs  map[string]time.Time
	relevant map[identity]bool
}

type identity struct {
	pid     uint32
	started time.Time
}

func id(p Process) identity { return identity{p.PID, p.Started} }

func (g *Gate) Check(s Source, entries []string) (bool, string) {
	if g.cutoffs == nil {
		g.cutoffs = map[string]time.Time{}
	}
	if g.relevant == nil {
		g.relevant = map[identity]bool{}
	}
	now := time.Now()
	// Each continuous verified enrollment is a generation. Empty entries retire
	// all generations, including on readback failure, recovery or policy loss.
	active := map[string]bool{}
	for _, p := range entries {
		key := manifest.Normalize(p)
		active[key] = true
		if _, ok := g.cutoffs[key]; !ok {
			g.cutoffs[key] = now
		}
	}
	for key := range g.cutoffs {
		if !active[key] {
			delete(g.cutoffs, key)
		}
	}
	if len(entries) == 0 {
		return false, "Doğrulanmış kayıt yok; eski akış kapısı bekliyor."
	}
	procs, err := s.Processes()
	if err != nil {
		return false, "Süreç envanteri okunamadı; Discord yeniden başlatma kapısı bekliyor."
	}
	relevant := map[identity]bool{}
	current := map[uint32]Process{}
	for _, p := range procs {
		current[p.PID] = p
	}
	browserNames := map[string]bool{}
	for _, path := range entries {
		if manifest.Class(path) == manifest.BrowserClass {
			browserNames[manifest.Normalize(path[strings.LastIndexAny(path, `\/`)+1:])] = true
		}
	}
	for _, p := range procs {
		unresolved := p.Unresolved || p.Image == "" || p.Started.IsZero()
		if !systemProcess(p) && (manifest.Accepts(p.Image) || (unresolved && (candidateName(p.Name) || browserNames[strings.ToLower(p.Name)] || g.relevant[id(p)]))) {
			relevant[id(p)] = true
		}
	}
	// Resolve ancestry independent of snapshot ordering, including grandchildren.
	for changed := true; changed; {
		changed = false
		for _, p := range procs {
			parent, exists := current[p.ParentPID]
			// A recycled parent PID is not evidence of ancestry.
			if !systemProcess(p) && exists && p.PID != parent.PID && (parent.Started.IsZero() || p.Started.IsZero() || !parent.Started.After(p.Started)) && relevant[id(parent)] && !relevant[id(p)] {
				relevant[id(p)] = true
				changed = true
			}
		}
	}
	pending, unresolved := 0, 0
	var blockers []string
	for _, p := range procs {
		if !relevant[id(p)] {
			continue
		}
		if p.Unresolved || p.Image == "" || p.Started.IsZero() {
			unresolved++
			blockers = append(blockers, fmt.Sprintf("PID %d (%s)", p.PID, p.Name))
			continue
		}
		if !Matches(p.Image, entries) {
			// A supported running image may have been deleted from disk before
			// discovery. Absence from the enrolled set is not retirement evidence.
			if manifest.Accepts(p.Image) {
				pending++
			}
			continue
		}
		if !p.Started.After(g.cutoffs[manifest.Normalize(p.Image)]) {
			pending++
		}
	}
	g.relevant = relevant
	if unresolved > 0 {
		return false, fmt.Sprintf("%d olası Discord sürecinin kimliği/başlangıcı okunamadı: %s; süreç kapanana veya kimliği çözülene kadar bekliyor. Discord'u tamamen kapatıp yeniden başlatın.", unresolved, strings.Join(blockers, ", "))
	}
	if pending > 0 {
		return false, fmt.Sprintf("%d koruma öncesi veya kaydı eksik süreç açık. Discord ve varsa özel tarayıcıyı tamamen kapatın.", pending)
	}
	return true, "Koruma öncesi manifest süreçleri kalmadı; eski akış kapısı tamamlandı."
}

// Test the basename through the shared manifest contract, without granting an
// unresolved name the authority of a verified image path.
func candidateName(name string) bool {
	if name == "" || strings.ContainsAny(name, `\/`) {
		return false
	}
	for _, root := range manifest.Roots() {
		for _, dir := range []string{`C:\AppData\Local\` + root + `\`, `C:\AppData\Local\` + root + `\app-fixture\`} {
			if manifest.Accepts(dir + name) {
				return true
			}
		}
	}
	return false
}

func systemProcess(p Process) bool {
	if p.PID == 0 || p.PID == 4 {
		return true
	}
	for _, name := range []string{p.Name, p.Image} {
		name = strings.ToLower(name)
		if n := strings.LastIndexAny(name, `\/`); n >= 0 {
			name = name[n+1:]
		}
		switch name {
		case "secure system", "registry", "memory compression", "system", "csrss.exe", "smss.exe", "wininit.exe", "services.exe", "lsass.exe":
			return true
		}
	}
	return false
}
