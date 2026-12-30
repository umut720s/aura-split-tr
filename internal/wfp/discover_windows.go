//go:build windows

package wfp

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"

	"aurasplit/internal/browser"
	"aurasplit/internal/manifest"
	"aurasplit/internal/paths"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

func isLinkLike(fi fs.FileInfo) bool {
	if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return true
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// userSID reports whether a ProfileList entry belongs to a real user
// account (local/domain S-1-5-21-…, Microsoft Entra ID S-1-12-1-…), not
// to SYSTEM, LocalService or NetworkService.
func userSID(sid string) bool {
	s := strings.ToUpper(sid)
	return strings.HasPrefix(s, "S-1-5-21-") || strings.HasPrefix(s, "S-1-12-1-")
}

// ProfileDirs lists user profile directories from the ProfileList key
// (HKLM, writable only by administrators), capped at MaxProfiles. A user
// entry that cannot be read, or the cap, makes the error non-nil (the
// partial list is still returned).
func ProfileDirs() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	var errs []error
	for _, n := range names {
		if !userSID(n) || strings.HasSuffix(strings.ToLower(n), ".bak") {
			continue
		}
		if len(out) >= MaxProfiles {
			errs = append(errs, fmt.Errorf("%w: more than %d profiles", ErrCapReached, MaxProfiles))
			break
		}
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			errs = append(errs, fmt.Errorf("profile list entry: %w", err))
			continue
		}
		v, _, err := sk.GetStringValue("ProfileImagePath")
		sk.Close()
		v, err = profileDirectory(v, err, registry.ExpandString)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, v)
	}
	return out, errors.Join(errs...)
}

// An unreadable profile is an incomplete inventory, never proof of removal.
// Errors intentionally omit the registry value (it contains a user path).
func profileDirectory(value string, readErr error, expand func(string) (string, error)) (string, error) {
	if readErr != nil || value == "" {
		return "", errors.New("profil listesi: ProfileImagePath okunamadı veya boş")
	}
	v, err := expand(value)
	if err != nil {
		return "", errors.New("profil listesi: ProfileImagePath genişletilemedi")
	}
	v = filepath.Clean(v)
	if !filepath.IsAbs(v) {
		return "", errors.New("profil listesi: ProfileImagePath mutlak bir yol değil")
	}
	return v, nil
}

// Discover returns the Discord executables of every user profile. A
// non-nil error means the result may be incomplete.
func Discover() ([]string, error) {
	dirs, err := ProfileDirs()
	if len(dirs) == 0 && err != nil {
		return nil, err
	}
	found, derr := DiscoverIn(dirs)
	dedicated, berr := browser.Discover(filepath.Dir(paths.InstallDir()), paths.IsTrustedAppDir, paths.IsTrustedFile)
	if len(dedicated) > 0 {
		berr = errors.Join(berr, browser.CheckRegistry())
	}
	for _, path := range dedicated {
		if manifest.Class(path) != manifest.BrowserClass {
			return found, errors.Join(err, derr, berr, errors.New("özel tarayıcı için desteklenmeyen Program Files yolu"))
		}
		if len(found) >= MaxPaths {
			return found, errors.Join(err, derr, berr, ErrCapReached)
		}
		found = append(found, path)
	}
	return found, errors.Join(err, derr, berr)
}

// WatchTargets returns the directories to watch for every user profile.
func WatchTargets() ([]WatchTarget, error) {
	dirs, err := ProfileDirs()
	targets := WatchTargetsIn(dirs)
	parent := filepath.Dir(paths.InstallDir())
	root := filepath.Join(parent, browser.Directory)
	if ok, _ := paths.IsTrustedAppDir(parent); ok {
		if ok, _ := paths.IsTrustedAppDir(root); ok {
			targets = append(targets, WatchTarget{Path: root, Subtree: true})
		}
	}
	return targets, err
}
