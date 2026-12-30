package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplicitIsolatedRoot(t *testing.T) {
	base := t.TempDir()
	allow := func(string) (bool, error) { return true, nil }
	if got, err := Discover(base, allow, allow); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	root := filepath.Join(base, Directory)
	dist := filepath.Join(root, "distribution")
	if err := os.MkdirAll(dist, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	main := filepath.Join(root, "firefox.exe")
	helper := filepath.Join(root, "updater.EXE")
	policy := filepath.Join(dist, "policies.json")
	write(main, nil)
	write(helper, nil)
	write(filepath.Join(dist, "unrelated.exe"), nil)
	if got, err := Discover(base, allow, allow); err == nil || len(got) != 2 {
		t.Fatal("missing policy must preserve blocking and deny readiness", got, err)
	}
	write(policy, expected)
	if got, err := Discover(base, allow, allow); err != nil || len(got) != 2 || got[0] != main || got[1] != helper {
		t.Fatal(got, err)
	}
	for _, bad := range []string{root, base, dist, policy, main, helper} {
		trust := func(p string) (bool, error) { return p != bad, nil }
		if got, err := Discover(base, trust, trust); err == nil {
			t.Fatal("accepted untrusted component", bad, got)
		}
	}
	for _, data := range []string{
		strings.Replace(string(expected), "\"Fallback\": false", "\"Fallback\": true", 1),
		strings.Replace(string(expected), "\"Enabled\": true", "\"Enabled\": false, \"Enabled\": true", 1),
		strings.Replace(string(expected), "1.1.1.1", "127.0.0.1", 1),
		string(expected) + strings.Repeat(" ", 8192),
		"{}",
	} {
		write(policy, []byte(data))
		if _, err := Discover(base, allow, allow); err == nil {
			t.Fatal("accepted overridden or malformed policy")
		}
	}
}
