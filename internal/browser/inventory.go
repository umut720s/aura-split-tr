// Package browser checks a separate opt-in Firefox installation. It never
// installs, launches or changes a browser or the machine's DNS settings.
// SPDX-License-Identifier: GPL-3.0-or-later
package browser

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const Directory = "AuraSplitTR-Browser"

//go:embed policies.json
var expected []byte

// The administrator must deploy this exact policy. Ignoring whitespace
// permits CRLF, but unlike unmarshalling this will not accept duplicate
// fields, additional preferences or fallback exceptions.
func validPolicy(raw []byte) bool {
	var a, b bytes.Buffer
	return json.Compact(&a, raw) == nil && json.Compact(&b, expected) == nil && bytes.Equal(a.Bytes(), b.Bytes())
}

type Trust func(string) (bool, error)

// Discover returns trusted executable paths even when the DNS template
// is missing. The caller uses an incomplete inventory for add-only WFP
// blocking and must not declare readiness. Never recurse into user data.
func Discover(parent string, dirOK, fileOK Trust) ([]string, error) {
	root := filepath.Join(parent, Directory)
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, dir := range []string{parent, root} {
		if ok, err := dirOK(dir); err != nil || !ok {
			return nil, errors.New("özel tarayıcı klasörü güvenilir değil")
		}
	}
	f, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDir(513)
	f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > 512 {
		return nil, errors.New("özel tarayıcı klasöründe çok fazla dosya")
	}
	var out []string
	var issues []error
	main := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.EqualFold(filepath.Ext(name), ".exe") {
			continue
		}
		p := filepath.Join(root, name)
		if ok, err := fileOK(p); err != nil || !ok || entry.IsDir() {
			issues = append(issues, errors.New("özel tarayıcı EXE güven denetimi başarısız"))
			continue
		}
		if len(out) >= 64 {
			issues = append(issues, errors.New("özel tarayıcı EXE sınırı aşıldı"))
			break
		}
		out = append(out, p)
		main = main || strings.EqualFold(name, "firefox.exe")
	}
	sort.Strings(out)
	if !main {
		issues = append(issues, errors.New("özel tarayıcı firefox.exe eksik"))
	}
	if !policyOK(root, dirOK, fileOK) {
		issues = append(issues, errors.New("özel tarayıcı kilitli DoH şablonu eksik, değiştirilmiş veya güvenilir değil"))
	}
	return out, errors.Join(issues...)
}

func policyOK(root string, dirOK, fileOK Trust) bool {
	d := filepath.Join(root, "distribution")
	if ok, err := dirOK(d); err != nil || !ok {
		return false
	}
	p := filepath.Join(d, "policies.json")
	if ok, err := fileOK(p); err != nil || !ok {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	return err == nil && len(raw) <= 8192 && validPolicy(raw)
}
