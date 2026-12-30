//go:build windows

package browser

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// The service runs as LocalSystem. Checking HKCU alone would examine the
// service account, not the browser's owner. Any competing Firefox policy
// or unreadable view makes this opt-in incomplete. Only loaded hives
// can be checked, so this does not attest the effective browser policy.
func CheckRegistry() error {
	const policy = `SOFTWARE\Policies\Mozilla\Firefox`
	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return errors.New("yüklü kullanıcı kayıtları denetlenemedi")
	}
	defer users.Close()
	names, err := users.ReadSubKeyNames(-1)
	if err != nil || len(names) > 1024 {
		return errors.New("yüklü kullanıcı kayıtları eksik")
	}
	for _, view := range []uint32{registry.WOW64_32KEY, registry.WOW64_64KEY} {
		check := func(root registry.Key, path string) error {
			k, e := registry.OpenKey(root, path, registry.QUERY_VALUE|view)
			if errors.Is(e, registry.ErrNotExist) {
				return nil
			}
			if e == nil {
				k.Close()
				return errors.New("çakışan Firefox kayıt defteri ilkesi var")
			}
			return errors.New("özel tarayıcı kayıt defteri ilkesi doğrulanamadı")
		}
		if err := check(registry.LOCAL_MACHINE, policy); err != nil {
			return err
		}
		for _, name := range names {
			if !strings.HasPrefix(name, "S-1-") || strings.HasSuffix(strings.ToLower(name), "_classes") {
				continue
			}
			if err := check(registry.USERS, name+`\`+policy); err != nil {
				return err
			}
		}
	}
	return nil
}
