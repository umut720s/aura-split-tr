package engine

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing/common/control"

	"aurasplit/internal/profile"
)

// sing-box looks up the owner of a flow only if the source address is in its
// interface list, which it first reads before the TUN exists. If the TUN were
// still missing after start, every program would count as unidentified and get
// the Discord action. This pins the sing-box behaviour that prevents it: the
// direct outbound looks the TUN up by name in the last start stage, and a
// miss makes sing-box read the list again.
//
// The loopback interface stands in for the TUN, which needs administrator
// rights.
func TestStartedInterfaceListContainsTun(t *testing.T) {
	raw, err := buildConfig(testProfile(t, profile.ProviderWARP), logOptions{Disabled: true}, ModeBlock, netEnv{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	defer cancel()
	opts, err := parseOptions(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	opts.Inbounds = nil // no TUN device in a test
	b, err := box.New(box.Options{Options: opts, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	finder, ok := b.Network().InterfaceFinder().(*control.DefaultInterfaceFinder)
	if !ok {
		t.Fatalf("interface finder is %T", b.Network().InterfaceFinder())
	}

	// Drop the stand-in from the first list, as if it did not exist yet, and
	// register it the way the TUN registers itself.
	tunAddr := netip.MustParseAddr("127.0.0.1")
	isTun := func(i control.Interface) bool {
		return slices.ContainsFunc(i.Addresses, func(p netip.Prefix) bool { return p.Addr() == tunAddr })
	}
	dropped := false
	finder.RegisterInterfaceUpdateCallback(func(all []control.Interface) {
		if dropped {
			return
		}
		if n := slices.IndexFunc(all, isTun); n >= 0 {
			dropped = true
			b.Network().InterfaceMonitor().RegisterMyInterface(all[n].Name)
			finder.UpdateInterfaces(slices.DeleteFunc(slices.Clone(all), isTun))
		}
	})
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	if !dropped {
		t.Fatal("sing-box did not read the interface list during start")
	}
	if !slices.ContainsFunc(finder.Interfaces(), isTun) {
		t.Fatal("the TUN is missing from the interface list after start: every flow would be unidentified")
	}
}
