package engine

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"aurasplit/internal/profile"
)

// Exercise the pinned DNS router, including its cache, without a TUN,
// the system resolver, or network access. The two hosts-only fixtures have
// distinct answers. Only the local one knows "missing.discord.com".
func TestDNSRouterDoesNotFallback(t *testing.T) {
	for _, mode := range []Mode{ModeTunnel, ModeBlock} {
		opts, _, _ := policyRules(t, testProfile(t, profile.ProviderWARP), mode)
		registry := dns.NewTransportRegistry()
		hosts.RegisterTransport(registry)
		manager := dns.NewTransportManager(registry, nil, opts.DNS.Final)
		ctx := service.ContextWith[adapter.DNSTransportManager](context.Background(), manager)
		logger := log.NewNOPFactory()
		add := func(tag, fixture string) {
			t.Helper()
			server, err := json.UnmarshalExtendedContext[option.HostsDNSServerOptions](ctx, []byte(fixture))
			if err != nil {
				t.Fatal(err)
			}
			// A missing, test-only path prevents fallback to the host's file.
			server.Path = []string{filepath.Join(t.TempDir(), "no-hosts")}
			if err := manager.Create(ctx, logger.Logger(), tag, C.DNSTypeHosts, &server); err != nil {
				t.Fatal(err)
			}
		}
		add(TagDNSLocal, `{"predefined":{"missing.discord.com":"192.0.2.1","shared.example":"192.0.2.1","discord.com":"192.0.2.1"}}`)
		if mode == ModeTunnel {
			add(TagDNSRemote, `{"predefined":{"shared.example":"192.0.2.2","discord.com":"192.0.2.2"}}`)
		}
		router, err := dns.NewRouter(ctx, logger, *opts.DNS)
		if err != nil {
			t.Fatal(err)
		}
		if err := router.Initialize(opts.DNS.Rules); err != nil {
			t.Fatal(err)
		}
		scope := adapter.NewScope(ctx, logger.Logger())
		t.Cleanup(func() { _ = scope.Close() })
		if err := router.Start(adapter.StartStateStart, scope); err != nil {
			t.Fatal(err)
		}
		check := func(domain string, owner *adapter.ConnectionOwner, want string) {
			t.Helper()
			query := adapter.WithContext(ctx, &adapter.InboundContext{Inbound: TagTun, ProcessInfo: owner})
			got, err := router.Lookup(query, domain, adapter.DNSQueryOptions{LookupStrategy: C.DomainStrategyIPv4Only})
			if want == "" {
				if err == nil || len(got) != 0 {
					t.Errorf("mode %d %s: expected DNS failure, got %v, %v", mode, domain, got, err)
				}
			} else if err != nil || len(got) != 1 || got[0] != netip.MustParseAddr(want) {
				t.Errorf("mode %d %s: got %v, %v, want %s", mode, domain, got, err, want)
			}
		}
		protected := "192.0.2.2"
		if mode == ModeBlock {
			protected = ""
		}
		check("discord.com", testOwner(testDNSClient), protected)
		check("missing.discord.com", testOwner(testDNSClient), "")
		// Warm a local cache entry, then switch caller without changing the name.
		check("shared.example", testOwner(testBrowser), "192.0.2.1")
		check("shared.example", testOwner(testDesktop), protected)
		check("shared.example", testOwner(testDedicatedBrowser), protected)
		check("shared.example", nil, protected)
		check("shared.example", testOwner(testBrowser), "192.0.2.1")
	}
}
