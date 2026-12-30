package engine

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"

	"aurasplit/internal/profile"
)

const (
	testDedicatedBrowser = `C:\Program Files\AuraSplitTR-Browser\firefox.exe`
	testOrdinaryBrowser  = `C:\Program Files\Mozilla Firefox\firefox.exe`
	testDesktop          = `C:\Users\u\AppData\Local\Discord\app-1.0.1\Discord.exe`
	testBrowser          = `C:\Program Files\Brave\brave.exe`
	testDNSClient        = `C:\Windows\System32\svchost.exe`
)

func testOwner(path string) *adapter.ConnectionOwner {
	return &adapter.ConnectionOwner{ProcessPath: path, UserId: -1}
}

// Compile the actual generated JSON with the pinned sing-box parser and
// evaluate its rule matchers. This deliberately opens no sockets.
func policyRules(t *testing.T, p *profile.Profile, mode Mode) (*option.Options, []adapter.Rule, []adapter.DNSRule) {
	t.Helper()
	raw, err := buildConfig(p, logOptions{}, mode, netEnv{hostIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := include.Context(context.Background())
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	logger := log.NewNOPFactory().Logger()
	var routes []adapter.Rule
	for i, o := range opts.Route.Rules {
		r, err := R.NewRule(ctx, logger, o, true)
		if err != nil {
			t.Fatalf("route rule %d: %v", i, err)
		}
		routes = append(routes, r)
	}
	var dns []adapter.DNSRule
	for i, o := range opts.DNS.Rules {
		r, err := R.NewDNSRule(ctx, logger, o, true, false)
		if err != nil {
			t.Fatalf("DNS rule %d: %v", i, err)
		}
		dns = append(dns, r)
	}
	return &opts, routes, dns
}

// TestUnknownOwnerNeverDirect distinguishes reject, WG and direct actions.
// A broken configuration that rejects everything must fail too.
func TestUnknownOwnerNeverDirect(t *testing.T) {
	const public = "203.0.113.9:443"
	const lan = "192.168.1.1:443"
	const cgnat = "100.64.1.1:80"
	for _, mode := range []Mode{ModeTunnel, ModeBlock} {
		protected := TagWG
		if mode == ModeBlock {
			protected = "reject"
		}
		p := testProfile(t, profile.ProviderWARP)
		p.ExtraProcessNames = append(p.ExtraProcessNames, "client(2).exe")
		opts, routes, _ := policyRules(t, p, mode)
		cases := []struct {
			name, network, dst, domain string
			owner                      *adapter.ConnectionOwner
			want                       string
		}{
			{"lookup failure", "tcp", public, "", nil, protected},
			{"voice", "udp", "203.0.113.9:50001", "", nil, protected},
			{"v6", "udp", "[2001:db8::9]:50001", "", nil, protected},
			{"empty owner", "udp", public, "", testOwner(""), protected},
			{"PID 0", "tcp", public, "", testOwner(":System Idle Process"), protected},
			{"unrecognized identity", "tcp", public, "", testOwner(":other"), protected},
			{"desktop", "udp", public, "", testOwner(testDesktop), protected},
			{"basename mixed case", "tcp", public, "", testOwner(`C:\bin\dIScord.ExE`), protected},
			{"literal extra basename", "tcp", public, "", testOwner(`C:\bin\Client(2).exe`), protected},
			{"extra basename near match", "tcp", public, "", testOwner(`C:\bin\client2.exe`), TagDirect},
			{"basename near match", "tcp", public, "", testOwner(`C:\bin\NotDiscord.exe`), TagDirect},
			{"browser", "tcp", public, "", testOwner(testBrowser), TagDirect},
			{"dedicated unlisted", "tcp", public, "unlisted.example", testOwner(testDedicatedBrowser), protected},
			{"dedicated QUIC", "udp", public, "", testOwner(testDedicatedBrowser), protected},
			{"dedicated IPv6", "udp", "[2001:db8::9]:443", "", testOwner(testDedicatedBrowser), protected},
			{"dedicated LAN", "tcp", lan, "", testOwner(testDedicatedBrowser), "reject"},
			{"dedicated helper", "tcp", public, "", testOwner(`C:\Program Files\AuraSplitTR-Browser\updater.exe`), protected},
			{"other Firefox", "tcp", public, "unlisted.example", testOwner(testOrdinaryBrowser), TagDirect},
			{"sibling browser path", "udp", public, "", testOwner(`C:\Program Files\AuraSplitTR-Browser2\firefox.exe`), TagDirect},
			{"user browser path", "tcp", public, "", testOwner(`C:\Users\u\AuraSplitTR-Browser\firefox.exe`), TagDirect},
			{"browser DNS mapping", "tcp", public, "cdn.discordapp.com", testOwner(testBrowser), protected},
			{"mixed case absolute", "udp", public, "UpDaTes.Discord.COM.", testOwner(testBrowser), protected},
			{"absolute shared host", "tcp", public, DiscordHosts[0] + ".", testOwner(testBrowser), protected},
			{"sibling shared host", "tcp", public, "a." + DiscordHosts[0] + ".", testOwner(testBrowser), TagDirect},
			{"near match", "tcp", public, "notdiscord.com.", testOwner(testBrowser), TagDirect},
			{"unc program", "tcp", public, "", testOwner(`\\srv\share\tool.exe`), TagDirect},
			{"kernel", "tcp", public, "", testOwner(":System"), TagDirect},
			{"unknown LAN", "tcp", lan, "", nil, "reject"},
			{"desktop LAN", "udp", lan, "", testOwner(testDesktop), "reject"},
			{"unknown CGNAT", "tcp", cgnat, "", nil, "reject"},
			{"installer CGNAT", "tcp", cgnat, "", testOwner(`D:\downloads\DiscordSetup (2).exe`), "reject"},
			{"updater LAN", "tcp", lan, "", testOwner(`C:\Users\u\AppData\Local\Discord\Update.exe`), "reject"},
			{"browser LAN", "tcp", lan, "discord.com", testOwner(testBrowser), "reject"},
			{"browser ULA", "udp", "[fd12::1]:443", "discord.com", testOwner(testBrowser), "reject"},
			{"unknown mapped", "udp", "[::ffff:10.2.3.4]:443", "", nil, "reject"},
			{"unrelated LAN", "tcp", lan, "router.home", testOwner(testBrowser), TagDirect},
			{"unrelated CGNAT", "tcp", cgnat, "", testOwner(testBrowser), TagDirect},
			{"unrelated ULA", "udp", "[fd12::1]:443", "", testOwner(testBrowser), TagDirect},
			{"unknown icmp", "icmp", "203.0.113.9:0", "", nil, TagDirect},
		}
		for _, c := range cases {
			got := opts.Route.Final
			for _, r := range routes {
				md := adapter.InboundContext{Inbound: TagTun, Network: c.network, Destination: M.ParseSocksaddr(c.dst), ProcessInfo: c.owner, Domain: c.domain}
				if !r.Match(&md) || !adapter.IsFinalAction(r.Action()) {
					continue
				}
				got = r.Action().Type()
				if a, ok := r.Action().(*R.RuleActionRoute); ok {
					got = a.Outbound
				}
				break
			}
			if got != c.want {
				t.Errorf("mode %d %s: got %s, want %s", mode, c.name, got, c.want)
			}
		}
	}
}

func TestInterceptedDNSPolicy(t *testing.T) {
	for _, mode := range []Mode{ModeTunnel, ModeBlock} {
		protected, aaaa := TagDNSRemote, "predefined"
		if mode == ModeBlock {
			protected, aaaa = "reject", "reject"
		}
		// Host dual-stack, provider IPv4-only.
		opts, _, rules := policyRules(t, testProfile(t, profile.ProviderProton), mode)
		if !opts.Route.FindProcess || opts.DNS.Final != TagDNSLocal {
			t.Fatalf("mode %d: process lookup=%v DNS final=%q", mode, opts.Route.FindProcess, opts.DNS.Final)
		}
		cases := []struct {
			name, inbound, domain string
			qType                 uint16
			owner                 *adapter.ConnectionOwner
			want                  string
		}{
			{"client service", TagTun, "discord.com", 1, testOwner(testDNSClient), protected},
			{"client service HTTPS", TagTun, "m.DiScOrD.CoM", 65, testOwner(testDNSClient), protected},
			{"client service AAAA", TagTun, "discord.gg", 28, testOwner(testDNSClient), aaaa},
			{"client service unrelated", TagTun, "unrelated.example", 1, testOwner(testDNSClient), TagDNSLocal},
			{"client service shared zone", TagTun, "storage.googleapis.com", 1, testOwner(testDNSClient), TagDNSLocal},
			{"attachment", TagTun, DiscordHosts[0], 1, testOwner(testBrowser), protected},
			{"dedicated DNS", TagTun, "unlisted.example", 1, testOwner(testDedicatedBrowser), protected},
			{"ordinary Firefox", TagTun, "unlisted.example", 1, testOwner(testOrdinaryBrowser), TagDNSLocal},
			{"custom DNS", TagTun, "unlisted.example", 1, testOwner(testDesktop), protected},
			{"basename", TagTun, "unlisted.example", 1, testOwner(`C:\bin\DISCORD.EXE`), protected},
			{"unknown", TagTun, "unlisted.example", 1, nil, protected},
			{"unknown v6", TagTun, "unlisted.example", 28, nil, aaaa},
			{"pid zero", TagTun, "unlisted.example", 16, testOwner(":System Idle Process"), protected},
			{"bootstrap", "", "peer.example", 1, nil, TagDNSLocal},
		}
		for _, c := range cases {
			got := opts.DNS.Final
			for _, r := range rules {
				md := adapter.InboundContext{Inbound: c.inbound, Domain: c.domain, QueryType: c.qType, ProcessInfo: c.owner}
				if !r.Match(&md) {
					continue
				}
				got = r.Action().Type()
				if a, ok := r.Action().(*R.RuleActionDNSRoute); ok {
					got = a.Server
				}
				break
			}
			if got != c.want {
				t.Errorf("mode %d %s: got %s, want %s", mode, c.name, got, c.want)
			}
		}
	}
}
