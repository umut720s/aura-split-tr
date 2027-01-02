//go:build with_gvisor && with_wireguard

package engine

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	wg "github.com/sagernet/sing-box/transport/wireguard"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"

	"aurasplit/internal/profile"
)

// wgLoopback is the server's only outer transport. No payloads or keys are
// logged. It can simulate packet loss without changing the host network.
type wgLoopback struct {
	net.PacketConn
	marker                  []byte
	drop, plaintext         atomic.Bool
	received, sent, dropped atomic.Int64
}

func (w *wgLoopback) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, errors.New("server dialing disabled")
}

func (w *wgLoopback) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return w, nil
}

func (w *wgLoopback) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := w.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if !addr.(*net.UDPAddr).IP.IsLoopback() {
			continue
		}
		w.received.Add(1)
		if bytes.Contains(b[:n], w.marker) {
			w.plaintext.Store(true)
		}
		if w.drop.Load() {
			w.dropped.Add(1)
			continue
		}
		return n, addr, nil
	}
}

func (w *wgLoopback) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !addr.(*net.UDPAddr).IP.IsLoopback() {
		return 0, errors.New("non-loopback transport blocked")
	}
	if bytes.Contains(b, w.marker) {
		w.plaintext.Store(true)
	}
	w.sent.Add(1)
	return w.PacketConn.WriteTo(b, addr)
}

// wgSink runs only on the server's userspace stack. No host socket is
// ever opened to the virtual destination.
type wgSink struct {
	client, server netip.Addr
	tcp, udp       atomic.Int64
}

func (s *wgSink) JudgeFlow(_ uint8, src, dst netip.AddrPort, _ []byte) tun.FlowVerdict {
	if src.Addr() != s.client || dst.Addr() != s.server || dst.Port() != 4242 {
		return tun.FlowVerdict{Action: tun.ActionReject}
	}
	return tun.FlowVerdict{Action: tun.ActionAccept}
}

func (*wgSink) NewDNSPacket([]byte, M.Socksaddr, M.Socksaddr, N.PacketWriter) {}

const wgMarkerSize = 32

func (s *wgSink) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	if err := N.ReportConnHandshakeSuccess(c, nil); err != nil {
		return
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	var payload [wgMarkerSize]byte
	if _, err := io.ReadFull(c, payload[:]); err == nil {
		s.tcp.Add(1)
		_, _ = c.Write(payload[:])
	}
}

func (s *wgSink) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	if err := N.ReportPacketConnHandshakeSuccess(c, nil); err != nil {
		return
	}
	packet := buf.NewPacket()
	dst, err := c.ReadPacket(packet)
	if err != nil {
		packet.Release()
		return
	}
	s.udp.Add(1)
	_ = c.WritePacket(packet, dst)
}

func wgTestPair(t *testing.T) (private, public string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// TestWireGuardLoopback exercises the generated endpoint and its detour,
// not a Windows TUN, service, firewall or process classifier. A real
// WireGuard peer terminates TCP and UDP in a second userspace IP stack.
func TestWireGuardLoopback(t *testing.T) {
	// Both inner address families use IPv4 loopback on the outside. Host
	// IPv6 connectivity is neither needed nor exercised by this test.
	t.Run("IPv4", func(t *testing.T) {
		runWGLoopback(t, netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/32"))
	})
	t.Run("IPv6", func(t *testing.T) {
		runWGLoopback(t, netip.MustParsePrefix("2001:db8::1/128"), netip.MustParsePrefix("2001:db8::2/128"))
	})
}

func runWGLoopback(t *testing.T, clientAddr, serverAddr netip.Prefix) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	outer := &wgLoopback{PacketConn: socket, marker: make([]byte, wgMarkerSize-8)}
	rand.Read(outer.marker)
	sink := &wgSink{client: clientAddr.Addr(), server: serverAddr.Addr()}
	clientPrivate, clientPublic := wgTestPair(t)
	serverPrivate, serverPublic := wgTestPair(t)
	server, err := wg.NewEndpoint(wg.EndpointOptions{
		Context: pause.WithDefaultManager(ctx), Logger: log.NewNOPFactory().Logger(),
		Address: []netip.Prefix{serverAddr}, PrivateKey: serverPrivate,
		Handler: sink, Dialer: outer, UDPTimeout: time.Minute, Workers: 1,
		Peers: []wg.PeerOptions{{PublicKey: clientPublic, AllowedIPs: []netip.Prefix{clientAddr}}},
	})
	if err != nil {
		t.Fatal("cannot create userspace peer")
	}
	defer server.Close()
	if err := server.Start(false); err != nil {
		t.Fatal("cannot start userspace peer")
	}

	p := &profile.Profile{Version: profile.CurrentVersion, Provider: profile.ProviderWireGuard,
		WireGuard: profile.WireGuard{PrivateKey: clientPrivate, PeerPublicKey: serverPublic,
			Addresses: []string{clientAddr.String()}, Endpoint: socket.LocalAddr().String(),
			DNS: []string{serverAddr.Addr().String()},
		},
	}
	raw, err := buildConfig(p, logOptions{Disabled: true}, ModeTunnel, netEnv{})
	if err != nil {
		t.Fatal("cannot build fixture configuration")
	}
	clientCtx := include.Context(ctx)
	opts, err := parseOptions(clientCtx, raw)
	if err != nil {
		t.Fatal("cannot parse fixture configuration")
	}
	opts.Inbounds = nil                    // no TUN, listener, route or firewall changes
	opts.Route.AutoDetectInterface = false // let loopback stay on loopback
	ep := opts.Endpoints[0].Options.(*option.WireGuardEndpointOptions)
	if ep.System || ep.ListenPort != 0 || len(ep.Peers) != 1 || ep.Peers[0].Address != "127.0.0.1" || ep.Detour != TagWGDirect {
		t.Fatal("unexpected non-isolated endpoint")
	}
	b, err := box.New(box.Options{Options: opts, Context: clientCtx})
	if err != nil {
		t.Fatal("cannot create client")
	}
	defer b.Close()
	if err := b.Start(); err != nil {
		t.Fatal("cannot start client")
	}
	client := &instance{box: b}
	target := netip.AddrPortFrom(serverAddr.Addr(), 4242).String()

	exchange := func(network string, timeout time.Duration) error {
		attempt, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		conn, err := client.dialWG(attempt, network, target)
		if err != nil {
			return err
		}
		defer conn.Close()
		deadline, _ := attempt.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
		// A common random marker for the outer observation plus a fresh
		// nonce for each request, so an old echo cannot satisfy a new one.
		var request [wgMarkerSize]byte
		copy(request[:], outer.marker)
		rand.Read(request[len(outer.marker):])
		if _, err := conn.Write(request[:]); err != nil {
			return err
		}
		var response [wgMarkerSize]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil {
			return err
		}
		if response != request {
			return errors.New("unexpected echo")
		}
		return nil
	}
	positive := func(want int64) {
		t.Helper()
		in, out := outer.received.Load(), outer.sent.Load()
		for _, network := range []string{"tcp", "udp"} {
			if err := exchange(network, 8*time.Second); err != nil {
				t.Fatalf("%s exchange through generated endpoint: %v", network, err)
			}
		}
		if sink.tcp.Load() != want || sink.udp.Load() != want || outer.received.Load() <= in || outer.sent.Load() <= out {
			t.Fatal("missing bidirectional transport or sink control")
		}
	}
	positive(1)
	outer.drop.Store(true)
	for _, network := range []string{"tcp", "udp"} {
		before := outer.dropped.Load()
		err := exchange(network, 500*time.Millisecond)
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() || outer.dropped.Load() <= before {
			t.Fatalf("%s loss control: expected outer drops and timeout, got %v", network, err)
		}
	}
	if sink.tcp.Load() != 1 || sink.udp.Load() != 1 || outer.plaintext.Load() {
		t.Fatal("unexpected delivery during loss or plaintext marker on outer transport")
	}
	outer.drop.Store(false)
	positive(2)
	if outer.plaintext.Load() {
		t.Fatal("plaintext marker on recovered transport")
	}
	t.Logf("userspace TCP and UDP echoes before and after loss verified, loopback datagrams in=%d out=%d dropped=%d, no outer plaintext marker",
		outer.received.Load(), outer.sent.Load(), outer.dropped.Load())
}
