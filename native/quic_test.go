package native

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

func testQUICListener(t *testing.T, options ...quicOptions) *quicEndpoint {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := certificate(t)
	cert.ALPN = []string{"proxysail-quic-test"}
	cfg, err := cert.config(true, "")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listenQUIC(context.Background(), packet, cfg, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestQUICAcknowledgmentHistoryStaysMonotonic(t *testing.T) {
	s := quicSpace{largest: -1}
	for i := range quicMaxACKRanges + 1 {
		if !s.record(uint64(2 * i)) {
			t.Fatalf("new packet %d ignored", 2*i)
		}
	}
	if len(s.received) != quicMaxACKRanges {
		t.Fatal("ACK range budget exceeded")
	}
	if s.record(0) || s.record(1) || s.record(256) {
		t.Fatal("a packet below the retained history or already acknowledged was accepted")
	}
	if !s.record(255) || s.record(255) {
		t.Fatal("an in-window reordered packet must be accepted exactly once")
	}
}

func TestQUICAckPacingAndRetirement(t *testing.T) {
	now := time.Now()
	_, key, err := quicInitialKeys([]byte("12345678"), false)
	if err != nil {
		t.Fatal(err)
	}
	packets := 0
	c := &quicConn{confirmed: true, lastReceive: now, cwnd: 12000, srtt: time.Millisecond, send: func([]byte) error { packets++; return nil }}
	s := &c.spaces[2]
	s.write, s.sent, s.largest = key, make(map[uint64]quicSent), -1
	receive := func(pn uint64, want int) {
		t.Helper()
		if !s.record(pn) {
			t.Fatal("dropped", pn)
		}
		if err := c.handleFrames(2, pn, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if err := c.flush(now); err != nil || packets != want {
			t.Fatalf("packet %d: %d ACKs, want %d, err %v", pn, packets, want, err)
		}
	}
	receive(0, 1)
	receive(1, 1)
	receive(2, 2)
	receive(3, 2)
	if s.ackDue.IsZero() || s.ackDue.After(now.Add(25*time.Millisecond)) {
		t.Fatal("unbounded ACK delay")
	}
	if err := c.flush(s.ackDue); err != nil || packets != 3 {
		t.Fatal("missing tail ACK", err)
	}
	receive(5, 4)
	receive(4, 5)
	s.ackOnly = 19
	receive(8, 6)
	if len(s.received) != 2 || s.sent[5].ackThrough != 8 {
		t.Fatal("one-way download did not request ACK feedback")
	}
	c.acknowledge(2, 5, 0, []quicPNRange{{5, 5}}, now.Add(time.Millisecond))
	if len(s.received) != 1 || s.record(1) || s.record(8) || !s.record(9) {
		t.Fatal("confirmed ACK history retained or replay accepted")
	}
}

func TestQUICCanceledDatagramReadPreservesQueue(t *testing.T) {
	c := &quicConn{datagrams: make(chan []byte, 1)}
	c.datagrams <- []byte("queued")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b, err := c.ReceiveDatagram(ctx); b != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read returned %q, %v", b, err)
	}
	if b, err := c.ReceiveDatagram(t.Context()); string(b) != "queued" || err != nil {
		t.Fatalf("queued datagram was lost: %q, %v", b, err)
	}
}

func TestQUICAcceptsStatelessResetForCurrentConnection(t *testing.T) {
	cid := []byte("serverID")
	token := make([]byte, 16)
	rand.Read(token)
	parameters := appendQUICBytes(quicParameters(cid, cid, nil, true), 2, token)
	peer, err := parseQUICParameters(parameters, cid, cid, nil, false)
	if err != nil || !peer.hasResetToken {
		t.Fatalf("missing negotiated reset token: %v", err)
	}
	localPeer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	conn := &quicConn{
		established: true, pathRemote: localPeer, packetRemote: localPeer,
		peerCIDs: map[uint64]quicPeerCID{0: {id: cid, token: peer.resetToken, hasToken: true}},
	}
	prefix := make([]byte, 23)
	rand.Read(prefix)
	prefix[0] = (prefix[0] & 0x3f) | 0x40
	packet := append(prefix, token...)
	if err := conn.handleDatagram(packet); !errors.Is(err, errQUICStatelessReset) {
		t.Fatalf("the authenticated peer's reset was ignored: %v", err)
	}
	conn.packetRemote = &net.UDPAddr{IP: localPeer.IP, Port: 444}
	if conn.isStatelessReset(packet) {
		t.Fatal("accepted a reset from a different address")
	}
	conn.packetRemote = localPeer
	conn.peerCIDSeq = 1
	if conn.isStatelessReset(packet) {
		t.Fatal("accepted a reset for an unused connection ID")
	}
}

func TestQUICNormalHTTP3Close(t *testing.T) {
	conn := &quicConn{state: tls.ConnectionState{NegotiatedProtocol: "h3"}}
	frame := quicCloseFrame(true, context.Canceled)
	if len(frame) == 0 || frame[0] != 29 {
		t.Fatal("normal HTTP/3 close must use the application close frame")
	}
	err := conn.handleFrames(2, 0, frame)
	var closeError *quicPeerCloseError
	if !errors.As(err, &closeError) || closeError.code != h3NoError || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("unexpected close result: %v", err)
	}
}

func TestQUICReceiveBurstBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &quicConn{ctx: ctx, packets: make(chan quicDatagram, quicInboxPackets)}
	packet := bytes.Repeat([]byte{7}, 1024)
	for i := range quicInboxPackets {
		if !c.queuePacket(packet, nil) {
			t.Fatal("burst dropped", i)
		}
	}
	if c.queuePacket(packet, nil) || c.packetBytes != quicInboxBytes {
		t.Fatal("queue exceeded bounds", c.packetBytes)
	}
	packet[0] = 9
	if (<-c.packets).data[0] != 7 {
		t.Fatal("queued data aliases caller")
	}
	// Simulate the owner consuming that packet before testing the independent byte cap.
	c.packetMu.Lock()
	c.packetBytes -= 1024
	c.packetMu.Unlock()
	c.discardPackets()
	large := make([]byte, 65535)
	for i := range 4 {
		if !c.queuePacket(large, nil) {
			t.Fatal(i)
		}
	}
	if c.queuePacket(large, nil) {
		t.Fatal("large datagrams bypassed byte limit")
	}
	cancel()
	c.discardPackets()
	if c.queuePacket(packet, nil) || c.packetBytes != 0 || len(c.packets) != 0 {
		t.Fatal("closed inbox retained data")
	}
}

func TestQUICReceiveFairBatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, key, err := quicInitialKeys([]byte("12345678"), false)
	if err != nil {
		t.Fatal(err)
	}
	c := &quicConn{ctx: ctx, cid: []byte("abcdefgh"), established: true, confirmed: true, packets: make(chan quicDatagram, quicInboxPackets), datagrams: make(chan []byte, 128)}
	c.spaces[2] = quicSpace{read: key, largest: -1}
	for i := range 40 {
		wire := sealQUICPacket([]byte{49, 1, byte(i)}, c.cid, nil, nil, 2, uint64(i), false, key)
		if !c.queuePacket(wire, nil) {
			t.Fatal(i)
		}
	}
	if err := c.receiveBurst(); err != nil {
		t.Fatal(err)
	}
	if len(c.packets) != 8 || len(c.datagrams) != 32 || c.packetBytes == 0 {
		t.Fatal("receive batch starved other work", len(c.packets), len(c.datagrams))
	}
	if err := c.receiveBurst(); err != nil {
		t.Fatal(err)
	}
	if len(c.packets) != 0 || c.packetBytes != 0 || c.packetRemote != nil {
		t.Fatal("receive accounting leaked", c.packetBytes)
	}
	for i := range 40 {
		if b := <-c.datagrams; len(b) != 1 || b[0] != byte(i) {
			t.Fatal("data crossed packets", i, b)
		}
	}
}
func testQUICDial(t *testing.T, address string, options ...quicOptions) *quicConn {
	t.Helper()
	raw, err := net.Dial("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialQUIC(ctx, context.Background(), raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"proxysail-quic-test"}}, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
func TestQUICIndependentStreamsAndDatagrams(t *testing.T) {
	listener := testQUICListener(t)
	client := testQUICDial(t, listener.packet.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			s, e := server.AcceptStream(ctx)
			if e != nil {
				return
			}
			go func() { defer s.Close(); io.Copy(s, s); s.CloseWrite() }()
		}
	}()
	var workers sync.WaitGroup
	for i := range 24 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			s, e := client.OpenStream(ctx, false)
			if e != nil {
				t.Error(e)
				return
			}
			defer s.Close()
			s.SetDeadline(time.Now().Add(8 * time.Second))
			want := bytes.Repeat([]byte{byte(i)}, 300000)
			written := make(chan error, 1)
			go func() {
				e := writeAll(s, want)
				if e == nil {
					e = s.CloseWrite()
				}
				written <- e
			}()
			got, e := io.ReadAll(s)
			if e != nil || !bytes.Equal(got, want) {
				t.Error("QUIC echo", len(got), e)
			}
			if e := <-written; e != nil {
				t.Error(e)
			}
		}()
	}
	workers.Wait()
	// QUIC DATAGRAM is unreliable; retry at the application layer under load.
	dataCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	for range 8 {
		attempt, cancel := context.WithTimeout(dataCtx, 300*time.Millisecond)
		if e := client.SendDatagram(attempt, []byte("native datagram")); e != nil {
			cancel()
			t.Fatal(e)
		}
		b, e := server.ReceiveDatagram(attempt)
		if e == nil && string(b) == "native datagram" {
			e = server.SendDatagram(attempt, b)
		}
		if e == nil {
			b, e = client.ReceiveDatagram(attempt)
		}
		cancel()
		if e == nil && string(b) == "native datagram" {
			return
		}
		if e != nil && !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
	}
	t.Fatal("QUIC datagram round trip failed after bounded retries")
}

func TestQUICEndpointCloseNotifiesPeer(t *testing.T) {
	listener := testQUICListener(t)
	client := testQUICDial(t, listener.packet.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.OpenStream(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeAll(stream, []byte("waiting")); err != nil {
		t.Fatal(err)
	}
	incoming, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var b [7]byte
	if _, err = io.ReadFull(incoming, b[:]); err != nil {
		t.Fatal(err)
	}
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.done:
	case <-time.After(time.Second):
		t.Fatal("peer was not notified before UDP close")
	}
}

func TestQUICReference(t *testing.T) {
	for _, algorithm := range []string{"new_reno", "cubic", "bbr"} {
		t.Run(algorithm, func(t *testing.T) {
			testQUICReference(t, quicOptions{cubic: algorithm == "cubic", bbr: algorithm == "bbr"})
		})
	}
}
func testQUICReference(t *testing.T, options quicOptions) {
	reference := os.Getenv("PROXYSAIL_TEST_QUIC")
	if reference == "" {
		t.Skip("PROXYSAIL_TEST_QUIC not set")
	}
	t.Run("native-client", func(t *testing.T) {
		p, e := net.ListenPacket("udp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		address := p.LocalAddr().String()
		p.Close()
		cert := certificate(t)
		dir := t.TempDir()
		cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
		os.WriteFile(cp, []byte(strings.Join(cert.Certificate, "\n")), 0600)
		os.WriteFile(kp, []byte(strings.Join(cert.Key, "\n")), 0600)
		cmd := exec.Command(reference, "server", address, cp, kp)
		pipe, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		cmd.Stderr = os.Stderr
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		defer func() { cmd.Process.Kill(); cmd.Wait() }()
		if !bufio.NewScanner(pipe).Scan() {
			t.Fatal("reference not ready")
		}
		c := testQUICDial(t, address, options)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for range 20 {
			s, e := c.OpenStream(ctx, false)
			if e != nil {
				t.Fatal(e)
			}
			s.SetDeadline(time.Now().Add(8 * time.Second))
			want := bytes.Repeat([]byte("q"), 300000)
			done := make(chan error, 1)
			go func() {
				e := writeAll(s, want)
				if e == nil {
					e = s.CloseWrite()
				}
				done <- e
			}()
			got, e := io.ReadAll(s)
			if e != nil || !bytes.Equal(got, want) {
				t.Fatal("echo", len(got), e)
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			s.Close()
		}
		if e := c.SendDatagram(ctx, []byte("oracle")); e != nil {
			t.Fatal(e)
		}
		got, e := c.ReceiveDatagram(ctx)
		if e != nil || string(got) != "oracle" {
			t.Fatal(string(got), e)
		}
	})
	t.Run("native-server", func(t *testing.T) {
		l := testQUICListener(t, options)
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			c, e := l.Accept(ctx)
			if e != nil {
				done <- e
				return
			}
			go func() {
				for {
					d, e := c.ReceiveDatagram(ctx)
					if e != nil {
						return
					}
					c.SendDatagram(ctx, d)
				}
			}()
			for {
				s, e := c.AcceptStream(ctx)
				if e != nil {
					done <- e
					return
				}
				go func() { defer s.Close(); io.Copy(s, s); s.CloseWrite() }()
			}
		}()
		cmd := exec.CommandContext(ctx, reference, "client", l.packet.LocalAddr().String())
		out, e := cmd.CombinedOutput()
		if e != nil || !strings.Contains(string(out), "PASS") {
			t.Fatal(string(out), e)
		}
	})
}

func TestQUICProxyIndependent(t *testing.T) {
	for _, mode := range []string{"hysteria", "hysteria-xplus", "hysteria2", "hysteria2-salamander", "tuic", "tuic-quic", "tuic4", "tuic4-quic", "hysteria2-fragment", "tuic-fragment", "tuic4-fragment", "hysteria2-padding", "tuic-padding"} {
		kind := strings.Split(mode, "-")[0]
		if kind == "tuic4" {
			kind = "tuic"
		}
		t.Run(mode, func(t *testing.T) {
			in := Inbound{Type: kind, Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{UUID: testUUID, Password: "private"}}}
			if mode == "hysteria2-salamander" {
				in.Obfs = Obfuscation(`{"type":"salamander","password":"mask-password"}`)
			}
			if strings.HasPrefix(mode, "tuic4") {
				in.Version = "4"
			}
			if mode == "hysteria-xplus" {
				in.Obfs = "mask-password"
			}
			in.TLS.ALPN = quicALPN(kind)
			if kind == "hysteria2" {
				in.Users[0].UUID = ""
			}
			server := newTestRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
			out := testOutbound(t, in, server.Address("server"))
			out.Obfs = in.Obfs
			out.Version = in.Version
			if strings.HasSuffix(mode, "-padding") || mode == "tuic-fragment" {
				out.TLS.MixedSNICase = true
				out.TLS.PaddingSize = "1500"
				out.TLS.Insecure = false
				out.TLS.Certificate = in.TLS.Certificate
			}
			if strings.HasSuffix(mode, "-fragment") {
				out.TLS.Fragment = true
				if mode != "tuic4-fragment" {
					out.TLS.FragmentLength = "10-30"
					out.TLS.FragmentInterval = "2-8"
				}
			}
			if mode == "tuic-quic" || mode == "tuic4-quic" {
				out.UDPRelayMode = "quic"
			}
			out.Username = ""
			out.TLS.ALPN = quicALPN(kind)
			if kind == "hysteria2" {
				out.UUID = ""
			}
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, client)
			sizes := []int{1, 511, 4096}
			if mode == "tuic4" || mode == "tuic4-fragment" {
				sizes = []int{1, 511}
			}
			assertUDPSizes(t, client, sizes)
			if out.TLS.MixedSNICase {
				endpoint := server.quicListeners[in.Tag]
				endpoint.mu.Lock()
				defer endpoint.mu.Unlock()
				if len(endpoint.conns) == 0 {
					t.Fatal("missing QUIC connection")
				}
				for _, conn := range endpoint.conns {
					select {
					case <-conn.ready:
					default:
						t.Fatal("QUIC handshake did not complete")
					}
					name := conn.state.ServerName
					if !strings.EqualFold(name, out.TLS.ServerName) || name == strings.ToLower(name) || name == strings.ToUpper(name) {
						t.Fatalf("unexpected QUIC SNI %q", name)
					}
				}
			}
		})
	}
}

func TestQUICHelloPadding(t *testing.T) {
	cid := []byte("client")
	opts := quicOptions{}.defaults()
	base := quicConnectionParameters(cid, nil, nil, false, opts)
	opts.helloPadding = 1500
	params := quicConnectionParameters(cid, nil, nil, false, opts)
	if !bytes.Equal(params, appendQUICBytes(base, 27, make([]byte, 1500))) {
		t.Fatal("unexpected QUIC padding")
	}
	if _, err := parseQUICParameters(params, cid, nil, nil, true); err != nil {
		t.Fatal(err)
	}
}

func TestQUICHelloFragmentPackets(t *testing.T) {
	opts := TLSOptions{Enabled: true, Fragment: true, FragmentLength: "64", FragmentInterval: "10", FragmentPackets: "tlshello"}
	plan, err := opts.fragmentPlan()
	if err != nil {
		t.Fatal(err)
	}
	var sent int
	send := func(b []byte) error {
		if len(b) < 1200 {
			t.Fatal("short Initial", len(b))
		}
		sent++
		return nil
	}
	cid := []byte("clientId")
	dcid := []byte("serverId")
	c, err := newQUICConn(t.Context(), &tls.Config{}, nil, nil, cid, dcid, dcid, nil, false, send, nil, quicOptions{helloFragment: &plan})
	if err != nil {
		t.Fatal(err)
	}
	defer c.cancel()
	c.enqueueCrypto(0, make([]byte, 140))
	now := quicNow()
	for i, want := range []int{1, 1, 2, 2, 3} {
		if err := c.flush(now.Add(time.Duration(i) * 5 * time.Millisecond)); err != nil || sent != want {
			t.Fatal(i, sent, err)
		}
	}
	if c.spaces[0].cryptoOffset != 140 {
		t.Fatal("wrong CRYPTO offset")
	}
	for _, bad := range []TLSOptions{
		{Fragment: true, FragmentPackets: "1-2"}, {RecordFragment: true},
		{Fragment: true, FragmentLength: "1-40"}, {Fragment: true, FragmentLength: "1025"},
		{Fragment: true, FragmentFallbackDelay: "50ms"},
	} {
		if bad.validateQUICProxyTLS("tuic") == nil {
			t.Fatal("accepted invalid QUIC fragment options", bad)
		}
	}
}

func TestQUICProxyFallbackFromSilentIPv6(t *testing.T) {
	for _, kind := range []string{"hysteria2", "tuic"} {
		t.Run(kind, func(t *testing.T) {
			in := Inbound{Type: kind, Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{Password: "private"}}}
			if kind == "tuic" {
				in.Users[0].UUID = testUUID
			}
			server := newTestRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
			out := testOutbound(t, in, server.Address(in.Tag))
			_, port, err := net.SplitHostPort(server.Address(in.Tag))
			if err != nil {
				t.Fatal(err)
			}
			silent, err := net.ListenPacket("udp6", net.JoinHostPort("::1", port))
			if err != nil {
				t.Skipf("IPv6 loopback on the same port is unavailable: %v", err)
			}
			defer silent.Close()
			out.Server = "dual-stack.test"
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}, DNS: DNSConfig{
				Strategy: "prefer_ipv6",
				Final:    "fixture",
				Servers:  []DNSServer{{Type: "hosts", Tag: "fixture", Predefined: map[string][]string{out.Server: {"::1", "127.0.0.1"}}}},
			}})
			assertTCPTimeout(t, client, 3*time.Second)
		})
	}
}

func expiredTestQUIC(t *testing.T, parent context.Context) *quicConn {
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	stale := &quicConn{ctx: ctx, cancel: cancel, done: make(chan struct{}), idleTimeout: time.Minute, peer: quicPeerParams{idle: 30 * time.Second}}
	// Simulate a peer that timed out while the client's timer stayed asleep.
	stale.lastPeerPacket.Store(time.Now().Add(-31 * time.Second).UnixNano())
	go func() {
		<-ctx.Done()
		close(stale.done)
	}()
	return stale
}

func requireExpiredQUICDiscarded(t *testing.T, stale *quicConn) {
	t.Helper()
	if stale.ctx.Err() != context.Canceled {
		t.Fatal("expired QUIC session was not discarded")
	}
}

func TestQUICProxyReplacesSessionExpiredDuringSuspend(t *testing.T) {
	for _, mode := range []string{"hysteria", "hysteria2", "tuic", "tuic4", "juicity"} {
		t.Run(mode, func(t *testing.T) {
			in := Inbound{Type: mode, Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{UUID: testUUID, Password: "private"}}}
			if mode == "tuic4" {
				in.Type, in.Version = "tuic", "4"
			}
			if mode == "hysteria2" {
				in.Users[0].UUID = ""
			}
			server := newTestRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
			out := testOutbound(t, in, server.Address(in.Tag))
			out.Version = in.Version
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			proxy := client.quicClients[out.Tag]

			stale := expiredTestQUIC(t, client.ctx)
			proxy.current = newQUICProxySession(stale, out.Type)

			ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			session, err := proxy.session(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if session.conn == stale {
				t.Fatal("proxy reused the expired QUIC session")
			}
			requireExpiredQUICDiscarded(t, stale)
			assertTCP(t, client)
			assertUDPSizes(t, client, []int{511})
			if reused, err := proxy.session(ctx); err != nil || reused != session {
				t.Fatal("healthy replacement session was not reused", err)
			}
		})
	}
}

func TestHysteria2ReusesUDPAddress(t *testing.T) {
	session := newQUICProxySession(nil, "hysteria2")
	packet := func(address string) []byte {
		return append(quicString([]byte{0, 0, 0, 1, 0, 0, 0, 1}, address), 5)
	}
	for _, target := range []string{"example.com:53", "[::1]:53"} {
		b := packet(target)
		_, _, _, _, address, payload, err := session.decodePacket(b)
		if address != target || !bytes.Equal(payload, []byte{5}) || err != nil {
			t.Fatalf("decoded %q %v, %v", address, payload, err)
		}
		if allocs := testing.AllocsPerRun(100, func() {
			_, _, _, _, address, _, err = session.decodePacket(b)
		}); allocs != 0 {
			t.Fatalf("repeated Hysteria2 destination allocated %.2f objects", allocs)
		}
		if address != target || err != nil {
			t.Fatalf("repeated destination decoded %q, %v", address, err)
		}
	}
}

func TestQUICProxyReference(t *testing.T) {
	for _, mode := range []string{"hysteria", "hysteria-xplus", "hysteria2", "hysteria2-salamander", "tuic", "tuic-quic"} {
		kind := strings.Split(mode, "-")[0]
		for _, direction := range []string{"client", "server"} {
			t.Run(mode+"/"+direction, func(t *testing.T) {
				in := Inbound{Type: kind, Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{UUID: testUUID, Password: "private"}}}
				if mode == "hysteria2-salamander" {
					in.Obfs = Obfuscation(`{"type":"salamander","password":"mask-password"}`)
				}
				if mode == "hysteria-xplus" {
					in.Obfs = "mask-password"
				}
				in.TLS.ALPN = quicALPN(kind)
				if kind == "hysteria2" {
					in.Users[0].UUID = ""
				}
				var client *Runtime
				if direction == "client" {
					in.ListenPort = unusedPort(t)
					ready := Inbound{Type: "mixed", Tag: "ready", Listen: "127.0.0.1", ListenPort: unusedPort(t)}
					referenceRuntime(t, Config{Inbounds: []Inbound{ready, in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
					out := testOutbound(t, in, portAddress(in.Listen, in.ListenPort))
					if kind == "tuic" {
						out.UUID = testUUID
					}
					out.Obfs = in.Obfs
					if mode == "tuic-quic" {
						out.UDPRelayMode = "quic"
					}
					out.Username = ""
					out.TLS.ALPN = quicALPN(kind)
					if kind == "hysteria2" {
						out.UUID = ""
					}
					client = newTestRuntime(t, Config{Outbounds: []Outbound{out}})
				} else {
					server := newTestRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
					out := testOutbound(t, in, server.Address("server"))
					out.Obfs = in.Obfs
					if mode == "tuic-quic" {
						out.UDPRelayMode = "quic"
					}
					out.Username = ""
					out.TLS.ALPN = quicALPN(kind)
					if kind == "hysteria2" {
						out.UUID = ""
					}
					local := Inbound{Type: "mixed", Tag: "local", Listen: "127.0.0.1", ListenPort: unusedPort(t)}
					referenceRuntime(t, Config{Inbounds: []Inbound{local}, Outbounds: []Outbound{out}, Route: Route{Final: "proxy"}})
					front := testOutbound(t, local, portAddress(local.Listen, local.ListenPort))
					front.Username, front.Password, front.UUID = "", "", ""
					client = newTestRuntime(t, Config{Outbounds: []Outbound{front}})
				}
				assertTCP(t, client)
				assertUDPSizes(t, client, []int{1, 511, 4096})
			})
		}
	}
}

func TestQUICBatchSegments(t *testing.T) {
	type send struct {
		data    []byte
		segment int
	}
	var sends []send
	fail := false
	b := &quicBatch{
		write: func(buffer, control []byte) error {
			if fail {
				return errors.New("offload rejected")
			}
			sends = append(sends, send{bytes.Clone(buffer), len(buffer)})
			return nil
		},
		single: func(p []byte) error { sends = append(sends, send{bytes.Clone(p), -1}); return nil },
	}
	packet := func(size int, fill byte) []byte { return bytes.Repeat([]byte{fill}, size) }
	// Equal packets coalesce; a shorter packet closes the batch as its last segment.
	for _, p := range [][]byte{packet(100, 1), packet(100, 2), packet(60, 3), packet(100, 4)} {
		if err := b.add(p); err != nil {
			t.Fatal(err)
		}
	}
	// A larger packet cannot follow smaller segments and starts a new batch.
	if err := b.add(packet(120, 5)); err != nil {
		t.Fatal(err)
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	want := [][]byte{append(append(packet(100, 1), packet(100, 2)...), packet(60, 3)...), packet(100, 4), packet(120, 5)}
	if len(sends) != len(want) || sends[0].segment != 260 || sends[1].segment != -1 || sends[2].segment != -1 {
		t.Fatalf("unexpected sends: %d", len(sends))
	}
	for i := range want {
		if !bytes.Equal(sends[i].data, want[i]) {
			t.Fatalf("send %d mismatch", i)
		}
	}
	// A rejected offload send falls back to individual packets permanently.
	sends, fail = nil, true
	for _, p := range [][]byte{packet(80, 6), packet(80, 7)} {
		if err := b.add(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	fail = false
	if err := b.add(packet(80, 8)); err != nil {
		t.Fatal(err)
	}
	if !b.disabled || len(sends) != 3 || sends[0].segment != -1 || !bytes.Equal(sends[1].data, packet(80, 7)) || !bytes.Equal(sends[2].data, packet(80, 8)) {
		t.Fatalf("offload failure did not fall back: %d %v", len(sends), b.disabled)
	}
}

func TestQUICReceiveWindowOptions(t *testing.T) {
	for _, tc := range []struct {
		windows string
		ok      bool
	}{
		{`"stream_receive_window":"2MB","connection_receive_window":"8MiB"`, true},
		{`"stream_receive_window":524288`, true},
		{`"connection_receive_window":"512KB"`, false}, // below the 1MiB default stream window
		{`"stream_receive_window":"8MB"`, false},       // above the 4MiB default connection window
		{`"stream_receive_window":"8KB"`, false},
		{`"connection_receive_window":"65MB"`, false},
	} {
		raw := `{"outbounds":[{"type":"hysteria2","tag":"proxy","server":"127.0.0.1","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true},` + tc.windows + `}]}`
		r, err := New(context.Background(), []byte(raw), zap.NewNop())
		if r != nil {
			r.Close()
		}
		if (err == nil) != tc.ok {
			t.Fatalf("%s: %v", tc.windows, err)
		}
	}
	in := Inbound{Type: "hysteria2", Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{Password: "private"}}}
	in.QUICReceiveWindows = QUICReceiveWindows{StreamReceiveWindow: 2 << 20, ConnectionReceiveWindow: 8 << 20}
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
	out := testOutbound(t, in, server.Address("server"))
	out.QUICReceiveWindows = QUICReceiveWindows{StreamReceiveWindow: 512 << 10, ConnectionReceiveWindow: 2 << 20}
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertTCP(t, client)
	s, err := client.quicClients["proxy"].session(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := s.conn
	if c.streamWindow != 512<<10 || c.connectionWindow != 2<<20 || c.peer.bidiRemote != 2<<20 || c.peer.maxData < 8<<20 {
		t.Fatal("receive windows not applied", c.streamWindow, c.connectionWindow, c.peer.bidiRemote, c.peer.maxData)
	}
}
