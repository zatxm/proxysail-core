package native

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPacketAddrStream(t *testing.T) {
	for _, kind := range []string{"vmess", "vless", "trojan", "socks", "shadowsocks"} {
		t.Run(kind, func(t *testing.T) {
			in := testInbound(t, kind)
			in.PacketEncoding = "stream"
			server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
			out := testOutbound(t, in, server.Address(in.Tag))
			out.PacketEncoding = "stream"
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, client)
			target := echoUDP(t)
			conn, err := client.Dial(t.Context(), "udp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			p := udpCarrier(conn)
			if p == nil {
				t.Fatal("missing PacketAddr datagram carrier")
			}
			for _, address := range []string{target, echoUDP(t), target} {
				if _, err := p.writePacket([]byte("stream UDP"), address); err != nil {
					t.Fatal(err)
				}
				var b [32]byte
				n, from, err := p.readPacket(b[:])
				if err != nil || from != address || string(b[:n]) != "stream UDP" {
					t.Fatalf("datagram from %s: %q, %v", from, b[:n], err)
				}
			}
		})
	}
}

func TestPacketAddrStreamWire(t *testing.T) {
	sender, receiver := net.Pipe()
	defer sender.Close()
	defer receiver.Close()
	receiver.SetReadDeadline(time.Now().Add(time.Second))
	result := make(chan error, 1)
	go func() {
		_, err := (&packetAddrConn{Conn: sender}).writeAddr([]byte{0xfe}, netip.MustParseAddrPort("[2001:db8::1]:53"))
		result <- err
	}()
	want := []byte{0, 20, 2, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53, 0xfe}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(receiver, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("IPv6 wire packet %x, %v", got, err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestPacketAddrV2FlyReference(t *testing.T) {
	binary := os.Getenv("PROXYSAIL_TEST_V2FLY")
	if binary == "" {
		t.Skip("PROXYSAIL_TEST_V2FLY required for V2Fly PacketAddr interoperability")
	}
	for _, direction := range []string{"client", "server"} {
		t.Run(direction, func(t *testing.T) {
			in := testInbound(t, "vmess")
			in.PacketEncoding = "stream"
			port := unusedPort(t)
			var out Outbound
			if direction == "client" {
				v := map[string]any{"protocol": "vmess", "listen": "127.0.0.1", "port": port, "settings": map[string]any{"clients": []any{map[string]any{"id": testUUID}}}}
				streamProxyReference(t, binary, map[string]any{"inbounds": []any{v}, "outbounds": []any{map[string]any{"protocol": "freedom"}}}, port)
				out = testOutbound(t, in, portAddress("127.0.0.1", port))
				out.PacketEncoding = "stream"
			} else {
				server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
				peer := testOutbound(t, in, server.Address(in.Tag))
				socks := map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": map[string]any{"udp": true, "packetEncoding": "Stream"}}
				v := map[string]any{"protocol": "vmess", "settings": map[string]any{"vnext": []any{map[string]any{"address": peer.Server, "port": peer.ServerPort, "users": []any{map[string]any{"id": testUUID, "security": "auto"}}}}}}
				streamProxyReference(t, binary, map[string]any{"inbounds": []any{socks}, "outbounds": []any{v}}, port)
				out = Outbound{Type: "socks", Tag: "proxy", Server: "127.0.0.1", ServerPort: port}
			}
			assertUDPSizes(t, newTestRuntime(t, Config{Outbounds: []Outbound{out}}), []int{1, 60, 511})
		})
	}
}
