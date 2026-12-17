package native

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestUDPOverTCP(t *testing.T) {
	for _, kind := range []string{"socks", "mixed", "shadowsocks", "ss2022", "http2", "naive", "naive-h3"} {
		for _, version := range []uint8{1, 2} {
			t.Run(fmt.Sprintf("%s/v%d", kind, version), func(t *testing.T) {
				in := testInbound(t, kind)
				switch kind {
				case "ss2022":
					in = ss2022Inbound(ss2022Methods[0], true)
				case "http2":
					in.Type, in.HTTPVersion, in.TLS = "http", 2, certificate(t)
					in.Users = []User{{Username: "client", Password: "private"}}
				case "naive", "naive-h3":
					in.Type = "naive"
					in.Users = []User{{Username: "client", Password: "private"}}
					in.TLS = certificate(t)
				}
				server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
				out := testOutbound(t, in, server.Address(in.Tag))
				if kind == "ss2022" {
					out = ss2022Outbound(t, in, server.Address(in.Tag))
				}
				out.HTTPVersion = in.HTTPVersion
				out.QUIC = kind == "naive-h3"
				out.UDPOverTCP = true
				out.UDPOverTCPVersion = version
				client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
				assertTCP(t, client)
				assertUDPSizes(t, client, []int{0, 1, 509, 8192, 65507})
				c, err := client.Dial(t.Context(), "udp", echoUDP(t))
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				p := udpCarrier(c)
				if (p != nil) != (version == 1) || multiTargetUDP(out) != (version == 1) {
					t.Fatal("unexpected datagram mode")
				}
				if version == 1 {
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					target := echoUDP(t)
					if _, err = p.writePacket([]byte("second"), target); err != nil {
						t.Fatal(err)
					}
					var b [32]byte
					n, from, err := p.readPacket(b[:])
					if err != nil || from != target || string(b[:n]) != "second" {
						t.Fatal(n, from, err)
					}
				}
			})
		}
	}
}

func TestUOTOptionsAndWire(t *testing.T) {
	for _, tc := range []struct {
		option  string
		version int
	}{
		{"true", 0}, {`{"enabled":true,"version":1}`, 1}, {`{"enabled":true,"version":2}`, 2},
		{`{"enabled":true,"version":3}`, -1}, {`{"enabled":true,"verson":1}`, -1},
		{`{"enabled":true,"version":1},"udp_over_tcp_version":2`, -1},
		{`true,"packet_encoding":"stream"`, -1}, {`true,"multiplex":{"enabled":true}`, -1},
	} {
		cfg, err := Parse([]byte(`{"outbounds":[{"tag":"proxy","type":"socks","server":"127.0.0.1","server_port":1080,"udp_over_tcp":` + tc.option + `}]}`))
		if tc.version < 0 {
			if err == nil {
				t.Errorf("accepted %s", tc.option)
			}
			continue
		}
		if err != nil || !cfg.Outbounds[0].UDPOverTCP || int(cfg.Outbounds[0].UDPOverTCPVersion) != tc.version {
			t.Fatal(tc, err)
		}
	}
	for _, tc := range []struct {
		address string
		wire    []byte
	}{
		{"127.0.0.1:53", []byte{0, 127, 0, 0, 1, 0, 53}},
		{"[::1]:53", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53}},
		{"dns:53", []byte{2, 3, 'd', 'n', 's', 0, 53}},
	} {
		var wire bytes.Buffer
		p := &streamPacketConn{Conn: &memoryNetConn{Reader: &wire, Writer: &wire}, uotAddressed: true}
		if _, err := p.writePacket([]byte{0xfe}, tc.address); err != nil || !bytes.Equal(wire.Bytes(), append(tc.wire, 0, 1, 0xfe)) {
			t.Fatalf("%x %v", wire.Bytes(), err)
		}
		var b [1]byte
		if n, from, err := p.readPacket(b[:]); err != nil || n != 1 || b[0] != 0xfe || from != tc.address {
			t.Fatal(n, from, err)
		}
	}
	// A v2 unconnected client sends a default address followed by addressed frames.
	in := testInbound(t, "socks")
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
	out := testOutbound(t, in, server.Address(in.Tag))
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	c, err := client.dialOutbound(t.Context(), out.Tag, "tcp", uotV2Destination)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if err := writeAll(c, []byte{0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	p := &streamPacketConn{Conn: c, uotAddressed: true}
	for _, addr := range []string{echoUDP(t), echoUDP(t)} {
		if _, err = p.writePacket([]byte{42}, addr); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if n, from, err := p.readPacket(b[:]); err != nil || n != 1 || b[0] != 42 || from != addr {
			t.Fatal(n, from, err)
		}
	}
	if _, err := readUOTAddress(bytes.NewReader([]byte{3})); err == nil {
		t.Fatal("invalid address family")
	}
}

func TestUOTReference(t *testing.T) {
	for _, kind := range []string{"socks", "shadowsocks", "ss2022"} {
		for _, version := range []uint8{1, 2} {
			for _, direction := range []string{"client", "server"} {
				t.Run(fmt.Sprintf("%s/v%d/%s", kind, version, direction), func(t *testing.T) {
					in := testInbound(t, kind)
					if kind == "ss2022" {
						in = ss2022Inbound(ss2022Methods[0], false)
					}
					var address string
					if direction == "client" {
						in.ListenPort = unusedPort(t)
						referenceRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}}})
						address = portAddress(in.Listen, in.ListenPort)
					} else {
						server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
						address = server.Address(in.Tag)
					}
					out := testOutbound(t, in, address)
					out.UUID = ""
					if in.Type == "shadowsocks" {
						out.Username = ""
						out.Password = in.Password
					}
					out.UDPOverTCP = true
					out.UDPOverTCPVersion = version
					if direction == "server" {
						local := Inbound{Type: "socks", Listen: "127.0.0.1", ListenPort: unusedPort(t), Tag: "local"}
						referenceRuntime(t, Config{Inbounds: []Inbound{local}, Outbounds: []Outbound{out}})
						out = testOutbound(t, local, portAddress(local.Listen, local.ListenPort))
						out.Username, out.Password, out.UUID = "", "", ""
					}
					client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
					assertUDPSizes(t, client, []int{1, 511, 4096})
				})
			}
		}
	}
}

func TestUDPOverTCPPayloadNetworks(t *testing.T) {
	in := testInbound(t, "socks")
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
	out := testOutbound(t, in, server.Address(in.Tag))
	out.UDPOverTCP, out.Network = true, "udp"
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertUDPSizes(t, client, []int{1, 512})
	if c, err := client.Dial(t.Context(), "tcp", "127.0.0.1:443"); !errors.Is(err, ErrRejected) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("unexpected TCP dial result on UDP-only node: %v", err)
	}
	out.UDPOverTCP, out.Network = false, "tcp"
	client = newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertTCP(t, client)
	if c, err := client.Dial(t.Context(), "udp", echoUDP(t)); !errors.Is(err, ErrRejected) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("permitted UDP on TCP-only node: %v", err)
	}
}
