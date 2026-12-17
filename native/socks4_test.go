package native

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKS4Connect(t *testing.T) {
	for _, kind := range []string{"socks", "mixed"} {
		for _, version := range []string{"4", "4a"} {
			t.Run(kind+"/"+version, func(t *testing.T) {
				in := testInbound(t, kind)
				in.Users = nil
				server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
				out := testOutbound(t, in, server.Address(in.Tag))
				out.Version, out.Password = version, ""
				client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
				assertTCP(t, client)
				if _, err := client.Dial(t.Context(), "udp", "127.0.0.1:53"); err == nil {
					t.Fatal("SOCKS4 attempted UDP")
				}
				if _, err := client.Dial(t.Context(), "tcp", "[::1]:80"); err == nil {
					t.Fatal("SOCKS4 attempted IPv6")
				}
				// A SOCKS4a name must reach the server, even if it is not resolvable here.
				if version == "4a" {
					var sent bytes.Buffer
					c := &memoryNetConn{Reader: bytes.NewReader([]byte{0, 90, 0, 0, 0, 0, 0, 0}), Writer: &sent}
					if err := client.socks4Request(t.Context(), c, out, "server.invalid:443"); err != nil {
						t.Fatal(err)
					}
					want := append([]byte{4, 1, 1, 187, 0, 0, 0, 1}, []byte("client\x00server.invalid\x00")...)
					if !bytes.Equal(sent.Bytes(), want) {
						t.Fatalf("SOCKS4a wire: %x", sent.Bytes())
					}
				}
			})
		}
		in := testInbound(t, kind)
		server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
		c, err := net.DialTimeout("tcp", server.Address(in.Tag), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if err = writeAll(c, append([]byte{4, 1, 0, 80, 127, 0, 0, 1}, []byte("client\x00")...)); err != nil {
			t.Fatal(err)
		}
		var response [8]byte
		if _, err := io.ReadFull(c, response[:]); err != nil || response[1] != 91 {
			t.Fatalf("SOCKS4 with required password: %x %v", response, err)
		}
	}
	for _, s := range []string{`"version":4,"username":"id","password":"secret"`, `"version":"4a","udp_over_tcp":true`, `"version":"6"`} {
		if _, err := Parse([]byte(`{"outbounds":[{"type":"socks","server":"127.0.0.1","server_port":1080,` + s + `}]}`)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestSOCKS4Reference(t *testing.T) {
	for _, version := range []string{"4", "4a"} {
		for _, direction := range []string{"client", "server"} {
			t.Run(version+"/"+direction, func(t *testing.T) {
				in := Inbound{Type: "mixed", Tag: "server", Listen: "127.0.0.1"}
				var out Outbound
				if direction == "client" {
					in.ListenPort = unusedPort(t)
					referenceRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Tag: "direct", Type: "direct"}}})
					out = testOutbound(t, in, portAddress(in.Listen, in.ListenPort))
					out.Version, out.Password = version, ""
				} else {
					server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
					upstream := testOutbound(t, in, server.Address(in.Tag))
					upstream.Version, upstream.Username, upstream.Password, upstream.UUID = version, "", "", ""
					in.ListenPort = unusedPort(t)
					referenceRuntime(t, Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{upstream}})
					out = testOutbound(t, in, portAddress(in.Listen, in.ListenPort))
					out.Username, out.Password = "", ""
				}
				assertTCP(t, newTestRuntime(t, Config{Outbounds: []Outbound{out}}))
			})
		}
	}
}
