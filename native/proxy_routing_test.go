package native

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyAuthenticatedRouting(t *testing.T) {
	for _, kind := range []string{"socks", "mixed", "http", "relay"} {
		t.Run(kind, func(t *testing.T) {
			in := testInbound(t, kind)
			in.Users = append(in.Users, User{Username: "other", Password: "private"})
			cfg := Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}, {Type: "block", Tag: "deny"}}, Route: Route{Final: "deny", Rules: []Rule{{AuthUser: []string{"client"}, Outbound: "direct"}}}}
			server := newTestRuntime(t, cfg)
			out := testOutbound(t, in, server.Address(in.Tag))
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, client)
			if kind != "http" {
				assertUDPSizes(t, client, []int{1, 511})
			}
			if out.Type == "socks" {
				out.UDPOverTCP = true
				assertUDPSizes(t, newTestRuntime(t, Config{Outbounds: []Outbound{out}}), []int{1, 511})
			}
			out.Username = "other"
			denied := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unauthorized user reached destination") }))
			defer target.Close()
			c, err := denied.Dial(t.Context(), "tcp", target.Listener.Addr().String())
			if err == nil {
				defer c.Close()
				// Relay reads the server status lazily on first read.
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
				var b [1]byte
				if _, err := c.Read(b[:]); kind != "relay" || err == nil || !strings.Contains(err.Error(), "Relay response status 6") {
					t.Fatalf("expected route rejection, got %v", err)
				}
			}
		})
	}
}

func TestControllerProtocolFlags(t *testing.T) {
	for _, tc := range []struct {
		kind, version    string
		enable, udp, uot bool
	}{
		{"socks", "4a", false, false, false}, {"socks", "5", true, true, true},
		{"shadowsocks", "", true, true, true}, {"naive", "", false, false, false}, {"naive", "", true, true, true},
		{"juicity", "", false, true, false}, {"snell", "2", false, false, false}, {"anytls", "", false, true, true},
	} {
		o := Outbound{Type: tc.kind, Version: tc.version}
		o.UDPOverTCP = tc.enable
		o.TCPFastOpen, o.TCPMultiPath, o.BindInterface, o.RoutingMark = true, true, "eth0", 12
		c := controller{r: &Runtime{outbounds: map[string]Outbound{"test": o}}}
		m := c.proxyInfo("test")
		if m["udp"] != tc.udp || m["uot"] != tc.uot || m["tfo"] != true || m["mptcp"] != true || m["interface"] != "eth0" || m["routing-mark"] != uint32(12) {
			t.Errorf("%+v: %v", tc, m)
		}
	}
}

func TestNamedUserRouting(t *testing.T) {
	for _, mode := range []string{"anytls", "vmess", "vmess-legacy", "vmess-mux", "ssh", "hysteria", "hysteria2", "tuic", "tuic4", "juicity"} {
		t.Run(mode, func(t *testing.T) {
			kind := strings.Split(mode, "-")[0]
			if kind == "tuic4" {
				kind = "tuic"
			}
			in := testInbound(t, kind)
			var pub string
			switch kind {
			case "ssh":
				key, hostKey := sshTestKey(t)
				pub = hostKey
				in.PrivateKey = []string{key}
				in.Users = []User{{Username: "alice", Password: "private"}}
			case "hysteria", "hysteria2", "tuic", "juicity":
				in.TLS = certificate(t)
				in.TLS.ALPN = quicALPN(kind)
				in.Users = []User{{Password: "private"}}
				if mode == "tuic4" {
					in.Version = "4"
				} else if kind == "tuic" || kind == "juicity" {
					in.Users[0].UUID = testUUID
				}
			case "vmess":
				if mode == "vmess-legacy" {
					in.Users[0].AlterID = 1
				}
			}
			in.Users[0].Name = "alice"
			cfg := Config{Inbounds: []Inbound{in}, Outbounds: []Outbound{{Type: "direct", Tag: "direct"}, {Type: "block", Tag: "deny"}}, Route: Route{Final: "deny", Rules: []Rule{{AuthUser: []string{"alice"}, Outbound: "direct"}}}}
			server := newTestRuntime(t, cfg)
			out := testOutbound(t, in, server.Address(in.Tag))
			out.Version, out.UUID, out.Username = in.Version, in.Users[0].UUID, in.Users[0].Username
			out.TLS.ALPN = in.TLS.ALPN
			out.AlterID = in.Users[0].AlterID
			if pub != "" {
				out.HostKey = []string{pub}
			}
			if mode == "vmess-mux" {
				out.Multiplex.Enabled = true
				out.Multiplex.Protocol = "mux.cool"
			}
			client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, client)
			assertUDPSizes(t, client, []int{1, 511})
		})
	}
}
