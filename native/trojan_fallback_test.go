package native

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrojanFallback(t *testing.T) {
	var hits atomic.Int32
	backend := func(name string) TrojanFallback {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			hits.Add(1)
			if req.Method != "GET" || req.URL.Path != "/short" {
				t.Errorf("unexpected fallback request %v", req.URL)
			}
			_, _ = io.WriteString(w, name)
		}))
		t.Cleanup(origin.Close)
		addr := origin.Listener.Addr().(*net.TCPAddr)
		return TrojanFallback{Server: addr.IP.String(), ServerPort: uint16(addr.Port)}
	}
	base := backend("default")
	in := testInbound(t, "trojan")
	in.TLS.ALPN = []string{"http/1.1", "other"}
	in.Fallback = &base
	in.FallbackForALPN = map[string]TrojanFallback{"http/1.1": backend("mapped")}
	server := newTestRuntime(t, Config{Inbounds: []Inbound{in}})
	addr := server.Address(in.Tag)
	dial := func(protocol string) *tls.Conn {
		config := &tls.Config{InsecureSkipVerify: true}
		if protocol != "" {
			config.NextProtos = []string{protocol}
		}
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, config)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	for _, tc := range []struct{ alpn, want string }{{"", "default"}, {"http/1.1", "mapped"}, {"other", ""}} {
		c := dial(tc.alpn)
		_, _ = io.WriteString(c, "GET /short HTTP/1.0\r\n\r\n")
		b, err := io.ReadAll(c)
		c.Close()
		if tc.want == "" {
			if len(b) > 0 || err != nil && strings.Contains(err.Error(), "timeout") {
				t.Fatalf("unmapped ALPN: %q %v", b, err)
			}
		} else if err != nil || !strings.HasSuffix(string(b), tc.want) {
			t.Fatalf("ALPN %q: %q %v", tc.alpn, b, err)
		}
	}
	hash := sha256.Sum224([]byte(in.Users[0].Password))
	c := dial("")
	_, _ = io.WriteString(c, hex.EncodeToString(hash[:])+"xxGET /short HTTP/1.0\r\n\r\n")
	if b, err := io.ReadAll(c); len(b) != 0 || err != nil && strings.Contains(err.Error(), "timeout") {
		t.Fatalf("malformed credential was forwarded: %q %v", b, err)
	}
	c.Close()
	out := testOutbound(t, in, addr)
	out.TLS.ALPN = []string{"other"}
	client := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
	assertTCP(t, client)
	assertUDPSizes(t, client, []int{1, 511})
	if n := hits.Load(); n != 2 {
		t.Fatalf("%d requests reached fallback", n)
	}
	for _, bad := range []Inbound{
		{Type: "socks", Fallback: &base},
		{Type: "trojan", Fallback: &TrojanFallback{Server: "localhost"}},
		{Type: "trojan", FallbackForALPN: in.FallbackForALPN},
		{Type: "trojan", ListenPort: base.ServerPort, Listen: base.Server, Fallback: &base},
	} {
		if err := bad.validateTrojanFallback(); err == nil {
			t.Error("invalid fallback accepted")
		}
	}
}
