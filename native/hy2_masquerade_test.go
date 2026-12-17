package native

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hy2WebsiteInbound(t *testing.T, m *HY2Masquerade) Inbound {
	t.Helper()
	return Inbound{Type: "hysteria2", Tag: "server", Listen: "127.0.0.1", TLS: certificate(t), Users: []User{{Password: "private"}}, Masquerade: m}
}

func websiteRequest(t *testing.T, c *http.Client, method, addr, host, password string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	if password != "" {
		req.Header.Set("Hysteria-Auth", password)
	}
	for _, key := range []string{"Hysteria-Padding", "Authorization", "Proxy-Authorization", "Cookie", "X-Forwarded-For"} {
		req.Header.Set(key, "secret")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestHY2Masquerade(t *testing.T) {
	for _, rewrite := range []bool{true, false} {
		t.Run(map[bool]string{true: "rewrite", false: "preserve"}[rewrite], func(t *testing.T) {
			site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				for _, key := range []string{"Hysteria-Auth", "Hysteria-Padding", "Authorization", "Cookie", "Proxy-Authorization"} {
					if req.Header.Get(key) != "" {
						t.Errorf("forwarded private header %s", key)
					}
				}
				forwarded := req.Header.Get("X-Forwarded-For")
				if rewrite && forwarded != "127.0.0.1" || !rewrite && forwarded != "" {
					t.Errorf("forwarded IP %q", forwarded)
				}
				w.Header().Set("Hysteria-UDP", "true")
				if req.URL.Path == "/reserved" {
					w.WriteHeader(233)
					return
				}
				io.WriteString(w, req.Host+" "+req.RequestURI)
			}))
			defer site.Close()
			in := hy2WebsiteInbound(t, &HY2Masquerade{Type: "proxy", Proxy: HY2WebsiteProxy{URL: site.URL, RewriteHost: rewrite, Insecure: true, XForwarded: rewrite}})
			raw, err := json.Marshal(Config{Inbounds: []Inbound{in}})
			if err != nil {
				t.Fatal(err)
			}
			server, err := New(t.Context(), raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			sni := make(chan string, 4)
			server.serverTLS[in.Tag].GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				select {
				case sni <- hello.ServerName:
				default:
				}
				return nil, nil
			}
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			addr := server.Address(in.Tag)
			out := testOutbound(t, in, addr)
			out.Username, out.UUID = "", ""
			out.TLS.ServerName = "bing.com"
			proxy := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			assertTCP(t, proxy)
			assertUDP(t, proxy)
			select {
			case name := <-sni:
				if name != "bing.com" {
					t.Fatalf("SNI %q", name)
				}
			default:
				t.Fatal("missing ClientHello")
			}
			client := naiveWebsiteClient(t, 3)
			for _, tc := range []struct{ method, host, path, password string }{
				{"GET", "website.test", "/a%2Fb?x=1", ""},
				{"POST", "hysteria", "/auth", "wrong"},
				{"GET", "website.test", "/auth", "private"},
			} {
				resp, body := websiteRequest(t, client, tc.method, "https://"+addr+tc.path, tc.host, tc.password)
				wantHost := tc.host
				if rewrite {
					wantHost = strings.TrimPrefix(site.URL, "https://")
				}
				if resp.StatusCode != 200 || body != wantHost+" "+tc.path || resp.Header.Get("Hysteria-UDP") != "" {
					t.Fatalf("response: %d %q", resp.StatusCode, body)
				}
			}
			resp, _ := websiteRequest(t, client, "GET", "https://"+addr+"/reserved", "", "")
			if resp.StatusCode != 502 {
				t.Fatal("origin could supply reserved auth status", resp.StatusCode)
			}
			out.Password = "wrong"
			bad := newTestRuntime(t, Config{Outbounds: []Outbound{out}})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := bad.quicClients[out.Tag].session(ctx); err == nil || !strings.Contains(err.Error(), "authentication rejected") {
				t.Fatalf("wrong password: %v", err)
			}
		})
	}
	t.Run("no website", func(t *testing.T) {
		s := newTestRuntime(t, Config{Inbounds: []Inbound{hy2WebsiteInbound(t, nil)}})
		resp, _ := websiteRequest(t, naiveWebsiteClient(t, 3), "GET", "https://"+s.Address("server")+"/", "", "")
		if resp.StatusCode != 404 {
			t.Fatal(resp.StatusCode)
		}
	})
	t.Run("file", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("site"), 0600); err != nil {
			t.Fatal(err)
		}
		m := &HY2Masquerade{Type: "file", File: HY2WebsiteFile{Dir: dir}}
		s := newTestRuntime(t, Config{Inbounds: []Inbound{hy2WebsiteInbound(t, m)}})
		resp, body := websiteRequest(t, naiveWebsiteClient(t, 3), "GET", "https://"+s.Address("server")+"/", "", "")
		if resp.StatusCode != 200 || body != "site" {
			t.Fatal(resp.StatusCode, body)
		}
	})
	t.Run("string and listeners", func(t *testing.T) {
		p := unusedPort(t)
		m := &HY2Masquerade{Type: "string", String: HY2WebsiteString{Content: "test", Headers: map[string]string{"X-Test": "yes"}, StatusCode: 202}, ListenHTTP: portAddress("127.0.0.1", p), ListenHTTPS: portAddress("127.0.0.1", unusedPort(t, p)), ForceHTTPS: true}
		s := newTestRuntime(t, Config{Inbounds: []Inbound{hy2WebsiteInbound(t, m)}})
		for _, version := range []int{3, 2} {
			c := naiveWebsiteClient(t, version)
			u := "https://" + s.Address("server") + "/"
			if version == 2 {
				u = "http://" + m.ListenHTTP + "/test?q=1"
			}
			resp, body := websiteRequest(t, c, "GET", u, "", "")
			if resp.ProtoMajor != version || resp.StatusCode != 202 || body != "test" || resp.Header.Get("X-Test") != "yes" {
				t.Fatal(resp.Proto, resp.StatusCode, body)
			}
			if version == 2 && (resp.Request.URL.String() != "https://"+m.ListenHTTPS+"/test?q=1" || resp.Header.Get("Alt-Svc") == "") {
				t.Fatal(resp.Request.URL, resp.Header)
			}
		}
	})
	t.Run("validation", func(t *testing.T) {
		in := hy2WebsiteInbound(t, nil)
		for _, m := range []HY2Masquerade{
			{Type: "unknown"}, {Type: "proxy"}, {Type: "file"},
			{Type: "proxy", Proxy: HY2WebsiteProxy{URL: "file:///abc"}},
			{Type: "proxy", Proxy: HY2WebsiteProxy{URL: "https://a:b@site.test"}},
			{Type: "proxy", Proxy: HY2WebsiteProxy{URL: "https://site.test:65536"}},
			{Type: "string", String: HY2WebsiteString{StatusCode: 233}},
			{Type: "string", String: HY2WebsiteString{Headers: map[string]string{"X-Test": "a\nb"}}},
			{Type: "string", ForceHTTPS: true}, {Type: "string", ListenHTTP: "invalid"},
		} {
			in.Masquerade = &m
			raw, _ := json.Marshal(Config{Inbounds: []Inbound{in}})
			if _, err := Parse(raw); err == nil {
				t.Errorf("accepted %+v", m)
			}
		}
		in.Type = "trojan"
		in.Masquerade = &HY2Masquerade{Type: "proxy", Proxy: HY2WebsiteProxy{URL: "https://bing.com"}}
		if _, err := in.frontendTarget(); err == nil {
			t.Fatal("accepted on trojan")
		}
	})
}
