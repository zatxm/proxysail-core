package native

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// HY2Masquerade serves a website without granting access to proxy streams.
type HY2Masquerade struct {
	Type        string           `json:"type"`
	Proxy       HY2WebsiteProxy  `json:"proxy,omitzero"`
	File        HY2WebsiteFile   `json:"file,omitzero"`
	String      HY2WebsiteString `json:"string,omitzero"`
	ListenHTTP  string           `json:"listenHTTP,omitempty"`
	ListenHTTPS string           `json:"listenHTTPS,omitempty"`
	ForceHTTPS  bool             `json:"forceHTTPS,omitempty"`
}

type HY2WebsiteProxy struct {
	URL         string `json:"url"`
	RewriteHost bool   `json:"rewriteHost"`
	Insecure    bool   `json:"insecure,omitempty"`
	XForwarded  bool   `json:"xForwarded,omitempty"`
}

type HY2WebsiteFile struct {
	Dir string `json:"dir"`
}

type HY2WebsiteString struct {
	Content    string            `json:"content"`
	Headers    map[string]string `json:"headers,omitempty"`
	StatusCode int               `json:"statusCode,omitempty"`
}

func (m *HY2Masquerade) validate() error {
	for _, addr := range []string{m.ListenHTTP, m.ListenHTTPS} {
		if addr == "" {
			continue
		}
		_, port, err := net.SplitHostPort(addr)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 {
			return fmt.Errorf("invalid masquerade listen address %q", addr)
		}
	}
	if m.ForceHTTPS && (m.ListenHTTP == "" || m.ListenHTTPS == "") {
		return errors.New("masquerade forceHTTPS requires listenHTTP and listenHTTPS")
	}
	switch m.Type {
	case "proxy":
		if m.Proxy.URL == "" {
			return errors.New("masquerade requires proxy.url")
		}
	case "string":
		code := m.String.StatusCode
		if code != 0 && (code < 200 || code > 599 || code == 233) {
			return errors.New("invalid masquerade string.statusCode")
		}
		for k, v := range m.String.Headers {
			if err := validateHTTPHeader(k, []string{v}); err != nil {
				return err
			}
			name := http.CanonicalHeaderKey(k)
			switch name {
			case "Content-Length", "Connection", "Transfer-Encoding", "Upgrade", "Keep-Alive", "Trailer", "Proxy-Connection":
				return fmt.Errorf("unsupported masquerade header %q", name)
			}
			if strings.HasPrefix(name, "Hysteria-") {
				return fmt.Errorf("reserved masquerade header %q", name)
			}
		}
	case "file":
		if m.File.Dir == "" {
			return errors.New("masquerade requires file.dir")
		}
	default:
		return errors.New("masquerade type must be proxy, file or string")
	}
	return nil
}

func (s HY2WebsiteString) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	for k, v := range s.Headers {
		w.Header().Set(k, v)
	}
	code := s.StatusCode
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	if req.Method != http.MethodHead && code != 204 && code != 304 {
		_, _ = io.WriteString(w, s.Content)
	}
}

// Start auxiliary TCP listeners only when explicitly requested. No HTTP
// request on those listeners can authenticate a QUIC connection.
func (r *Runtime) startHY2Website(in Inbound) error {
	m, frontend := in.Masquerade, in.webFrontend
	if m.Type == "file" {
		root, err := os.OpenRoot(m.File.Dir)
		if err != nil {
			return err
		}
		frontend.root = root
		frontend.handler = http.FileServerFS(root.FS())
	}
	_, port, _ := net.SplitHostPort(r.quicListeners[in.Tag].packet.LocalAddr().String())
	alt := fmt.Sprintf("h3=\":%s\"; ma=86400", port)
	for _, https := range []bool{true, false} {
		addr := m.ListenHTTP
		if https {
			addr = m.ListenHTTPS
		}
		if addr == "" {
			continue
		}
		listener, err := in.ListenOptions.listen(r.ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("masquerade %s: %w", addr, err)
		}
		server := &http.Server{ReadHeaderTimeout: handshakeTimeout, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 65536}
		if https {
			server.TLSConfig = cloneTLSConfig(r.serverTLS[in.Tag])
			server.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
		}
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !https && m.ForceHTTPS {
				_, p, _ := net.SplitHostPort(m.ListenHTTPS)
				host := (&url.URL{Host: req.Host}).Hostname()
				if host == "" || strings.ContainsAny(host, "/\\@?#") {
					http.Error(w, "Bad Request", 400)
					return
				}
				target := *req.URL
				target.Scheme = "https"
				target.Host = net.JoinHostPort(host, p)
				if p == "443" && !strings.Contains(host, ":") {
					target.Host = host
				}
				http.Redirect(w, req, target.String(), http.StatusPermanentRedirect)
				return
			}
			w.Header().Set("Alt-Svc", alt)
			frontend.ServeHTTP(w, req)
		})
		r.httpServers = append(r.httpServers, server)
		r.workers.Go(func() {
			if https {
				_ = server.ServeTLS(listener, "", "")
			} else {
				_ = server.Serve(listener)
			}
		})
	}
	return nil
}
