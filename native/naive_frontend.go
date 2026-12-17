package native

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"
)

type webFrontend struct {
	handler   http.Handler
	root      *os.Root
	transport *http.Transport
	slots     chan struct{}
}

func (in Inbound) frontendTarget() (*url.URL, error) {
	address := in.NaiveFrontend
	if m := in.Masquerade; m != nil {
		if in.Type != "hysteria2" || address != "" {
			return nil, errors.New("masquerade requires a Hysteria2 inbound")
		}
		if err := m.validate(); err != nil {
			return nil, err
		}
		if m.Type != "proxy" {
			return nil, nil
		}
		address = m.Proxy.URL
	} else if address != "" && in.Type != "naive" {
		return nil, errors.New("naive_frontend requires a Naive inbound")
	} else if address == "" {
		return nil, nil
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("frontend requires an HTTP(S) origin without credentials, query or fragment")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid frontend port")
		}
	}
	return u, nil
}

func (r *Runtime) newWebFrontend(target *url.URL, m *HY2Masquerade) *webFrontend {
	p := &webFrontend{slots: make(chan struct{}, 32)}
	if target == nil {
		if m.Type == "string" {
			p.handler = m.String
		}
		return p
	}
	transport := &http.Transport{DisableCompression: true, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 16, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: handshakeTimeout, ResponseHeaderTimeout: handshakeTimeout, MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
			defer cancel()
			return r.direct(ctx, network, address)
		},
	}
	if m != nil && m.Proxy.Insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Only for this explicitly configured website.
	}
	p.transport = transport
	p.handler = &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  zap.NewStdLog(r.logger.Named("web_frontend")),
		Rewrite: func(q *httputil.ProxyRequest) {
			q.SetURL(target)
			if m == nil || m.Proxy.RewriteHost {
				q.Out.Host = target.Host
			} else {
				q.Out.Host = q.In.Host
			}
			if m == nil || m.Proxy.XForwarded {
				q.SetXForwarded()
			}
			if m != nil {
				// Never send HY2 credentials or browser cookies to the website.
				stripHY2Headers(q.Out.Header)
				q.Out.Header.Del("Authorization")
				q.Out.Header.Del("Cookie")
			}
			q.Out.Header.Del("Forwarded")
			q.Out.Header.Del("Proxy-Authorization")
			q.Out.Header.Del("Padding")
		},
		ModifyResponse: func(resp *http.Response) error {
			if m != nil {
				// Only successful proxy authentication may return the HY2 success status.
				if resp.StatusCode == 233 {
					return errors.New("reserved Hysteria2 status")
				}
				stripHY2Headers(resp.Header)
			}
			resp.Header.Del("Proxy-Authenticate")
			resp.Header.Del("Proxy-Authorization")
			resp.Header.Del("Padding")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { http.Error(w, "Bad Gateway", 502) },
	}
	return p
}

func (p *webFrontend) close() {
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	if p.root != nil {
		_ = p.root.Close()
	}
}

func stripHY2Headers(h http.Header) {
	for k := range h {
		if strings.HasPrefix(k, "Hysteria-") {
			delete(h, k)
		}
	}
}

func (p *webFrontend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Never turn an unauthenticated CONNECT into a second forward proxy.
	if req.Method == "CONNECT" {
		http.NotFound(w, req)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		http.Error(w, "Service Unavailable", 503)
		return
	}
	p.handler.ServeHTTP(w, req)
}
