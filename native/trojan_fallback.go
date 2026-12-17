package native

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
)

// TrojanFallback names a fixed backend receiving plaintext after TLS termination.
type TrojanFallback struct {
	Server     string `json:"server"`
	ServerPort uint16 `json:"server_port"`
}

func (in *Inbound) validateTrojanFallback() error {
	if in.Fallback == nil && len(in.FallbackForALPN) == 0 {
		return nil
	}
	if in.Type != "trojan" || in.Transport.Type != "" || in.Plugin != "" || in.Shadowsocks != nil && in.Shadowsocks.Enabled {
		return errors.New("fallback requires a plain Trojan stream without plugins or secondary encryption")
	}
	if len(in.FallbackForALPN) > 0 && !in.TLS.Enabled {
		return errors.New("fallback_for_alpn requires TLS")
	}
	check := func(target TrojanFallback) error {
		if target.ServerPort == 0 || validAddress(portAddress(target.Server, target.ServerPort)) != nil {
			return errors.New("invalid Trojan fallback server or port")
		}
		wildcard := in.Listen == "" || net.ParseIP(in.Listen).IsUnspecified()
		loopback := target.Server == "localhost" || net.ParseIP(target.Server).IsLoopback()
		if target.ServerPort == in.ListenPort && (target.Server == in.Listen || wildcard && loopback) {
			return errors.New("Trojan fallback cannot target its own listener")
		}
		return nil
	}
	if in.Fallback != nil {
		if err := check(*in.Fallback); err != nil {
			return err
		}
	}
	for alpn, target := range in.FallbackForALPN {
		if len(alpn) == 0 || len(alpn) > 255 || strings.ContainsAny(alpn, "\r\n\x00") {
			return errors.New("invalid Trojan fallback ALPN")
		}
		if err := check(target); err != nil {
			return err
		}
	}
	return nil
}

// Peek without consuming the prefix. A short HTTP request need not supply
// all 56 bytes of a Trojan digest before the web server can respond.
func peekTrojanDigest(reader *bufio.Reader) ([]byte, error) {
	for n := 1; n <= 56; n++ {
		b, err := reader.Peek(n)
		if err != nil {
			return nil, err
		}
		if c := b[n-1]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, nil
		}
		if n == 56 {
			return b, nil
		}
	}
	return nil, nil
}

func readTrojanUser(in *Inbound, c *bufferedConn, stream net.Conn) (User, bool, error) {
	var raw [56]byte
	digest := raw[:]
	fallback := in.Fallback != nil || len(in.FallbackForALPN) > 0
	if fallback {
		var err error
		digest, err = peekTrojanDigest(c.reader)
		if err != nil || digest == nil {
			return User{}, false, err
		}
	} else if _, err := io.ReadFull(stream, digest); err != nil {
		return User{}, false, err
	}
	var account User
	valid := false
	for _, user := range in.Users {
		sum := sha256.Sum224([]byte(user.Password))
		var expected [56]byte
		hex.Encode(expected[:], sum[:])
		if subtle.ConstantTimeCompare(digest, expected[:]) == 1 {
			account, valid = user, true
		}
	}
	if !valid {
		return User{}, false, nil
	}
	if fallback {
		_, _ = c.reader.Discard(len(digest))
	}
	// Never forward a recognized credential, even on a malformed command.
	if err := readCRLF(stream); err != nil {
		return User{}, false, errors.New("invalid Trojan authentication delimiter")
	}
	return account, true, nil
}

func (r *Runtime) serveTrojanFallback(in *Inbound, c *bufferedConn) error {
	target := in.Fallback
	if len(in.FallbackForALPN) > 0 {
		conn, ok := c.Conn.(interface{ ConnectionState() tls.ConnectionState })
		if !ok {
			return errors.New("Trojan fallback missing TLS state")
		}
		if alpn := conn.ConnectionState().NegotiatedProtocol; alpn != "" {
			backend, ok := in.FallbackForALPN[alpn]
			if !ok {
				return errors.New("no Trojan fallback for negotiated ALPN")
			}
			target = &backend
		}
	}
	if target == nil {
		return errors.New("Trojan authentication rejected")
	}
	ctx, cancel := context.WithTimeout(r.ctx, handshakeTimeout)
	defer cancel()
	remote, err := r.direct(ctx, "tcp", portAddress(target.Server, target.ServerPort))
	if err != nil {
		return err
	}
	if remote.RemoteAddr().String() == c.LocalAddr().String() {
		remote.Close()
		return errors.New("Trojan fallback resolved to its own listener")
	}
	r.relay(c, remote)
	return nil
}
