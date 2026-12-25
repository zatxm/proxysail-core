package native

import (
	"bytes"
	"crypto/aes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
)

type TrustTunnelOptions struct {
	ClientRandomAuthKey string `json:"client_random_auth_key,omitempty"`
}

func (o TrustTunnelOptions) validate(kind, server string, tls TLSOptions) error {
	if o.ClientRandomAuthKey == "" {
		return nil
	}
	if kind != "trusttunnel" {
		return errors.New("client_random_auth_key requires TrustTunnel")
	}
	if _, err := hex.DecodeString(o.ClientRandomAuthKey); err != nil || len(o.ClientRandomAuthKey) > 512 {
		return errors.New("TrustTunnel client_random_auth_key must be a hex string of 1–256 bytes")
	}
	if server != "" {
		name := tls.ServerName
		if name == "" {
			name = server
		}
		if !echDomain(name) {
			return errors.New("TrustTunnel client_random_auth_key requires a DNS name for SNI")
		}
	}
	return nil
}

func (o TrustTunnelOptions) trustRandomKey() []byte {
	key, _ := hex.DecodeString(o.ClientRandomAuthKey)
	return key
}

func trustRandomProof(dst, key, salt []byte, serverName string) error {
	derived, err := hkdf.Key(sha256.New, key, salt, "tls13 encryption context", aes.BlockSize)
	if err != nil {
		return err
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return err
	}
	nameHash := sha256.Sum256([]byte(serverName))
	block.Encrypt(dst, nameHash[:aes.BlockSize])
	return nil
}

type trustClientRandom struct {
	key     []byte
	name    string
	echName string
	outer   bool
}

func (r *trustClientRandom) stamp(p []byte, name string) error {
	if r.key == nil || len(p) != 32 {
		return errors.New("unexpected TrustTunnel TLS client random length")
	}
	err := trustRandomProof(p[16:], r.key, p[:16], name)
	clear(r.key)
	r.key = nil
	return err
}

func (r *trustClientRandom) Read(p []byte) (int, error) {
	n, err := rand.Read(p)
	if err != nil || r.key == nil || r.echName != "" && !r.outer {
		return n, err
	}
	name := r.name
	if r.outer {
		name = r.echName
	}
	if err := r.stamp(p, name); err != nil {
		return 0, err
	}
	return n, nil
}

func trustECHRandom(config *tls.Config) *trustClientRandom {
	if r, ok := config.Rand.(*trustClientRandom); ok && r.echName != "" {
		return r
	}
	return nil
}

func trustECHPublicName(list []byte) (string, error) {
	e := echReader{b: list[2:]}
	for len(e.b) != 0 {
		before := e.b
		e.u16()
		e.vec()
		if e.err != nil {
			break
		}
		c, err := parseECHConfig(before[:len(before)-len(e.b)])
		if err != nil {
			return "", err
		}
		if c.usable {
			return c.name, nil
		}
	}
	return "", errors.New("TrustTunnel ECH has no usable public name")
}

var errTrustRandomAuth = errors.New("TrustTunnel TLS client random authentication failed")

func verifyTrustRandomHello(hello, key []byte) error {
	// Authentication covers the exact SNI bytes, before routing normalization.
	name, _, ok := rawClientHelloSNI(hello)
	if !ok || name == "" || len(hello) < 38 {
		return errTrustRandomAuth
	}
	var proof [16]byte
	if err := trustRandomProof(proof[:], key, hello[6:22], name); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(proof[:], hello[22:38]) != 1 {
		return errTrustRandomAuth
	}
	return nil
}

func (c *quicConn) verifyTrustRandomData(data []byte) ([]byte, error) {
	if len(c.trustRandomHello)+len(data) > 65536 {
		return nil, errTrustRandomAuth
	}
	hello := append(c.trustRandomHello, data...)
	if len(hello) < 4 {
		c.trustRandomHello = hello
		return nil, nil
	}
	size := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if hello[0] != 1 || size < 34 || size > 65532 {
		return nil, errTrustRandomAuth
	}
	if len(hello) < size+4 {
		c.trustRandomHello = hello
		return nil, nil
	}
	if err := verifyTrustRandomHello(hello, c.trustRandomKey); err != nil {
		return nil, err
	}
	c.trustRandomKey, c.trustRandomHello = nil, nil
	return hello, nil
}

type trustAuthListener struct {
	net.Listener
	key       []byte
	challenge *acmeChallenges
}

func (l *trustAuthListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &trustAuthConn{Conn: conn, key: l.key, challenge: l.challenge}, nil
}

type trustAuthConn struct {
	net.Conn
	key       []byte
	challenge *acmeChallenges
	prefix    *bytes.Reader
	failed    error
}

func (c *trustAuthConn) Read(p []byte) (int, error) {
	if c.key != nil {
		wire, hello, err := shadowHello(c.Conn)
		if err == nil && !c.isACMEChallenge(hello) {
			err = verifyTrustRandomHello(hello, c.key)
		}
		c.key = nil
		c.failed = err
		c.prefix = bytes.NewReader(wire)
	}
	if c.failed != nil {
		return 0, c.failed
	}
	if c.prefix != nil && c.prefix.Len() != 0 {
		return c.prefix.Read(p)
	}
	c.prefix = nil
	return c.Conn.Read(p)
}

func (c *trustAuthConn) isACMEChallenge(hello []byte) bool {
	if c.challenge == nil {
		return false
	}
	if len(hello) < 39 {
		return false
	}
	fields := stCursor{data: hello[38:]}
	fields.vector(1) // session ID
	fields.vector(2) // cipher suites
	fields.vector(1) // compression methods
	extensions, err := stExtensions(fields.vector(2))
	if fields.end() != nil || err != nil || string(extensions[16]) != "\x00\x0b\x0aacme-tls/1" {
		return false
	}
	name, _, _ := clientHelloSNI(hello)
	_, err = c.challenge.tlsConfig(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: []string{"acme-tls/1"}})
	return err == nil
}

func (c *trustAuthConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return io.ErrClosedPipe
}
