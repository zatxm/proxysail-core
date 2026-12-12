package native

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

type vlessPlusCipher struct {
	cipher.AEAD
	nonce [12]byte
}

var vlessPlusMaxNonce = [12]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}

func newVLESSPlusCipher(label, key []byte, useAES bool) vlessPlusCipher {
	k := blake3Derive(string(label), key)
	var a cipher.AEAD
	if useAES {
		block, _ := aes.NewCipher(k[:])
		a, _ = cipher.NewGCM(block)
	} else {
		a, _ = newChaChaAEAD(k[:], false)
	}
	clear(k[:])
	return vlessPlusCipher{AEAD: a}
}

func (c *vlessPlusCipher) nextNonce() []byte {
	for i := len(c.nonce) - 1; i >= 0; i-- {
		c.nonce[i]++
		if c.nonce[i] != 0 {
			break
		}
	}
	return c.nonce[:]
}

func (c *vlessPlusCipher) readLength(r io.Reader) (int, error) {
	b, err := c.read(r, 18)
	if err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b)), nil
}

func (c *vlessPlusCipher) read(r io.Reader, size int) ([]byte, error) {
	if size < c.Overhead() || size > 65535 {
		return nil, errors.New("invalid VLESS encrypted handshake length")
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return c.Open(b[:0], c.nextNonce(), b, nil)
}

func vlessPlusCTR(key, iv []byte) cipher.Stream {
	k := blake3Derive("VLESS", key)
	block, _ := aes.NewCipher(k[:])
	clear(k[:])
	return cipher.NewCTR(block, iv)
}

func vlessPlusClient(raw net.Conn, o *vlessPlusOptions) (net.Conn, error) {
	hello, staticSecret, err := o.startClient()
	if err != nil {
		return nil, err
	}
	defer clear(staticSecret)
	iv := bytes.Clone(hello[:16])
	handshake := newVLESSPlusCipher(iv, staticSecret, true)
	if resumed := o.earlyClient(raw, hello, iv, staticSecret, &handshake); resumed != nil {
		return resumed, nil
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := append(kem.EncapsulationKey().Bytes(), dh.PublicKey().Bytes()...)
	hello = handshake.Seal(hello, handshake.nextNonce(), binary.BigEndian.AppendUint16(nil, uint16(len(pub)+16)), nil)
	hello = handshake.Seal(hello, handshake.nextNonce(), pub, nil)
	if err = o.writeHandshake(raw, hello, &handshake); err != nil {
		return nil, err
	}
	peer := make([]byte, mlkem.CiphertextSize768+32+16)
	if _, err = io.ReadFull(raw, peer); err != nil {
		return nil, err
	}
	peer, err = handshake.Open(peer[:0], vlessPlusMaxNonce[:], peer, nil)
	if err != nil {
		return nil, err
	}
	kemSecret, err := kem.Decapsulate(peer[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	dhSecret, err := wgDH(dh, peer[mlkem.CiphertextSize768:])
	if err != nil {
		clear(kemSecret)
		return nil, err
	}
	conn := newVLESSPlusConn(raw, kemSecret, dhSecret, staticSecret, pub, peer, true)
	ticket, err := conn.receive.read(raw, 32)
	if err != nil {
		return nil, err
	}
	size, err := conn.receive.readLength(raw)
	if err == nil {
		_, err = conn.receive.read(raw, size)
	}
	if err != nil {
		return nil, err
	}
	if o.mode == "random" {
		conn.maskWrite, conn.maskRead = vlessPlusCTR(conn.key, iv), vlessPlusCTR(conn.key, ticket)
	}
	o.rememberTicket(ticket, conn.key)
	return conn, nil
}

func vlessPlusServer(raw net.Conn, o *vlessPlusOptions) (net.Conn, error) {
	iv, staticSecret, err := o.acceptClient(raw)
	if err != nil {
		return nil, err
	}
	defer clear(staticSecret)
	var sealedLength [18]byte
	if _, err = io.ReadFull(raw, sealedLength[:]); err != nil {
		return nil, err
	}
	useAES := true
	handshake := newVLESSPlusCipher(iv, staticSecret, true)
	sizeData, err := handshake.Open(nil, handshake.nextNonce(), sealedLength[:], nil)
	if err != nil {
		useAES = false
		handshake = newVLESSPlusCipher(iv, staticSecret, false)
		sizeData, err = handshake.Open(nil, handshake.nextNonce(), sealedLength[:], nil)
		if err != nil {
			return nil, err
		}
	}
	size := int(binary.BigEndian.Uint16(sizeData))
	if size == 32 {
		return o.earlyServer(raw, iv, staticSecret, &handshake, useAES)
	}
	if size != mlkem.EncapsulationKeySize768+32+16 {
		return nil, errors.New("VLESS requires a new hybrid handshake")
	}
	pub, err := handshake.read(raw, size)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewEncapsulationKey768(pub[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, err
	}
	dh, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dhSecret, err := wgDH(dh, pub[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, err
	}
	kemSecret, ciphertext := kem.Encapsulate()
	reply := append(ciphertext, dh.PublicKey().Bytes()...)
	conn := newVLESSPlusConn(raw, kemSecret, dhSecret, staticSecret, reply, pub, useAES)
	ticket := o.issueTicket(conn.key)
	b := handshake.Seal(nil, vlessPlusMaxNonce[:], reply, nil)
	b = conn.send.Seal(b, conn.send.nextNonce(), ticket[:], nil)
	if err = o.writeHandshake(raw, b, &conn.send); err != nil {
		return nil, err
	}
	size, err = handshake.readLength(raw)
	if err == nil {
		_, err = handshake.read(raw, size)
	}
	if err != nil {
		return nil, err
	}
	if o.mode == "random" {
		conn.maskWrite, conn.maskRead = vlessPlusCTR(conn.key, ticket[:]), vlessPlusCTR(conn.key, iv)
	}
	return conn, nil
}

type vlessPlusConn struct {
	net.Conn
	key                 []byte
	useAES              bool
	send, receive       vlessPlusCipher
	maskWrite, maskRead cipher.Stream
	readMu, writeMu     sync.Mutex
	pending             []byte
	prefixWrite         []byte
	early               *vlessPlusOptions
	earlyID             [16]byte
}

func newVLESSPlusConn(conn net.Conn, kem, dh, static, send, recv []byte, useAES bool) *vlessPlusConn {
	key := make([]byte, 0, 96)
	key = append(key, kem...)
	key = append(key, dh...)
	key = append(key, static...)
	clear(kem)
	clear(dh)
	return &vlessPlusConn{Conn: conn, key: key, useAES: useAES, send: newVLESSPlusCipher(send, key, useAES), receive: newVLESSPlusCipher(recv, key, useAES)}
}

func (c *vlessPlusConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.receive.AEAD == nil {
		var salt [16]byte
		if _, err := io.ReadFull(c.Conn, salt[:]); err != nil {
			return 0, err
		}
		c.receive = newVLESSPlusCipher(salt[:], c.key, c.useAES)
		if c.early.mode == "random" {
			c.maskRead = vlessPlusCTR(c.key, salt[:])
		}
	}
	if len(c.pending) == 0 {
		var h [5]byte
		if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
			return 0, err
		}
		if c.maskRead != nil {
			c.maskRead.XORKeyStream(h[:], h[:])
		}
		n := int(binary.BigEndian.Uint16(h[3:]))
		if h[0] != 23 || h[1] != 3 || h[2] != 3 || n < 17 || n > 16640 {
			if c.early != nil {
				c.forgetRejectedTicket()
				return 0, errVLESSExpiredTicket
			}
			return 0, errors.New("invalid VLESS encrypted record header")
		}
		wire := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, wire); err != nil {
			return 0, err
		}
		rekey := c.receive.nonce == vlessPlusMaxNonce
		var next vlessPlusCipher
		if rekey {
			next = newVLESSPlusCipher(append(h[:], wire...), c.key, c.useAES)
		}
		plain, err := c.receive.Open(wire[:0], c.receive.nextNonce(), wire, h[:])
		if err != nil {
			return 0, err
		}
		if rekey {
			c.receive = next
		}
		c.early = nil
		c.pending = plain
	}
	returned := copy(b, c.pending)
	c.pending = c.pending[returned:]
	return returned, nil
}

func (c *vlessPlusConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(b) != 0 {
		n := min(8192, len(b))
		head := []byte{23, 3, 3, byte((n + 16) >> 8), byte(n + 16)}
		rekey := c.send.nonce == vlessPlusMaxNonce
		record := c.send.Seal(head, c.send.nextNonce(), b[:n], head)
		if rekey {
			c.send = newVLESSPlusCipher(record, c.key, c.useAES)
		}
		if c.maskWrite != nil {
			c.maskWrite.XORKeyStream(record[:5], record[:5])
		}
		if c.prefixWrite != nil {
			record = append(c.prefixWrite, record...)
			c.prefixWrite = nil
		}
		if err := writeAll(c.Conn, record); err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

func (c *vlessPlusConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return nil
}
