package native

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	randv2 "math/rand/v2"
	"net"
	"time"
)

type vlessClientTicket struct {
	id      [16]byte
	secret  [64]byte
	expires time.Time
}

type vlessServerTicket struct {
	secret  [64]byte
	expires time.Time
	used    map[[32]byte]struct{}
}

var errVLESSExpiredTicket = errors.New("VLESS early session needs a new handshake")

func (o *vlessPlusOptions) issueTicket(key []byte) [16]byte {
	var id [16]byte
	rand.Read(id[2:])
	if o.maxLifetime == 0 {
		return id
	}
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if now.Sub(o.lastSweep) >= time.Second {
		for token, session := range o.tickets {
			if !session.expires.After(now) {
				delete(o.tickets, token)
			}
		}
		o.lastSweep = now
	}
	if len(o.tickets) >= 4096 {
		return id
	}
	if o.tickets == nil {
		o.tickets = make(map[[16]byte]*vlessServerTicket)
	}
	seconds := o.minLifetime + randv2.IntN(o.maxLifetime-o.minLifetime+1)
	if seconds != 0 {
		binary.BigEndian.PutUint16(id[:2], uint16(seconds))
		o.tickets[id] = &vlessServerTicket{
			secret: [64]byte(key[:64]), expires: now.Add(time.Duration(seconds) * time.Second),
		}
	}
	return id
}

func (o *vlessPlusOptions) rememberTicket(id, key []byte) {
	seconds := binary.BigEndian.Uint16(id)
	if o.resume && seconds != 0 {
		o.mu.Lock()
		o.clientTicket = vlessClientTicket{
			id: [16]byte(id), secret: [64]byte(key[:64]), expires: time.Now().Add(time.Duration(seconds) * time.Second),
		}
		o.mu.Unlock()
	}
}

func (o *vlessPlusOptions) earlyClient(raw net.Conn, hello, iv, secret []byte, cipher *vlessPlusCipher) *vlessPlusConn {
	if !o.resume {
		return nil
	}
	o.mu.Lock()
	ticket := o.clientTicket
	o.mu.Unlock()
	if !ticket.expires.After(time.Now()) {
		return nil
	}
	hello = cipher.Seal(hello, cipher.nextNonce(), []byte{0, 32}, nil)
	hello = cipher.Seal(hello, cipher.nextNonce(), ticket.id[:], nil)
	conn := &vlessPlusConn{
		Conn: raw, key: append(ticket.secret[:], secret...), useAES: true,
		prefixWrite: hello, early: o, earlyID: ticket.id,
	}
	conn.send = newVLESSPlusCipher(hello[len(hello)-32:], conn.key, true)
	if o.mode == "random" {
		conn.maskWrite = vlessPlusCTR(conn.key, iv)
	}
	return conn
}

func (o *vlessPlusOptions) earlyServer(raw net.Conn, iv, secret []byte, cipher *vlessPlusCipher, useAES bool) (net.Conn, error) {
	var encrypted [32]byte
	if _, err := io.ReadFull(raw, encrypted[:]); err != nil {
		return nil, err
	}
	id, err := cipher.Open(nil, cipher.nextNonce(), encrypted[:], nil)
	if err != nil {
		return nil, err
	}
	pfs, err := o.consumeTicket([16]byte(id), [32]byte(secret))
	if err != nil {
		if errors.Is(err, errVLESSExpiredTicket) {
			// Signal the peer to drop the stale ticket. This branch never accepts early data.
			var rejected [64]byte
			rand.Read(rejected[:])
			_ = writeAll(raw, rejected[:])
		}
		return nil, err
	}
	var salt [16]byte
	rand.Read(salt[:])
	conn := &vlessPlusConn{
		Conn: raw, key: append(pfs[:], secret...), useAES: useAES, prefixWrite: salt[:],
	}
	conn.send = newVLESSPlusCipher(salt[:], conn.key, useAES)
	conn.receive = newVLESSPlusCipher(encrypted[:], conn.key, useAES)
	if o.mode == "random" {
		conn.maskWrite, conn.maskRead = vlessPlusCTR(conn.key, salt[:]), vlessPlusCTR(conn.key, iv)
	}
	return conn, nil
}

func (o *vlessPlusOptions) consumeTicket(id [16]byte, proof [32]byte) ([64]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ticket := o.tickets[id]
	if ticket == nil || !ticket.expires.After(time.Now()) {
		delete(o.tickets, id)
		return [64]byte{}, errVLESSExpiredTicket
	}
	if _, replay := ticket.used[proof]; replay {
		return [64]byte{}, errors.New("VLESS early session replay rejected")
	}
	if len(ticket.used) >= 1024 {
		delete(o.tickets, id)
		return [64]byte{}, errVLESSExpiredTicket
	}
	if ticket.used == nil {
		ticket.used = make(map[[32]byte]struct{})
	}
	ticket.used[proof] = struct{}{}
	return ticket.secret, nil
}

func (c *vlessPlusConn) forgetRejectedTicket() {
	if o := c.early; o != nil {
		o.mu.Lock()
		if o.clientTicket.id == c.earlyID {
			o.clientTicket = vlessClientTicket{}
		}
		o.mu.Unlock()
	}
}
