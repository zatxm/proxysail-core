package native

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

const packetAddrDestination = "st.packet-addr.v2fly.arpa:0"

func validatePacketAddr(encoding, kind string, server bool) error {
	if encoding == "" {
		return nil
	}
	if !server && encoding == "xudp" && (kind == "vmess" || kind == "vless") {
		return nil
	}
	if encoding != "stream" {
		return errors.New("packet_encoding must be stream or a supported VMess/VLESS outbound encoding")
	}
	switch kind {
	case "vmess", "vless", "trojan", "shadowsocks", "socks":
		return nil
	case "mixed":
		if server {
			return nil
		}
	}
	return errors.New("packet_encoding stream requires a VMess, VLESS, Trojan, Shadowsocks or SOCKS carrier")
}

type packetAddrConn struct {
	net.Conn
	address        netip.AddrPort
	readMu, sendMu sync.Mutex
}

func (c *packetAddrConn) Read(p []byte) (int, error) {
	n, _, err := c.readPacket(p)
	return n, err
}

func (c *packetAddrConn) readPacket(p []byte) (int, string, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var h [19]byte
	if _, err := io.ReadFull(c.Conn, h[:3]); err != nil {
		return 0, "", err
	}
	addrSize := 4
	switch h[2] {
	case 1:
	case 2:
		addrSize = 16
	default:
		return 0, "", errors.New("invalid PacketAddr address family")
	}
	n := int(binary.BigEndian.Uint16(h[:2])) - 1 - addrSize - 2
	if n < 0 || n > 65507 {
		return 0, "", errors.New("invalid PacketAddr frame length")
	}
	if _, err := io.ReadFull(c.Conn, h[:addrSize+2]); err != nil {
		return 0, "", err
	}
	ip, _ := netip.AddrFromSlice(h[:addrSize])
	port := binary.BigEndian.Uint16(h[addrSize:])
	if port == 0 {
		return 0, "", errors.New("invalid PacketAddr destination port")
	}
	if n > len(p) {
		_, err := io.CopyN(io.Discard, c.Conn, int64(n))
		if err == nil {
			err = io.ErrShortBuffer
		}
		return 0, "", err
	}
	n, err := io.ReadFull(c.Conn, p[:n])
	return n, netip.AddrPortFrom(ip.Unmap(), port).String(), err
}

func (c *packetAddrConn) Write(p []byte) (int, error) {
	return c.writeAddr(p, c.address)
}

func (c *packetAddrConn) writePacket(p []byte, address string) (int, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		return 0, err
	}
	return c.writeAddr(p, addr)
}

func (c *packetAddrConn) writeAddr(p []byte, addr netip.AddrPort) (int, error) {
	if !addr.IsValid() || addr.Port() == 0 || addr.Addr().Zone() != "" || len(p) > 65507 {
		return 0, errors.New("invalid PacketAddr datagram")
	}
	ip := addr.Addr().Unmap()
	var header [21]byte
	size, family := 16, byte(2)
	if ip.Is4() {
		size, family = 4, 1
	}
	frame := binary.BigEndian.AppendUint16(header[:0], uint16(1+size+2+len(p)))
	frame = append(frame, family)
	if ip.Is4() {
		b := ip.As4()
		frame = append(frame, b[:]...)
	} else {
		b := ip.As16()
		frame = append(frame, b[:]...)
	}
	frame = binary.BigEndian.AppendUint16(frame, addr.Port())
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if err := writeAll(c.Conn, frame); err != nil {
		return 0, err
	}
	if err := writeAll(c.Conn, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (r *Runtime) dialPacketAddr(ctx context.Context, tag, address string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := r.directIPs(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, errors.New("PacketAddr destination resolved to no addresses")
		}
		target, err = netip.ParseAddrPort(net.JoinHostPort(ips[0].String(), port))
		if err != nil {
			return nil, err
		}
	}
	conn, err := r.dialOutboundConn(ctx, tag, "tcp", packetAddrDestination, true)
	if err != nil {
		return nil, err
	}
	return &packetAddrConn{Conn: conn, address: target}, nil
}

func (r *Runtime) servePacketAddr(conn net.Conn, q request) error {
	return r.serveAddressedPackets(conn, q, &packetAddrConn{Conn: conn})
}

func (r *Runtime) serveAddressedPackets(conn net.Conn, q request, packets addressedUDP) error {
	defer conn.Close()
	flows := newUDPFlows(r)
	defer flows.Close()
	q.network = "udp"
	buffer := packetBuffers.Get().([]byte)
	defer packetBuffers.Put(buffer)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(r.udpTimeoutFor(q.inbound, udpTimeout)))
		n, address, err := packets.readPacket(buffer)
		if err != nil {
			return err
		}
		if err := validAddress(address); err != nil {
			return err
		}
		q.address = address
		err = flows.send(address, q, buffer[:n], func(data []byte, source string) error {
			_ = conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
			_, err := packets.writePacket(data, source)
			return err
		})
		if err != nil {
			return err
		}
	}
}
