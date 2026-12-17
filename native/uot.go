package native

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

const (
	uotV1Destination = "sp.udp-over-tcp.arpa:0"
	uotV2Destination = "sp.v2.udp-over-tcp.arpa:0"
	uotV1HTTPS       = "sp.udp-over-tcp.arpa:443"
	uotV2HTTPS       = "sp.v2.udp-over-tcp.arpa:443"
)

func uotVersion(address string) uint8 {
	switch address {
	case uotV1Destination, uotV1HTTPS:
		return 1
	case uotV2Destination, uotV2HTTPS:
		return 2
	}
	return 0
}

func uotDestination(version uint8) string {
	if version == 1 {
		return uotV1Destination
	}
	return uotV2Destination
}

// Keep the boolean form used by existing Go callers. Leave ambiguous or
// malformed objects intact for the strict configuration decoder to reject.
func normalizeUOT(m map[string]any) {
	obj, ok := m["udp_over_tcp"].(map[string]any)
	if !ok || m["type"] == "brook" {
		return
	}
	if _, duplicate := m["udp_over_tcp_version"]; duplicate {
		return
	}
	enabled, ok := obj["enabled"].(bool)
	if _, exists := obj["enabled"]; exists && !ok {
		return
	}
	for key := range obj {
		if key != "enabled" && key != "version" {
			return
		}
	}
	if version, exists := obj["version"]; exists {
		if version == nil {
			return
		}
		m["udp_over_tcp_version"] = version
	}
	m["udp_over_tcp"] = enabled
}

func (o Outbound) validateUOT() error {
	if !o.UDPOverTCP && o.UDPOverTCPVersion == 0 {
		return nil
	}
	// Brook has its own framing.
	if o.Type == "brook" && o.UDPOverTCPVersion == 0 {
		return nil
	}
	switch o.Type {
	case "shadowsocks", "socks", "naive":
	case "http":
		if o.HTTPVersion != 2 {
			return errors.New("HTTP udp_over_tcp requires HTTP/2 CONNECT")
		}
	default:
		return errors.New("versioned udp_over_tcp requires Shadowsocks, SOCKS, HTTP/2 or Naive")
	}
	if o.UDPOverTCPVersion > 2 {
		return errors.New("udp_over_tcp version must be 1 or 2")
	}
	if o.UDPOverTCP && (o.PacketEncoding != "" || o.Multiplex.Enabled) {
		return errors.New("udp_over_tcp conflicts with packet_encoding or multiplex")
	}
	return nil
}

// Version 1 and unconnected version 2 prefix each packet with its destination.
// Connected version 2 sends a single SOCKS address, then length-prefixed data.
func openUOT(ctx context.Context, c net.Conn, address string, version uint8) (net.Conn, error) {
	packets := &streamPacketConn{Conn: c, address: address, uotAddressed: version == 1}
	if version == 1 {
		return packets, nil
	}
	header, err := appendAddress([]byte{1}, address)
	if err == nil {
		if deadline, ok := ctx.Deadline(); ok {
			_ = c.SetWriteDeadline(deadline)
		}
		err = writeAll(c, header)
		_ = c.SetWriteDeadline(time.Time{})
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return packets, nil
}

func (r *Runtime) serveUOT(c net.Conn, q request) error {
	q.network = "udp"
	if uotVersion(q.address) == 2 {
		_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))
		var mode [1]byte
		if _, err := io.ReadFull(c, mode[:]); err != nil {
			return err
		}
		if mode[0] > 1 {
			return errors.New("invalid UoT connection mode")
		}
		address, err := readAddress(c)
		if err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Time{})
		if mode[0] == 1 {
			q.address = address
			return r.serveStreamPackets(c, q, false)
		}
	}
	return r.serveAddressedPackets(c, q, &streamPacketConn{Conn: c, uotAddressed: true})
}

func uotAddressType(socks byte) byte {
	switch socks {
	case 1:
		return 0
	case 4:
		return 1
	default:
		return 2
	}
}

func readUOTAddress(r io.Reader) (string, error) {
	var kind [1]byte
	if _, err := io.ReadFull(r, kind[:]); err != nil {
		return "", err
	}
	if kind[0] > 2 {
		return "", errors.New("invalid UoT address type")
	}
	return readAddressBody(r, [3]byte{1, 4, 3}[kind[0]])
}
