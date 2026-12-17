package native

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

func (o Outbound) socks4() bool {
	return o.Type == "socks" && (o.Version == "4" || o.Version == "4a")
}

func (o Outbound) validateSOCKS() error {
	if len(o.Username) > 255 || len(o.Password) > 255 {
		return errors.New("SOCKS credentials cannot exceed 255 bytes")
	}
	if o.socks4() {
		if o.Password != "" || strings.ContainsRune(o.Username, 0) {
			return errors.New("SOCKS4 accepts a NUL-free user ID without a password")
		}
		if o.UDPOverTCP || o.PacketEncoding != "" || o.Multiplex.Enabled {
			return errors.New("SOCKS4 only supports TCP CONNECT")
		}
		return nil
	}
	if o.Version != "" && o.Version != "5" {
		return errors.New("SOCKS version must be 4, 4a or 5")
	}
	if (o.Username == "") != (o.Password == "") {
		return errors.New("SOCKS authentication requires both username and password")
	}
	return nil
}

func (r *Runtime) socks4Request(ctx context.Context, c net.Conn, o Outbound, address string) error {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return errors.New("invalid SOCKS4 port")
	}
	ip, parseErr := netip.ParseAddr(host)
	remoteName := parseErr != nil && o.Version == "4a"
	if parseErr != nil && !remoteName {
		ips, err := r.directIPs(ctx, host)
		if err != nil {
			return err
		}
		for _, candidate := range ips {
			if candidate.Unmap().Is4() {
				ip = candidate
				break
			}
		}
	}
	dst := [4]byte{0, 0, 0, 1}
	if !remoteName {
		if !ip.Unmap().Is4() {
			return errors.New("SOCKS4 requires an IPv4 destination")
		}
		dst = ip.Unmap().As4()
		if dst[0] == 0 && dst[1] == 0 && dst[2] == 0 && dst[3] != 0 {
			return errors.New("reserved SOCKS4a destination")
		}
	}
	frame := binary.BigEndian.AppendUint16([]byte{4, 1}, uint16(port))
	frame = append(frame, dst[:]...)
	frame = append(frame, o.Username...)
	frame = append(frame, 0)
	if remoteName {
		if err := validAddress(address); err != nil {
			return err
		}
		frame = append(frame, host...)
		frame = append(frame, 0)
	}
	if err := writeAll(c, frame); err != nil {
		return err
	}
	var reply [8]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return err
	}
	if reply[0] != 0 || reply[1] != 90 {
		return errors.New("SOCKS4 CONNECT rejected")
	}
	return nil
}

func readSOCKS4Field(c *bufferedConn) (string, error) {
	var field [255]byte
	for i := 0; ; i++ {
		b, err := c.reader.ReadByte()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(field[:i]), nil
		}
		if i == len(field) {
			return "", errors.New("SOCKS4 field exceeds 255 bytes")
		}
		field[i] = b
	}
}

func (r *Runtime) serveSOCKS4(in Inbound, c *bufferedConn, q request, command byte) error {
	reject := func(err error) error {
		_ = writeAll(c, []byte{0, 91, 0, 0, 0, 0, 0, 0})
		return err
	}
	// USERID is supplied by the client and cannot authenticate a user.
	if len(in.Users) != 0 || command != 1 {
		return reject(errors.New("SOCKS4 requires an unauthenticated CONNECT listener"))
	}
	var dst [6]byte
	if _, err := io.ReadFull(c, dst[:]); err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(dst[:2])
	if port == 0 {
		return reject(errors.New("invalid SOCKS4 port"))
	}
	if _, err := readSOCKS4Field(c); err != nil {
		return reject(err)
	}
	host := net.IP(dst[2:]).String()
	if dst[2] == 0 && dst[3] == 0 && dst[4] == 0 && dst[5] != 0 {
		name, err := readSOCKS4Field(c)
		if err != nil {
			return reject(err)
		}
		if strings.Contains(name, ":") {
			return reject(errors.New("invalid SOCKS4a host"))
		}
		host = name
	}
	q.address = net.JoinHostPort(host, strconv.Itoa(int(port)))
	if err := validAddress(q.address); err != nil {
		return reject(err)
	}
	remote, err := r.routeDial(r.ctx, q)
	if err != nil {
		return reject(err)
	}
	if err := writeAll(c, []byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
		remote.Close()
		return err
	}
	r.relay(c, remote)
	return nil
}
