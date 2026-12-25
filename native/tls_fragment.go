package native

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func (o TLSOptions) hasHandshakeOptions() bool {
	return o.MixedSNICase || o.PaddingSize != "" || o.RecordFragment || o.Fragment ||
		o.FragmentFallbackDelay != "" || o.FragmentLength != "" || o.FragmentInterval != "" || o.FragmentPackets != ""
}

type fragmentRange struct{ low, high int }

func parseFragmentRange(key, raw string, min, max int) (fragmentRange, error) {
	a, b, pair := strings.Cut(raw, "-")
	if !pair {
		b = a
	}
	lo, e1 := strconv.Atoi(a)
	hi, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || lo < min || hi < lo || hi > max {
		return fragmentRange{}, fmt.Errorf("%s requires a value or ascending range within %d-%d", key, min, max)
	}
	return fragmentRange{lo, hi}, nil
}

func (o TLSOptions) helloPadding() (fragmentRange, error) {
	if o.PaddingSize == "" {
		return fragmentRange{}, nil
	}
	return parseFragmentRange("padding_size", o.PaddingSize, 1, 1500)
}

func (r fragmentRange) pick() int {
	if r.low == r.high {
		return r.low
	}
	return r.low + rand.IntN(r.high-r.low+1)
}

type tlsFragmentPlan struct {
	length, interval, packets fragmentRange
	fallback                  time.Duration
	explicitInterval          bool
}

func (o TLSOptions) fragmentPlan() (tlsFragmentPlan, error) {
	var plan tlsFragmentPlan
	if !o.Fragment {
		if o.FragmentFallbackDelay != "" || o.FragmentLength != "" || o.FragmentInterval != "" || o.FragmentPackets != "" {
			return plan, errors.New("fragment parameters require fragment")
		}
		return plan, nil
	}
	for _, spec := range []struct {
		key, raw string
		min, max int
		dst      *fragmentRange
	}{
		{"fragment_length", o.FragmentLength, 1, 65535, &plan.length},
		{"fragment_interval", o.FragmentInterval, 0, 65535, &plan.interval},
		{"fragment_packets", o.FragmentPackets, 1, 1000, &plan.packets},
	} {
		if spec.raw == "" || spec.key == "fragment_packets" && strings.EqualFold(spec.raw, "tlshello") {
			continue
		}
		r, err := parseFragmentRange(spec.key, spec.raw, spec.min, spec.max)
		if err != nil {
			return plan, err
		}
		*spec.dst = r
	}
	// Do not multiply the legacy 500 ms pause by the number of custom chunks.
	plan.explicitInterval = o.FragmentInterval != "" || o.FragmentLength != "" && o.FragmentFallbackDelay == ""
	delay, err := optionDuration(o.FragmentFallbackDelay, 500*time.Millisecond)
	if err != nil || delay <= 0 {
		return plan, errors.New("fragment_fallback_delay must be a positive duration")
	}
	plan.fallback = delay
	return plan, nil
}

type tlsFragmentConn struct {
	net.Conn
	writeMu  sync.Mutex
	writeErr error
	tlsFragmentPlan
	writes     int
	done       atomic.Bool
	closed     chan struct{}
	closeOnce  sync.Once
	deadlineMu sync.Mutex
	deadline   time.Time
	changed    chan struct{}
}

func newTLSFragmentConn(conn net.Conn, opts TLSOptions) *tlsFragmentConn {
	plan, err := opts.fragmentPlan()
	return &tlsFragmentConn{Conn: conn, tlsFragmentPlan: plan, writeErr: err, closed: make(chan struct{}), changed: make(chan struct{}, 1)}
}

// Split writes inside SNI without changing any record or transcript bytes.
func tlsFragmentSplit(p []byte) (int, error) {
	if len(p) < 6 || p[0] != 22 || p[5] != 1 {
		return 0, nil
	}
	if len(p) > 1<<20 {
		return 0, errors.New("TLS fragment write exceeds1MiB")
	}
	size := int(binary.BigEndian.Uint16(p[3:5]))
	if size > len(p)-5 || size < 4 {
		return 0, errors.New("truncated TLS ClientHello record")
	}
	split := 5 + size/2
	if name, start, ok := clientHelloSNI(p[5 : 5+size]); ok && len(name) > 1 {
		split = 5 + start + len(name)/2
	}
	return min(split, 4+size), nil
}

func fragmentTCP(conn net.Conn) net.Conn {
	for {
		owned, ok := conn.(*ownedConn)
		if !ok {
			return conn
		}
		conn = owned.Conn
	}
}

func tlsFragmentRTT(conn net.Conn) time.Duration {
	conn = fragmentTCP(conn)
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return 0
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0
	}
	var rtt time.Duration
	if err = raw.Control(func(fd uintptr) { rtt = tcpFragmentRTT(fd) }); err != nil {
		return 0
	}
	return rtt
}

func tcpFragmentRTTValue(data []byte, offset int, unit time.Duration) time.Duration {
	if len(data) < offset+4 {
		return 0
	}
	return time.Duration(binary.NativeEndian.Uint32(data[offset:])) * unit
}

func (c *tlsFragmentConn) wait(delay time.Duration) error {
	until := time.Now().Add(delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		c.deadlineMu.Lock()
		deadline := c.deadline
		c.deadlineMu.Unlock()
		now := time.Now()
		if !deadline.IsZero() && !now.Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		if !now.Before(until) {
			return nil
		}
		wake := until
		if !deadline.IsZero() && deadline.Before(wake) {
			wake = deadline
		}
		timer.Reset(time.Until(wake))
		select {
		case <-c.closed:
			return net.ErrClosed
		case <-c.changed:
		case <-timer.C:
		}
	}
}

func (c *tlsFragmentConn) Write(p []byte) (int, error) {
	if c.done.Load() {
		return c.Conn.Write(p)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.done.Load() || len(p) == 0 {
		return c.Conn.Write(p)
	}
	// Numeric packet ranges count writes before TCP segmentation.
	split := len(p) / 2
	if c.packets.low != 0 {
		c.writes++
		if c.writes < c.packets.low {
			return c.Conn.Write(p)
		}
		if c.writes == c.packets.high {
			defer func() { c.done.Store(c.writeErr == nil) }()
		}
	} else {
		var err error
		split, err = tlsFragmentSplit(p)
		if err != nil {
			return 0, err
		}
	}
	if split == 0 {
		return c.Conn.Write(p)
	}
	if c.length.low > 0 {
		split = c.length.pick()
	}
	if split >= len(p) {
		return c.Conn.Write(p)
	}
	if tcp, ok := fragmentTCP(c.Conn).(*net.TCPConn); ok {
		if err := tcp.SetNoDelay(true); err != nil {
			return 0, err
		}
	}
	total := 0
	delay := c.fallback
	for {
		n, err := writeTLSFragment(c.Conn, p[:split])
		total += n
		p = p[n:]
		if err != nil || len(p) == 0 {
			c.writeErr = err
			return total, err
		}
		if c.explicitInterval {
			delay = time.Duration(c.interval.pick()) * time.Millisecond
		} else if total == n {
			if rtt := tlsFragmentRTT(c.Conn); rtt >= 20*time.Millisecond {
				delay = 2 * rtt
			}
		}
		if delay > 0 {
			if err := c.wait(delay); err != nil {
				c.writeErr = err
				return total, err
			}
		}
		split = len(p)
		if c.length.low > 0 {
			split = min(split, c.length.pick())
		}
	}
}

func writeTLSFragment(w io.Writer, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Write(p)
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
	return total, nil
}

func (c *tlsFragmentConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}
func (c *tlsFragmentConn) setDeadline(t time.Time) {
	c.deadlineMu.Lock()
	c.deadline = t
	c.deadlineMu.Unlock()
	select {
	case c.changed <- struct{}{}:
	default:
	}
}
func (c *tlsFragmentConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetDeadline(t); err != nil {
		return err
	}
	c.setDeadline(t)
	return nil
}
func (c *tlsFragmentConn) SetWriteDeadline(t time.Time) error {
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	c.setDeadline(t)
	return nil
}
