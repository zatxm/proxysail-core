package native

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

const xdriveMaxSegment = 16 << 20

type XDriveOptions struct {
	Service           string           `json:"service,omitempty"`
	RemoteFolder      string           `json:"remote_folder"`
	SegmentBytes      int              `json:"segment_bytes,omitempty"`
	PollIntervalMS    int              `json:"poll_interval_ms,omitempty"`
	SessionTTLSeconds int              `json:"session_ttl_seconds,omitempty"`
	Concurrency       int              `json:"concurrency,omitempty"`
	Secrets           []string         `json:"secrets,omitempty"`
	S3                *XDriveS3Options `json:"s3,omitempty"`
	Template          json.RawMessage  `json:"template,omitempty"`
}

func (o *XDriveOptions) validate(kind string) error {
	if kind != "xdrive" {
		if o != nil {
			return errors.New("xdrive options require transport type xdrive")
		}
		return nil
	}
	if o == nil || o.RemoteFolder == "" {
		return errors.New("XDRIVE requires remote_folder")
	}
	if o.SegmentBytes < 0 || o.SegmentBytes > xdriveMaxSegment || o.PollIntervalMS < 0 || o.PollIntervalMS > 60000 || o.SessionTTLSeconds < 0 || o.SessionTTLSeconds > 86400 {
		return errors.New("invalid XDRIVE segment size or interval")
	}
	if o.Concurrency < 0 || o.Concurrency > 256 {
		return errors.New("XDRIVE concurrency must be 0–256")
	}
	switch o.Service {
	case "", "local":
		return nil
	case "s3":
		_, err := newXDriveS3(o)
		return err
	case "google-drive":
		if len(o.Secrets) != 3 || o.Secrets[0] == "" || o.Secrets[1] == "" || o.Secrets[2] == "" {
			return errors.New("XDRIVE Google Drive requires client ID, client secret and refresh token")
		}
		if !xdriveDriveID(o.RemoteFolder) {
			return errors.New("invalid XDRIVE Google Drive folder ID")
		}
		return nil
	case "template":
		_, err := newXDriveTemplate(o)
		return err
	default:
		return errors.New("unsupported XDRIVE storage service")
	}
}

func (o *XDriveOptions) segmentSize() int {
	if o.SegmentBytes != 0 {
		return o.SegmentBytes
	}
	return 512 << 10
}

func (o *XDriveOptions) poll() time.Duration {
	if o.PollIntervalMS != 0 {
		return time.Duration(o.PollIntervalMS) * time.Millisecond
	}
	return 50 * time.Millisecond
}

func (o *XDriveOptions) ttl() time.Duration {
	if o.SessionTTLSeconds != 0 {
		return time.Duration(o.SessionTTLSeconds) * time.Second
	}
	return 5 * time.Minute
}

type xdriveStore interface {
	Put(context.Context, string, []byte) error
	Get(context.Context, string) ([]byte, error)
	List(context.Context, string) ([]string, error)
	Delete(context.Context, string) error
	Close() error
}

type xdriveLocalStore struct{ *os.Root }

func (o *XDriveOptions) open() (xdriveStore, error) {
	switch o.Service {
	case "s3":
		return newXDriveS3(o)
	case "google-drive":
		return newXDriveGoogle(o), nil
	case "template":
		return newXDriveTemplate(o)
	}
	if err := os.MkdirAll(o.RemoteFolder, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(o.RemoteFolder)
	if err != nil {
		return nil, err
	}
	return &xdriveLocalStore{root}, nil
}

func (s *xdriveLocalStore) Put(ctx context.Context, name string, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := path.Dir(name)
	if err := s.MkdirAll(dir, 0700); err != nil {
		return err
	}
	temp := path.Join(dir, ".xd-tmp-"+xdriveSessionID())
	file, err := s.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.Remove(temp)
	err = writeAll(file, b)
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	return s.Rename(temp, name)
}

func (s *xdriveLocalStore) Get(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := s.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, xdriveMaxSegment+1))
	if len(b) > xdriveMaxSegment {
		return nil, errors.New("XDRIVE segment exceeds 16 MiB")
	}
	return b, err
}

func (s *xdriveLocalStore) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(s.FS(), prefix)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

func (s *xdriveLocalStore) Delete(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.Remove(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func xdriveSessionID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

type xdriveListener struct {
	ctx       context.Context
	stop      context.CancelFunc
	store     xdriveStore
	options   *XDriveOptions
	seen      map[string]time.Time
	nextCheck time.Time
}

func listenXDrive(parent context.Context, o *XDriveOptions) (net.Listener, error) {
	store, err := o.open()
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(parent)
	return &xdriveListener{ctx: ctx, stop: stop, store: store, options: o, seen: make(map[string]time.Time)}, nil
}

func (l *xdriveListener) Addr() net.Addr { return streamAddr("xdrive") }
func (l *xdriveListener) Close() error {
	l.stop()
	return l.store.Close()
}

func (l *xdriveListener) Accept() (net.Conn, error) {
	interval := l.options.poll()
	for l.ctx.Err() == nil {
		now := time.Now()
		if now.After(l.nextCheck) {
			l.nextCheck = now.Add(interval)
			for session, expires := range l.seen {
				if now.After(expires) {
					delete(l.seen, session)
				}
			}
			names, err := l.store.List(l.ctx, "sessions")
			if err == nil {
				for _, name := range names {
					rawTime, id, ok := strings.Cut(name, "-")
					stamp, stampErr := strconv.ParseInt(rawTime, 10, 64)
					_, idErr := hex.DecodeString(id)
					if !ok || stampErr != nil || idErr != nil || len(id) != 32 || now.Sub(time.Unix(0, stamp)) > l.options.ttl() || time.Unix(0, stamp).After(now.Add(l.options.ttl())) {
						continue
					}
					if _, handled := l.seen[id]; handled || len(l.seen) >= 4096 {
						continue
					}
					store, err := l.options.open()
					if err != nil {
						return nil, err
					}
					conn := newXDriveConn(l.ctx, store, l.options, id, true)
					if google, ok := store.(*xdriveGoogle); ok {
						entry, err := l.store.Get(l.ctx, "sessions/"+name)
						if err != nil || conn.acceptSlotRing(l.ctx, google, id, entry) != nil {
							conn.abort()
							continue
						}
					}
					if err = l.store.Delete(l.ctx, "sessions/"+name); err != nil {
						conn.abort()
						continue
					}
					l.seen[id] = now.Add(l.options.ttl())
					return conn, nil
				}
			}
		}
		if err := xdriveWait(l.ctx, time.Until(l.nextCheck)); err != nil {
			break
		}
	}
	return nil, net.ErrClosed
}

func dialXDrive(ctx, parent context.Context, o *XDriveOptions) (net.Conn, error) {
	store, err := o.open()
	if err != nil {
		return nil, err
	}
	id := xdriveSessionID()
	name := fmt.Sprintf("sessions/%d-%s", time.Now().UnixNano(), id)
	conn := newXDriveConn(parent, store, o, id, false)
	var entry []byte
	if google, ok := store.(*xdriveGoogle); ok {
		entry, err = conn.makeSlotRing(ctx, google, id)
		if err != nil && ctx.Err() != nil {
			conn.abort()
			return nil, err
		}
	}
	if err = store.Put(ctx, name, entry); err != nil {
		if ring := conn.slots; ring != nil {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			ring.store.deleteSlotTable(cleanup, ring.send)
			ring.store.deleteSlotTable(cleanup, ring.read)
			stop()
		}
		conn.abort()
		return nil, err
	}
	return conn, nil
}

func xdriveWait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type xdriveConn struct {
	ctx                    context.Context
	cancel                 context.CancelFunc
	store                  xdriveStore
	options                *XDriveOptions
	readPrefix, sendPrefix string
	readSeq, sendSeq       uint64
	readMu, sendMu         sync.Mutex
	remaining              []byte
	eof, writeClosed       bool
	writeErr               error
	closeOnce              sync.Once
	deadlines              sync.Mutex
	readTime, writeTime    time.Time
	slots                  *xdriveSlotRing
}

func newXDriveConn(parent context.Context, store xdriveStore, o *XDriveOptions, id string, server bool) *xdriveConn {
	read, send := "streams/"+id+"/s2c", "streams/"+id+"/c2s"
	if server {
		read, send = send, read
	}
	ctx, cancel := context.WithCancel(parent)
	return &xdriveConn{ctx: ctx, cancel: cancel, store: store, options: o, readPrefix: read, sendPrefix: send}
}

func (c *xdriveConn) LocalAddr() net.Addr  { return streamAddr("xdrive") }
func (c *xdriveConn) RemoteAddr() net.Addr { return streamAddr("xdrive") }
func (c *xdriveConn) SetDeadline(t time.Time) error {
	c.deadlines.Lock()
	c.readTime, c.writeTime = t, t
	c.deadlines.Unlock()
	return nil
}
func (c *xdriveConn) SetReadDeadline(t time.Time) error {
	c.deadlines.Lock()
	c.readTime = t
	c.deadlines.Unlock()
	return nil
}
func (c *xdriveConn) SetWriteDeadline(t time.Time) error {
	c.deadlines.Lock()
	c.writeTime = t
	c.deadlines.Unlock()
	return nil
}

func (c *xdriveConn) operation(read bool) (context.Context, context.CancelFunc) {
	c.deadlines.Lock()
	at := c.writeTime
	if read {
		at = c.readTime
	}
	c.deadlines.Unlock()
	limit := time.Now().Add(30 * time.Second)
	if !at.IsZero() && at.Before(limit) {
		limit = at
	}
	return context.WithDeadline(c.ctx, limit)
}

func (c *xdriveConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.remaining) == 0 && !c.eof {
		if c.slots != nil {
			if err := c.readSlot(); err != nil {
				return 0, err
			}
			continue
		}
		ctx, cancel := c.operation(true)
		prefix := fmt.Sprintf("%s/%09d", c.readPrefix, c.readSeq)
		data, err := c.store.Get(ctx, prefix+".seg")
		if err == nil {
			c.remaining = data
			c.readSeq++
			_ = c.store.Delete(ctx, prefix+".seg")
			cancel()
			continue
		}
		if errors.Is(err, fs.ErrNotExist) {
			_, err = c.store.Get(ctx, prefix+".end")
			if err == nil {
				_ = c.store.Delete(ctx, prefix+".end")
				_ = c.store.Delete(ctx, c.readPrefix)
				_ = c.store.Delete(ctx, path.Dir(c.readPrefix))
				c.eof = true
				cancel()
				break
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			if _, failed := c.store.Get(ctx, prefix+".err"); failed == nil {
				err = errors.New("XDRIVE peer could not store its segment")
			} else if !errors.Is(failed, fs.ErrNotExist) {
				err = failed
			} else {
				err = xdriveWait(ctx, c.options.poll())
			}
		}
		cancel()
		if err != nil {
			return 0, xdriveConnError(err)
		}
	}
	if c.eof {
		return 0, io.EOF
	}
	n := copy(b, c.remaining)
	c.remaining = c.remaining[n:]
	return n, nil
}

func xdriveConnError(err error) error {
	if errors.Is(err, context.Canceled) {
		return net.ErrClosed
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (c *xdriveConn) Write(b []byte) (int, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for len(b) > 0 {
		n := min(len(b), c.options.segmentSize())
		ctx, cancel := c.operation(false)
		prefix := fmt.Sprintf("%s/%09d", c.sendPrefix, c.sendSeq)
		var err error
		if c.slots != nil {
			err = c.writeSlot(ctx, b[:n], false)
		} else {
			err = c.store.Put(ctx, prefix+".seg", b[:n])
		}
		if err != nil {
			if c.slots == nil {
				_ = c.store.Put(ctx, prefix+".err", nil)
			}
			c.writeErr = xdriveConnError(err)
			cancel()
			return written, c.writeErr
		}
		cancel()
		c.sendSeq++
		written += n
		b = b[n:]
	}
	return written, nil
}

func (c *xdriveConn) finishWrite(ctx context.Context) error {
	if c.writeClosed || c.writeErr != nil {
		return c.writeErr
	}
	name := fmt.Sprintf("%s/%09d.end", c.sendPrefix, c.sendSeq)
	var err error
	if c.slots != nil {
		err = c.writeSlot(ctx, nil, true)
	} else {
		err = c.store.Put(ctx, name, nil)
	}
	if err != nil {
		return xdriveConnError(err)
	}
	c.writeClosed = true
	return nil
}

func (c *xdriveConn) abort() {
	c.cancel()
	_ = c.store.Close()
}

func (c *xdriveConn) CloseWrite() error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	ctx, cancel := c.operation(false)
	defer cancel()
	return c.finishWrite(ctx)
}

func (c *xdriveConn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.sendMu.Lock()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), time.Second)
		_ = c.finishWrite(ctx)
		cancel()
		c.sendMu.Unlock()
		_ = c.store.Close()
	})
	return nil
}
