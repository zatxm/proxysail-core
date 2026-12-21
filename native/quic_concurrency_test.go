package native

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

// Exercise the packet queue without depending on platform timers or link speed.
func TestQUICStreamBurstDuringBulkWrite(t *testing.T) {
	c := &quicConn{wake: make(chan struct{}, 1)}
	c.peer.maxData = 1 << 20
	space := &c.spaces[2]
	bulk := &quicStream{sendLimit: c.peer.maxData}
	write := func(s *quicStream, size int) {
		op := newQUICOperation('w', s)
		op.data = make([]byte, size)
		c.pending = append(c.pending, op)
	}
	write(bulk, quicWriteChunk)
	const requests = 60
	for i := 1; i <= requests; i++ {
		write(&quicStream{id: uint64(i * 4), sendLimit: 100}, 100)
	}
	c.serviceOperations()
	if len(c.pending) != 1 || c.pending[0].stream != bulk || bulk.queued != quicStreamTurn {
		t.Fatal("only the bulk writer should be blocked")
	}
	var offset uint64
	var retained int
	take := func() quicFrame {
		t.Helper()
		if len(space.queue) == 0 {
			t.Fatal("stream frames stranded outside the packet queue")
		}
		f := c.takeFrame(space)
		retained += len(f.data)
		if f.stream == bulk {
			r := quicReader(f.data[1:])
			id, _ := r.v()
			off, _ := r.v()
			n, err := r.v()
			if err != nil || id != bulk.id || off != offset || n != uint64(len(r)) {
				t.Fatalf("bad bulk frame at offset %d, expected %d", off, offset)
			}
			offset += n
		}
		return f
	}
	first := take()
	if first.stream != bulk || len(c.wake) == 0 {
		t.Fatal("making room must wake the blocked writer")
	}
	queued := bulk.queued
	space.prependRecovery([]quicFrame{first})
	if retry := c.takeFrame(space); retry.stream != bulk || bulk.queued != queued {
		t.Fatal("retransmission consumed another stream turn")
	}
	for i := 1; i < quicStreamTurn; i++ {
		if take().stream != bulk {
			t.Fatal("unexpected stream in first turn")
		}
	}
	c.serviceOperations()
	for i := 1; i <= requests; i++ {
		if f := take(); f.stream.id != uint64(i*4) {
			t.Fatalf("request %d queued behind another bulk turn", i)
		}
	}
	for len(c.pending) > 0 {
		take()
		c.serviceOperations()
	}
	c.pending = append(c.pending, newQUICOperation('f', bulk))
	c.serviceOperations()
	for len(space.queue) > 0 {
		if f := take(); f.fin != (len(space.queue) == 0) {
			t.Fatal("FIN must follow all bulk data")
		}
	}
	if offset != quicWriteChunk || bulk.queued != 0 || retained != c.retained {
		t.Fatalf("incomplete stream delivery: offset=%d retained=%d want=%d", offset, retained, c.retained)
	}
}

func TestQUICProxyConcurrentDialWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dial := &quicProxyDial{done: make(chan struct{})}
		p := &quicProxyClient{runtime: &Runtime{ctx: context.Background()}, opening: dial}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		results := make(chan error, 60)
		wait := func(ctx context.Context) {
			_, err := p.session(ctx)
			results <- err
		}
		go wait(ctx)
		for range 59 {
			go wait(context.Background())
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(results) != 1 || <-results != context.Canceled {
			t.Fatal("canceling one request must not wait for or interrupt a shared handshake")
		}
		dial.err = errors.New("handshake failed")
		close(dial.done)
		synctest.Wait()
		if len(results) != 59 {
			t.Fatal("waiters did not share handshake result")
		}
		for range 59 {
			if err := <-results; err != dial.err {
				t.Fatalf("unexpected handshake error: %v", err)
			}
		}
	})
}
