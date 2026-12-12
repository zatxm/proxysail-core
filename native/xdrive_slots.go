package native

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"strconv"
	"time"
)

type xdriveSlotTable struct {
	Files     []string `json:"s"`
	Watermark string   `json:"w"`
}

type xdriveSlotWire struct {
	Up    xdriveSlotTable `json:"u"`
	Down  xdriveSlotTable `json:"d"`
	First []byte          `json:"first,omitempty"`
}

type xdriveSlotRing struct {
	read, send xdriveSlotTable
	store      *xdriveGoogle
	acked      int64
}

func (s *xdriveGoogle) deleteSlotTable(ctx context.Context, table xdriveSlotTable) {
	for _, file := range table.Files {
		_ = s.deleteID(ctx, file)
	}
	if table.Watermark != "" {
		_ = s.deleteID(ctx, table.Watermark)
	}
}

func (c *xdriveConn) makeSlotRing(ctx context.Context, store *xdriveGoogle, id string) ([]byte, error) {
	depth := c.options.Concurrency
	if depth == 0 {
		depth = 4
	}
	makeTable := func(prefix string, table *xdriveSlotTable) error {
		for i := range depth {
			id, err := store.create(ctx, prefix+"/s"+strconv.Itoa(i), "", nil)
			if err != nil {
				return err
			}
			table.Files = append(table.Files, id)
		}
		watermark, err := store.create(ctx, prefix+"/w", "", nil)
		table.Watermark = watermark
		return err
	}
	var ring xdriveSlotWire
	err := makeTable("streams/"+id+"/c2s", &ring.Up)
	if err == nil {
		err = makeTable("streams/"+id+"/s2c", &ring.Down)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		store.deleteSlotTable(cleanup, ring.Up)
		store.deleteSlotTable(cleanup, ring.Down)
		return nil, err
	}
	c.slots = &xdriveSlotRing{read: ring.Down, send: ring.Up, store: store, acked: -1}
	return json.Marshal(ring)
}

func (c *xdriveConn) acceptSlotRing(ctx context.Context, store *xdriveGoogle, session string, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var ring xdriveSlotWire
	if json.Unmarshal(data, &ring) != nil || len(ring.Up.Files) == 0 || len(ring.Up.Files) > 256 || len(ring.Down.Files) == 0 || len(ring.Down.Files) > 256 || len(ring.First) > 14<<10 {
		return errors.New("invalid XDRIVE ring announcement")
	}
	prefix := "streams~" + session + "~"
	files, err := store.query(ctx, "name contains '"+prefix+"'")
	if err != nil {
		return err
	}
	byName := make(map[string]string, len(files))
	for _, file := range files {
		byName[file.Name] = file.ID
	}
	for direction, table := range map[string]xdriveSlotTable{"c2s": ring.Up, "s2c": ring.Down} {
		start := prefix + direction + "~"
		if !xdriveDriveID(table.Watermark) || byName[start+"w"] != table.Watermark {
			return errors.New("XDRIVE ring watermark does not belong to the announced session")
		}
		for i, id := range table.Files {
			if !xdriveDriveID(id) || byName[start+"s"+strconv.Itoa(i)] != id {
				return errors.New("XDRIVE ring file does not belong to the announced session")
			}
		}
	}
	if len(ring.First) != 0 {
		if err := store.setSlot(ctx, ring.Up.Watermark, "0", nil); err != nil {
			return err
		}
		c.remaining, c.readSeq = ring.First, 1
	}
	c.slots = &xdriveSlotRing{read: ring.Up, send: ring.Down, store: store, acked: -1}
	return nil
}

const (
	xdriveSlotInline = 1
	xdriveSlotMedia  = 2
	xdriveSlotEnd    = 3
	xdriveSlotError  = 4
)

func (c *xdriveConn) writeSlot(ctx context.Context, data []byte, end bool) error {
	ring := c.slots
	depth := uint64(len(ring.send.Files))
	if c.sendSeq >= depth {
		for ring.acked < int64(c.sendSeq-depth) {
			mark, err := ring.store.readDescription(ctx, ring.send.Watermark)
			if err != nil {
				return err
			}
			if n, err := strconv.ParseInt(mark, 10, 64); err == nil && n < int64(c.sendSeq) && n > ring.acked {
				ring.acked = n
			}
			if ring.acked < int64(c.sendSeq-depth) {
				if err := xdriveWait(ctx, max(c.options.poll(), 30*time.Millisecond)); err != nil {
					return err
				}
			}
		}
	}
	mode := byte(xdriveSlotMedia)
	if end {
		mode = xdriveSlotEnd
	} else if len(data) <= 14<<10 {
		mode = xdriveSlotInline
	}
	head := binary.BigEndian.AppendUint64([]byte("XDRVSL01"), c.sendSeq)
	head = append(head, mode)
	head = binary.BigEndian.AppendUint32(head, uint32(len(data)))
	head = binary.BigEndian.AppendUint32(head, crc32.ChecksumIEEE(data))
	if mode == xdriveSlotInline {
		head = append(head, data...)
		data = nil
	}
	return ring.store.setSlot(ctx, ring.send.Files[c.sendSeq%depth], base64.StdEncoding.EncodeToString(head), data)
}

func (c *xdriveConn) readSlot() error {
	ring := c.slots
	ctx, cancel := c.operation(true)
	defer cancel()
	id := ring.read.Files[c.readSeq%uint64(len(ring.read.Files))]
	desc, err := ring.store.readDescription(ctx, id)
	if err != nil {
		return xdriveConnError(err)
	}
	wire, err := base64.StdEncoding.DecodeString(desc)
	if err != nil || len(wire) < 25 || string(wire[:8]) != "XDRVSL01" || binary.BigEndian.Uint64(wire[8:16]) != c.readSeq {
		return xdriveConnError(xdriveWait(ctx, c.options.poll()))
	}
	mode := wire[16]
	length := binary.BigEndian.Uint32(wire[17:21])
	want := binary.BigEndian.Uint32(wire[21:25])
	var data []byte
	switch mode {
	case xdriveSlotInline:
		data = wire[25:]
	case xdriveSlotMedia:
		data, err = ring.store.readBody(ctx, id)
		if err != nil {
			return xdriveConnError(err)
		}
	case xdriveSlotEnd:
		if length != 0 || want != 0 {
			return errors.New("invalid XDRIVE ring end frame")
		}
		cleanup, stop := context.WithTimeout(ctx, time.Second)
		ring.store.deleteSlotTable(cleanup, ring.read)
		stop()
		c.eof = true
		return nil
	case xdriveSlotError:
		return errors.New("XDRIVE peer could not update its ring")
	default:
		return errors.New("invalid XDRIVE ring frame")
	}
	if uint32(len(data)) != length || length > xdriveMaxSegment || crc32.ChecksumIEEE(data) != want {
		return xdriveConnError(xdriveWait(ctx, c.options.poll()))
	}
	if err = ring.store.setSlot(ctx, ring.read.Watermark, strconv.FormatUint(c.readSeq, 10), nil); err != nil {
		return xdriveConnError(err)
	}
	c.remaining = data
	c.readSeq++
	return nil
}
