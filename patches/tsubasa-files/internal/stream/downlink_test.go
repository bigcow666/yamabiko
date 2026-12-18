// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"encoding/binary"
	mrand "math/rand"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// dlCheck asserts the account's exact contents and its identity.
func dlCheck(t *testing.T, c *Conn, expected, direct, recovered, missing uint64) {
	t.Helper()
	st := c.Stats()
	if st.DlExpected != st.DlDirect+st.DlRecovered+st.DlMissing {
		t.Fatalf("identity broken: expected %d != direct %d + recovered %d + missing %d",
			st.DlExpected, st.DlDirect, st.DlRecovered, st.DlMissing)
	}
	if st.DlExpected != expected || st.DlDirect != direct || st.DlRecovered != recovered || st.DlMissing != missing {
		t.Fatalf("account expected/direct/recovered/missing = %d/%d/%d/%d, want %d/%d/%d/%d",
			st.DlExpected, st.DlDirect, st.DlRecovered, st.DlMissing, expected, direct, recovered, missing)
	}
}

func dlConn() (*Conn, *Stream) {
	c := newConn(Config{Send: func([]byte) error { return nil }})
	s := newStream(c, 1, "x:1", false)
	c.streams[1] = s
	return c, s
}

func dlFrame(c *Conn, s *Stream, off uint64, n int) {
	c.onStreamData(s, off, make([]byte, n), false)
}

// Direct is a new frame filling no known hole; recovered is one filling a
// hole; a pure repeat, a FIN-only frame, OPEN and control count nothing; a
// datagram frame is direct.
func TestDownlinkDirectRecoveredDuplicateFinOnlyDatagram(t *testing.T) {
	c, s := dlConn()
	dlFrame(c, s, 0, 1000)
	dlCheck(t, c, 1, 1, 0, 0)
	dlFrame(c, s, 0, 1000) // pure repeat
	dlCheck(t, c, 1, 1, 0, 0)
	dlFrame(c, s, 2000, 1000) // ahead of the hole it reveals: direct
	dlCheck(t, c, 2, 2, 0, 0)
	dlFrame(c, s, 2000, 1000) // repeat of the kept segment
	dlCheck(t, c, 2, 2, 0, 0)
	dlFrame(c, s, 1000, 1000) // fills the known hole: recovered
	dlCheck(t, c, 3, 2, 1, 0)
	dlFrame(c, s, 2500, 1000) // part repeat, new bytes beyond the extent: direct
	dlCheck(t, c, 4, 3, 1, 0)
	c.onStreamData(s, 3500, nil, true) // FIN-only
	dlCheck(t, c, 4, 3, 1, 0)

	now := time.Now()
	p := binary.AppendUvarint(nil, 10)
	p = appendDatagram(p, 1, []byte("hi"))
	c.onPacket(p, now)
	dlCheck(t, c, 5, 4, 1, 0) // the datagram is direct

	p = binary.AppendUvarint(nil, 11)
	p = appendOpen(p, 3, "y:2")
	p = appendMaxData(p, 0, 1<<20)
	p = append(p, fPing)
	c.onPacket(p, now)
	dlCheck(t, c, 5, 4, 1, 0) // OPEN/control/probe count nothing
}

// A hole is charged missing only once it outlives the grace, at its bytes
// over the mean frame length; late fills hand the charge back, so the
// account ends where the frames that actually came say it should.
func TestDownlinkMissingGraceAndLateFill(t *testing.T) {
	c, s := dlConn()
	dlFrame(c, s, 0, 1000)
	dlFrame(c, s, 4000, 1000) // hole [1000,4000): three frames' worth
	dlCheck(t, c, 2, 2, 0, 0)

	c.dlSweep(time.Now().Add(dlHoleGrace - time.Second))
	dlCheck(t, c, 2, 2, 0, 0) // still within grace: retransmission may yet come
	c.dlSweep(time.Now().Add(dlHoleGrace + time.Second))
	dlCheck(t, c, 5, 2, 0, 3)
	c.dlSweep(time.Now().Add(time.Hour))
	dlCheck(t, c, 5, 2, 0, 3) // charged once, not per sweep

	dlFrame(c, s, 1000, 1000) // late fill: missing--, recovered++
	dlCheck(t, c, 5, 2, 1, 2)
	dlFrame(c, s, 2000, 2000) // the rest recut as one frame: charge handed back whole
	dlCheck(t, c, 4, 2, 2, 0)
}

// The sweep is armed on the connection's timer when a hole is revealed.
func TestDownlinkSweepOnConnTimer(t *testing.T) {
	c, s := dlConn()
	dlFrame(c, s, 1000, 1000) // hole [0,1000)
	if c.dlNextDeadline().IsZero() {
		t.Fatal("no sweep armed for an open hole")
	}
	c.onTimers(time.Now().Add(dlHoleGrace + time.Second))
	dlCheck(t, c, 2, 1, 0, 1)
	if !c.dlNextDeadline().IsZero() {
		t.Fatal("sweep still armed with no uncharged hole")
	}
}

// Reset (either end's) and connection close charge open holes at once; a
// FIN revealing a tail hole charges it then too, though the FIN itself
// counted nothing.
func TestDownlinkMissingOnResetAndClose(t *testing.T) {
	// The peer's reset.
	c, s := dlConn()
	dlFrame(c, s, 2000, 1000) // hole [0,2000)
	p := appendReset(binary.AppendUvarint(nil, 1), 1, 0)
	c.onPacket(p, time.Now())
	dlCheck(t, c, 3, 1, 0, 2)
	dlFrame(c, s, 0, 1000) // after reset: dropped, not a late fill
	dlCheck(t, c, 3, 1, 0, 2)

	// Our reset.
	c, s = dlConn()
	dlFrame(c, s, 2000, 1000)
	s.Reset(0)
	dlCheck(t, c, 3, 1, 0, 2)

	// Connection close, with the hole revealed only by a FIN.
	c, s = dlConn()
	dlFrame(c, s, 0, 1000)
	c.onStreamData(s, 4000, nil, true) // FIN at 4000: hole [1000,4000)
	dlCheck(t, c, 1, 1, 0, 0)
	c.Close()
	dlCheck(t, c, 4, 1, 0, 3)
}

// A packet rebuilt by tail repair is one recovered, however many data
// frames it carries; its frames are not counted again, and a repeat of
// the rebuilt packet counts nothing.
func TestDownlinkTailRebuiltCountsPacketOnce(t *testing.T) {
	c, s := dlConn()
	p := binary.AppendUvarint(nil, 1)
	p = appendDatagram(p, 1, []byte("hi"))
	p = appendStream(p, 1, 0, make([]byte, 100), false)
	p = appendStream(p, 1, 100, make([]byte, 100), false)
	c.dlOnTailRebuilt(p, time.Now())
	dlCheck(t, c, 1, 0, 1, 0)
	if s.readQ.len() != 200 || len(s.dgIn) != 1 {
		t.Fatalf("rebuilt packet not delivered: readQ %d, datagrams %d", s.readQ.len(), len(s.dgIn))
	}
	c.dlOnTailRebuilt(p, time.Now()) // same packet number: a repeat
	dlCheck(t, c, 1, 0, 1, 0)

	// A rebuilt packet carrying nothing new accounts nothing.
	p2 := append(binary.AppendUvarint(nil, 2), fPing)
	c.dlOnTailRebuilt(p2, time.Now())
	dlCheck(t, c, 1, 0, 1, 0)
}

// The real tail-repair path: the middle packet of a burst is lost, repairs
// rebuild it, and the account reads direct, direct, recovered -- not the
// rebuilt packet's frames a second time.
func TestDownlinkTailRepairRebuildsLostPacket(t *testing.T) {
	c, _ := dlConn()
	mk := func(pn, off uint64) []byte {
		p := binary.AppendUvarint(nil, pn)
		if pn == 1 {
			p = appendOpen(p, 1, "x:1")
		}
		return appendStream(p, 1, off, make([]byte, 1000), false)
	}
	pkts := [][]byte{mk(1, 0), mk(2, 1000), mk(3, 2000)}
	now := time.Now()
	c.onPacket(pkts[0], now)
	c.onPacket(pkts[2], now) // packet 2 lost on the way
	dlCheck(t, c, 2, 2, 0, 0)

	enc := fec.NewEncoder()
	enc.Mixed = true
	for _, p := range pkts {
		h := (len(p) + 1) / 2
		enc.AddSource(p[:h])
		enc.AddSource(p[h:])
	}
	metas, coded := enc.Seal(2) // two halves to the lost packet
	for i := range metas {
		p := binary.AppendUvarint(nil, uint64(4+i))
		p = appendRepair(p, 1, 0b111, metas[i].Seed, coded[i])
		c.onPacket(p, now)
	}
	if c.tailRebuilt != 1 {
		t.Fatalf("tailRebuilt %d, want 1", c.tailRebuilt)
	}
	dlCheck(t, c, 3, 2, 1, 0)

	// The same repair again rebuilds nothing and accounts nothing.
	p := appendRepair(binary.AppendUvarint(nil, 6), 1, 0b111, metas[0].Seed, coded[0])
	c.onPacket(p, now)
	dlCheck(t, c, 3, 2, 1, 0)
}

// Simulated loss, shuffled and repeated, with sweeps landing mid-flight:
// the identity holds after every step, and once every byte has come the
// account is exactly the frames and datagrams that were sent.
func TestDownlinkInvariantUnderSimulatedLoss(t *testing.T) {
	c, s := dlConn()
	const frames = 20
	rng := mrand.New(mrand.NewSource(7))
	order := rng.Perm(frames)
	// Half the frames are held back as "lost", then retransmitted.
	var first, retx []int
	for i, f := range order {
		if i%2 == 0 {
			first = append(first, f)
		} else {
			retx = append(retx, f)
		}
	}
	check := func() {
		t.Helper()
		st := c.Stats()
		if st.DlExpected != st.DlDirect+st.DlRecovered+st.DlMissing {
			t.Fatalf("identity broken: %+v", st)
		}
	}
	datagrams := 0
	for i, f := range first {
		dlFrame(c, s, uint64(f*1000), 1000)
		dlFrame(c, s, uint64(f*1000), 1000) // a repeat of each
		if i%3 == 0 {
			p := appendDatagram(binary.AppendUvarint(nil, uint64(1000+datagrams)), 1, []byte("d"))
			c.onPacket(p, time.Now())
			datagrams++
		}
		c.dlSweep(time.Now().Add(time.Duration(i) * time.Second))
		check()
	}
	// Long enough that every hole still open is charged missing.
	c.dlSweep(time.Now().Add(time.Hour))
	check()
	if st := c.Stats(); st.DlMissing == 0 {
		t.Fatal("no missing charged for the held-back frames")
	}
	for _, f := range retx {
		dlFrame(c, s, uint64(f*1000), 1000)
		check()
	}
	st := c.Stats()
	if st.DlMissing != 0 || st.DlDirect+st.DlRecovered != frames+uint64(datagrams) {
		t.Fatalf("final account %+v, want %d direct+recovered and no missing", st, frames+datagrams)
	}
	if st.DlRecovered == 0 {
		t.Fatal("no retransmission counted recovered")
	}
	c.onStreamData(s, frames*1000, nil, true)
	check()
	c.Close()
	check()
}
