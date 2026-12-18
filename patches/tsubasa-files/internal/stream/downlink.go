// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package stream

import (
	"sort"
	"sync"
	"time"
)

// The downlink ledger: one account for every application data packet that
// arrives on this connection, classified exactly once when it is accounted
// for, so that expected == direct + recovered + missing at every instant
// (expected is derived as that sum when read, and changes only when a
// classification below lands).
//
// The unit is an application data packet: a stream data frame with new
// bytes, or a datagram frame. Repairs, ACKs, control frames, probes, OPEN
// and FIN-only frames are not counted. A frame whose bytes are all already
// received is not counted again.
//
//   - direct: a new data frame that fills no known byte hole -- it arrived
//     in order, or ahead of a gap it thereby reveals, or as a datagram.
//   - recovered: a new data frame that fills a known byte hole (a
//     retransmission, or a late original behind the packets that overtook
//     it), and a packet rebuilt by tail repair that carries new data (one
//     per rebuilt packet; its frames are suppressed so they are not counted
//     a second time).
//   - missing: a byte hole that outlives dlHoleGrace, or is still open when
//     its stream is reset or the connection closes. A hole is charged an
//     estimate of the frames it held -- its bytes over the mean stream data
//     frame length seen so far, rounded, at least one -- rather than one per
//     hole, so a burst of consecutive lost frames is not read as a single
//     missing packet beside the per-frame direct count. If the bytes turn
//     up after all, the charge is handed back in proportion to what filled:
//     missing falls by the share of the estimate the filled bytes carried
//     and recovered rises by the frame that filled them, so a hole filled
//     by as many frames as it was charged for ends expected-neutral, and
//     one filled by a single recut frame corrects expected down to the one
//     frame it actually was.
//
// A hole is only known once later bytes (or a FIN) reveal the extent it
// sits in; a lost tail with nothing after it enters the account when it is
// recovered, reset, or closed over, not before. A lost datagram likewise
// has no sequence to be missed by and never enters missing.
const dlHoleGrace = 5 * time.Second

// dlHole is one known gap in a stream's received bytes, [start, end).
// Adjacent holes stay separate when they were revealed at different times
// or only one has been charged to missing, so each keeps its own grace
// clock and its own charge. Caller holds the stream's mu.
type dlHole struct {
	start, end uint64
	since      time.Time // when the gap was first revealed
	finalized  bool      // charged to missing
	missing    uint64    // the charge still outstanding for these bytes
}

// dlLedger is the connection's account. mu guards the counters; a
// classification and any missing charge it hands back land under one hold
// of it, so a reader never sees one without the other.
type dlLedger struct {
	mu                     sync.Mutex
	direct, recovered      uint64
	missing                uint64
	frameBytes, frameCount uint64 // stream data frames seen, for the mean frame length
	nextSweep              time.Time
	closed                 bool
}

// dlRebuilt collects what one tail-repair-rebuilt packet carried while its
// frames are suppressed: whether any of it was new data, and the missing
// charge its bytes handed back.
type dlRebuilt struct {
	newData      bool
	missingDelta int64
}

// dlSnapshot reads the account. Expected is the sum of the three classes:
// it is only ever moved by a classification, never on its own.
func (c *Conn) dlSnapshot() (expected, direct, recovered, missing uint64) {
	c.dl.mu.Lock()
	defer c.dl.mu.Unlock()
	direct, recovered, missing = c.dl.direct, c.dl.recovered, c.dl.missing
	return direct + recovered + missing, direct, recovered, missing
}

// dlEstimateLocked is the frames a hole of n bytes is charged: n over the
// mean stream data frame length, rounded, at least one. Before any frame
// has been seen (a FIN revealing a hole on a fresh connection) the mean is
// taken as a typical packet's payload. Caller holds dl.mu.
func (c *Conn) dlEstimateLocked(n uint64) uint64 {
	avg := uint64(1200)
	if c.dl.frameCount > 0 {
		avg = c.dl.frameBytes / c.dl.frameCount
		if avg == 0 {
			avg = 1
		}
	}
	if est := (n + avg/2) / avg; est > 0 {
		return est
	}
	return 1
}

// dlApplyLocked lands one classification: recovered or direct, the missing
// charge handed back with it (negative or zero), and the frame length as a
// sample for the mean (0: not a stream data frame). Caller holds dl.mu.
func (c *Conn) dlApplyLocked(recovered bool, missingDelta int64, frameLen int) {
	if recovered {
		c.dl.recovered++
	} else {
		c.dl.direct++
	}
	c.dlAddMissingLocked(missingDelta)
	if frameLen > 0 {
		c.dl.frameBytes += uint64(frameLen)
		c.dl.frameCount++
	}
}

// dlAddMissingLocked moves the missing charge by delta, never below zero.
// Caller holds dl.mu.
func (c *Conn) dlAddMissingLocked(delta int64) {
	if delta >= 0 {
		c.dl.missing += uint64(delta)
	} else if uint64(-delta) >= c.dl.missing {
		c.dl.missing = 0
	} else {
		c.dl.missing -= uint64(-delta)
	}
}

// dlClassify says what a stream data frame [off, end) is, against the
// bytes received before it: whether it carries any new bytes at all, and
// whether any of those fill a known hole. Caller holds s.mu.
func (s *Stream) dlClassify(off, end uint64) (newBytes, fillsHole bool) {
	if end <= s.recvNext {
		return false, false // all delivered already
	}
	extent := s.recvHigh
	if s.finRecv && s.recvFinOff > extent {
		extent = s.recvFinOff
	}
	if off >= extent {
		return true, false // beyond everything known: new, and fills nothing
	}
	// The new intervals are [off, end) less what is already held:
	// [0, recvNext) and the kept segments.
	type span struct{ lo, hi uint64 }
	news := []span{{max(off, s.recvNext), end}}
	for _, sg := range s.segs {
		if sg.off >= end {
			break // segments are by offset; none later overlaps the frame
		}
		lo, hi := sg.off, sg.off+uint64(len(sg.b))
		var kept []span
		for _, n := range news {
			if hi <= n.lo || lo >= n.hi {
				kept = append(kept, n)
				continue
			}
			if lo > n.lo {
				kept = append(kept, span{n.lo, lo})
			}
			if hi < n.hi {
				kept = append(kept, span{hi, n.hi})
			}
		}
		if news = kept; len(news) == 0 {
			return false, false
		}
	}
	for _, n := range news {
		if n.hi <= n.lo {
			continue
		}
		newBytes = true
		for _, h := range s.dlHoles {
			if h.start >= n.hi {
				break // holes are by offset; none later overlaps
			}
			if n.lo < h.end {
				return true, true
			}
		}
	}
	return newBytes, false
}

// dlUpdateHoles maintains s.dlHoles for a frame [off, end) landing when
// the known extent was extent0: the frame's bytes leave whatever holes
// they fill (splitting or shrinking them, their missing charge following
// the surviving bytes in proportion), and a frame or FIN beyond the
// extent reveals the gap between the extent and itself as a new hole.
// Nothing else about the received state can move a hole -- bytes are
// never un-received, and the extent only grows to a frame's end -- so
// this is the whole maintenance, and it touches only the holes the frame
// overlaps. It returns the change to the outstanding missing charge
// (zero or negative), which the caller lands with the frame's
// classification. Caller holds s.mu.
func (c *Conn) dlUpdateHoles(s *Stream, off, end, extent0 uint64, now time.Time) int64 {
	if end > off {
		first := sort.Search(len(s.dlHoles), func(i int) bool { return s.dlHoles[i].end > off })
		last := first
		var pieces []dlHole
		var delta int64
		for last < len(s.dlHoles) && s.dlHoles[last].start < end {
			h := s.dlHoles[last]
			var charge uint64
			for _, piece := range [][2]uint64{
				{h.start, min(off, h.end)},
				{max(end, h.start), h.end},
			} {
				if piece[1] <= piece[0] {
					continue
				}
				nh := dlHole{start: piece[0], end: piece[1], since: h.since, finalized: h.finalized}
				if h.finalized {
					nh.missing = (h.missing*(piece[1]-piece[0]) + (h.end-h.start)/2) / (h.end - h.start)
					if nh.missing == 0 && h.missing > 0 {
						nh.missing = 1
					}
					charge += nh.missing
				}
				pieces = append(pieces, nh)
			}
			delta += int64(charge) - int64(h.missing)
			last++
		}
		if last > first {
			s.dlHoles = append(s.dlHoles[:first], append(pieces, s.dlHoles[last:]...)...)
		}
		if off <= extent0 {
			return delta
		}
	} else if end <= extent0 {
		return 0 // a FIN inside the known extent reveals nothing
	}
	// A gap beyond everything known before: [extent0, off) for a data
	// frame, [extent0, end) for a FIN-only frame (off == end there).
	gapEnd := off
	if end <= off {
		gapEnd = end
	}
	if gapEnd > extent0 {
		gap := dlHole{start: extent0, end: gapEnd, since: now}
		s.dlHoles = append(s.dlHoles, gap)
		c.dlNoteHoles([]dlHole{gap})
	}
	return 0
}

// dlNoteHoles brings the next sweep forward to the earliest uncharged
// hole's grace expiry among holes, if that is sooner than already set.
func (c *Conn) dlNoteHoles(holes []dlHole) {
	var earliest time.Time
	for _, h := range holes {
		if h.finalized {
			continue
		}
		if at := h.since.Add(dlHoleGrace); earliest.IsZero() || at.Before(earliest) {
			earliest = at
		}
	}
	if earliest.IsZero() {
		return
	}
	c.dl.mu.Lock()
	if c.dl.nextSweep.IsZero() || earliest.Before(c.dl.nextSweep) {
		c.dl.nextSweep = earliest
	}
	c.dl.mu.Unlock()
}

// dlFinalizeStream charges every uncharged hole of s to missing, whatever
// its age: the stream is being reset, reaped, or the connection closed, so
// nothing more is coming to fill them in order. Caller holds s.mu.
func (c *Conn) dlFinalizeStream(s *Stream) {
	c.dlFinalizeHoles(s, time.Time{}, true)
}

// dlFinalizeHoles charges s's holes that are due: all of them when all is
// set, else those revealed at or before due. Caller holds s.mu.
func (c *Conn) dlFinalizeHoles(s *Stream, due time.Time, all bool) {
	var add uint64
	c.dl.mu.Lock()
	for i := range s.dlHoles {
		h := &s.dlHoles[i]
		if h.finalized || (!all && h.since.After(due)) {
			continue
		}
		h.finalized = true
		h.missing = c.dlEstimateLocked(h.end - h.start)
		add += h.missing
	}
	c.dlAddMissingLocked(int64(add))
	c.dl.mu.Unlock()
}

// dlSweepDue charges the holes whose grace has run out, when the earliest
// expiry has come; the connection's timer calls it.
func (c *Conn) dlSweepDue(now time.Time) {
	c.dl.mu.Lock()
	due := !c.dl.nextSweep.IsZero() && !now.Before(c.dl.nextSweep)
	c.dl.mu.Unlock()
	if due {
		c.dlSweep(now)
	}
}

// dlSweep charges every hole revealed at least dlHoleGrace before now and
// re-arms the next sweep at the earliest remaining expiry.
func (c *Conn) dlSweep(now time.Time) {
	c.mu.Lock()
	ss := make([]*Stream, 0, len(c.streams))
	for _, s := range c.streams {
		ss = append(ss, s)
	}
	c.mu.Unlock()
	var next time.Time
	for _, s := range ss {
		s.mu.Lock()
		c.dlFinalizeHoles(s, now.Add(-dlHoleGrace), false)
		for _, h := range s.dlHoles {
			if h.finalized {
				continue
			}
			if at := h.since.Add(dlHoleGrace); next.IsZero() || at.Before(next) {
				next = at
			}
		}
		s.mu.Unlock()
	}
	c.dl.mu.Lock()
	c.dl.nextSweep = next
	c.dl.mu.Unlock()
}

// dlNextDeadline is when the loop must wake to sweep, or zero.
func (c *Conn) dlNextDeadline() time.Time {
	c.dl.mu.Lock()
	defer c.dl.mu.Unlock()
	return c.dl.nextSweep
}

// dlOnDatagram accounts one datagram frame that was accepted. Inside a
// rebuilt packet it only marks the packet as carrying new data.
func (c *Conn) dlOnDatagram() {
	if c.dlSuppress > 0 {
		if c.dlRebuilt != nil {
			c.dlRebuilt.newData = true
		}
		return
	}
	c.dl.mu.Lock()
	c.dlApplyLocked(false, 0, 0)
	c.dl.mu.Unlock()
}

// dlOnTailRebuilt feeds a packet rebuilt from tail repairs through the
// receiver with its frames suppressed, then accounts the packet itself:
// one recovered, if it carried new data, with any missing charge its
// bytes handed back. A rebuilt packet of pure ACK/control, or of bytes
// already received another way, accounts nothing.
func (c *Conn) dlOnTailRebuilt(p []byte, now time.Time) {
	rb := &dlRebuilt{}
	prev := c.dlRebuilt
	c.dlRebuilt = rb
	c.dlSuppress++
	c.onPacket(p, now)
	c.dlSuppress--
	c.dlRebuilt = prev
	c.dl.mu.Lock()
	if rb.newData {
		c.dlApplyLocked(true, rb.missingDelta, 0)
	} else {
		c.dlAddMissingLocked(rb.missingDelta)
	}
	c.dl.mu.Unlock()
}
