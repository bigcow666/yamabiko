// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"testing"
	"time"
)

// A report that crossed a suspend/freeze: the monotonic clock paused, so
// the elapsed time excludes the sleep and the sample would read as a few
// milliseconds on a slow path, then sit in the min window as a fake floor
// (the 0ms/1ms/14ms paths lines after wake). It must not be sampled.
func TestEstimatorSkipsFreezeCrossedSample(t *testing.T) {
	e := New()
	base := time.Now()
	e.OnSend(1, 1000, base)
	s := e.OnAck(Ack{Ctr: 1, Number: 1, Packets: 1, Bytes: 1000, RecvAt: 125 * time.Millisecond},
		base.Add(250*time.Millisecond))
	if s.RTT != 250*time.Millisecond || e.MinRTT() != 250*time.Millisecond {
		t.Fatalf("ordinary sample RTT = %v min = %v, want 250ms", s.RTT, e.MinRTT())
	}

	// Packet 2 leaves, the device sleeps an hour: by the wall clock the
	// report lands an hour later, by the monotonic clock 5ms later.
	// (White-box: rewind the recorded wall send time to stand in for the
	// suspend the monotonic clock did not count.)
	e.OnSend(2, 1000, base.Add(300*time.Millisecond))
	e.mu.Lock()
	e.sent[2%sendRing].wallAt -= int64(time.Hour)
	e.mu.Unlock()
	s = e.OnAck(Ack{Ctr: 2, Number: 2, Packets: 2, Bytes: 2000, RecvAt: 305 * time.Millisecond},
		base.Add(305*time.Millisecond))
	if s.RTT != 0 {
		t.Fatalf("freeze-crossed sample RTT = %v, want skipped", s.RTT)
	}
	if e.MinRTT() != 250*time.Millisecond {
		t.Fatalf("minRTT = %v after freeze-crossed report, want still 250ms", e.MinRTT())
	}

	// The next ordinary sample counts again.
	e.OnSend(3, 1000, base.Add(400*time.Millisecond))
	s = e.OnAck(Ack{Ctr: 3, Number: 3, Packets: 3, Bytes: 3000, RecvAt: 525 * time.Millisecond},
		base.Add(650*time.Millisecond))
	if s.RTT != 250*time.Millisecond {
		t.Fatalf("post-freeze sample RTT = %v, want 250ms", s.RTT)
	}
}
