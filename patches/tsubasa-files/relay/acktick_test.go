package relay

import (
	"testing"
	"time"
)

// The ack loop may stretch its tick only after traffic has been flat for
// ackIdleAfter; any movement flips straight back to pathTick, and a brief
// gap between bursts never stretches it.
func TestAckTickGateHysteresis(t *testing.T) {
	var g ackTickGate
	t0 := time.Unix(1000, 0)
	if d := g.tick(t0, 100); d != pathTick {
		t.Fatalf("first tick = %v, want %v", d, pathTick)
	}
	// Brief gap: still busy tick.
	if d := g.tick(t0.Add(500*time.Millisecond), 100); d != pathTick {
		t.Fatalf("brief gap tick = %v, want %v", d, pathTick)
	}
	// Traffic moves: the flat clock restarts.
	if d := g.tick(t0.Add(1500*time.Millisecond), 200); d != pathTick {
		t.Fatalf("moved tick = %v, want %v", d, pathTick)
	}
	if d := g.tick(t0.Add(3*time.Second), 200); d != pathTick {
		t.Fatalf("1.5s flat tick = %v, want %v", d, pathTick)
	}
	// Flat for ackIdleAfter: stretch.
	if d := g.tick(t0.Add(3500*time.Millisecond), 200); d != ackIdleTick {
		t.Fatalf("idle tick = %v, want %v", d, ackIdleTick)
	}
	if d := g.tick(t0.Add(30*time.Second), 200); d != ackIdleTick {
		t.Fatalf("still idle tick = %v, want %v", d, ackIdleTick)
	}
	// Traffic resumes: immediate busy tick.
	if d := g.tick(t0.Add(30*time.Second), 201); d != pathTick {
		t.Fatalf("resumed tick = %v, want %v", d, pathTick)
	}
}
