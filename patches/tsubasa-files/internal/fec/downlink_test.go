// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"math/rand"
	"testing"
)

// A generation retired short of k charges k-handed to missing; a source
// arriving after the charge is handed up and hands it back, once.
func TestDecoderMissingAndLateArrival(t *testing.T) {
	enc := NewEncoder()
	srcs := [][]byte{[]byte("a"), []byte("bb"), []byte("ccc"), []byte("dddd")}
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(1)

	dec := NewDecoder(1) // one open generation: the next retires this
	dec.AddSource(0, 0, srcs[0])
	dec.AddSource(0, 3, srcs[3])
	dec.AddRepair(metas[0], coded[0]) // k=4 known; 2 sources + 1 repair cannot solve
	if got := dec.Missing(); got != 0 {
		t.Fatalf("missing %d before finalize, want 0", got)
	}
	dec.AddSource(1, 0, []byte("next")) // retires generation 0 short by 2
	if got := dec.Missing(); got != 2 {
		t.Fatalf("missing %d after retire, want 2", got)
	}
	if out := dec.AddSource(0, 1, srcs[1]); len(out) != 1 || out[0].Reconstructed {
		t.Fatalf("late source 1: %+v, want it handed up direct", out)
	}
	if got := dec.Missing(); got != 1 {
		t.Fatalf("missing %d after one late arrival, want 1", got)
	}
	if out := dec.AddSource(0, 1, srcs[1]); len(out) != 0 {
		t.Fatalf("late source 1 handed up twice: %+v", out)
	}
	if got := dec.Missing(); got != 1 {
		t.Fatalf("missing %d after a repeat, want 1 (no double hand-back)", got)
	}
	dec.AddSource(0, 2, srcs[2])
	if got := dec.Missing(); got != 0 {
		t.Fatalf("missing %d after both late arrivals, want 0", got)
	}
}

// A generation no repair ever revealed the size of charges nothing, and
// its late sources hand nothing back (missing never goes negative).
func TestDecoderMissingUnknownKChargesNothing(t *testing.T) {
	dec := NewDecoder(1)
	dec.AddSource(0, 0, []byte("a"))
	dec.AddSource(1, 0, []byte("next")) // retires generation 0, k unknown
	if got := dec.Missing(); got != 0 {
		t.Fatalf("missing %d for unknown-k generation, want 0", got)
	}
	if out := dec.AddSource(0, 1, []byte("b")); len(out) != 1 {
		t.Fatalf("late source of unknown-k generation not handed up: %+v", out)
	}
	if got := dec.Missing(); got != 0 {
		t.Fatalf("missing %d after late arrival, want 0", got)
	}
}

// A generation the repairs rebuild charges nothing, and the original of a
// rebuilt source is not handed up a second time after retirement.
func TestDecoderMissingRecoveredGenerationChargesNothing(t *testing.T) {
	enc := NewEncoder()
	srcs := [][]byte{[]byte("a"), []byte("bb"), []byte("ccc"), []byte("dddd")}
	for _, s := range srcs {
		enc.AddSource(s)
	}
	metas, coded := enc.Seal(2)
	dec := NewDecoder(1)
	handed := 0
	for _, i := range []int{0, 2, 3} { // source 1 lost
		handed += len(dec.AddSource(0, i, srcs[i]))
	}
	for i := range metas {
		handed += len(dec.AddRepair(metas[i], coded[i]))
	}
	if handed != 4 {
		t.Fatalf("handed %d, want all 4 (one reconstructed)", handed)
	}
	dec.AddSource(1, 0, []byte("next")) // retires generation 0
	if got := dec.Missing(); got != 0 {
		t.Fatalf("missing %d for a rebuilt generation, want 0", got)
	}
	if out := dec.AddSource(0, 1, srcs[1]); len(out) != 0 {
		t.Fatalf("original of rebuilt source handed up again: %+v", out)
	}
}

// Simulated loss over many generations: at each finalize, handed +
// missing == k, and late arrivals move missing back to handed one for
// one, so the account never double-counts a source.
func TestDecoderMissingInvariantUnderSimulatedLoss(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	enc := NewEncoder()
	dec := NewDecoder(1)
	const k = 8
	for gen := uint32(0); gen < 50; gen++ {
		srcs := make([][]byte, k)
		for i := range srcs {
			srcs[i] = make([]byte, 20+rng.Intn(200))
			rng.Read(srcs[i])
			enc.AddSource(srcs[i])
		}
		metas, coded := enc.Seal(2)
		missingBefore := dec.Missing()
		handed := map[int]bool{}
		var held []int
		for i := 0; i < k; i++ {
			if rng.Float64() < 0.35 {
				held = append(held, i) // lost on the way
				continue
			}
			for _, r := range dec.AddSource(gen, i, srcs[i]) {
				handed[r.Idx] = true
			}
		}
		for i := range metas { // at least one repair: k is known
			for _, r := range dec.AddRepair(metas[i], coded[i]) {
				handed[r.Idx] = true
			}
		}
		// Retire this generation by opening the next.
		dec.AddSource(gen+1000, 0, []byte("next"))
		charged := dec.Missing() - missingBefore
		if uint64(len(handed))+charged != k {
			t.Fatalf("gen %d: handed %d + missing %d != k %d", gen, len(handed), charged, k)
		}
		// The lost sources straggle in late: each hands its charge back.
		for _, i := range held {
			if handed[i] {
				continue // rebuilt already; the original is a repeat
			}
			out := dec.AddSource(gen, i, srcs[i])
			if len(out) != 1 {
				t.Fatalf("gen %d late source %d: %+v", gen, i, out)
			}
			handed[i] = true
		}
		if got := dec.Missing(); got != missingBefore {
			t.Fatalf("gen %d: missing %d after late arrivals, want back to %d", gen, got, missingBefore)
		}
		if len(handed) != k {
			t.Fatalf("gen %d: handed %d after late arrivals, want %d", gen, len(handed), k)
		}
		// The dummy generation that retired this one is unknown-k: the
		// next round's first source retires it and it charges nothing.
	}
}
