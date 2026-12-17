// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
)

// The inbound wire loss counts stream packets: a session whose traffic
// rides streams (which bypass FEC) still reports the loss the channel
// dropped, where the FEC figure would say nothing arrived at all.
func TestRecvLossCountsStreamPackets(t *testing.T) {
	cli, srv := pair(t)
	const n = 200
	for i := 0; i < n; i++ {
		w, err := srv.EncodeStream(7, []byte("packet"))
		if err != nil {
			t.Fatal(err)
		}
		if i%10 == 5 {
			continue // the channel drops every tenth
		}
		if _, err := cli.Decode(w); err != nil {
			t.Fatal(err)
		}
	}
	loss, known := cli.RecvLoss()
	if !known {
		t.Fatal("the wire loss is not known after 200 stream packets")
	}
	if loss < 0.08 || loss > 0.12 {
		t.Fatalf("wire loss %.3f, want about 0.10 (20 of 200 dropped)", loss)
	}
	if paths := cli.Paths(); len(paths) != 1 || !paths[0].RecvKnown ||
		paths[0].RecvLoss < 0.08 || paths[0].RecvLoss > 0.12 {
		t.Fatalf("path stats %+v, want recv_loss about 0.10 and known", paths)
	}
	// Stream packets are delivered traffic.
	if delivered, _ := cli.Delivery(); delivered != n-20 {
		t.Fatalf("delivered %d, want %d stream packets", delivered, n-20)
	}
}

// A reordered packet arriving late heals its gap: reordering is not loss.
func TestRecvLossReorderingHeals(t *testing.T) {
	cli, srv := pair(t)
	var wires [][]byte
	for i := 0; i < 100; i++ {
		w, err := srv.EncodeStream(7, []byte("packet"))
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w)
	}
	// Packet 1 arrives last; everything else in order.
	order := []int{0}
	for i := 2; i < 100; i++ {
		order = append(order, i)
	}
	order = append(order, 1)
	for _, i := range order {
		if _, err := cli.Decode(wires[i]); err != nil {
			t.Fatal(err)
		}
	}
	loss, known := cli.RecvLoss()
	if !known || loss != 0 {
		t.Fatalf("wire loss %.3f known=%v after a healed reorder, want 0 and known", loss, known)
	}
}

// The post-quantum phase change restarts packet numbers: the baseline
// resets with it, so the new count is neither a giant gap nor all
// reordering, and loss keeps measuring across the change.
func TestRecvLossPhaseChangeResetsBaseline(t *testing.T) {
	var p pathState
	now := time.Unix(1000, 0)
	feed := func(phase bool, from, to uint64, dropEvery uint64) {
		for n := from; n < to; n++ {
			if dropEvery > 0 && n%dropEvery == 5 {
				continue
			}
			p.noteRecv(crypto.Packet{Upgraded: phase, Number: n}, now)
		}
	}
	feed(false, 0, 100, 0) // clean under the handshake keys
	if loss, known := p.recvLoss(now); !known || loss != 0 {
		t.Fatalf("before the upgrade: loss %.3f known=%v, want 0 and known", loss, known)
	}
	// The first upgraded packet is number 50 (the ones before it carried
	// the exchange, or were lost before this count began): no false gap.
	feed(true, 50, 150, 0)
	if loss, known := p.recvLoss(now); !known || loss != 0 {
		t.Fatalf("after the upgrade: loss %.3f known=%v, want 0 and known", loss, known)
	}
	// And loss under the new keys still measures.
	feed(true, 150, 350, 10)
	if loss, known := p.recvLoss(now); !known || loss < 0.03 || loss > 0.08 {
		t.Fatalf("lossy under the new keys: loss %.3f known=%v, want about 0.05 and known", loss, known)
	}
}
