// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import "testing"

// dlCheck asserts the link's share of the downlink account.
func dlCheck(t *testing.T, l *Link, direct, recovered, missing uint64) {
	t.Helper()
	d, r, m := l.Downlink()
	if d != direct || r != recovered || m != missing {
		t.Fatalf("downlink direct/recovered/missing = %d/%d/%d, want %d/%d/%d", d, r, m, direct, recovered, missing)
	}
}

// Plain datagrams are direct; stream packets are not the link's to count
// (the stream layer accounts its frames, and counting both would double).
func TestDownlinkPlainAndStreamPackets(t *testing.T) {
	cli, srv := pair(t)
	wires, err := cli.Encode([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if _, err := srv.Decode(w); err != nil {
			t.Fatal(err)
		}
	}
	dlCheck(t, srv, 1, 0, 0)

	w, err := cli.EncodeStream(7, []byte("packet"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Decode(w); err != nil {
		t.Fatal(err)
	}
	dlCheck(t, srv, 1, 0, 0)
	if delivered, _ := srv.Delivery(); delivered != 2 {
		t.Fatalf("delivered %d, want 2 (datagram + stream packet)", delivered)
	}
}

// FEC: direct = fecDelivered - fecRecovered, recovered = fecRecovered.
func TestDownlinkFECRecovered(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 2)
	srv.EnableFEC(4, 2)
	var wires [][]byte
	for _, m := range []string{"alpha", "bravo", "charlie", "delta"} {
		w, err := cli.Encode([]byte(m))
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...)
	}
	for i, w := range wires {
		if i == 1 {
			continue // one source lost; the repairs rebuild it
		}
		if _, err := srv.Decode(w); err != nil {
			t.Fatal(err)
		}
	}
	if fd, fr := srv.FecDelivery(); fd != 4 || fr != 1 {
		t.Fatalf("fec delivered/recovered = %d/%d, want 4/1", fd, fr)
	}
	dlCheck(t, srv, 3, 1, 0)
}

// FEC missing: a generation retired short charges missing, and a source
// arriving late after the charge moves missing to direct, expected (the
// sum) unmoved. A repeat of the late wire is replay-refused and moves
// nothing.
func TestDownlinkFECMissingAndLateArrival(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 1)
	srv.EnableFEC(4, 1)
	srv.dec.SetRetention(1, 0) // the next generation retires this one

	var wires [][]byte
	for _, m := range []string{"alpha", "bravo", "charlie", "delta"} {
		w, err := cli.Encode([]byte(m))
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...)
	}
	if len(wires) != 5 {
		t.Fatalf("wires %d, want 4 sources + 1 repair", len(wires))
	}
	// Sources 0 and 3 and the repair arrive; 1 and 2 are lost, and one
	// repair cannot rebuild two.
	for _, i := range []int{0, 3, 4} {
		if _, err := srv.Decode(wires[i]); err != nil {
			t.Fatal(err)
		}
	}
	dlCheck(t, srv, 2, 0, 0)

	// The next generation's first source retires generation 0 short by 2.
	var wires2 [][]byte
	for _, m := range []string{"echo", "foxtrot", "golf", "hotel"} {
		w, err := cli.Encode([]byte(m))
		if err != nil {
			t.Fatal(err)
		}
		wires2 = append(wires2, w...)
	}
	if _, err := srv.Decode(wires2[0]); err != nil {
		t.Fatal(err)
	}
	dlCheck(t, srv, 3, 0, 2)

	// Source 1 straggles in: missing--, direct++, expected unchanged.
	if _, err := srv.Decode(wires[1]); err != nil {
		t.Fatal(err)
	}
	dlCheck(t, srv, 4, 0, 1)
	if _, err := srv.Decode(wires[1]); err == nil {
		t.Fatal("repeat of the late wire was not replay-refused")
	}
	dlCheck(t, srv, 4, 0, 1)
}
