// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// Stats aggregates the stream connection's account and the link's, with
// the identity intact: a plain datagram on the link and stream frames on
// the connection are each counted once, in direct.
func TestStatsDownlinkAggregatesStreamAndLink(t *testing.T) {
	psk := crypto.DerivePSK("a sufficiently long relay downlink test key")
	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	resp := crypto.NewResponder(psk)
	init.Announce(0)
	resp.Announce(0)
	hello, _ := init.Hello()
	answer, ssrv, err := resp.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	scli, err := init.Finish(answer)
	if err != nil {
		t.Fatal(err)
	}
	win := sizing.Window{Lo: 312, Hi: 532}
	cliLink, err := link.New(scli, win, 1452, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	srvLink, err := link.New(ssrv, win, 1452, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}

	// A stream connection pair, wired straight to each other.
	var cliConn, srvConn *rstream.Conn
	cliConn = rstream.New(rstream.Config{Client: true,
		Send: func(p []byte) error { srvConn.Receive(p); return nil }})
	srvConn = rstream.New(rstream.Config{Client: false,
		Send: func(p []byte) error { cliConn.Receive(p); return nil }})
	defer cliConn.Close()
	defer srvConn.Close()

	c := &Client{link: cliLink, streams: &clientStreams{conn: cliConn}}
	if st := c.Stats(); st.DlExpected != 0 {
		t.Fatalf("account before traffic: %+v", st)
	}

	// One plain datagram down the link.
	wires, err := srvLink.Encode([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wires {
		if _, err := cliLink.Decode(w); err != nil {
			t.Fatal(err)
		}
	}
	// Stream data down the connection.
	s, err := srvConn.Open("x:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cs, err := cliConn.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(cs, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}

	st := c.Stats()
	if st.DlExpected != st.DlDirect+st.DlRecovered+st.DlMissing {
		t.Fatalf("identity broken: %+v", st)
	}
	lDirect, lRecovered, lMissing := cliLink.Downlink()
	sst := cliConn.Stats()
	if st.DlDirect != lDirect+sst.DlDirect || st.DlRecovered != lRecovered+sst.DlRecovered ||
		st.DlMissing != lMissing+sst.DlMissing {
		t.Fatalf("aggregate %d/%d/%d != link %d/%d/%d + stream %d/%d/%d",
			st.DlDirect, st.DlRecovered, st.DlMissing,
			lDirect, lRecovered, lMissing, sst.DlDirect, sst.DlRecovered, sst.DlMissing)
	}
	if lDirect != 1 || sst.DlDirect == 0 || st.DlMissing != 0 || st.DlRecovered != 0 {
		t.Fatalf("link direct %d, stream direct %d, recovered %d, missing %d",
			lDirect, sst.DlDirect, st.DlRecovered, st.DlMissing)
	}
}
