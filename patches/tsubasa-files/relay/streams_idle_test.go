// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
)

// Regression: after the process sleeps (Doze) past streamIdle, the server has
// closed its end of the stream connection and forgotten the token. Reusing
// that token started a fresh server connection whose packet numbers the
// client had already seen and dropped as duplicates, so nothing ever arrived
// again and the idle timeout never fired — every app dead until restart.
// streamConn must replace a connection nothing has arrived on for streamIdle,
// token and all, and must leave a recently-active one alone.
func TestStreamConnRotatesTokenAfterIdle(t *testing.T) {
	var logs bytes.Buffer
	c := &Client{
		servers: []*net.UDPAddr{{IP: net.ParseIP("127.0.0.1"), Port: 9}},
		cfg:     Config{Logger: log.New(&logs, "", 0)},
	}
	defer c.closeStreams()

	cs1 := c.streamConn()
	if cs1 == nil {
		t.Fatal("streamConn returned nil")
	}
	if cs1.stale(time.Now()) {
		t.Fatal("a just-created stream connection is already stale")
	}

	// Recently active: same connection, same token.
	cs1.lastRecv.Store(time.Now().Add(-streamIdle / 2).UnixNano())
	if cs := c.streamConn(); cs != cs1 {
		t.Fatal("streamConn replaced a connection active within streamIdle")
	}

	// An arriving packet refreshes lastRecv, so a connection that looked
	// stale a moment ago is kept.
	cs1.lastRecv.Store(time.Now().Add(-streamIdle - time.Minute).UnixNano())
	c.onStream(link.Event{Token: cs1.token, Data: []byte{0}})
	if cs1.stale(time.Now()) {
		t.Fatal("onStream did not refresh lastRecv")
	}
	if cs := c.streamConn(); cs != cs1 {
		t.Fatal("streamConn replaced a connection that just received a packet")
	}

	// A packet for another token must not refresh it.
	cs1.lastRecv.Store(time.Now().Add(-streamIdle - time.Minute).UnixNano())
	c.onStream(link.Event{Token: cs1.token + 1, Data: []byte{0}})
	if !cs1.stale(time.Now()) {
		t.Fatal("onStream refreshed lastRecv for a foreign token")
	}

	// Idle past streamIdle: new connection, new token, old one closed.
	cs2 := c.streamConn()
	if cs2 == nil {
		t.Fatal("streamConn returned nil after idle")
	}
	if cs2 == cs1 {
		t.Fatal("streamConn kept the idle-stale connection")
	}
	if cs2.token == cs1.token {
		t.Fatal("streamConn reused the idle-stale token")
	}
	select {
	case <-cs1.conn.Done():
	default:
		t.Fatal("the idle-stale connection was not closed")
	}
	if cs2.stale(time.Now()) {
		t.Fatal("the replacement connection is already stale")
	}
	if !strings.Contains(logs.String(), "stream 连接闲置超时换新 token") {
		t.Fatalf("rotation was not logged; logs: %q", logs.String())
	}

	// The replacement is then kept while active.
	if cs := c.streamConn(); cs != cs2 {
		t.Fatal("streamConn replaced the fresh connection")
	}
}
