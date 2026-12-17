// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestUpdateSocksRefcount(t *testing.T) {
	u := &updateSocks{dialer: errDialer{fmt.Errorf("nope")}}
	p1, err := u.start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p2, err := u.start(context.Background())
	if err != nil || p2 != p1 {
		t.Fatalf("second start port %d err %v, want %d", p2, err, p1)
	}
	// Listener accepts while refs held.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p1), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	u.stop() // one ref left: still open
	c, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p1), time.Second)
	if err != nil {
		t.Fatalf("closed early: %v", err)
	}
	c.Close()
	u.stop() // last ref: closed
	if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p1), 300*time.Millisecond); err == nil {
		t.Fatal("listener still open after last stop")
	}
	// Restart after close works.
	p3, err := u.start(context.Background())
	if err != nil || p3 == 0 {
		t.Fatalf("restart port %d err %v", p3, err)
	}
	u.closeAll()
}
