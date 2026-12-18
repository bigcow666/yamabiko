// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import (
	"bytes"
	"errors"
	"io"
	"log"
	"strings"
	"testing"
	"time"
)

func TestClassifyClose(t *testing.T) {
	cases := []struct {
		network  string
		r        spliceResult
		stopped  bool
		reason   string
		abnormal bool
	}{
		{"tcp", spliceResult{firstErr: io.EOF}, false, "本端关闭", false},
		{"tcp", spliceResult{firstFromRemote: true, firstErr: io.EOF}, false, "对端关闭", false},
		{"tcp", spliceResult{firstFromRemote: true, firstErr: errors.New("read: connection reset by peer")}, false, "对端重置", true},
		{"tcp", spliceResult{firstFromRemote: true, firstErr: errors.New("stream: reset")}, false, "stream重置", true},
		{"udp", spliceResult{firstErr: errors.New("read: connection refused")}, false, "对端拒绝", true},
		{"udp", spliceResult{firstErr: errTimeout{}}, false, "超时回收(UDP静默)", false},
		{"udp", spliceResult{firstErr: errTimeout{}, down: connLongBytes}, false, "超时回收(UDP静默)", true},
		{"tcp", spliceResult{firstErr: errors.New("boom")}, true, "本端停止(核心关闭)", false},
	}
	for _, c := range cases {
		reason, abnormal := classifyClose(c.network, c.r, c.stopped)
		if reason != c.reason || abnormal != c.abnormal {
			t.Errorf("classifyClose(%s, %+v) = %q,%v want %q,%v",
				c.network, c.r, reason, abnormal, c.reason, c.abnormal)
		}
	}
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

func TestConnLoggerLimitsAndAggregates(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	l := &connLogger{name: "direct", nameOf: func(ip string) string {
		if ip == "1.2.3.4" {
			return "example.com"
		}
		return ""
	}}
	for i := 0; i < 10; i++ {
		l.established("tcp", "1.2.3.4:443")
	}
	out := buf.String()
	if n := strings.Count(out, "[conn] 建立"); n != connNormalPerSecond {
		t.Fatalf("established lines = %d, want %d:\n%s", n, connNormalPerSecond, out)
	}
	if !strings.Contains(out, "example.com(1.2.3.4:443)") {
		t.Fatalf("name not rendered:\n%s", out)
	}
	// Short normal closes aggregate; the summary flushes on a later
	// event once the summary interval has passed.
	start := time.Now()
	for i := 0; i < 5; i++ {
		l.closed("tcp", "5.6.7.8:80", start, spliceResult{up: 100, down: 200, firstErr: io.EOF, lastActive: start}, false)
	}
	if strings.Contains(buf.String(), "断开") {
		t.Fatalf("short close got its own line:\n%s", buf.String())
	}
	l.mu.Lock()
	l.lastSummary = time.Now().Add(-connSummaryEvery - time.Second)
	l.mu.Unlock()
	l.dialFailed("tcp", "5.6.7.8:80", errors.New("dial tcp: connect: connection refused"))
	out = buf.String()
	if !strings.Contains(out, "连接日志聚合") || !strings.Contains(out, "短连接正常关闭 5 条") {
		t.Fatalf("aggregate summary missing:\n%s", out)
	}
	if !strings.Contains(out, "拨号失败") || !strings.Contains(out, "原因=拒绝") {
		t.Fatalf("dial failure line missing:\n%s", out)
	}
}
