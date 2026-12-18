// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Connection logging, opt-in per engine (SetConnLog): the Android TUN run
// turns it on for both its engines so a disconnect can be read after the
// fact — which destination, how long, how many bytes each way, and who
// ended it (the application, the far end, an idle reap, a refusal).
// Desktop runs leave it off and log nothing per connection.
//
// Volume is bounded here, before the lines reach the application's log:
// normal establishes and long/normal closes share a small per-second
// allowance, abnormal ends (reset, refusal, dial failure, error) get a
// larger one, and short normal closes are only counted. Whatever is
// held back is reported as one aggregate line, so a reconnect storm
// reads as a count with samples, not as thousands of lines pushing the
// cause out of the log.
type connLogger struct {
	name   string // engine label: "direct" / "stream"
	nameOf func(ip string) string

	mu            sync.Mutex
	windowStart   time.Time
	normalInWin   int
	priorityInWin int
	heldNormal    int
	heldPriority  int
	heldShort     int
	lastSummary   time.Time
}

const (
	connNormalPerSecond   = 3
	connPriorityPerSecond = 5
	connSummaryEvery      = 10 * time.Second
	// A close is worth its own line when the flow actually lived: this
	// much active span (first to last byte) or this many bytes. Shorter
	// normal closes are aggregated. Abnormal ends always qualify.
	connLongActive = 30 * time.Second
	connLongBytes  = 256 << 10
)

// SetConnLog turns per-connection logging on for this engine. name labels
// the engine in each line ("direct", "stream"); nameOf, when non-nil,
// resolves a destination IP to a name the router learned from DNS, for
// lines that would otherwise carry only an address.
func (e *Engine) SetConnLog(name string, nameOf func(ip string) string) {
	e.connLog.Store(&connLogger{name: name, nameOf: nameOf})
}

// dstLabel renders a destination as "name(ip:port)", or just "ip:port"
// when no name is known for the address.
func (l *connLogger) dstLabel(dst string) string {
	if l == nil || l.nameOf == nil {
		return dst
	}
	host, _, err := net.SplitHostPort(dst)
	if err != nil || host == "" {
		return dst
	}
	if name := l.nameOf(host); name != "" && name != host {
		return name + "(" + dst + ")"
	}
	return dst
}

// emit writes one line if its class still has allowance this second,
// else counts it as held. Held counts are flushed as an aggregate line
// ahead of the next emitted line once connSummaryEvery has passed.
func (l *connLogger) emit(priority bool, line string) {
	if l == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	if l.lastSummary.IsZero() {
		l.lastSummary = now
	}
	if now.Sub(l.windowStart) >= time.Second {
		l.windowStart = now
		l.normalInWin, l.priorityInWin = 0, 0
	}
	allow := false
	if priority {
		if l.priorityInWin < connPriorityPerSecond {
			l.priorityInWin++
			allow = true
		} else {
			l.heldPriority++
		}
	} else {
		if l.normalInWin < connNormalPerSecond {
			l.normalInWin++
			allow = true
		} else {
			l.heldNormal++
		}
	}
	summary := l.summaryLocked(now)
	l.mu.Unlock()
	if summary != "" {
		log.Print(summary)
	}
	if allow {
		log.Print(line)
	}
}

// countShort records a short normal close without a line of its own.
func (l *connLogger) countShort() {
	if l == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	if l.lastSummary.IsZero() {
		l.lastSummary = now
	}
	l.heldShort++
	summary := l.summaryLocked(now)
	l.mu.Unlock()
	if summary != "" {
		log.Print(summary)
	}
}

// summaryLocked renders and clears the held counts when they are due.
// The caller holds mu. A storm that stops leaves its last counts for
// the next connection event to flush; nothing here runs a timer.
func (l *connLogger) summaryLocked(now time.Time) string {
	held := l.heldNormal + l.heldPriority + l.heldShort
	if held == 0 || now.Sub(l.lastSummary) < connSummaryEvery {
		return ""
	}
	s := fmt.Sprintf("[conn] %s 连接日志聚合: 省略建立/正常断开 %d 条, 异常断开 %d 条, 短连接正常关闭 %d 条 (限流防刷屏)",
		l.name, l.heldNormal, l.heldPriority, l.heldShort)
	l.heldNormal, l.heldPriority, l.heldShort = 0, 0, 0
	l.lastSummary = now
	return s
}

func isDNSDst(dst string) bool {
	_, port, err := net.SplitHostPort(dst)
	return err == nil && port == "53"
}

func (l *connLogger) established(network, dst string) {
	if l == nil {
		return
	}
	if isDNSDst(dst) {
		l.countShort() // DNS queries are hundreds a minute; aggregate only
		return
	}
	l.emit(false, fmt.Sprintf("[conn] 建立 %s %s %s", l.name, network, l.dstLabel(dst)))
}

func (l *connLogger) dialFailed(network, dst string, err error) {
	if l == nil {
		return
	}
	l.emit(true, fmt.Sprintf("[conn] 拨号失败 %s %s %s 原因=%s err=%s",
		l.name, network, l.dstLabel(dst), dialReason(err), trimErr(err)))
}

// closed reports a finished flow. r carries the splice outcome; reason
// and priority are decided by classifyClose.
func (l *connLogger) closed(network, dst string, started time.Time, r spliceResult, engineStopped bool) {
	if l == nil {
		return
	}
	if isDNSDst(dst) {
		l.countShort()
		return
	}
	reason, abnormal := classifyClose(network, r, engineStopped)
	active := time.Duration(0)
	if !r.lastActive.IsZero() {
		active = r.lastActive.Sub(started)
	}
	if !abnormal && active < connLongActive && r.up+r.down < connLongBytes {
		l.countShort()
		return
	}
	line := fmt.Sprintf("[conn] 断开 %s %s %s 时长=%s 上行=%s 下行=%s 原因=%s",
		l.name, network, l.dstLabel(dst),
		time.Since(started).Round(time.Second), humanBytes(r.up), humanBytes(r.down), reason)
	if r.firstErr != nil && abnormal {
		line += " err=" + trimErr(r.firstErr)
	}
	l.emit(abnormal, line)
}

// classifyClose names who ended a flow from the direction that finished
// first. For UDP an idle reap is the design, not an abnormality, unless
// the flow had actually lived (a long-lived UDP session silently reaped
// is exactly a reconnect cause worth its own line).
func classifyClose(network string, r spliceResult, engineStopped bool) (reason string, abnormal bool) {
	if engineStopped {
		return "本端停止(核心关闭)", false
	}
	side := "本端"
	if r.firstFromRemote {
		side = "对端"
	}
	err := r.firstErr
	switch {
	case err == nil || errors.Is(err, io.EOF):
		return side + "关闭", false
	case isTimeout(err):
		if network == "udp" {
			return "超时回收(UDP静默)", r.up+r.down >= connLongBytes
		}
		return side + "超时", true
	case isRefused(err):
		return "对端拒绝", true // refused/reset are done BY the peer, whichever copy direction noticed first
	case isStreamReset(err):
		return "stream重置", true // the stream layer aborted it (server dial failed / zombie session), not an app-side RST
	case isReset(err):
		return "对端重置", true
	default:
		return side + "错误", true
	}
}

func dialReason(err error) string {
	switch {
	case isTimeout(err):
		return "拨号超时"
	case isRefused(err):
		return "拒绝"
	case isStreamReset(err):
		return "stream重置"
	case isReset(err):
		return "重置"
	default:
		return "拨号错误"
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), "connection refused")
}

// isStreamReset is the relay stream layer's own abort ("stream: reset",
// internal/stream.ErrReset): the exit could not dial the target, or the
// stream session is a zombie. Kept apart from a TCP RST so a log full of
// resets says which side of the splice they came from.
func isStreamReset(err error) bool {
	return err != nil && strings.Contains(err.Error(), "stream: reset")
}

func isReset(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "reset by peer")
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	case n < 1024*1024*1024:
		return fmt.Sprintf("%.1fMB", float64(n)/1024/1024)
	default:
		return fmt.Sprintf("%.2fGB", float64(n)/1024/1024/1024)
	}
}
