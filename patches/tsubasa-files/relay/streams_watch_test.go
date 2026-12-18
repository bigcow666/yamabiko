// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AFK-in-RL/tsubasa/link"
	"time"
)

func watchClient(logs *bytes.Buffer) *Client {
	c := &Client{
		servers: []*net.UDPAddr{{IP: net.ParseIP("127.0.0.1"), Port: 9}},
		cfg:     Config{Logger: log.New(logs, "", 0)},
	}
	// Deterministic, no real core rebuild: escalation is synchronous and
	// the restart request is swallowed unless a test counts it.
	c.health.runAsync = func(f func()) { f() }
	c.health.restartRequest = func(string) {}
	return c
}

func waitDone(t *testing.T, cs *clientStreams) {
	t.Helper()
	select {
	case <-cs.conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("connection not closed")
	}
}

// The passive watchdog: resets across targets with no meaningful
// downlink rotate the token; kilobyte-scale downlink clears the count;
// the cooldown stops a second rotation right after the first, and a
// recurrence after it escalates to the ultimate fallback.
func TestStreamWatchdogRotatesOnResetsWithoutDownlink(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	var restarts atomic.Int32
	c.health.restartRequest = func(string) { restarts.Add(1) }
	cs := c.streamConn()
	targets := []string{"142.251.153.7:443", "149.154.175.52:443"}

	for i := 0; i < streamWatchResets-1; i++ {
		c.noteStreamReset(cs, targets[i%2])
	}
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired below the reset threshold")
	}
	// Kilobyte-scale downlink proves the plane lives and clears.
	c.noteStreamDown(cs, streamWatchDownBytes)
	for i := 0; i < streamWatchResets-1; i++ {
		c.noteStreamReset(cs, targets[i%2])
	}
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired despite meaningful downlink in the window")
	}
	c.noteStreamReset(cs, targets[0]) // the threshold-th reset since
	if c.currentStreams() != nil {
		t.Fatal("watchdog did not rotate at the threshold")
	}
	waitDone(t, cs)
	if restarts.Load() != 0 {
		t.Fatal("watchdog escalated to core restart on first firing")
	}
	if !strings.Contains(logs.String(), "stream 看门狗触发") ||
		!strings.Contains(logs.String(), "重置6次") {
		t.Fatalf("watchdog rotation/evidence not logged: %q", logs.String())
	}

	// Cooldown: a fresh connection collecting resets at once is not
	// rotated again until the cooldown passes.
	cs2 := c.streamConn()
	if cs2 == nil || cs2.token == cs.token {
		t.Fatal("no fresh connection after watchdog rotation")
	}
	for i := 0; i < streamWatchResets; i++ {
		c.noteStreamReset(cs2, targets[i%2])
	}
	if c.currentStreams() != cs2 {
		t.Fatal("watchdog fired again inside its cooldown")
	}
	c.health.mu.Lock()
	c.health.lastFired = time.Now().Add(-streamWatchCooldown - time.Second)
	c.health.mu.Unlock()
	c.noteStreamReset(cs2, targets[0])
	if c.currentStreams() != nil {
		t.Fatal("watchdog did not fire after the cooldown")
	}
	// Second consecutive firing escalates instead of rotating forever.
	if restarts.Load() != 1 {
		t.Fatalf("watchdog second firing did not request core restart: %d", restarts.Load())
	}
	if !strings.Contains(logs.String(), "终极保底") {
		t.Fatalf("watchdog escalation not logged: %q", logs.String())
	}

	// Resets from a replaced connection never count against its successor.
	cs3 := c.streamConn()
	for i := 0; i < streamWatchResets+5; i++ {
		c.noteStreamReset(cs2, targets[i%2])
	}
	if c.currentStreams() != cs3 {
		t.Fatal("stale resets rotated the successor connection")
	}
}

// The 2026-12-18 stall: a trickle off one half-dead stream (1.5KB in
// 20 minutes) cleared the old any-byte watchdog forever. A trickle
// under the kilobyte threshold must not clear reset evidence.
func TestStreamWatchdogTrickleDoesNotClear(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	targets := []string{"142.251.153.7:443", "91.108.56.137:443"}
	for i := 0; i < streamWatchResets-1; i++ {
		c.noteStreamReset(cs, targets[i%2])
		c.noteStreamDown(cs, 300) // trickle between resets
	}
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired below threshold")
	}
	c.noteStreamReset(cs, targets[1])
	if c.currentStreams() != nil {
		t.Fatal("trickle cleared the watchdog; stall would never rotate")
	}
	if !strings.Contains(logs.String(), "窗口下行1500B") {
		t.Fatalf("evidence downlink not logged: %q", logs.String())
	}
}

// One unreachable target resetting repeatedly is that target's problem,
// not a dead plane: no rotation without a second distinct target.
func TestStreamWatchdogSingleTargetDoesNotFire(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	for i := 0; i < streamWatchResets*3; i++ {
		c.noteStreamReset(cs, "203.0.113.9:443")
	}
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired on single-target resets")
	}
}

// Dry opens: new streams that wrote a request and got no downlink —
// hung open past the dry age, or ended after the close age — across
// two targets rotate the token even with no resets at all.
func TestStreamWatchdogDryOpensRotate(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	targets := []string{"142.251.153.7:443", "149.154.175.52:443"}
	// Four hung streams, backdated past the dry age, request written.
	for i := 0; i < streamWatchDry-1; i++ {
		e := c.noteStreamOpened(cs, targets[i%2])
		e.opened = time.Now().Add(-streamWatchDryAge - time.Second)
		e.up.Store(512)
	}
	// Opening another stream scans the registry and takes the evidence.
	c.noteStreamOpened(cs, targets[0])
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired below the dry threshold")
	}
	// A fifth dry stream ends after the close age with nothing down.
	e := c.noteStreamOpened(cs, targets[1])
	e.opened = time.Now().Add(-streamWatchDryCloseAge - time.Second)
	e.up.Store(512)
	c.noteStreamEnded(e)
	if c.currentStreams() != nil {
		t.Fatal("dry opens did not rotate the token")
	}
	if !strings.Contains(logs.String(), "无下行新连接5条") {
		t.Fatalf("dry evidence not logged: %q", logs.String())
	}
}

// Dry candidates that never wrote (idle push connections) or that did
// receive downlink are not evidence.
func TestStreamWatchdogDryGuards(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	for i := 0; i < streamWatchDry+3; i++ {
		e := c.noteStreamOpened(cs, "142.251.153.7:443")
		e.opened = time.Now().Add(-streamWatchDryAge - time.Second)
		if i%2 == 0 {
			e.down.Store(100) // got bytes: not dry
			e.up.Store(512)
		} // else never wrote: idle, not dry
		c.noteStreamEnded(e)
	}
	c.noteStreamOpened(cs, "149.154.175.52:443") // trigger a scan
	if c.currentStreams() != cs {
		t.Fatal("watchdog fired on idle/answered streams")
	}
}

func TestShouldProbeAfterGap(t *testing.T) {
	now := time.Now()
	if shouldProbeAfterGap(time.Time{}, now) || rotateFirstAfterGap(time.Time{}, now) {
		t.Fatal("zero last tick probed")
	}
	if shouldProbeAfterGap(now.Add(-10*time.Second), now) {
		t.Fatal("a ten-second gap probed")
	}
	// Short freeze: probe first, keep a possibly-live token.
	if !shouldProbeAfterGap(now.Add(-time.Minute), now) {
		t.Fatal("a one-minute gap did not probe")
	}
	if rotateFirstAfterGap(now.Add(-time.Minute), now) {
		t.Fatal("a one-minute gap rotated before probing")
	}
	// Long freeze past streamIdle: server idle-closed the old token,
	// rotate before probing.
	if !rotateFirstAfterGap(now.Add(-streamIdle-time.Second), now) {
		t.Fatal("a freeze past streamIdle did not rotate first")
	}
}

// fakeProbeConn answers a DNS-over-TCP query with a minimal response, or
// fails, per the opener's script.
func fakeProbeOpener(t *testing.T, answer map[string]bool) func(*clientStreams, string) (net.Conn, error) {
	return func(_ *clientStreams, addr string) (net.Conn, error) {
		if !answer[addr] {
			return nil, errors.New("stream: reset")
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(server, hdr[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(server, q); err != nil {
				return
			}
			resp := make([]byte, 12) // DNS header only is enough for the probe
			out := make([]byte, 2)
			binary.BigEndian.PutUint16(out, uint16(len(resp)))
			_, _ = server.Write(append(out, resp...))
		}()
		return client, nil
	}
}

func TestProbeStreamsSuccessKeepsToken(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	// First target down, second answers: no rotation.
	c.probeStreamsWith("test", false, fakeProbeOpener(t, map[string]bool{streamProbeTargets[1]: true}))
	if c.currentStreams() != cs {
		t.Fatal("probe rotated a live connection")
	}
	if !strings.Contains(logs.String(), "stream 探活成功") {
		t.Fatalf("probe success not logged: %q", logs.String())
	}
	// Cooldown: an immediate second probe does not run, and says so
	// instead of returning silently.
	logs.Reset()
	c.probeStreamsWith("test", false, fakeProbeOpener(t, map[string]bool{}))
	if c.currentStreams() != cs || !strings.Contains(logs.String(), "stream 探活冷却中") ||
		strings.Contains(logs.String(), "探活失败") {
		t.Fatalf("probe ran inside its cooldown, or skipped silently: %q", logs.String())
	}
}

func TestProbeStreamsFailureRotatesAndReprobes(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	// The zombie connection answers nothing; its successor does.
	open := func(got *clientStreams, addr string) (net.Conn, error) {
		if got == cs {
			return nil, errors.New("stream: reset")
		}
		return fakeProbeOpener(t, map[string]bool{addr: true})(got, addr)
	}
	c.probeStreamsWith("test", false, open)
	cs2 := c.currentStreams()
	if cs2 == nil || cs2 == cs || cs2.token == cs.token {
		t.Fatal("probe failure did not rotate to a new token")
	}
	waitDone(t, cs)
	if !strings.Contains(logs.String(), "stream 探活失败") ||
		!strings.Contains(logs.String(), "stream 换 token 后探活成功") {
		t.Fatalf("probe rotation not logged: %q", logs.String())
	}
	// Probe resets must not feed the passive watchdog.
	c.health.mu.Lock()
	resets := len(c.health.resetEvents)
	c.health.mu.Unlock()
	if resets != 0 {
		t.Fatalf("probe resets counted by watchdog: %d", resets)
	}
}

// Short freeze, both tokens dead: ultimate fallback requests a core
// rebuild once; the cooldown blocks a second request.
func TestProbeStreamsDoubleFailureRequestsCoreRestart(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	var restarts atomic.Int32
	c.health.restartRequest = func(string) { restarts.Add(1) }
	cs := c.streamConn()
	c.probeStreamsWith("test", false, fakeProbeOpener(t, map[string]bool{}))
	cs2 := c.currentStreams()
	if cs2 == nil || cs2 == cs {
		t.Fatal("double probe failure should keep the fresh connection until the app rebuilds")
	}
	if restarts.Load() != 1 {
		t.Fatalf("double failure did not request core restart: %d", restarts.Load())
	}
	if !strings.Contains(logs.String(), "终极保底") {
		t.Fatalf("ultimate fallback not logged: %q", logs.String())
	}
	// Cooldown: bypass the probe cooldown, fail again, no second rebuild.
	c.health.mu.Lock()
	c.health.lastProbe = time.Now().Add(-streamProbeCooldown - time.Second)
	c.health.mu.Unlock()
	c.probeStreamsWith("test", false, fakeProbeOpener(t, map[string]bool{}))
	if restarts.Load() != 1 {
		t.Fatalf("core restart requested inside its cooldown: %d", restarts.Load())
	}
	if !strings.Contains(logs.String(), "终极保底冷却中") {
		t.Fatalf("restart cooldown not logged: %q", logs.String())
	}
}

// Long freeze: the old token is rotated away without being probed, the
// fresh token is verified, and no core restart is needed when it answers.
func TestProbeStreamsLongFreezeRotatesFirst(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	var restarts atomic.Int32
	c.health.restartRequest = func(string) { restarts.Add(1) }
	cs := c.streamConn()
	var oldProbed atomic.Bool
	open := func(got *clientStreams, addr string) (net.Conn, error) {
		if got == cs {
			oldProbed.Store(true)
			return nil, errors.New("stream: reset")
		}
		return fakeProbeOpener(t, map[string]bool{addr: true})(got, addr)
	}
	c.probeStreamsWith("test", true, open)
	if oldProbed.Load() {
		t.Fatal("long freeze probed the stale token before rotating")
	}
	cs2 := c.currentStreams()
	if cs2 == nil || cs2 == cs || cs2.token == cs.token {
		t.Fatal("long freeze did not rotate to a new token")
	}
	waitDone(t, cs)
	if restarts.Load() != 0 {
		t.Fatal("core restart requested despite fresh token answering")
	}
	if !strings.Contains(logs.String(), "不探旧 token 直接换新 token") ||
		!strings.Contains(logs.String(), "换 token 后探活成功") {
		t.Fatalf("long-freeze rotation not logged: %q", logs.String())
	}
}

// Long freeze and the fresh token is dead too: straight to core rebuild,
// still without probing the old token.
func TestProbeStreamsLongFreezeFailureRequestsCoreRestart(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	var restarts atomic.Int32
	c.health.restartRequest = func(string) { restarts.Add(1) }
	cs := c.streamConn()
	var oldProbed atomic.Bool
	open := func(got *clientStreams, addr string) (net.Conn, error) {
		if got == cs {
			oldProbed.Store(true)
		}
		return nil, errors.New("stream: reset")
	}
	c.probeStreamsWith("test", true, open)
	if oldProbed.Load() {
		t.Fatal("long freeze probed the stale token before rotating")
	}
	if restarts.Load() != 1 {
		t.Fatalf("fresh-token failure did not request core restart: %d", restarts.Load())
	}
}

// Probe targets run in parallel: one hanging target does not delay the
// other's success to the probe timeout.
func TestProbeStreamDataParallel(t *testing.T) {
	open := func(addr string) (net.Conn, error) {
		if addr == streamProbeTargets[0] {
			client, server := net.Pipe()
			go func() { // swallow the query, never answer
				buf := make([]byte, 512)
				_, _ = server.Read(buf)
			}()
			return client, nil
		}
		return fakeProbeOpener(t, map[string]bool{addr: true})(nil, addr)
	}
	start := time.Now()
	target, err := probeStreamData(open)
	if err != nil || target != streamProbeTargets[1] {
		t.Fatalf("parallel probe = %q, %v", target, err)
	}
	if elapsed := time.Since(start); elapsed >= streamProbeTimeout {
		t.Fatalf("parallel probe took %s, hanging target delayed success", elapsed)
	} else {
		t.Logf("parallel probe success in %s (timeout %s)", elapsed, streamProbeTimeout)
	}
}

// paths lines must never print a 0ms round trip: known loss with no (or a
// stale) RTT sample is "measuring".
func TestDescribePathsNeverZeroMs(t *testing.T) {
	line := describePaths([]link.PathStat{
		{ID: 0, Active: true, Known: true, Loss: 0.01, MinRTT: 0},
		{ID: 1, Known: true, Loss: 0, MinRTT: 250 * time.Millisecond},
		{ID: 2, Known: false},
		{ID: 3, Active: true, Known: true, Loss: 0, MinRTT: 5 * time.Millisecond},
		{ID: 4, Known: true, Loss: 0, MinRTT: 10 * time.Millisecond},
	})
	if strings.Contains(line, " 0ms") || strings.Contains(line, "<1ms") || strings.Contains(line, " 5ms") {
		t.Fatalf("describePaths printed a fake RTT: %q", line)
	}
	if strings.Count(line, "measuring") != 3 || !strings.Contains(line, "250ms") || !strings.Contains(line, "10ms") {
		t.Fatalf("describePaths = %q", line)
	}
}

// Rotating the token ends every old stream, not a subset: all open
// streams fail, and the log reports how many were closed.
func TestRotateStreamsClosesAllOldStreams(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	const n = 6
	streams := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		st, err := cs.conn.Open("203.0.113.9:443")
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, st)
	}
	if !c.rotateStreams(cs) {
		t.Fatal("rotateStreams refused")
	}
	for i, st := range streams {
		_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := st.Read(make([]byte, 1)); err == nil {
			t.Fatalf("old stream %d still readable after rotation", i)
		}
	}
	// Close accounting is logged from the teardown goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "换 token 关闭旧 stream 连接 6 条") {
		if time.Now().After(deadline) {
			t.Fatalf("close count not logged: %q", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A stream opened after rotation is on the fresh token and unaffected.
	cs2 := c.streamConn()
	if cs2 == nil || cs2.token == cs.token {
		t.Fatal("no fresh token after rotation")
	}
	if _, err := cs2.conn.Open("203.0.113.9:443"); err != nil {
		t.Fatalf("fresh-token stream refused: %v", err)
	}
}

// The monotonic clock stands still while the device sleeps: a probe
// just before a long sleep is still inside its monotonic cooldown on
// wake, and must not swallow the wake probe. The wall-clock start
// recorded beside it says the cooldown ran out during the sleep.
func TestProbeCooldownWallClockBypass(t *testing.T) {
	now := time.Now()
	// Pure decision: awake gaps agree (no bypass), a slept-through
	// cooldown bypasses, no wall record never bypasses.
	if _, bypass := cooldownWallBypass(now.Add(-10*time.Second), now.Add(-10*time.Second).Round(0), now, streamProbeCooldown); bypass {
		t.Fatal("awake probe inside cooldown bypassed")
	}
	if gap, bypass := cooldownWallBypass(now.Add(-10*time.Second), now.Add(-2*time.Hour).Round(0), now, streamProbeCooldown); !bypass || gap < time.Hour {
		t.Fatalf("slept-through cooldown not bypassed: gap=%s bypass=%v", gap, bypass)
	}
	if _, bypass := cooldownWallBypass(now.Add(-10*time.Second), time.Time{}, now, streamProbeCooldown); bypass {
		t.Fatal("missing wall record bypassed")
	}
	if _, bypass := cooldownWallBypass(now.Add(-streamProbeCooldown-time.Second), now.Add(-2*time.Hour).Round(0), now, streamProbeCooldown); bypass {
		t.Fatal("expired monotonic cooldown reported as bypass")
	}

	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	// Probed moments ago by the monotonic clock, two hours ago by the
	// wall clock: the device slept between the probe and this wake.
	c.health.mu.Lock()
	c.health.lastProbe = time.Now()
	c.health.lastProbeWall = time.Now().Add(-2 * time.Hour).Round(0)
	c.health.mu.Unlock()
	c.probeStreamsWith("wake", false, fakeProbeOpener(t, map[string]bool{streamProbeTargets[0]: true}))
	if c.currentStreams() != cs {
		t.Fatal("wake probe rotated a live connection")
	}
	if !strings.Contains(logs.String(), "探活冷却被墙钟gap绕过") ||
		!strings.Contains(logs.String(), "stream 探活成功") {
		t.Fatalf("wake probe did not bypass the slept-through cooldown: %q", logs.String())
	}
	// The bypass re-arms both clocks: an immediate repeat is an ordinary
	// awake cooldown again, not another bypass.
	logs.Reset()
	c.probeStreamsWith("wake", false, fakeProbeOpener(t, map[string]bool{}))
	if c.currentStreams() != cs || !strings.Contains(logs.String(), "stream 探活冷却中") ||
		strings.Contains(logs.String(), "墙钟gap绕过") {
		t.Fatalf("probe after bypass not back under normal cooldown: %q", logs.String())
	}
}

// Same sleep, ultimate fallback: a restart requested before a long
// sleep must not swallow the post-wake request; awake, the cooldown
// still bounds rebuilds, and successful downlink clears it.
func TestRestartCooldownWallClockBypass(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	var restarts atomic.Int32
	c.health.restartRequest = func(string) { restarts.Add(1) }

	c.requestCoreRestart("test")
	if restarts.Load() != 1 {
		t.Fatalf("first restart request not sent: %d", restarts.Load())
	}
	c.requestCoreRestart("test")
	if restarts.Load() != 1 || !strings.Contains(logs.String(), "终极保底冷却中") {
		t.Fatalf("awake restart inside cooldown not blocked: %d %q", restarts.Load(), logs.String())
	}
	// Slept two hours since that request: monotonic cooldown remains,
	// wall cooldown is long past.
	c.health.mu.Lock()
	c.health.lastRestartWall = time.Now().Add(-2 * time.Hour).Round(0)
	c.health.mu.Unlock()
	logs.Reset()
	c.requestCoreRestart("wake")
	if restarts.Load() != 2 || !strings.Contains(logs.String(), "终极保底冷却被墙钟gap绕过") {
		t.Fatalf("post-sleep restart swallowed by pre-sleep cooldown: %d %q", restarts.Load(), logs.String())
	}
	// Successful downlink still clears the cooldown outright.
	c.noteStreamAlive()
	c.requestCoreRestart("test")
	if restarts.Load() != 3 {
		t.Fatalf("restart after successful downlink still cooled down: %d", restarts.Load())
	}
}

// Heat regression (2026-12-18, v0.1.9.6): downlink accounting ran on
// every Read/datagram under both mutexes with a full window rescan,
// and the dry registry was a map scanned whole on every open/reset
// whose idle/stale entries never left. The accounting is now atomic
// accumulation claimed once per kilobyte window, the registry a queue
// drained from the expired head, evidence capped, and ended
// idempotent. These bounds are what keep a connection burst from
// serialising the data plane behind the watchdog.
func TestStreamWatchdogAccountingBounded(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	targets := []string{"142.251.153.7:443", "91.108.56.137:443"}
	for i := 0; i < streamWatchResets-1; i++ {
		c.noteStreamReset(cs, targets[i%2])
	}
	// A long trickle of tiny reads accumulates without clearing and
	// without growing any slice.
	for i := 0; i < 2000; i++ {
		c.noteStreamDown(cs, 2) // 4000B total, under the threshold
	}
	c.health.mu.Lock()
	resets := len(c.health.resetEvents)
	c.health.mu.Unlock()
	if resets != streamWatchResets-1 || c.currentStreams() != cs {
		t.Fatalf("trickle cleared or fired: resets=%d", resets)
	}
	// Crossing kilobyte scale claims the window and clears once.
	c.noteStreamDown(cs, 200)
	c.health.mu.Lock()
	resets = len(c.health.resetEvents)
	pending := c.health.downWinBytes.Load()
	c.health.mu.Unlock()
	if resets != 0 || pending != 0 {
		t.Fatalf("kilobyte window not claimed/cleared: resets=%d pending=%d", resets, pending)
	}
	// Bytes off a replaced connection do not count for the successor.
	cs2 := &clientStreams{}
	for i := 0; i < 100; i++ {
		c.noteStreamDown(cs2, 100)
	}
	if got := c.health.downWinBytes.Load(); got != 0 {
		t.Fatalf("stale-connection downlink counted: %d", got)
	}
	// Reset storm inside the cooldown stays capped.
	for i := 0; i < 500; i++ {
		c.noteStreamReset(cs, targets[i%2])
	}
	c.health.mu.Lock()
	n := len(c.health.resetEvents)
	c.health.mu.Unlock()
	if n > streamWatchEvidenceCap {
		t.Fatalf("reset evidence unbounded: %d", n)
	}
}

func TestStreamWatchdogRegistryBoundedAndEndedIdempotent(t *testing.T) {
	var logs bytes.Buffer
	c := watchClient(&logs)
	defer c.closeStreams()
	cs := c.streamConn()
	// A burst of idle (never-wrote) and ended streams, all backdated
	// past the dry age: one scan must drain the whole registry, take
	// no dry evidence from them, and not fire.
	for i := 0; i < 300; i++ {
		e := c.noteStreamOpened(cs, "142.251.153.7:443")
		e.opened = time.Now().Add(-streamWatchDryAge - time.Second)
		if i%2 == 0 {
			c.noteStreamEnded(e)
			c.noteStreamEnded(e) // Read-error then Close: no double count
		}
	}
	c.noteStreamOpened(cs, "149.154.175.52:443") // triggers the scan
	c.health.mu.Lock()
	queued := len(c.health.openQ) - c.health.openHead
	dry := len(c.health.dryEvents)
	c.health.mu.Unlock()
	if queued > 1 {
		t.Fatalf("registry not drained by scan: %d entries left", queued)
	}
	if dry != 0 || c.currentStreams() != cs {
		t.Fatalf("idle/ended streams became dry evidence: dry=%d", dry)
	}
	// One dry stream ended repeatedly counts exactly once.
	e := c.noteStreamOpened(cs, "142.251.153.7:443")
	e.opened = time.Now().Add(-streamWatchDryCloseAge - time.Second)
	e.up.Store(512)
	for i := 0; i < 5; i++ {
		c.noteStreamEnded(e)
	}
	c.health.mu.Lock()
	dry = len(c.health.dryEvents)
	c.health.mu.Unlock()
	if dry != 1 {
		t.Fatalf("ended not idempotent: dry=%d", dry)
	}
}
