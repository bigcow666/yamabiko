// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// Reliable streams over a session (crypto.CapStream). The client takes an
// application's TCP connection where it starts and opens a stream for it; the
// server opens the TCP connection to where it was going and splices the two.
// The long way between them is the stream layer's: loss there is repaired by
// retransmission and the rate set by its own congestion control, so it is not
// the application's TCP, end to end across a lossy path, that sets the speed.
//
// A client's streams belong to a stream connection named by a token the client
// draws, not to a session: a re-handshake to the same server keeps them, and
// the server answers on whichever session the client last used.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	rstream "github.com/AFK-in-RL/tsubasa/internal/stream"
	"github.com/AFK-in-RL/tsubasa/link"
)

const (
	streamDialTimeout = 10 * time.Second
	streamIdle        = 2 * time.Minute  // a stream connection nothing has arrived on for this long is closed
	streamKeepalive   = 20 * time.Second // and its client pings it this often while streams are open

	resetDialFailed byte = 1
	resetTarget     byte = 3 // the target's connection failed or was reset
)

// ErrNoStreams says the session cannot carry streams: the server does not take
// them, or there is no session yet.
var ErrNoStreams = errors.New("relay: the server does not take streams")

// ---- server ----

type streamKey struct {
	key   *serverKey
	token uint32
}

const (
	segmentMaxLoss = 0.05 // packet loss above which batches go unsegmented
)

// serverStreams is one client's stream connection on a server.
type serverStreams struct {
	conn *rstream.Conn
	cur  atomic.Pointer[serverSession] // the session the client last sent a stream packet on

	// Used by the connection's goroutine alone, for SendBatch.
	batch *batchWriter
	wires [][]byte
	addrs []*net.UDPAddr
}

// onStream hands a stream packet to its client's stream connection, starting
// one for a token not seen before.
func (s *Server) onStream(ctx context.Context, ss *serverSession, ev link.Event) {
	if !s.cfg.Streams {
		return
	}
	k := streamKey{ss.key, ev.Token}
	s.streamMu.Lock()
	st := s.streamConns[k]
	s.streamMu.Unlock()
	if st == nil {
		st = s.newServerStreams(ctx, k, ss, ev.Token)
	}
	st.cur.Store(ss)
	st.conn.Receive(ev.Data)
}

// newServerStreams starts the stream connection for a token not seen before
// (or returns the one another packet just started).
func (s *Server) newServerStreams(ctx context.Context, k streamKey, ss *serverSession, token uint32) *serverStreams {
	var addr netip.Addr
	if peer, _ := ss.snapshot(); peer != nil {
		addr = peer.AddrPort().Addr().Unmap()
	}
	resume, level := s.recallPath(ss.key, addr, time.Now())
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	st := s.streamConns[k]
	if st == nil {
		if s.streamConns == nil {
			s.streamConns = make(map[streamKey]*serverStreams)
		}
		st = &serverStreams{batch: newBatchWriter(s.conn)}
		st.cur.Store(ss)
		var sendBatch func([][]byte) error
		if st.batch != nil {
			sendBatch = func(pkts [][]byte) error { return s.sendStreamBatch(st, token, pkts) }
		}
		st.conn = rstream.New(rstream.Config{
			Client:      false,
			Send:        func(p []byte) error { return s.sendStream(st, token, p) },
			SendBatch:   sendBatch,
			MaxPacket:   func() int { return st.cur.Load().link.MaxStreamPayload() },
			InitialRTT:  ss.link.MinRTT(),
			IdleTimeout: streamIdle,
			TailRepair:  !s.cfg.NoTailRepair,
			Resume:      resume,
			Logf:        s.cfg.logf,
		})
		s.streamConns[k] = st
		go s.acceptStreams(ctx, k, st)
		go s.watchPath(ss.key, addr, level, st.conn)
		traceStream(s.cfg.logf, fmt.Sprintf("to %v", addr), st.conn)
	}
	return st
}

func (s *Server) sendStream(st *serverStreams, token uint32, p []byte) error {
	ss := st.cur.Load()
	w, err := ss.link.EncodeStream(token, p)
	if err != nil {
		return err
	}
	ss.touch(0, nil)
	peer, _ := ss.snapshot()
	_, err = s.writeTo(ss, w, peer)
	return err
}

// sendStreamBatch seals stream packets and sends them in one system call.
func (s *Server) sendStreamBatch(st *serverStreams, token uint32, pkts [][]byte) error {
	ss := st.cur.Load()
	ss.touch(0, nil)
	peer, _ := ss.snapshot()
	st.wires, st.addrs = st.wires[:0], st.addrs[:0]
	var firstErr error
	for _, p := range pkts {
		w, err := ss.link.EncodeStream(token, p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		w, a := s.outbound(ss, w, peer)
		st.wires = append(st.wires, w)
		st.addrs = append(st.addrs, a)
	}
	// Segmented runs go only while the connection loses few packets: a run
	// is lost whole where a queueing discipline drops it or a burst takes
	// it, and on a path losing many, repairs and recovery count on packets
	// lost one by one (on a netem path losing a fifth, runs of 8 cost a tenth
	// of the rate and 64 kB responses' p90 went from 510 to 800 ms; at 1 %
	// they cost nothing measurable).
	if err := st.batch.write(st.wires, st.addrs, st.conn.PacketLoss() < segmentMaxLoss); err != nil {
		return err
	}
	if err := st.batch.takeRefusal(); err != nil {
		s.cfg.logf("UDP segmentation offload refused (%v): sending stream packets one message each", err)
	}
	clear(st.wires)
	clear(st.addrs)
	return firstErr
}

// acceptStreams opens the connection each new stream asks for, until the
// stream connection closes (idle, or the server stopping).
func (s *Server) acceptStreams(ctx context.Context, k streamKey, st *serverStreams) {
	stop := context.AfterFunc(ctx, func() { st.conn.Close() })
	defer stop()
	for {
		str, err := st.conn.Accept(ctx)
		if err != nil {
			break
		}
		go s.serveStream(ctx, str)
	}
	st.conn.Close()
	s.streamMu.Lock()
	if s.streamConns[k] == st {
		delete(s.streamConns, k)
	}
	s.streamMu.Unlock()
}

func (s *Server) serveStream(ctx context.Context, str *rstream.Stream) {
	if target, ok := strings.CutPrefix(str.Addr(), udpPrefix); ok {
		s.serveUDP(ctx, str, target)
		return
	}
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.streamDial
	if dial == nil {
		dial = dialStreamTarget
	}
	conn, err := dial(dctx, str.Addr())
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	spliceStream(str, conn)
}

// udpPrefix opens a stream for datagrams to the address after it
// (crypto.CapDatagram).
const udpPrefix = "udp:"

// udpFlowIdle closes a UDP flow nothing has crossed for this long, either way:
// UDP never says it is done.
const udpFlowIdle = 2 * time.Minute

// serveUDP keeps a UDP socket to target for a stream opened to it, and
// carries datagrams between the two until the stream closes or the flow has
// been idle for udpFlowIdle.
func (s *Server) serveUDP(ctx context.Context, str *rstream.Stream, target string) {
	dctx, cancel := context.WithTimeout(ctx, streamDialTimeout)
	dial := s.udpDial
	if dial == nil {
		dial = dialUDPTarget
	}
	conn, err := dial(dctx, target)
	cancel()
	if err != nil {
		if n, due := s.streamFails.count(time.Now()); due {
			s.cfg.logf("%d stream connection(s) failed, the latest to %q: %v", n, str.Addr(), err)
		}
		str.Reset(resetDialFailed)
		return
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	idleFor := s.udpIdle
	if idleFor == 0 {
		idleFor = udpFlowIdle
	}
	idle := func() bool { return time.Since(time.Unix(0, last.Load())) >= idleFor }
	tick := min(idleFor/4, 10*time.Second)
	done := make(chan struct{})
	go func() { // target -> stream
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(tick))
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !idle() {
					continue
				}
				_ = str.Close() // the far end of the stream reads the end of the flow
				return
			}
			last.Store(time.Now().UnixNano())
			if err := str.SendDatagram(buf[:n]); err != nil && !errors.Is(err, rstream.ErrDatagramTooLarge) {
				return
			}
		}
	}()
	for { // stream -> target
		_ = str.SetReadDeadline(time.Now().Add(tick))
		p, err := str.ReadDatagram()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !idle() {
				continue
			}
			break
		}
		last.Store(time.Now().UnixNano())
		_, _ = conn.Write(p) // a datagram the target's host refuses is lost, as UDP's are
	}
	_ = conn.Close()
	_ = str.Close()
	<-done
}

// dialUDPTarget is dialStreamTarget for UDP: the server's own loopback,
// link-local and unspecified addresses are refused here too.
func dialUDPTarget(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: streamDialTimeout, Control: refuseLocalTarget}
	return d.DialContext(ctx, "udp", addr)
}

// dialStreamTarget connects where a stream asks to go, resolving names here at
// the server. It will not connect to the server's own loopback, link-local or
// unspecified addresses: a stream is someone else's request, and those are the
// server's private business.
func dialStreamTarget(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: streamDialTimeout, Control: refuseLocalTarget}
	return d.DialContext(ctx, "tcp", addr)
}

func refuseLocalTarget(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if a.IsLoopback() || a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return fmt.Errorf("refusing a stream to %v", a)
	}
	return nil
}

// spliceStream copies both ways between a stream and a TCP connection,
// passing a half-close on as one and an error as a reset.
func spliceStream(str *rstream.Stream, conn net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // stream -> target
		defer wg.Done()
		if _, err := io.Copy(conn, str); err != nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0) // the target sees a reset, as the stream was
			}
			_ = conn.Close()
			return
		}
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = conn.Close()
		}
	}()
	go func() { // target -> stream
		defer wg.Done()
		if _, err := io.Copy(str, conn); err != nil {
			str.Reset(resetTarget)
			return
		}
		_ = str.CloseWrite()
	}()
	wg.Wait()
	_ = str.Close()
	_ = conn.Close()
}

// closeStreams ends every stream connection (the server stopping).
func (s *Server) closeStreams() {
	s.streamMu.Lock()
	conns := make([]*serverStreams, 0, len(s.streamConns))
	for _, st := range s.streamConns {
		conns = append(conns, st)
	}
	s.streamMu.Unlock()
	for _, st := range conns {
		st.conn.Close()
	}
}

// ---- client ----

// clientStreams is a client's stream connection, bound to the server it was
// made with.
type clientStreams struct {
	conn   *rstream.Conn
	token  uint32
	server string
	// lastRecv is when a stream packet last arrived on this connection
	// (Unix nanoseconds), set at creation and refreshed by onStream. The
	// server closes its end after streamIdle with nothing arriving; if this
	// process was frozen (Doze) past that, the server has forgotten the
	// token, and reusing it would start a fresh server connection whose
	// packet numbers this end has already seen and drops as duplicates —
	// a zombie that never delivers and never idles out. So a connection
	// nothing has arrived on for streamIdle is replaced, token and all,
	// before it is used again.
	lastRecv atomic.Int64
}

// stale says nothing has arrived on the connection for longer than
// streamIdle, so the server has closed (or is about to close) its end.
func (cs *clientStreams) stale(now time.Time) bool {
	return now.Sub(time.Unix(0, cs.lastRecv.Load())) > streamIdle
}

// StreamsAvailable says whether the current session carries streams.
func (c *Client) StreamsAvailable() bool {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	return l != nil && l.Has(crypto.CapStream)
}

// DatagramsAvailable says whether the session carries UDP as datagrams on
// streams (crypto.CapDatagram).
func (c *Client) DatagramsAvailable() bool {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	return l != nil && l.Has(crypto.CapStream) && l.Has(crypto.CapDatagram)
}

// ErrDatagramTooLarge is what SendDatagram returns for a datagram that does
// not fit in one of the connection's packets: lost, as one past a path's MTU
// would be, and the flow goes on.
var ErrDatagramTooLarge = rstream.ErrDatagramTooLarge

// DatagramFlow is a stream opened to carry UDP (OpenUDP).
type DatagramFlow interface {
	SendDatagram(p []byte) error
	ReadDatagram() ([]byte, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// OpenUDP opens a stream for datagrams to addr (host:port), to which the
// server keeps a UDP socket.
func (c *Client) OpenUDP(addr string) (DatagramFlow, error) {
	if !c.DatagramsAvailable() {
		return nil, ErrNoStreams
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	f, err := cs.conn.Open(udpPrefix + addr)
	if err != nil {
		return nil, err
	}
	return &watchedFlow{DatagramFlow: f, c: c, cs: cs, e: c.noteStreamOpened(cs, addr)}, nil
}

// OpenStream opens a stream to addr (host:port), which the server connects to.
// It returns at once: what is written goes out with the request, and a target
// the server cannot reach shows as a reset on the first Read.
func (c *Client) OpenStream(addr string) (net.Conn, error) {
	if !c.StreamsAvailable() {
		return nil, ErrNoStreams
	}
	cs := c.streamConn()
	if cs == nil {
		return nil, ErrNoStreams
	}
	conn, err := cs.conn.Open(addr)
	if err != nil {
		return nil, err
	}
	return &watchedStream{Conn: conn, c: c, cs: cs, e: c.noteStreamOpened(cs, addr)}, nil
}

// StreamsOpen counts the streams open on the client's stream connection.
func (c *Client) StreamsOpen() int {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs == nil {
		return 0
	}
	select {
	case <-cs.conn.Done():
		return 0
	default:
	}
	return cs.conn.Stats().Streams
}

// streamCounters is the client stream connection's lost, tail-rebuilt and
// lately-lost-share figures, and its downlink account, for Stats. It peeks
// at the connection that is there and starts none.
func (c *Client) streamCounters() (lost, rebuilt uint64, loss float64, dlDirect, dlRecovered, dlMissing uint64) {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs == nil {
		return 0, 0, 0, 0, 0, 0
	}
	st := cs.conn.Stats()
	return st.Lost, st.TailRebuilt, st.PacketLoss, st.DlDirect, st.DlRecovered, st.DlMissing
}

// ---- stream watchdog and wake probe ----
//
// Two safety nets under the idle rotation in streamConn, for the zombie
// state where control traffic (probes, FEC, ACKs, resets) keeps lastRX and
// lastRecv fresh while no application byte ever comes down:
//
//   - Passive watchdog: two kinds of evidence that the data plane is
//     dead even though packets flow, either of which rotates the token.
//     Resets: streamWatchResets resets within streamWatchWindow spanning
//     at least streamWatchTargets distinct targets. Dry opens:
//     streamWatchDry new streams within streamWatchDryWindow, same target
//     spread, that wrote a request and got no downlink byte back (still
//     open past streamWatchDryAge, or closed/reset after
//     streamWatchDryCloseAge). Both require the window's total downlink
//     under streamWatchDownBytes: a trickle (a few hundred bytes off one
//     half-dead stream) must not clear the evidence — only downlink at
//     kilobyte scale proves the plane lives and clears the counts. The
//     distinct-target spread keeps one unreachable target (whose dial
//     failures also arrive as resets) from rotating the token, and a
//     cooldown keeps a genuinely unreachable set of targets from
//     rotating in a loop.
//   - Wake recovery: nothing runs while the process is frozen (no wake
//     lock, no scheduled wakeup). failoverLoop's 1s ticker notices the
//     freeze as a wall-clock tick gap on resume. A long gap (past
//     streamIdle) means the server has idle-closed the stream connection
//     and the old token is certainly stale, so it is rotated at once —
//     probing it first would only waste the probe timeout — and the fresh
//     token is then verified with a real stream dial carrying real
//     downlink bytes, not path RTT. A short gap may leave the token alive,
//     so it is probed first and rotated only on failure. Either way the
//     first app after unlock does not discover the zombie itself.
//   - Ultimate fallback: if the rotated token still cannot carry a byte,
//     token rotation alone is not self-healing, so the core logs
//     stream-zombie-restart and the app kills and rebuilds the whole TUN
//     core process (its existing fast rebuild path) — the same state a
//     manual proxy restart recreates. The passive watchdog escalates to
//     the same fallback on its second consecutive firing with zero
//     downlink. A cooldown on both sides bounds it to one rebuild per
//     streamRestartCooldown while the network or server is genuinely
//     unreachable; any successful downlink clears the core-side cooldown,
//     so a recovered-then-dead-again plane escalates at once. The probe
//     and restart cooldowns are measured on the monotonic clock, which
//     stands still while the device sleeps, so each also records its
//     wall-clock start: a wall gap past the cooldown bypasses it, or a
//     probe just before a long sleep would swallow the wake recovery.
const (
	streamWatchWindow   = 60 * time.Second
	streamWatchResets   = 6
	streamWatchCooldown = 60 * time.Second
	// streamWatchDryWindow bounds the dry-open evidence, and
	// streamWatchDownBytes is the downlink a window must carry before
	// it counts as proof of life: kilobyte scale, so a trickle off a
	// half-dead stream cannot clear the watchdog (the 2026-12-18 stall:
	// one Google stream delivered 1.5KB in 20 minutes while every new
	// stream got nothing, and each trickle byte reset the old count).
	streamWatchDryWindow   = 90 * time.Second
	streamWatchDry         = 5
	streamWatchTargets     = 2
	streamWatchDownBytes   = 4096
	streamWatchDryAge      = 20 * time.Second // open this long, wrote, no byte down: dry
	streamWatchDryCloseAge = 5 * time.Second  // closed/reset this old with no byte down: dry
	// streamProbeTimeout bounds one probe target; targets are probed in
	// parallel, so a dead plane is declared within this, not per target.
	streamProbeTimeout  = 2 * time.Second
	streamProbeCooldown = 60 * time.Second
	// streamProbeGap is the shortest freeze worth a wake probe; a gap
	// past streamIdle rotates the token before probing (see above).
	streamProbeGap = 30 * time.Second
	// streamRestartCooldown bounds ultimate-fallback core rebuilds: long
	// enough that a genuinely unreachable server/target set cannot make
	// the app rebuild in a loop, short enough that a wake probe or
	// watchdog firing a couple of minutes later retries the full
	// recovery instead of only rotating tokens forever.
	streamRestartCooldown = 2 * time.Minute
)

// streamProbeTargets are dialled through a stream for the wake probe: DNS
// over TCP, a tiny deterministic request/response. Either answering proves
// the data plane; both failing is what rotates the token, so one target
// being down does not.
var streamProbeTargets = []string{"1.1.1.1:53", "8.8.8.8:53"}

// watchEvent is one piece of watchdog evidence against a target.
type watchEvent struct {
	at     time.Time
	target string
}

// watchEntry tracks one open stream for dry-open evidence.
type watchEntry struct {
	cs      *clientStreams
	target  string
	opened  time.Time
	up      atomic.Uint64
	down    atomic.Uint64
	counted atomic.Bool // dry evidence already taken from this entry
	ended   atomic.Bool // noteStreamEnded already ran for this entry
}

type streamHealth struct {
	mu          sync.Mutex
	resetEvents []watchEvent
	dryEvents   []watchEvent
	// openQ is the dry-candidate registry in open order. Entries leave
	// it only from the head, once past streamWatchDryAge, so a scan
	// costs O(expired) amortised instead of O(open) per new stream or
	// reset, and idle/stale entries cannot accumulate without bound:
	// every entry is dropped by the first scan after its dry age,
	// whatever state it ended in. Guarded by mu.
	openQ    []*watchEntry
	openHead int
	// Downlink proof-of-life accounting is lock-free: noteStreamDown
	// runs on every stream Read and every datagram, so it must not
	// take mu (or streamMu), append to a slice, or rescan a window —
	// under a connection burst that serialised every downlink read in
	// the process behind one mutex and rescanned up to
	// streamWatchDownBytes of trickle events per read. It only adds to
	// downWinBytes; the goroutine that crosses streamWatchDownBytes
	// claims the total and clears the evidence under mu, once per
	// kilobyte-scale window. downWinStart (Unix nano, 0 = no window)
	// bounds the accumulation to streamWatchDryWindow; expiry is
	// applied in evaluateLocked, off the read path.
	downCS       atomic.Pointer[clientStreams]
	downWinStart atomic.Int64
	downWinBytes atomic.Uint64
	lastFired    time.Time
	lastProbe    time.Time
	lastRestart  time.Time
	// Wall-clock twins of lastProbe/lastRestart (monotonic reading
	// stripped). The monotonic clock does not advance while the device
	// sleeps, so a probe just before a long sleep would still be "in
	// cooldown" on wake and swallow the wake probe that exists to
	// recover from exactly that sleep. When the wall gap since the
	// last probe/restart exceeds the cooldown while the monotonic gap
	// does not, the difference was sleep (or a clock step) and the
	// cooldown is bypassed; awake, the two gaps agree and the cooldown
	// means what it always meant.
	lastProbeWall   time.Time
	lastRestartWall time.Time
	watchFires      int // consecutive watchdog rotations with zero downlink since
	probing         atomic.Bool
	restarting      atomic.Bool
	// Test hooks; nil in production. restartRequest replaces emitting the
	// stream-zombie-restart marker, runAsync replaces `go` for watchdog
	// escalation (which must not block the app Read that counted the
	// reset).
	restartRequest func(reason string)
	runAsync       func(func())
}

// watchedStream reports a stream's downlink bytes and its reset (once) to
// the watchdog, and carries its watchEntry for dry-open evidence. Errors
// pass through unwrapped, so "stream: reset" stays recognisable upstream
// (connlog classifies it as stream重置).
type watchedStream struct {
	net.Conn
	c       *Client
	cs      *clientStreams
	e       *watchEntry
	counted atomic.Bool
}

func (w *watchedStream) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if n > 0 {
		w.e.down.Add(uint64(n))
		w.c.noteStreamDown(w.cs, n)
	}
	if err != nil {
		if errors.Is(err, rstream.ErrReset) && w.counted.CompareAndSwap(false, true) {
			w.c.noteStreamReset(w.cs, w.e.target)
		}
		w.c.noteStreamEnded(w.e)
	}
	return n, err
}

func (w *watchedStream) Write(b []byte) (int, error) {
	n, err := w.Conn.Write(b)
	if n > 0 {
		w.e.up.Add(uint64(n))
	}
	return n, err
}

func (w *watchedStream) Close() error {
	w.c.noteStreamEnded(w.e)
	return w.Conn.Close()
}

func (w *watchedStream) CloseWrite() error {
	if cw, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return w.Conn.Close()
}

type watchedFlow struct {
	DatagramFlow
	c       *Client
	cs      *clientStreams
	e       *watchEntry
	counted atomic.Bool
}

func (w *watchedFlow) ReadDatagram() ([]byte, error) {
	p, err := w.DatagramFlow.ReadDatagram()
	if len(p) > 0 {
		w.e.down.Add(uint64(len(p)))
		w.c.noteStreamDown(w.cs, len(p))
	}
	if err != nil {
		if errors.Is(err, rstream.ErrReset) && w.counted.CompareAndSwap(false, true) {
			w.c.noteStreamReset(w.cs, w.e.target)
		}
		w.c.noteStreamEnded(w.e)
	}
	return p, err
}

func (w *watchedFlow) SendDatagram(p []byte) error {
	err := w.DatagramFlow.SendDatagram(p)
	if err == nil {
		w.e.up.Add(uint64(len(p)))
	}
	return err
}

func (w *watchedFlow) Close() error {
	w.c.noteStreamEnded(w.e)
	return w.DatagramFlow.Close()
}

func (c *Client) currentStreams() *clientStreams {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	return c.streams
}

// rotateStreams ends the current stream connection so the next stream opened
// starts a new token. With expect set it only rotates that connection, so a
// late signal from an already-replaced connection cannot kill its successor.
func (c *Client) rotateStreams(expect *clientStreams) bool {
	c.streamMu.Lock()
	cs := c.streams
	if cs == nil || (expect != nil && cs != expect) {
		c.streamMu.Unlock()
		return false
	}
	c.streams = nil
	c.streamMu.Unlock()
	// Do not wait on the old connection's teardown: the successor starts
	// now, the zombie's streams fail in the background (their resets are
	// ignored, the current connection is no longer theirs). The count
	// logs how many old streams were ended, so a partial close is
	// visible instead of assumed.
	go func() {
		n := cs.conn.Close()
		c.cfg.logf("换 token 关闭旧 stream 连接 %d 条 (全部失败, 应用收到 RST 后重连走新 token)", n)
	}()
	return true
}

// noteStreamOpened registers a new stream for dry-open evidence and
// scans the registry: streams opened earlier that wrote a request and
// still have no downlink past streamWatchDryAge become dry evidence
// here, since a hung stream itself generates no event to notice it by.
func (c *Client) noteStreamOpened(cs *clientStreams, target string) *watchEntry {
	e := &watchEntry{cs: cs, target: target, opened: time.Now()}
	if c.currentStreams() != cs {
		return e
	}
	now := e.opened
	h := &c.health
	h.downCS.Store(cs)
	h.mu.Lock()
	h.openQ = append(h.openQ, e)
	h.scanDryLocked(now)
	fire, evidence, fires := h.evaluateLocked(now)
	h.mu.Unlock()
	if fire {
		c.fireWatchdog(cs, evidence, fires)
	}
	return e
}

// noteStreamEnded takes dry evidence from a stream that ended (closed,
// reset, EOF) having written a request and received nothing, and drops
// it from the registry. Idempotent per entry.
func (c *Client) noteStreamEnded(e *watchEntry) {
	// Read-error then Close (and repeated Close) all land here; only
	// the first may count evidence or evaluate. The ended mark is set
	// even for a replaced connection's streams, so the registry scan
	// can drop them instead of leaking them past every rotation.
	if e == nil || !e.ended.CompareAndSwap(false, true) {
		return
	}
	if c.currentStreams() != e.cs {
		return
	}
	now := time.Now()
	h := &c.health
	h.mu.Lock()
	if e.down.Load() == 0 && e.up.Load() > 0 &&
		now.Sub(e.opened) >= streamWatchDryCloseAge &&
		e.counted.CompareAndSwap(false, true) {
		h.dryEvents = appendWatch(h.dryEvents, watchEvent{now, e.target})
	}
	fire, evidence, fires := h.evaluateLocked(now)
	h.mu.Unlock()
	if fire {
		c.fireWatchdog(e.cs, evidence, fires)
	}
}

// streamWatchEvidenceCap bounds each evidence slice. The thresholds
// are 6 resets / 5 dry opens across 2 targets, so keeping the newest
// 32 loses nothing the decision can use, and a reset storm inside the
// cooldown cannot grow the slices (or the per-evaluate scans) without
// bound.
const streamWatchEvidenceCap = 32

func appendWatch(events []watchEvent, e watchEvent) []watchEvent {
	if len(events) >= streamWatchEvidenceCap {
		copy(events, events[len(events)-streamWatchEvidenceCap+1:])
		events = events[:streamWatchEvidenceCap-1]
	}
	return append(events, e)
}

// scanDryLocked converts long-open zero-downlink streams that wrote a
// request into dry evidence, once each. The registry is in open
// order, so only the expired head is walked; entries still inside
// their dry age stop the scan. Every expired entry leaves the queue
// whatever its state — answered, idle-never-wrote, ended, or from a
// replaced connection — so the registry is bounded by the streams
// opened within one dry age plus one burst, never by session length.
func (h *streamHealth) scanDryLocked(now time.Time) {
	for h.openHead < len(h.openQ) {
		e := h.openQ[h.openHead]
		if now.Sub(e.opened) < streamWatchDryAge {
			break
		}
		h.openQ[h.openHead] = nil
		h.openHead++
		if e.ended.Load() || e.down.Load() > 0 || e.up.Load() == 0 {
			continue // ended, proved itself, or idle: not dry evidence
		}
		if e.counted.CompareAndSwap(false, true) {
			h.dryEvents = appendWatch(h.dryEvents, watchEvent{now, e.target})
		}
	}
	if h.openHead == len(h.openQ) {
		h.openQ, h.openHead = h.openQ[:0], 0
	} else if h.openHead >= 1024 {
		copy(h.openQ, h.openQ[h.openHead:])
		h.openQ, h.openHead = h.openQ[:len(h.openQ)-h.openHead], 0
	}
}

func pruneWatch(events []watchEvent, now time.Time, window time.Duration) []watchEvent {
	cut := now.Add(-window)
	i := 0
	for i < len(events) && events[i].at.Before(cut) {
		i++
	}
	return events[i:]
}

// distinctTargets counts distinct targets up to limit, allocation
// free: the fire decision only needs to know whether the spread
// reached streamWatchTargets, and it runs on every evaluate.
func distinctTargets(events []watchEvent, limit int) int {
	if len(events) == 0 {
		return 0
	}
	first := events[0].target
	for _, e := range events[1:] {
		if e.target != first {
			if limit <= 2 {
				return 2
			}
			break
		}
	}
	if limit <= 2 {
		return 1
	}
	seen := make(map[string]struct{}, len(events))
	for _, e := range events {
		seen[e.target] = struct{}{}
		if len(seen) >= limit {
			return len(seen)
		}
	}
	return len(seen)
}

// evaluateLocked prunes the evidence windows and decides whether the
// watchdog fires. It does not fire on meaningful downlink in the dry
// window (that clears the evidence instead), inside the cooldown, or
// on evidence from a single target. On firing it consumes the
// evidence and returns a log-ready summary of it.
func (h *streamHealth) evaluateLocked(now time.Time) (fire bool, evidence string, fires int) {
	h.resetEvents = pruneWatch(h.resetEvents, now, streamWatchWindow)
	h.dryEvents = pruneWatch(h.dryEvents, now, streamWatchDryWindow)
	// Downlink window expiry lives here, off the read path: a trickle
	// accumulated past the window is discarded, so only kilobyte
	// scale inside one window ever clears evidence (in
	// noteStreamDown's claim path). A total at/over the threshold
	// here means the claim is in flight on another goroutine; either
	// way the plane just proved itself, so do not fire.
	if start := h.downWinStart.Load(); start != 0 &&
		now.UnixNano()-start > int64(streamWatchDryWindow) {
		h.downWinBytes.Store(0)
		h.downWinStart.Store(0)
	}
	down := h.downWinBytes.Load()
	if down >= streamWatchDownBytes {
		return false, "", 0
	}
	resetFire := len(h.resetEvents) >= streamWatchResets &&
		distinctTargets(h.resetEvents, streamWatchTargets) >= streamWatchTargets
	dryFire := len(h.dryEvents) >= streamWatchDry &&
		distinctTargets(h.dryEvents, streamWatchTargets) >= streamWatchTargets
	if !resetFire && !dryFire {
		return false, "", 0
	}
	if now.Sub(h.lastFired) < streamWatchCooldown {
		return false, "", 0
	}
	evidence = fmt.Sprintf("重置%d次/%s(%d个目标) 无下行新连接%d条/%s(%d个目标) 窗口下行%dB(<%dB)",
		len(h.resetEvents), streamWatchWindow, distinctTargets(h.resetEvents, streamWatchEvidenceCap),
		len(h.dryEvents), streamWatchDryWindow, distinctTargets(h.dryEvents, streamWatchEvidenceCap),
		down, streamWatchDownBytes)
	h.lastFired = now
	h.resetEvents, h.dryEvents = nil, nil
	h.watchFires++
	return true, evidence, h.watchFires
}

// fireWatchdog rotates the token on watchdog evidence and escalates to
// the ultimate fallback on a consecutive recurrence, exactly as a
// manual node switch rebuilds the session.
func (c *Client) fireWatchdog(cs *clientStreams, evidence string, fires int) {
	if !c.rotateStreams(cs) {
		return
	}
	c.cfg.logf("stream 看门狗触发: %s, 换新 token 重建 stream 连接", evidence)
	if fires >= 2 {
		// Rotating the token already failed to revive the plane
		// once; do not rotate forever. Escalate to a full session
		// re-handshake, off the caller's goroutine.
		c.cfg.logf("stream 看门狗连续第%d次触发且无有意义下行, 升级终极保底整重启", fires)
		run := c.health.runAsync
		if run == nil {
			run = func(f func()) { go f() }
		}
		run(func() { c.requestCoreRestart("看门狗连续触发且无有意义下行") })
	}
}

// noteStreamDown accounts downlink bytes toward proof of life. It is
// on every stream Read and every datagram, so the common path is
// three atomic operations: no mutex, no slice append, no window
// rescan, no clock read. Only the goroutine whose addition crosses
// streamWatchDownBytes claims the window total (Swap) and clears the
// evidence under mu — once per kilobyte-scale window, however many
// reads it took. A trickle below the threshold just accumulates and
// clears nothing, exactly as the windowed slice did.
func (c *Client) noteStreamDown(cs *clientStreams, n int) {
	h := &c.health
	if cur := h.downCS.Load(); cur != cs {
		// Reads only happen on streams noteStreamOpened registered,
		// which stores cs; a nil slot is the direct-call/test path.
		// Bytes off a replaced connection never count for its
		// successor.
		if cur != nil || !h.downCS.CompareAndSwap(nil, cs) {
			return
		}
	}
	if h.downWinStart.Load() == 0 {
		h.downWinStart.CompareAndSwap(0, time.Now().UnixNano())
	}
	if h.downWinBytes.Add(uint64(n)) < streamWatchDownBytes {
		return
	}
	if h.downWinBytes.Swap(0) < streamWatchDownBytes {
		return // another goroutine claimed this window
	}
	h.downWinStart.Store(0)
	// Kilobyte-scale downlink in the window: the plane lives.
	h.mu.Lock()
	h.resetEvents, h.dryEvents = nil, nil
	h.watchFires = 0
	h.lastRestart = time.Time{}
	h.lastRestartWall = time.Time{}
	h.mu.Unlock()
}

// noteStreamAlive records proof the data plane carries bytes (a probe
// answer): watchdog counting restarts, and the escalation cooldown
// clears so a plane that recovered and died again escalates without
// waiting it out. Ordinary stream reads go through noteStreamDown,
// where a trickle does not clear anything.
func (c *Client) noteStreamAlive() {
	h := &c.health
	h.downWinBytes.Store(0)
	h.downWinStart.Store(0)
	h.mu.Lock()
	h.resetEvents, h.dryEvents = nil, nil
	h.watchFires = 0
	h.lastRestart = time.Time{}
	h.lastRestartWall = time.Time{}
	h.mu.Unlock()
}

func (c *Client) noteStreamReset(cs *clientStreams, target string) {
	if c.currentStreams() != cs {
		return
	}
	now := time.Now()
	h := &c.health
	h.mu.Lock()
	h.resetEvents = appendWatch(h.resetEvents, watchEvent{now, target})
	h.scanDryLocked(now)
	fire, evidence, fires := h.evaluateLocked(now)
	h.mu.Unlock()
	if fire {
		c.fireWatchdog(cs, evidence, fires)
	}
}

// shouldProbeAfterGap says a tick gap means the process was frozen long
// enough for the stream connection to have gone zombie unnoticed, so the
// data plane gets checked on wake.
func shouldProbeAfterGap(lastTick, now time.Time) bool {
	return !lastTick.IsZero() && now.Sub(lastTick) > streamProbeGap
}

// rotateFirstAfterGap says the freeze outlasted streamIdle, so the server
// has idle-closed the stream connection and the old token is certainly
// stale: rotate before probing instead of spending a probe timeout
// proving the old token dead. A shorter gap probes first, preserving a
// possibly-live token and its streams.
func rotateFirstAfterGap(lastTick, now time.Time) bool {
	return !lastTick.IsZero() && now.Sub(lastTick) > streamIdle
}

// cooldownWallBypass reports whether a cooldown that the monotonic
// clock still counts as running has in wall time already run out:
// last is the monotonic-stamped moment the cooldown started, lastWall
// the same moment with the monotonic reading stripped. Awake the two
// gaps agree and this is false; after a sleep longer than the cooldown
// the wall gap alone exceeds it, and the recovery the cooldown would
// swallow is the one the sleep made necessary. A wall clock stepped
// forward has the same effect, bounded to one early probe or restart.
func cooldownWallBypass(last, lastWall, now time.Time, cooldown time.Duration) (wallGap time.Duration, bypass bool) {
	if lastWall.IsZero() {
		return 0, false
	}
	wallGap = now.Round(0).Sub(lastWall) // Round(0) strips the monotonic reading
	return wallGap, wallGap > cooldown && now.Sub(last) < cooldown
}

// probeStreams is the wake recovery with the real stream opener. Probe
// traffic bypasses the watchdog counters: its own verdict decides, and a
// probe reset must not feed the passive watchdog.
func (c *Client) probeStreams(reason string, rotateFirst bool) {
	if !c.StreamsAvailable() {
		return
	}
	c.probeStreamsWith(reason, rotateFirst, func(cs *clientStreams, addr string) (net.Conn, error) {
		return cs.conn.Open(addr)
	})
}

// probeStreamsWith is probeStreams with the opener injected for tests;
// the caller has checked streams are available. Timing: a long freeze
// rotates the token immediately and probes only the fresh one; a short
// freeze probes the existing token first. A failed fresh-token probe
// escalates to the ultimate fallback (core rebuild) at once. Cooldowns
// apply so a flapping network cannot loop probes or rebuilds.
func (c *Client) probeStreamsWith(reason string, rotateFirst bool, open func(*clientStreams, string) (net.Conn, error)) {
	cs := c.currentStreams()
	if cs == nil {
		return // no stream connection yet; the first open starts fresh anyway
	}
	h := &c.health
	if !h.probing.CompareAndSwap(false, true) {
		c.cfg.logf("stream 探活已在进行, 跳过重复触发 (%s)", reason)
		return
	}
	defer h.probing.Store(false)
	now := time.Now()
	h.mu.Lock()
	left := streamProbeCooldown - now.Sub(h.lastProbe)
	wallGap, bypass := cooldownWallBypass(h.lastProbe, h.lastProbeWall, now, streamProbeCooldown)
	if left <= 0 || bypass {
		h.lastProbe = now
		h.lastProbeWall = now.Round(0)
	}
	h.mu.Unlock()
	if left > 0 && !bypass {
		c.cfg.logf("stream 探活冷却中 (还剩%s), 跳过本次探活 (%s)", left.Round(time.Second), reason)
		return
	}
	if bypass {
		// Slept through the cooldown: the monotonic clock stood still
		// while the wall clock ran past it. This probe is the wake
		// recovery; do not let the pre-sleep probe swallow it.
		c.cfg.logf("stream 探活冷却被墙钟gap绕过 (墙钟已过%s, 单调钟冷却还剩%s, 疑长休眠), 继续探活 (%s)",
			wallGap.Round(time.Second), left.Round(time.Second), reason)
	}

	if rotateFirst {
		c.cfg.logf("stream 长休眠唤醒 (%s), 不探旧 token 直接换新 token 后探活验证", reason)
		if !c.rotateStreams(cs) {
			// Already replaced; probe the successor as the fresh token.
			cs = c.currentStreams()
			if cs == nil {
				c.requestCoreRestart(reason + ": 长休眠换 token 后无 stream 连接")
				return
			}
			c.probeFreshToken(reason, cs, open)
			return
		}
		cs2 := c.streamConn()
		if cs2 == nil {
			c.requestCoreRestart(reason + ": 长休眠换 token 后无 stream 连接")
			return
		}
		c.probeFreshToken(reason, cs2, open)
		return
	}

	start := time.Now()
	target, err := probeStreamData(func(addr string) (net.Conn, error) { return open(cs, addr) })
	if err == nil {
		c.noteStreamAlive()
		c.cfg.logf("stream 探活成功 target=%s 耗时=%s (%s)", target, time.Since(start).Round(time.Millisecond), reason)
		return
	}
	c.cfg.logf("stream 探活失败 (%s, %v), 换新 token 重探", reason, err)
	if !c.rotateStreams(cs) {
		return // already replaced; its successor gets judged by use/watchdog
	}
	cs2 := c.streamConn()
	if cs2 == nil {
		c.requestCoreRestart(reason + ": 换 token 后无 stream 连接")
		return
	}
	c.probeFreshToken(reason, cs2, open)
}

// probeFreshToken verifies a just-rotated token with real downlink; on
// failure the ultimate fallback fires immediately, no further probing.
func (c *Client) probeFreshToken(reason string, cs *clientStreams, open func(*clientStreams, string) (net.Conn, error)) {
	start := time.Now()
	target, err := probeStreamData(func(addr string) (net.Conn, error) { return open(cs, addr) })
	if err == nil {
		c.noteStreamAlive()
		c.cfg.logf("stream 换 token 后探活成功 target=%s 耗时=%s (%s)", target, time.Since(start).Round(time.Millisecond), reason)
		return
	}
	c.cfg.logf("stream 换 token 后探活仍失败 (%v), 升级终极保底整重启", err)
	c.requestCoreRestart(reason + ": 换 token 后探活仍失败")
}

// requestCoreRestart is the ultimate fallback: token rotation proved
// insufficient, so ask the app to kill and rebuild the whole TUN core
// process via the stream-zombie-restart log marker (the same channel as
// smart-dns-failed; the app's rebuildTunNow fast path). One request per
// streamRestartCooldown on this side, and the app enforces its own
// cooldown across rebuilds, so a genuinely unreachable network cannot
// loop rebuilds; a later wake probe or watchdog firing retries.
func (c *Client) requestCoreRestart(reason string) {
	h := &c.health
	if !h.restarting.CompareAndSwap(false, true) {
		c.cfg.logf("stream 终极保底已在进行, 跳过重复整重启请求 (%s)", reason)
		return
	}
	defer h.restarting.Store(false)
	now := time.Now()
	h.mu.Lock()
	left := streamRestartCooldown - now.Sub(h.lastRestart)
	wallGap, bypass := cooldownWallBypass(h.lastRestart, h.lastRestartWall, now, streamRestartCooldown)
	if left > 0 && !bypass {
		h.mu.Unlock()
		c.cfg.logf("stream 终极保底冷却中 (还剩%s), 跳过整重启 (%s); 冷却后探活/看门狗会再试", left.Round(time.Second), reason)
		return
	}
	h.lastRestart = now
	h.lastRestartWall = now.Round(0)
	hook := h.restartRequest
	h.mu.Unlock()
	if bypass {
		// Same sleep as the probe bypass above: a restart requested
		// before a long sleep must not swallow the post-wake one.
		c.cfg.logf("stream 终极保底冷却被墙钟gap绕过 (墙钟已过%s, 单调钟冷却还剩%s, 疑长休眠), 继续整重启 (%s)",
			wallGap.Round(time.Second), left.Round(time.Second), reason)
	}

	c.cfg.logf("stream 终极保底: %s, 请求 App 杀 TUN 子进程整重启重建", reason)
	if hook != nil {
		hook(reason)
		return
	}
	c.cfg.logf("stream-zombie-restart: %s", reason)
}

// probeStreamData dials every probe target through open in parallel
// until one answers a DNS-over-TCP query with downlink bytes; the first
// success wins and a dead plane is declared within one probe timeout,
// not one per target.
func probeStreamData(open func(string) (net.Conn, error)) (string, error) {
	type result struct {
		target string
		err    error
	}
	results := make(chan result, len(streamProbeTargets))
	for _, target := range streamProbeTargets {
		go func(target string) {
			results <- result{target, probeOneTarget(open, target)}
		}(target)
	}
	var lastErr error
	for range streamProbeTargets {
		r := <-results
		if r.err == nil {
			return r.target, nil
		}
		lastErr = r.err
	}
	return "", lastErr
}

func probeOneTarget(open func(string) (net.Conn, error), target string) error {
	conn, err := open(target)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(streamProbeTimeout))
	if _, err := conn.Write(dnsProbeQuery()); err != nil {
		return err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 { // a DNS response header at least
		return fmt.Errorf("probe %s: short response %d", target, n)
	}
	buf := make([]byte, min(n, 512))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	return nil
}

// dnsProbeQuery is a length-prefixed DNS-over-TCP A query for example.com.
func dnsProbeQuery() []byte {
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split("example.com", ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01) // root, A, IN
	out := make([]byte, 2, len(q)+2)
	binary.BigEndian.PutUint16(out, uint16(len(q)))
	return append(out, q...)
}

// streamConn returns the stream connection for the current server, starting
// one if there is none (or the one there was belongs to another server).
func (c *Client) streamConn() *clientStreams {
	server := c.currentServer().String()
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if c.streams != nil {
		select {
		case <-c.streams.conn.Done():
			c.streams = nil
		default:
			if c.streams.server == server && !c.streams.stale(time.Now()) {
				return c.streams
			}
			if c.streams.server == server {
				c.cfg.logf("stream 连接闲置超时换新 token (idle %s)", time.Since(time.Unix(0, c.streams.lastRecv.Load())).Round(time.Second))
			}
			if n := c.streams.conn.Close(); n > 0 { // another server knows nothing of these streams; a stale one the same server has forgotten
				c.cfg.logf("stream 连接替换关闭旧连接 %d 条", n)
			}
			c.streams = nil
		}
	}
	var tb [4]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil
	}
	cs := &clientStreams{token: binary.BigEndian.Uint32(tb[:]), server: server}
	cs.lastRecv.Store(time.Now().UnixNano())
	initRTT := time.Duration(0)
	c.mu.Lock()
	if c.link != nil {
		initRTT = c.link.MinRTT()
	}
	c.mu.Unlock()
	cs.conn = rstream.New(rstream.Config{
		Client:      true,
		Send:        func(p []byte) error { return c.sendStream(cs.token, p) },
		MaxPacket:   c.maxStreamPacket,
		InitialRTT:  initRTT,
		IdleTimeout: streamIdle,
		Keepalive:   streamKeepalive,
		TailRepair:  !c.cfg.NoTailRepair,
		Logf:        c.cfg.logf,
	})
	c.streams = cs
	traceStream(c.cfg.logf, "to the exit", cs.conn)
	return cs
}

func (c *Client) maxStreamPacket() int {
	c.mu.Lock()
	l := c.link
	c.mu.Unlock()
	if l == nil {
		return 0
	}
	return l.MaxStreamPayload()
}

func (c *Client) sendStream(token uint32, p []byte) error {
	c.mu.Lock()
	l, tun := c.link, c.tun
	c.lastTX = time.Now()
	c.mu.Unlock()
	if l == nil {
		return ErrNoStreams
	}
	w, err := l.EncodeStream(token, p)
	if err != nil {
		return err
	}
	c.up.Add(uint64(len(p)))
	_, err = tun.Write(w)
	return err
}

// onStream hands a stream packet from the server to the stream connection.
func (c *Client) onStream(ev link.Event) {
	c.streamMu.Lock()
	cs := c.streams
	c.streamMu.Unlock()
	if cs != nil && cs.token == ev.Token {
		cs.lastRecv.Store(time.Now().UnixNano())
		c.down.Add(uint64(len(ev.Data)))
		cs.conn.Receive(ev.Data)
	}
}

// streamsAfterHandshake keeps the stream connection on the new session: a ping
// on it tells the server where to answer now. A session with another server
// (failover), or one without streams, ends it. So does a connection nothing
// has arrived on for streamIdle (the process slept through the server's idle
// close): pinging it would revive the token server-side as a fresh connection
// whose packet numbers this end drops as duplicates, so it is ended here and
// the next stream opened starts a new token.
func (c *Client) streamsAfterHandshake() {
	server := c.currentServer().String()
	ok := c.StreamsAvailable()
	stale := false
	c.streamMu.Lock()
	cs := c.streams
	if cs != nil {
		stale = cs.stale(time.Now())
		if cs.server != server || !ok || stale {
			c.streams = nil
		}
	}
	c.streamMu.Unlock()
	if cs == nil {
		return
	}
	if cs.server != server || !ok || stale {
		if stale && cs.server == server && ok {
			c.cfg.logf("stream 连接闲置超时换新 token (idle %s, handshake)", time.Since(time.Unix(0, cs.lastRecv.Load())).Round(time.Second))
		}
		if n := cs.conn.Close(); n > 0 {
			c.cfg.logf("stream handshake 后关闭旧连接 %d 条", n)
		}
		return
	}
	cs.conn.Ping()
}

func (c *Client) closeStreams() {
	c.streamMu.Lock()
	cs := c.streams
	c.streams = nil
	c.streamMu.Unlock()
	if cs != nil {
		if n := cs.conn.Close(); n > 0 {
			c.cfg.logf("stream 关闭全部旧连接 %d 条", n)
		}
	}
}
