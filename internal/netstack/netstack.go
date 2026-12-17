// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package netstack is the native "direct" data plane for per-app routing. A
// gVisor userspace TCP/IP stack terminates the direct-bucket flows the router
// hands it (via Inject), then re-dials the real destination on a socket pinned
// to the physical NIC — bypassing the TUN — and splices bytes both ways.
//
// Only direct flows ever reach this stack: the TUN read loop classifies each
// packet (internal/approute) and injects only the direct ones here, while
// proxy/smart flows keep riding the tsubasa tunnel as raw IP (model B). That
// solves the Windows raw-socket limitation (you cannot send raw TCP there) the
// usual way: terminate, then dial bound to the interface
// (IP_UNICAST_IF on Windows, SO_BINDTODEVICE/SO_MARK on Linux).
package netstack

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
)

const nicID = 1

const maxMTU = 65535

// udpRelayIdle tears down a spliced UDP flow that has been silent this long. UDP
// never signals EOF, so without this every direct UDP flow (DNS, QUIC) would leak
// its two copy goroutines, gVisor endpoint and bound socket forever. Live flows
// (QUIC keepalives etc.) reset the timer on each packet.
//
// Five minutes, not one: long-lived UDP sessions that speak rarely (calls on
// hold, games, push channels) were reaped at sixty seconds of silence and had
// to reconnect. The cost is holding each silent flow longer — two goroutines,
// a gVisor endpoint, a bound socket and two 16 KiB copy buffers — bounded by
// how many distinct flows start inside the window; DNS churn is the bulk of
// it and each held flow is tens of kilobytes, not megabytes.
const udpRelayIdle = 5 * time.Minute

// Dialer opens the real outbound connection for a terminated direct flow. The
// production dialer pins the socket to the physical NIC so it bypasses the TUN;
// tests inject a fake.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Stats are the engine's counters for the control plane.
type Stats struct {
	TCP      uint64 `json:"tcp"`
	UDP      uint64 `json:"udp"`
	DialFail uint64 `json:"dial_fail"`
}

// Engine is a gVisor netstack that terminates and re-dials direct flows.
type Engine struct {
	stack     *stack.Stack
	ep        *channel.Endpoint
	dialer    Dialer
	out       func([]byte) error // write a stack-produced packet to the TUN
	dialTO    time.Duration
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex // serializes relay registration with Close
	relays    sync.WaitGroup
	closeOnce sync.Once
	connLog   atomic.Pointer[connLogger] // nil: no per-connection logging

	cTCP, cUDP, cDialFail atomic.Uint64
}

// New builds the engine. mtu is the TUN MTU; dialer opens NIC-bound outbound
// connections; out writes packets the stack produces (e.g. SYN-ACKs, data to
// the app) back to the TUN.
func New(mtu uint32, dialer Dialer, out func([]byte) error) (*Engine, error) {
	if err := validateMTU(mtu); err != nil {
		return nil, err
	}
	if dialer == nil {
		return nil, fmt.Errorf("netstack: outbound dialer is required")
	}
	if out == nil {
		return nil, fmt.Errorf("netstack: packet output is required")
	}
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol, ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol, udp.NewProtocol,
		},
	})
	ep := channel.New(512, mtu, "")
	keep := false
	defer func() {
		if !keep {
			ep.Close()
			s.Close()
		}
	}()
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, errf("create NIC", err)
	}
	// Accept packets for any address and route everything to our NIC, so the
	// stack will terminate connections to arbitrary destinations.
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return nil, errf("promiscuous", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return nil, errf("spoofing", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{stack: s, ep: ep, dialer: dialer, out: out, dialTO: 10 * time.Second, ctx: ctx, cancel: cancel}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, e.onTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, e.onUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	keep = true
	return e, nil
}

// Inject feeds a raw IP packet (read from the TUN) into the stack. Only direct
// flows should be injected.
func (e *Engine) Inject(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	e.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// Run pumps packets the stack produces out to the TUN until ctx is done. Call
// it in its own goroutine.
func (e *Engine) Run(ctx context.Context) {
	for {
		pkb := e.ep.ReadContext(ctx)
		if pkb == nil {
			return // ctx cancelled
		}
		buf := pkb.ToBuffer()
		_ = e.out(buf.Flatten())
		buf.Release()
		pkb.DecRef()
	}
}

// Close releases the stack.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.mu.Lock()
		e.cancel()
		e.mu.Unlock()
		e.ep.Close()
		e.stack.Close()
		e.relays.Wait()
	})
}

// Snapshot returns the engine counters.
func (e *Engine) Snapshot() Stats {
	return Stats{TCP: e.cTCP.Load(), UDP: e.cUDP.Load(), DialFail: e.cDialFail.Load()}
}

func (e *Engine) onTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true) // send RST
		return
	}
	r.Complete(false)
	go e.relay("tcp", gonet.NewTCPConn(&wq, ep), dstOf(id))
}

func (e *Engine) onUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return false
	}
	go e.relay("udp", gonet.NewUDPConn(&wq, ep), dstOf(id))
	return true
}

// relay dials the destination (bound to the physical NIC) and splices it with
// the terminated app connection.
func (e *Engine) relay(network string, app net.Conn, dst string) {
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		_ = app.Close()
		return
	}
	e.relays.Add(1)
	e.mu.Unlock()
	defer e.relays.Done()
	defer app.Close()
	// A panic in one flow's relay must not take the whole core (and, on
	// Android, the :tun process) down with it: log it and drop the flow.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[conn] relay panic 已兜底 %s %s: %v", network, dst, r)
		}
	}()
	stopApp := context.AfterFunc(e.ctx, func() { _ = app.Close() })
	defer stopApp()
	cl := e.connLog.Load()
	started := time.Now()
	ctx, cancel := context.WithTimeout(e.ctx, e.dialTO)
	remote, err := e.dialer.DialContext(ctx, network, dst)
	cancel()
	if err != nil {
		e.cDialFail.Add(1)
		cl.dialFailed(network, dst, err)
		return
	}
	defer remote.Close()
	stopRemote := context.AfterFunc(e.ctx, func() { _ = remote.Close() })
	defer stopRemote()
	if network == "udp" {
		e.cUDP.Add(1)
	} else {
		e.cTCP.Add(1)
	}
	cl.established(network, dst)
	idle := time.Duration(0)
	if network == "udp" {
		idle = udpRelayIdle
	}
	r := spliceStats(app, remote, idle)
	cl.closed(network, dst, started, r, e.ctx.Err() != nil)
}

// spliceResult is one spliced flow's outcome, for the connection log:
// bytes each way, which side finished first and with what, and when the
// last byte crossed (a UDP flow reaped after five silent minutes lived
// only until its last packet).
type spliceResult struct {
	up, down        int64 // app->remote, remote->app
	firstFromRemote bool
	firstErr        error
	lastActive      time.Time
}

// splice copies bytes in both directions until either side closes. When idle > 0
// (UDP) each direction uses an idle read deadline so a quiet flow is reaped, since
// UDP never signals EOF on its own; TCP (idle == 0) relies on EOF/CloseWrite.
// TCP has no idle timeout here: a silent long-lived connection stays up until
// a side closes it or the engine stops.
func splice(a, b net.Conn, idle time.Duration) { spliceStats(a, b, idle) }

func spliceStats(a, b net.Conn, idle time.Duration) spliceResult {
	type dirResult struct {
		fromRemote bool
		bytes      int64
		err        error
		lastActive time.Time
	}
	done := make(chan dirResult, 2)
	// Shared last-activity for the UDP idle reap: a flow is silent only
	// when BOTH directions are. Per-direction deadlines alone reaped a
	// flow whose application side said nothing for udpRelayIdle while
	// the far end was still streaming down.
	var sharedActive atomic.Int64
	sharedActive.Store(time.Now().UnixNano())
	cp := func(dst, src net.Conn, fromRemote bool) {
		var n int64
		var err error
		var last time.Time
		defer func() {
			if r := recover(); r != nil {
				log.Printf("[conn] splice panic 已兜底: %v", r)
				_ = a.Close()
				_ = b.Close()
				done <- dirResult{fromRemote, n, fmt.Errorf("panic: %v", r), last}
			}
		}()
		if idle > 0 {
			n, err, last = copyIdleStats(dst, src, idle, &sharedActive)
		} else {
			n, err = io.Copy(dst, src)
			if n > 0 {
				last = time.Now()
			}
			if err != nil {
				_ = a.Close()
				_ = b.Close()
				done <- dirResult{fromRemote, n, err, last}
				return
			}
		}
		// Unblock the other direction.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- dirResult{fromRemote, n, err, last}
	}
	go cp(a, b, true)  // remote -> app
	go cp(b, a, false) // app -> remote
	first := <-done
	second := <-done
	r := spliceResult{firstFromRemote: first.fromRemote, firstErr: first.err}
	for _, d := range []dirResult{first, second} {
		if d.fromRemote {
			r.down = d.bytes
		} else {
			r.up = d.bytes
		}
		if d.lastActive.After(r.lastActive) {
			r.lastActive = d.lastActive
		}
	}
	return r
}

// copyIdle copies src->dst, resetting an idle read deadline before each read so a
// flow that goes silent for idle is torn down (the caller then closes dst, which
// unblocks the opposite direction). One datagram per Read preserves UDP boundaries.
func copyIdle(dst, src net.Conn, idle time.Duration) {
	var shared atomic.Int64
	shared.Store(time.Now().UnixNano())
	copyIdleStats(dst, src, idle, &shared)
}

// sharedActive is the flow's last-activity instant across both
// directions: this direction's read deadline firing is a reap only when
// the other direction has also been silent for idle; otherwise the
// deadline extends to sharedActive+idle and the flow lives.
func copyIdleStats(dst, src net.Conn, idle time.Duration, sharedActive *atomic.Int64) (total int64, err error, lastActive time.Time) {
	// 16 KiB, not 64: silent flows are now held for udpRelayIdle (five
	// minutes), and two of these buffers ride every held flow. A datagram
	// larger than the buffer is truncated by the read; through a 1380-MTU
	// TUN and ordinary path MTUs that does not occur in practice.
	buf := make([]byte, 16*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, rerr := src.Read(buf)
		if n > 0 || rerr == nil { // zero-length UDP datagrams are still messages
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return total, werr, lastActive
			}
			total += int64(n)
			lastActive = time.Now()
			sharedActive.Store(lastActive.UnixNano())
		}
		if rerr != nil {
			if isTimeout(rerr) {
				if quiet := time.Since(time.Unix(0, sharedActive.Load())); quiet < idle {
					continue // the other direction is still alive
				}
			}
			return total, rerr, lastActive // EOF, idle timeout, or closed
		}
	}
}

// dstOf renders the destination a flow was opened to: in gVisor's forwarder the
// connection's LocalAddress/LocalPort is the address the app dialed.
func dstOf(id stack.TransportEndpointID) string {
	ip := net.IP(id.LocalAddress.AsSlice())
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(id.LocalPort)))
}

func errf(what string, e tcpip.Error) error {
	return &stackError{what: what, msg: e.String()}
}

type stackError struct{ what, msg string }

func (e *stackError) Error() string { return "netstack: " + e.what + ": " + e.msg }
