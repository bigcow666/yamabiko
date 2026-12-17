// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"encoding/binary"
	"errors"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
)

// streamRouter carries the TUN's new TCP connections as streams when the exit
// takes them: the connection ends here, in a userspace TCP stack (a
// netstack.Engine whose dialer opens streams), and the exit opens its own to
// the destination. The long way between is the stream layer's, repaired by
// retransmission at the stream layer's rate, not the application's TCP end to
// end across a lossy path.
//
// UDP flows go the same way when the exit takes datagrams (relay.OpenUDP): the
// engine ends each flow here and the exit keeps a socket to its destination;
// the datagrams between share the stream connection's congestion control and
// repairs, and are not sent again. DNS (port 53) stays in the tunnel, where
// the names desk reads the answers.
//
// A connection is placed when its first packet (for TCP, a SYN) is seen and
// stays where it was placed: one that began in the tunnel -- before this
// router, or while the session carried no streams -- goes on in the tunnel.
// ICMP and IPv6 with extension headers are the tunnel's as before; so are
// TCP and UDP when the config says (streams.tcp, streams.udp). It is the last
// router in the chain, so it only sees what the others leave for the tunnel.
type streamRouter struct {
	opener atomic.Pointer[openerBox] // set once the client exists
	engine injector
	tcp    bool // TCP goes as streams
	udp    bool // UDP goes as datagrams on streams

	mu        sync.Mutex
	flows     map[flowKey]*flowState
	lastSweep time.Time
	now       func() time.Time
}

type openerBox struct{ streamOpener }

type injector interface{ Inject(pkt []byte) }

type flowKey struct {
	src, dst netip.AddrPort
	udp      bool
}

type flowState struct {
	stream  bool
	verdict names.Verdict // the android router's placement; the stream router leaves it None
	closing bool
	last    time.Time
}

// datagramOpener is a transport that carries UDP as datagrams on streams.
type datagramOpener interface {
	DatagramsAvailable() bool
	OpenUDP(addr string) (relay.DatagramFlow, error)
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10

	flowIdle    = 30 * time.Minute // a connection silent this long is forgotten
	flowClosing = time.Minute      // and one that has sent FIN or RST, after this
	// A UDP flow's placement must outlive the engine's relay of it
	// (netstack udpRelayIdle, five minutes): forgetting the placement
	// first lets the next packet be re-placed — possibly the other way
	// — while the old relay still exists, splitting the flow.
	udpIdle   = 6 * time.Minute
	flowSweep = 30 * time.Second
)

func newStreamRouter(engine injector, tcp, udp bool) *streamRouter {
	return &streamRouter{engine: engine, tcp: tcp, udp: udp, flows: make(map[flowKey]*flowState), now: time.Now}
}

// setOpener gives the router the client that opens streams.
func (r *streamRouter) setOpener(o streamOpener) { r.opener.Store(&openerBox{o}) }

// placedOpener is an opener with more than one client behind it: openerTo is
// the one a connection to addr goes by, nil when there is none to carry it.
type placedOpener interface {
	openerTo(addr netip.Addr) relay.Transport
}

// available says whether a new connection to dst goes as a stream: whether
// the client that has it carries them.
func (r *streamRouter) available(udp bool, dst netip.Addr) bool {
	b := r.opener.Load()
	if b == nil {
		return false
	}
	var o any = b.streamOpener
	if p, ok := o.(placedOpener); ok {
		if o = p.openerTo(dst); o == nil {
			return false // nobody carries it: it goes on as a packet, to be refused
		}
	}
	if udp {
		d, ok := o.(datagramOpener)
		return r.udp && ok && d.DatagramsAvailable()
	}
	so, ok := o.(streamOpener)
	return r.tcp && ok && so.StreamsAvailable()
}

// DialContext opens a stream for a connection the engine terminated, or for
// datagrams for a UDP flow it did.
func (r *streamRouter) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	b := r.opener.Load()
	if b == nil {
		return nil, errors.New("yamabiko: no streams for " + network)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return b.OpenStream(addr)
	case "udp", "udp4", "udp6":
		if d, ok := b.streamOpener.(datagramOpener); ok {
			f, err := d.OpenUDP(addr)
			if err != nil {
				return nil, err
			}
			return &datagramConn{f: f, remote: addr}, nil
		}
	}
	return nil, errors.New("yamabiko: no streams for " + network)
}

func (r *streamRouter) RouteOutbound(pkt []byte) bool {
	k, flags, ok := tcpFlow(pkt)
	if !ok {
		var udp bool
		if k, udp = udpFlow(pkt); !udp || k.dst.Port() == 53 {
			return true // DNS stays in the tunnel, where the names desk reads its answers
		}
		flags = tcpSYN // a UDP flow is placed at its first packet, whatever it is
	}
	now := r.now()
	r.mu.Lock()
	f := r.flows[k]
	if f == nil {
		if flags&tcpSYN == 0 || flags&tcpACK != 0 {
			r.mu.Unlock()
			return true // a connection from before: it stays in the tunnel
		}
		f = &flowState{stream: r.available(k.udp, k.dst.Addr())}
		r.flows[k] = f
	}
	f.last = now
	if flags&(tcpFIN|tcpRST) != 0 {
		f.closing = true
	}
	stream := f.stream
	if now.Sub(r.lastSweep) >= flowSweep {
		r.sweepLocked(now)
	}
	r.mu.Unlock()
	if !stream {
		return true
	}
	r.engine.Inject(pkt)
	return false
}

func (r *streamRouter) RouteInbound([]byte) bool { return true }

func (r *streamRouter) sweepLocked(now time.Time) {
	r.lastSweep = now
	for k, f := range r.flows {
		idle := now.Sub(f.last)
		if idle > flowIdle || (f.closing && idle > flowClosing) || (k.udp && idle > udpIdle) {
			delete(r.flows, k)
		}
	}
}

// udpFlow reads a UDP packet's addresses and ports; ok is false for anything
// else, as tcpFlow.
func udpFlow(pkt []byte) (k flowKey, ok bool) {
	if len(pkt) < 1 {
		return k, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 17 {
			return k, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return k, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 17 {
			return k, false
		}
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return k, false
	}
	if len(pkt) < off+8 {
		return k, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return flowKey{netip.AddrPortFrom(src, sp), netip.AddrPortFrom(dst, dp), true}, true
}

// datagramConn is a UDP flow's datagrams as the engine's connection to its
// destination: one datagram to a Read or a Write.
type datagramConn struct {
	f      relay.DatagramFlow
	remote string
}

func (c *datagramConn) Read(p []byte) (int, error) {
	b, err := c.f.ReadDatagram()
	if err != nil {
		return 0, err
	}
	return copy(p, b), nil
}

// Write sends p as one datagram. One too large for a packet is lost, as a
// datagram past a path's MTU would be, without ending the flow.
func (c *datagramConn) Write(p []byte) (int, error) {
	if err := c.f.SendDatagram(p); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
		return 0, err
	}
	return len(p), nil
}

func (c *datagramConn) Close() error                       { return c.f.Close() }
func (c *datagramConn) LocalAddr() net.Addr                { return dgAddr("local") }
func (c *datagramConn) RemoteAddr() net.Addr               { return dgAddr(c.remote) }
func (c *datagramConn) SetDeadline(t time.Time) error      { return c.f.SetReadDeadline(t) }
func (c *datagramConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *datagramConn) SetWriteDeadline(t time.Time) error { return nil }

type dgAddr string

func (a dgAddr) Network() string { return "udp" }
func (a dgAddr) String() string  { return string(a) }

// tcpFlow reads a TCP packet's addresses, ports and flags; ok is false for
// anything else, or for a packet it cannot read whole (IPv4 fragments past
// the first, IPv6 with extension headers).
func tcpFlow(pkt []byte) (k flowKey, flags byte, ok bool) {
	if len(pkt) < 1 {
		return k, 0, false
	}
	var src, dst netip.Addr
	var off int
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || pkt[9] != 6 {
			return k, 0, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
			return k, 0, false
		}
		src, dst = netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20]))
		off = ihl
	case 6:
		if len(pkt) < 40 || pkt[6] != 6 {
			return k, 0, false
		}
		src, dst = netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		off = 40
	default:
		return k, 0, false
	}
	if len(pkt) < off+14 {
		return k, 0, false
	}
	sp := binary.BigEndian.Uint16(pkt[off : off+2])
	dp := binary.BigEndian.Uint16(pkt[off+2 : off+4])
	return flowKey{src: netip.AddrPortFrom(src, sp), dst: netip.AddrPortFrom(dst, dp)}, pkt[off+13], true
}

var _ relay.PacketRouter = (*streamRouter)(nil)
