// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netstack

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
)

// fakeDialer records the dial target and returns a preset conn (or a parked
// pipe end if none), so tests can drive the engine without real sockets.
type fakeDialer struct {
	called chan string
	conn   net.Conn
}

func (f *fakeDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	select {
	case f.called <- addr:
	default:
	}
	if f.conn != nil {
		return f.conn, nil
	}
	c, _ := net.Pipe()
	return c, nil
}

// tcpPacket builds a wire-valid IPv4 TCP segment with gVisor's own header
// builders (the stack validates checksums on inject).
func tcpPacket(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags header.TCPFlags) []byte {
	const ipLen = header.IPv4MinimumSize
	const tcpLen = header.TCPMinimumSize
	buf := make([]byte, ipLen+tcpLen)

	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(buf)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFromSlice(net.ParseIP(srcIP).To4()),
		DstAddr:     tcpip.AddrFromSlice(net.ParseIP(dstIP).To4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tcp := header.TCP(buf[ipLen:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber,
		ip.SourceAddress(), ip.DestinationAddress(), tcpLen)
	tcp.SetChecksum(^tcp.CalculateChecksum(xsum))
	return buf
}

// TestInjectHandshakeDials drives the full path: complete a TCP 3-way handshake
// through the stack and assert the engine dials the original destination.
func TestInjectHandshakeDials(t *testing.T) {
	const (
		appIP, dstIP            = "10.0.0.2", "93.184.216.34"
		appPort, dstPort        = uint16(50000), uint16(443)
		clientISN        uint32 = 1000
	)
	fd := &fakeDialer{called: make(chan string, 1)}
	txCh := make(chan []byte, 16)
	eng, err := New(1500, fd, func(b []byte) error {
		txCh <- append([]byte(nil), b...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eng.Run(ctx)

	// Client → SYN.
	eng.Inject(tcpPacket(appIP, dstIP, appPort, dstPort, clientISN, 0, header.TCPFlagSyn))

	// Stack → SYN-ACK; grab the server ISN.
	var serverISN uint32
	deadline := time.After(3 * time.Second)
	for {
		select {
		case pkt := <-txCh:
			ip := header.IPv4(pkt)
			if ip.Protocol() != uint8(header.TCPProtocolNumber) {
				continue
			}
			tcp := header.TCP(ip.Payload())
			if tcp.Flags().Contains(header.TCPFlagSyn | header.TCPFlagAck) {
				serverISN = tcp.SequenceNumber()
			}
		case <-deadline:
			t.Fatal("no SYN-ACK from the stack")
		}
		if serverISN != 0 {
			break
		}
	}

	// Client → ACK, completing the handshake.
	eng.Inject(tcpPacket(appIP, dstIP, appPort, dstPort, clientISN+1, serverISN+1, header.TCPFlagAck))

	select {
	case dst := <-fd.called:
		if dst != "93.184.216.34:443" {
			t.Errorf("dialed %q, want 93.184.216.34:443", dst)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dialer was not called after completing the handshake")
	}
}

func TestNewRejectsInvalidMTU(t *testing.T) {
	for _, mtu := range []uint32{0, maxMTU + 1} {
		if _, err := New(mtu, &fakeDialer{}, func([]byte) error { return nil }); err == nil {
			t.Fatalf("New(%d) should reject invalid MTU", mtu)
		}
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	if _, err := New(1500, nil, func([]byte) error { return nil }); err == nil {
		t.Fatal("New accepted a nil dialer")
	}
	if _, err := New(1500, &fakeDialer{}, nil); err == nil {
		t.Fatal("New accepted a nil output callback")
	}
}

// startRelay registers and runs one relay as the forwarder would.
func startRelay(t *testing.T, eng *Engine, network string, app net.Conn, dst string, abort func()) chan struct{} {
	t.Helper()
	rc := &relayConn{network: network, dst: dst, app: app, abort: abort}
	if !eng.register(rc) {
		t.Fatal("register on live engine failed")
	}
	done := make(chan struct{})
	go func() { eng.relay(rc); close(done) }()
	return done
}

// TestRelaySplice checks the dial + bidirectional byte splice in isolation.
func TestRelaySplice(t *testing.T) {
	appOur, appTheir := net.Pipe()       // appTheir is the "terminated app" side
	remoteOur, remoteTheir := net.Pipe() // remoteTheir is what the dialer returns
	fd := &fakeDialer{called: make(chan string, 1), conn: remoteTheir}
	eng, err := New(1500, fd, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	startRelay(t, eng, "tcp", appTheir, "1.2.3.4:80", nil)
	if got := <-fd.called; got != "1.2.3.4:80" {
		t.Fatalf("dialed %q, want 1.2.3.4:80", got)
	}

	buf := make([]byte, 4)
	go func() { _, _ = appOur.Write([]byte("ping")) }()
	if _, err := io.ReadFull(remoteOur, buf); err != nil || string(buf) != "ping" {
		t.Errorf("app->remote = %q err=%v, want ping", buf, err)
	}
	go func() { _, _ = remoteOur.Write([]byte("pong")) }()
	if _, err := io.ReadFull(appOur, buf); err != nil || string(buf) != "pong" {
		t.Errorf("remote->app = %q err=%v, want pong", buf, err)
	}
}

// TestCopyIdleTimesOut proves a silent flow is torn down: without the idle read
// deadline a spliced UDP relay would block in Read forever (the leak this fixes).
func TestCopyIdleTimesOut(t *testing.T) {
	src1, src2 := net.Pipe() // nothing is ever written to src1, so src2.Read blocks
	dstR, dstW := net.Pipe()
	defer src1.Close()
	defer src2.Close()
	defer dstR.Close()
	defer dstW.Close()
	done := make(chan struct{})
	go func() { copyIdle(dstW, src2, 50*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("copyIdle did not return after idle timeout (UDP leak not fixed)")
	}
}

func TestEngineCloseStopsActiveRelay(t *testing.T) {
	app, appPeer := net.Pipe()
	remote, remotePeer := net.Pipe()
	defer app.Close()
	defer appPeer.Close()
	defer remote.Close()
	defer remotePeer.Close()
	fd := &fakeDialer{called: make(chan string, 1), conn: remote}
	eng, err := New(1500, fd, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	done := startRelay(t, eng, "tcp", app, "1.2.3.4:80", nil)
	select {
	case <-fd.called:
	case <-time.After(time.Second):
		t.Fatal("no dial")
	}
	eng.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("engine Close left relay and outbound connection running")
	}
}

type cancelDialer struct{ started chan struct{} }

func (d cancelDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	close(d.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestEngineCloseCancelsPendingDial(t *testing.T) {
	d := cancelDialer{started: make(chan struct{})}
	eng, err := New(1500, d, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := startRelay(t, eng, "tcp", a, "1.2.3.4:80", nil)
	select {
	case <-d.started:
	case <-time.After(time.Second):
		t.Fatal("no dial")
	}
	eng.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("engine Close did not cancel pending dial")
	}
}

func TestCopyIdlePreservesEmptyDatagram(t *testing.T) {
	src, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	sender, err := net.DialUDP("udp", nil, src.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	receiver, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	dst, err := net.DialUDP("udp", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	done := make(chan struct{})
	go func() { copyIdle(dst, src, 200*time.Millisecond); close(done) }()
	defer func() { src.Close(); <-done }()
	if _, err := sender.Write([]byte{}); err != nil {
		t.Fatal(err)
	}
	_ = receiver.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 10)
	if n, _, err := receiver.ReadFromUDP(b); err != nil || n != 0 {
		t.Fatalf("empty datagram: n=%d err=%v", n, err)
	}
}

type brokenHalfConn struct{ net.Conn }

func (brokenHalfConn) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
func (brokenHalfConn) CloseWrite() error        { return nil }

type waitingHalfConn struct{ net.Conn }

func (waitingHalfConn) CloseWrite() error { return nil }

func TestSpliceReadErrorClosesBothDirections(t *testing.T) {
	a, aPeer := net.Pipe()
	b, bPeer := net.Pipe()
	defer a.Close()
	defer aPeer.Close()
	defer b.Close()
	defer bPeer.Close()
	done := make(chan struct{})
	go func() { splice(brokenHalfConn{a}, waitingHalfConn{b}, 0); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reset connection left opposite copy blocked")
	}
}

// Whole-engine close enumerates every live connection — established TCP
// and UDP alike — aborts (RSTs) each TCP app end, and leaves none
// registered or running. This is the rebuild/rotation guarantee: no
// pooled socket survives half-closed.
func TestEngineCloseAbortsAllConns(t *testing.T) {
	fd := &fakeDialer{called: make(chan string, 16)}
	eng, err := New(1500, fd, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var aborts atomic.Int32
	var dones []chan struct{}
	var peers []net.Conn
	for i := 0; i < 5; i++ {
		app, peer := net.Pipe()
		peers = append(peers, peer)
		dones = append(dones, startRelay(t, eng, "tcp", app, "1.2.3.4:443",
			func() { aborts.Add(1) }))
	}
	for i := 0; i < 2; i++ {
		app, peer := net.Pipe()
		peers = append(peers, peer)
		dones = append(dones, startRelay(t, eng, "udp", app, "1.2.3.4:53", nil))
	}
	defer func() {
		for _, p := range peers {
			_ = p.Close()
		}
	}()
	// All seven dialled and spliced.
	for i := 0; i < 7; i++ {
		select {
		case <-fd.called:
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of 7 relays dialled", i)
		}
	}
	eng.mu.Lock()
	registered := len(eng.conns)
	eng.mu.Unlock()
	if registered != 7 {
		t.Fatalf("registered conns = %d, want 7", registered)
	}
	eng.Close()
	if got := aborts.Load(); got != 5 {
		t.Fatalf("TCP aborts = %d, want 5 (every TCP app end RST)", got)
	}
	for i, done := range dones {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("relay %d still running after engine Close", i)
		}
	}
	eng.mu.Lock()
	left := len(eng.conns)
	eng.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d conns still registered after Close", left)
	}
}

type errConn struct{ net.Conn }

func (errConn) Read([]byte) (int, error) { return 0, errors.New("stream: reset") }

// A remote dying with an error (token rotation, target reset) aborts
// the app end (RST), it does not half-close it with FIN.
func TestSpliceRemoteErrorAbortsApp(t *testing.T) {
	app, appPeer := net.Pipe()
	defer appPeer.Close()
	_, remotePeer := net.Pipe()
	defer remotePeer.Close()
	var aborts atomic.Int32
	done := make(chan struct{})
	go func() {
		spliceStats(app, errConn{remotePeer}, 0, func() { aborts.Add(1) })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("splice did not end on remote error")
	}
	if aborts.Load() == 0 {
		t.Fatal("remote error did not abort (RST) the app end")
	}
}

type failDialer struct{}

func (failDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("stream: reset")
}

// Dial failure after the app handshake completed RSTs the app end.
func TestRelayDialFailureAbortsApp(t *testing.T) {
	eng, err := New(1500, failDialer{}, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	app, peer := net.Pipe()
	defer peer.Close()
	var aborts atomic.Int32
	done := startRelay(t, eng, "tcp", app, "1.2.3.4:443", func() { aborts.Add(1) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not end on dial failure")
	}
	if aborts.Load() != 1 {
		t.Fatalf("dial failure aborts = %d, want 1", aborts.Load())
	}
}
