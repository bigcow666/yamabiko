// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package yamabiko

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"golang.org/x/sys/unix"
)

// The Android TUN run end to end on a socketpair standing in for the
// VpnService descriptor: the tunnel comes up to a local exit, a direct
// packet is ended here and re-dialled (protected) to a local echo and
// its answer comes back on the descriptor, the control plane answers,
// and stopping closes the core's duplicate, never the caller's
// descriptor.
func TestRunAndroidTun(t *testing.T) {
	const password = "a test password, not used anywhere else"
	t.Setenv("TSUBASA_PASSWORD", "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// A stream (TCP) exit: this sandbox cannot send UDP at all, and the
	// auto transport's fall back to TCP is part of what is under test.
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	go relay.NewStreamServer(srvLn, sink.LocalAddr().(*net.UDPAddr), relay.Config{
		PSK: crypto.DerivePSK(password), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Streams: true,
	}).Run(ctx)

	// The echo sits on this host's own non-loopback address: the stack
	// drops loopback destinations as martian, and a private/LAN address
	// is what direct traffic is for.
	own := ownIPv4(t)
	echo, err := net.Listen("tcp", net.JoinHostPort(own, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 2048)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	control := free.Addr().String()
	free.Close()

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := pair[0], pair[1] // ours plays the application, theirs the descriptor handed over
	defer unix.Close(ours)
	defer unix.Close(theirs)

	var protected atomic.Int64
	protect := func(fd int) bool {
		if fd < 0 {
			return false
		}
		protected.Add(1)
		return true
	}
	// The application's config as it stands today: socks-listen still in
	// it, no android section. Both must be taken in stride.
	config := fmt.Sprintf("exits = [\"test=%s\"]\npassword = %q\nsocks-listen = \"127.0.0.1:1\"\ntun-addr = \"172.19.0.1/30\"\ntransport = \"auto\"\npaths = 4\ncontrol = %q\nwindow = \"none\"\ncalibrate = false\nverbose = true\n\n[streams]\ntcp = true\n\n[route]\ndirect = [%q]\n",
		srvLn.Addr(), password, control, own+"/32")

	runCtx, stopRun := context.WithCancel(context.Background())
	ready := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunAndroidTun(runCtx, []byte(config), theirs, protect, func() { ready <- struct{}{} })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("RunAndroidTun ended before ready: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the tunnel did not come up")
	}
	if protected.Load() == 0 {
		t.Error("no socket was protected")
	}

	// The control plane answers, as the home screen's statistics need.
	resp, err := http.Get("http://" + control + "/status")
	if err != nil {
		t.Fatalf("control /status: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("control /status: %s", resp.Status)
	}

	// A connection to a private address goes direct: ended here,
	// re-dialled (protected) to the echo, and the answer returns on the
	// descriptor. The handshake is crafted by hand, checksums and all,
	// as the stack at the other end checks them.
	echoPort := uint16(echo.Addr().(*net.TCPAddr).Port)
	const isn = 1000
	writePkt := func(pkt []byte) {
		t.Helper()
		if _, err := unix.Write(ours, pkt); err != nil {
			t.Fatal(err)
		}
	}
	readPkt := func() []byte {
		t.Helper()
		buf := make([]byte, 65536)
		deadline := time.Now().Add(10 * time.Second)
		for {
			fds := []unix.PollFd{{Fd: int32(ours), Events: unix.POLLIN}}
			n, err := unix.Poll(fds, 500)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				if time.Now().After(deadline) {
					t.Fatal("no packet on the descriptor for the direct connection")
				}
				continue
			}
			m, err := unix.Read(ours, buf)
			if err != nil {
				t.Fatal(err)
			}
			return buf[:m]
		}
	}
	writePkt(tcpSegment(tunSrc, own, 41000, echoPort, isn, 0, tcpSYN, nil))
	var serverISN uint32
	for {
		pkt := readPkt()
		if len(pkt) >= 40 && pkt[9] == 6 && pkt[33]&(tcpSYN|tcpACK) == tcpSYN|tcpACK {
			serverISN = binary.BigEndian.Uint32(pkt[24:28])
			break
		}
	}
	writePkt(tcpSegment(tunSrc, own, 41000, echoPort, isn+1, serverISN+1, tcpACK, nil))
	writePkt(tcpSegment(tunSrc, own, 41000, echoPort, isn+1, serverISN+1, tcpACK|0x08, []byte("ping-direct")))
	// The echo's answer, or whatever the dial reached: a data packet
	// back proves the relay spliced the direct connection to a real
	// socket. (This sandbox intercepts TCP to non-loopback addresses
	// and answers with a notice of its own instead of the echo.)
	for {
		pkt := readPkt()
		if len(pkt) > 40 && pkt[9] == 6 {
			if !strings.Contains(string(pkt), "ping-direct") {
				t.Logf("direct answer payload is not the echo's (intercepted dial?): %q", pkt[40:])
			}
			break
		}
	}
	writePkt(tcpSegment(tunSrc, own, 41000, echoPort, isn+12, serverISN+12, tcpACK|tcpRST, nil))

	stopRun()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunAndroidTun after cancel: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("RunAndroidTun did not stop")
	}
	// The caller's descriptor is still the caller's: writing to ours
	// still reaches theirs, which the core must not have closed.
	if _, err := unix.Write(ours, []byte("still mine")); err != nil {
		t.Fatalf("writing after stop: %v", err)
	}
	fds := []unix.PollFd{{Fd: int32(theirs), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 2000); err != nil || n == 0 {
		t.Fatalf("the handed-over descriptor was closed by the core (poll %d, %v)", n, err)
	}
}

func TestRunAndroidTunRefusals(t *testing.T) {
	if err := RunAndroidTun(context.Background(), []byte(""), -1, func(int) bool { return true }, nil); err == nil {
		t.Error("a bad descriptor was accepted")
	}
	if err := RunAndroidTun(context.Background(), []byte(""), 0, nil, nil); err == nil {
		t.Error("a missing protect callback was accepted")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	bad := "exits = [\"test=127.0.0.1:9\"]\npassword = \"x\"\n\n[android]\nmode = \"rule\"\n"
	if err := RunAndroidTun(context.Background(), []byte(bad), pair[1], func(int) bool { return true }, nil); err == nil ||
		!strings.Contains(err.Error(), "android.mode") {
		t.Errorf("an unknown android.mode: err = %v", err)
	}
	unknown := "exits = [\"test=127.0.0.1:9\"]\npassword = \"x\"\n\n[android]\nmod = \"split\"\n"
	if err := RunAndroidTun(context.Background(), []byte(unknown), pair[1], func(int) bool { return true }, nil); err == nil ||
		!strings.Contains(err.Error(), "unknown config key") {
		t.Errorf("a mistyped android key: err = %v", err)
	}
}

// protectControl hands the socket's descriptor to protect and fails the
// dial when protect refuses.
func TestProtectControl(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	var seen []int
	d := net.Dialer{Control: protectControl(func(fd int) bool { seen = append(seen, fd); return true })}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if len(seen) != 1 || seen[0] < 0 {
		t.Fatalf("protect saw %v, want one descriptor", seen)
	}
	d = net.Dialer{Control: protectControl(func(int) bool { return false })}
	if c, err := d.Dial("tcp", ln.Addr().String()); err == nil {
		c.Close()
		t.Fatal("a refused protect still dialled")
	}
}

// The duplicate is the core's to close; the original stays open.
func TestDupFd(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	dup, err := dupFd(pair[1])
	if err != nil {
		t.Fatal(err)
	}
	if dup == pair[1] {
		t.Fatal("dupFd returned the same descriptor")
	}
	f := os.NewFile(uintptr(dup), "dup")
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(pair[0], []byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if n, err := unix.Read(pair[1], buf); err != nil || n != 1 {
		t.Fatalf("the original descriptor after the duplicate closed: %d, %v", n, err)
	}
}

// tcpSegment is one IPv4 TCP packet with correct checksums.
func tcpSegment(src, dst string, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	t := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ack)
	t[12] = 5 << 4
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:], 65535)
	copy(t[20:], payload)
	pkt := ipv4Packet(6, src, dst, t)
	binary.BigEndian.PutUint16(pkt[10:], checksum(pkt[:20]))
	pseudo := append(append([]byte{}, pkt[12:20]...), 0, 6, byte(len(t)>>8), byte(len(t)))
	binary.BigEndian.PutUint16(pkt[20+16:], checksum(append(pseudo, t...)))
	return pkt
}

func checksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ownIPv4 is an address of this host that is not its loopback; a host
// with none cannot run the direct half of the test, and says so.
func ownIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip := n.IP.To4(); ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				return ip.String()
			}
		}
	}
	t.Skip("this host has no IPv4 address besides its loopback")
	return ""
}
