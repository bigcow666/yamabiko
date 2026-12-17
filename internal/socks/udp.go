// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package socks

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// SOCKS5 UDP ASSOCIATE (RFC 1928, section 7). The client asks over its TCP
// connection; the proxy opens a UDP socket on the address the client reached
// it at and says where. Datagrams the client sends there carry a header naming
// their destination; each destination gets a UDP "connection" from the Dialer
// (through the tunnel), and what comes back is sent to the client with the
// same kind of header naming where it came from.
//
// Only the machine that asked may use the socket -- the TCP connection's own
// address, and its port too when the request named one (otherwise the first
// port that sends). The association ends with the TCP connection. Fragments
// (FRAG not 0) are dropped, as most proxies do.

const (
	// A destination quiet this long is let go. Five minutes, as the
	// netstack relay keeps: rarer-speaking long-lived UDP (calls on
	// hold, push) was cut at two and had to reconnect. Held targets
	// are bounded by udpMaxTargets per association.
	udpIdle       = 5 * time.Minute
	udpMaxTargets = 256 // destinations one association may have at once
	udpQueue      = 64  // datagrams waiting for a destination's connection
)

// udpAssociate answers a UDP ASSOCIATE and relays until the TCP connection
// ends. want is the client's own address as the request gave it (port 0:
// not known).
func (s *Server) udpAssociate(ctx context.Context, c net.Conn, br *bufio.Reader, peer netip.Addr, wantPort int) {
	local, _ := c.LocalAddr().(*net.TCPAddr)
	if local == nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // general failure
		return
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer pc.Close()
	bnd := pc.LocalAddr().(*net.UDPAddr)
	rep := appendSocksAddr([]byte{0x05, 0x00, 0x00}, addrString(bnd.IP), bnd.Port)
	if _, err := c.Write(rep); err != nil {
		return
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, br) // the association lasts as long as this connection
		cancel()
	}()
	stop := context.AfterFunc(actx, func() { _ = pc.Close() })
	defer stop()
	a := &association{s: s, pc: pc, peer: peer, wantPort: wantPort, targets: map[string]*udpTarget{}}
	a.run(actx)
	a.closeAll()
}

type association struct {
	s        *Server
	pc       *net.UDPConn
	peer     netip.Addr
	wantPort int

	mu      sync.Mutex
	client  netip.AddrPort // where the client sends from, once known
	targets map[string]*udpTarget
}

type udpTarget struct {
	dst  string
	q    chan []byte
	done chan struct{}
}

func (a *association) run(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from.Addr() != a.peer || (a.wantPort != 0 && int(from.Port()) != a.wantPort) {
			continue // only the machine, and port, that asked
		}
		a.mu.Lock()
		if !a.client.IsValid() {
			a.client = from
		}
		ok := from == a.client
		a.mu.Unlock()
		if !ok {
			continue
		}
		dst, data, ok := parseUDPHeader(buf[:n])
		if !ok {
			continue
		}
		a.forward(ctx, dst, append([]byte(nil), data...))
	}
}

func (a *association) forward(ctx context.Context, dst string, data []byte) {
	a.mu.Lock()
	t := a.targets[dst]
	if t == nil {
		if len(a.targets) >= udpMaxTargets {
			a.mu.Unlock()
			return
		}
		t = &udpTarget{dst: dst, q: make(chan []byte, udpQueue), done: make(chan struct{})}
		a.targets[dst] = t
		go a.serve(ctx, t)
	}
	a.mu.Unlock()
	select {
	case t.q <- data:
	case <-t.done:
	default: // the destination is not keeping up: dropped, as the path would
	}
}

// serve dials one destination and carries its datagrams both ways until it
// has been quiet for udpIdle or the association ends.
func (a *association) serve(ctx context.Context, t *udpTarget) {
	defer func() {
		a.mu.Lock()
		if a.targets[t.dst] == t {
			delete(a.targets, t.dst)
		}
		a.mu.Unlock()
		close(t.done)
	}()
	dctx, cancel := context.WithTimeout(ctx, a.s.dialTO)
	conn, err := a.s.dialer.DialContext(dctx, "udp", t.dst)
	cancel()
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	host, port, _ := net.SplitHostPort(t.dst)
	pn, _ := strconv.Atoi(port)
	hdr := appendSocksAddr([]byte{0, 0, 0}, host, pn)
	var last sync.Mutex
	lastSent := time.Now()
	go func() {
		for {
			select {
			case p := <-t.q:
				last.Lock()
				lastSent = time.Now()
				last.Unlock()
				if _, err := conn.Write(p); err != nil {
					_ = conn.Close()
					return
				}
			case <-t.done:
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
		n, err := conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				last.Lock()
				quiet := time.Since(lastSent) >= udpIdle
				last.Unlock()
				if !quiet {
					continue
				}
			}
			return
		}
		a.mu.Lock()
		client := a.client
		a.mu.Unlock()
		out := append(append(make([]byte, 0, len(hdr)+n), hdr...), buf[:n]...)
		_, _ = a.pc.WriteToUDPAddrPort(out, client)
	}
}

func (a *association) closeAll() {
	a.mu.Lock()
	ts := make([]*udpTarget, 0, len(a.targets))
	for _, t := range a.targets {
		ts = append(ts, t)
	}
	a.mu.Unlock()
	for _, t := range ts {
		<-t.done // each ends with the association's context
	}
}

// parseUDPHeader reads RSV(2) FRAG ATYP DST.ADDR DST.PORT and returns the
// destination as host:port and the data after the header.
func parseUDPHeader(b []byte) (dst string, data []byte, ok bool) {
	if len(b) < 4 || b[2] != 0 {
		return "", nil, false // short, or a fragment
	}
	var host string
	rest := b[4:]
	switch b[3] {
	case 0x01:
		if len(rest) < 4+2 {
			return "", nil, false
		}
		host, rest = netip.AddrFrom4([4]byte(rest[:4])).String(), rest[4:]
	case 0x04:
		if len(rest) < 16+2 {
			return "", nil, false
		}
		host, rest = netip.AddrFrom16([16]byte(rest[:16])).String(), rest[16:]
	case 0x03:
		if len(rest) < 1 || rest[0] == 0 || len(rest) < 1+int(rest[0])+2 {
			return "", nil, false
		}
		host, rest = string(rest[1:1+int(rest[0])]), rest[1+int(rest[0]):]
	default:
		return "", nil, false
	}
	port := binary.BigEndian.Uint16(rest)
	if port == 0 {
		return "", nil, false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), rest[2:], true
}

// appendSocksAddr appends ATYP, the address and the port: IPv4 and IPv6 as
// such, anything else as a domain name.
func appendSocksAddr(b []byte, host string, port int) []byte {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			b = append(append(b, 0x01), a[:]...)
		} else {
			a := ip.As16()
			b = append(append(b, 0x04), a[:]...)
		}
	} else {
		b = append(append(b, 0x03, byte(len(host))), host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func addrString(ip net.IP) string {
	if a, ok := netip.AddrFromSlice(ip); ok {
		return a.Unmap().String()
	}
	return "0.0.0.0"
}
