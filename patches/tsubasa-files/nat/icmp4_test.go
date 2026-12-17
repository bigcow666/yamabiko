// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func udp4Pkt(src, dst string, sport, dport uint16) []byte {
	pkt := make([]byte, 20+8+4)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8], pkt[9] = 64, 17
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[20:], sport)
	binary.BigEndian.PutUint16(pkt[22:], dport)
	binary.BigEndian.PutUint16(pkt[24:], 12)
	return pkt
}

func TestUnreachable4(t *testing.T) {
	out := Unreachable4(udp4Pkt("172.19.0.1", "198.51.100.9", 40000, 443))
	if out == nil {
		t.Fatal("no unreachable built")
	}
	if out[9] != 1 || out[20] != 3 || out[21] != 3 {
		t.Fatalf("not an ICMP port-unreachable: proto %d type %d code %d", out[9], out[20], out[21])
	}
	if got := addr4(out[12:16]).String(); got != "198.51.100.9" {
		t.Fatalf("from %s, want the destination 198.51.100.9", got)
	}
	if got := addr4(out[16:20]).String(); got != "172.19.0.1" {
		t.Fatalf("to %s, want the sender 172.19.0.1", got)
	}
	if !verifyIPv4Checksum(out, 20) {
		t.Fatal("bad IP header checksum")
	}
	if fold(sum16(out[20:], 0)) != 0 {
		t.Fatal("bad ICMP checksum")
	}
	// The quote is the original IP and UDP headers.
	if got := binary.BigEndian.Uint16(out[28+22:]); got != 443 {
		t.Fatalf("quoted destination port %d, want 443", got)
	}
	for name, pkt := range map[string][]byte{
		"tcp":       func() []byte { p := udp4Pkt("172.19.0.1", "198.51.100.9", 1, 443); p[9] = 6; return p }(),
		"multicast": udp4Pkt("172.19.0.1", "224.0.0.251", 1, 443),
		"broadcast": udp4Pkt("172.19.0.1", "255.255.255.255", 1, 443),
		"short":     {0x45, 0, 0},
	} {
		if Unreachable4(pkt) != nil {
			t.Errorf("%s: an unreachable was built", name)
		}
	}
}
