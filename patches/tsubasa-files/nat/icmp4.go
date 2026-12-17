// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package nat

// Unreachable4 builds an ICMP "port unreachable" (type 3, code 3) for the
// IPv4 UDP packet pkt, from the address it was going to, so the application
// that sent pkt fails at once instead of waiting out a timeout: a connected
// UDP socket is told of that one (a refused connection), which is what makes
// a QUIC client fall back to TCP promptly. It returns nil when no error may
// be sent for pkt: it is not a well-formed unfragmented IPv4 UDP packet, or
// it was not sent between unicast addresses.
func Unreachable4(pkt []byte) []byte {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 || int(be16(pkt[2:4])) != len(pkt) {
		return nil
	}
	if be16(pkt[6:8])&0x3fff != 0 { // MF flag or a fragment offset
		return nil
	}
	src, dst := addr4(pkt[12:16]), addr4(pkt[16:20])
	if !src.IsValid() || src.IsUnspecified() || src.IsMulticast() ||
		dst.IsUnspecified() || dst.IsMulticast() || dst.As4() == [4]byte{255, 255, 255, 255} {
		return nil
	}
	const hdr, icmpHdr = 20, 8
	quote := pkt[:ihl+8] // the IP header and the UDP header, as RFC 792 asks
	out := make([]byte, hdr+icmpHdr+len(quote))
	out[0] = 0x45
	putBE16(out[2:4], uint16(len(out)))
	out[8], out[9] = 64, 1       // TTL, ICMP
	copy(out[12:16], pkt[16:20]) // from the address the packet was going to
	copy(out[16:20], pkt[12:16]) // back to its sender
	fixIPv4Checksum(out, hdr)
	out[hdr], out[hdr+1] = 3, 3 // destination unreachable, port unreachable
	copy(out[hdr+icmpHdr:], quote)
	putBE16(out[hdr+2:hdr+4], fold(sum16(out[hdr:], 0)))
	return out
}
