// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Packet builders for the router tests: checksums are left zero, as the
// router (like tcpFlow and udpFlow) does not read them.

func ipv4Packet(proto byte, src, dst string, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	copy(pkt[20:], payload)
	return pkt
}

func udpPacket(src, dst string, sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], payload)
	return ipv4Packet(17, src, dst, u)
}

func tcpPacket(src, dst string, sport, dport uint16, flags byte) []byte {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	t[12] = 5 << 4
	t[13] = flags
	return ipv4Packet(6, src, dst, t)
}

func ipv6Packet(next byte, src, dst string, payload []byte) []byte {
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:], uint16(len(payload)))
	pkt[6] = next
	pkt[7] = 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	copy(pkt[40:], payload)
	return pkt
}

func dnsQuestion(id uint16, name string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(msg[4:], 1)
	for _, label := range splitName(name) {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	return msg
}

func splitName(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return append(out, name[start:])
}

// dnsAnswer is a response to the question, its A records under a
// compression pointer to the question name, as resolvers send them.
func dnsAnswer(id uint16, name string, ttl uint32, addrs ...string) []byte {
	msg := dnsQuestion(id, name, 1)
	binary.BigEndian.PutUint16(msg[2:], 0x8180) // QR RD RA
	binary.BigEndian.PutUint16(msg[6:], uint16(len(addrs)))
	for _, a := range addrs {
		msg = append(msg, 0xC0, 0x0C) // pointer to the question name
		msg = binary.BigEndian.AppendUint16(msg, 1)
		msg = binary.BigEndian.AppendUint16(msg, 1)
		msg = binary.BigEndian.AppendUint32(msg, ttl)
		msg = binary.BigEndian.AppendUint16(msg, 4)
		ip := netip.MustParseAddr(a).As4()
		msg = append(msg, ip[:]...)
	}
	return msg
}

type recordingInjector struct{ pkts [][]byte }

func (f *recordingInjector) Inject(pkt []byte) { f.pkts = append(f.pkts, append([]byte(nil), pkt...)) }

func testRouter(mode androidMode, blockIPv6 bool) (*androidRouter, *recordingInjector, *[][]byte) {
	direct := &recordingInjector{}
	var back [][]byte
	ranges := newIPRanges([]netip.Prefix{
		netip.MustParsePrefix("203.0.113.0/24"), // stands in for the China list
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.0.0/16"),
	})
	manual, err := parseManualRules([]string{"suffix,baidu.com,direct"})
	if err != nil {
		panic(err)
	}
	r := newAndroidRouter(mode, blockIPv6, ranges, manual, suffixSet{"example.cn": true},
		func(pkt []byte) error { back = append(back, append([]byte(nil), pkt...)); return nil })
	r.direct = direct
	return r, direct, &back
}

const tunSrc = "172.19.0.1"

func TestAndroidSplitByAddress(t *testing.T) {
	r, direct, _ := testRouter(androidSplit, true)
	cases := []struct {
		dst    string
		tunnel bool
	}{
		{"203.0.113.9", false}, // in the direct ranges
		{"198.51.100.9", true}, // outside them
		{"192.168.1.1", false}, // private
		{"10.1.2.3", false},    // private
		{"8.8.8.8", true},      // a resolver outside the ranges: tunnelled
		{"224.0.0.251", false}, // multicast: dropped, neither
		{"255.255.255.255", false},
	}
	for i, c := range cases {
		before := len(direct.pkts)
		got := r.RouteOutbound(udpPacket(tunSrc, c.dst, uint16(40000+i), 8443, []byte("x"))) // not 443: tunnel-bound QUIC is refused, its own test below
		if got != c.tunnel {
			t.Errorf("%s: tunnel=%v, want %v", c.dst, got, c.tunnel)
		}
		injected := len(direct.pkts) > before
		if c.tunnel && injected {
			t.Errorf("%s: tunnelled but also injected direct", c.dst)
		}
		if !c.tunnel && c.dst != "224.0.0.251" && c.dst != "255.255.255.255" && !injected {
			t.Errorf("%s: direct but not injected", c.dst)
		}
		if (c.dst == "224.0.0.251" || c.dst == "255.255.255.255") && injected {
			t.Errorf("%s: dropped packet was injected", c.dst)
		}
	}
	// ICMP has no flow: placed by address each time.
	if r.RouteOutbound(ipv4Packet(1, tunSrc, "203.0.113.9", make([]byte, 8))) {
		t.Error("ICMP to a direct address was tunnelled")
	}
	if !r.RouteOutbound(ipv4Packet(1, tunSrc, "198.51.100.9", make([]byte, 8))) {
		t.Error("ICMP to an outside address was not tunnelled")
	}
	// Garbage is dropped.
	if r.RouteOutbound([]byte{0x50, 1, 2, 3}) || r.RouteOutbound(nil) {
		t.Error("a non-IP packet was tunnelled")
	}
}

func TestAndroidGlobalAndDirect(t *testing.T) {
	r, direct, _ := testRouter(androidGlobal, true)
	for _, dst := range []string{"203.0.113.9", "192.168.1.1", "8.8.8.8"} {
		if !r.RouteOutbound(udpPacket(tunSrc, dst, 40000, 8443, []byte("x"))) {
			t.Errorf("global: %s was not tunnelled", dst)
		}
	}
	if len(direct.pkts) != 0 {
		t.Errorf("global: %d packets went direct", len(direct.pkts))
	}
	if r.RouteOutbound(udpPacket(tunSrc, "224.0.0.251", 40000, 5353, []byte("x"))) {
		t.Error("global: multicast was tunnelled")
	}

	r, direct, _ = testRouter(androidDirect, true)
	for _, dst := range []string{"203.0.113.9", "8.8.8.8"} {
		if r.RouteOutbound(udpPacket(tunSrc, dst, 40000, 8443, []byte("x"))) {
			t.Errorf("direct: %s was tunnelled", dst)
		}
	}
	if len(direct.pkts) != 2 {
		t.Errorf("direct: %d packets injected, want 2", len(direct.pkts))
	}
}

func TestAndroidIPv6(t *testing.T) {
	udp6 := func() []byte {
		u := make([]byte, 8)
		binary.BigEndian.PutUint16(u[0:], 40000)
		binary.BigEndian.PutUint16(u[2:], 443)
		return ipv6Packet(17, "fd00::2", "2606:4700:4700::1111", u)
	}
	tcp6 := func() []byte {
		tc := make([]byte, 20)
		binary.BigEndian.PutUint16(tc[0:], 40000)
		binary.BigEndian.PutUint16(tc[2:], 443)
		tc[12] = 5 << 4
		tc[13] = tcpSYN
		return ipv6Packet(6, "fd00::2", "2606:4700:4700::1111", tc)
	}

	// split/global with block: refused here, a reset for TCP and an
	// ICMPv6 error for UDP, nothing tunnelled or injected.
	for _, mode := range []androidMode{androidSplit, androidGlobal} {
		r, direct, back := testRouter(mode, true)
		if r.RouteOutbound(tcp6()) || r.RouteOutbound(udp6()) {
			t.Errorf("%s/block: an IPv6 packet was tunnelled", mode)
		}
		if len(direct.pkts) != 0 {
			t.Errorf("%s/block: an IPv6 packet went direct", mode)
		}
		if len(*back) != 2 {
			t.Fatalf("%s/block: %d refusals written back, want 2", mode, len(*back))
		}
		if (*back)[0][6] != 6 || (*back)[0][40+13]&tcpRST == 0 {
			t.Errorf("%s/block: the TCP refusal is not a reset: %v", mode, (*back)[0][:60])
		}
		if (*back)[1][6] != 58 {
			t.Errorf("%s/block: the UDP refusal is not ICMPv6 (next header %d)", mode, (*back)[1][6])
		}
	}
	// route.ipv6 = direct, and direct mode either way: the direct engine.
	for _, tc := range []struct {
		mode  androidMode
		block bool
	}{{androidSplit, false}, {androidGlobal, false}, {androidDirect, true}, {androidDirect, false}} {
		r, direct, back := testRouter(tc.mode, tc.block)
		if r.RouteOutbound(udp6()) {
			t.Errorf("%s/block=%v: an IPv6 packet was tunnelled", tc.mode, tc.block)
		}
		if len(direct.pkts) != 1 || len(*back) != 0 {
			t.Errorf("%s/block=%v: injected %d, refusals %d, want 1 and 0", tc.mode, tc.block, len(direct.pkts), len(*back))
		}
	}
}

func TestAndroidDNSLearning(t *testing.T) {
	r, direct, _ := testRouter(androidSplit, true)
	now := time.Now()
	r.now = func() time.Time { return now }

	// A question about a direct name, addressed to a tunnelled resolver:
	// steered to the domestic resolver and direct, and remembered under it.
	q := udpPacket(tunSrc, "1.1.1.1", 53000, 53, dnsQuestion(0x1234, "www.baidu.com", 1))
	if r.RouteOutbound(q) {
		t.Fatal("the DNS question was tunnelled")
	}
	if got := netip.AddrFrom4([4]byte(direct.pkts[len(direct.pkts)-1][16:20])); got != dnsDirectResolver {
		t.Fatalf("the question went direct to %v, want the domestic resolver %v", got, dnsDirectResolver)
	}
	// Before the answer, the address it will name is tunnelled.
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.20", 41000, 443, tcpSYN)) {
		t.Fatal("an unlearned address was not tunnelled")
	}
	// The answer comes back from the domestic resolver through the direct
	// engine: learned, and its source restored to the resolver addressed.
	ans := udpPacket("223.5.5.5", tunSrc, 53, 53000, dnsAnswer(0x1234, "www.baidu.com", 60, "198.51.100.20", "198.51.100.21"))
	r.rewriteInbound(ans)
	if got := netip.AddrFrom4([4]byte(ans[12:16])); got.String() != "1.1.1.1" {
		t.Fatalf("the answer's source is %v, want the addressed resolver 1.1.1.1", got)
	}
	before := len(direct.pkts)
	if r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.20", 41001, 443, tcpSYN)) {
		t.Error("a learned address was tunnelled")
	}
	if r.RouteOutbound(udpPacket(tunSrc, "198.51.100.21", 41002, 443, []byte("x"))) {
		t.Error("the second learned address was tunnelled")
	}
	if len(direct.pkts) != before+2 {
		t.Errorf("%d packets injected direct, want 2", len(direct.pkts)-before)
	}
	// The connection placed before the answer stays in the tunnel.
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.20", 41000, 443, tcpACK)) {
		t.Error("a connection under way moved direct when its address was learned")
	}
	// The TTL was 60s but the floor holds it direct for learnMin; past
	// that, a new connection is tunnelled again, while the direct
	// connection under way stays direct.
	now = now.Add(learnMin + time.Minute)
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.20", 41003, 443, tcpSYN)) {
		t.Error("an expired learned address stayed direct for a new connection")
	}
	if r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.20", 41001, 443, tcpACK)) {
		t.Error("a direct connection under way moved to the tunnel when its address expired")
	}
}

func TestAndroidDNSLearningRefusals(t *testing.T) {
	r, _, _ := testRouter(androidSplit, true)
	ask := func(id uint16, name string, qtype uint16) {
		r.RouteOutbound(udpPacket(tunSrc, "1.1.1.1", 53000, 53, dnsQuestion(id, name, qtype)))
	}
	answer := func(id uint16, name, addr string) {
		// From the tunnel resolver: where a question that was not steered
		// direct is answered.
		r.RouteInbound(udpPacket("1.1.1.1", tunSrc, 53, 53000, dnsAnswer(id, name, 300, addr)))
	}
	answerDirect := func(id uint16, name, addr string) {
		r.rewriteInbound(udpPacket("223.5.5.5", tunSrc, 53, 53000, dnsAnswer(id, name, 300, addr)))
	}
	learned := func(addr string) bool {
		return !r.RouteOutbound(udpPacket(tunSrc, addr, 42000, 8443, []byte("x")))
	}

	// A name under no direct suffix teaches nothing.
	ask(1, "www.google.com", 1)
	answer(1, "www.google.com", "198.51.100.30")
	if learned("198.51.100.30") {
		t.Error("a non-direct name's answer was learned")
	}
	// Nor does a suffix lookalike.
	ask(2, "notbaidu.com", 1)
	answer(2, "notbaidu.com", "198.51.100.31")
	ask(3, "baidu.com.evil.example", 1)
	answer(3, "baidu.com.evil.example", "198.51.100.32")
	if learned("198.51.100.31") || learned("198.51.100.32") {
		t.Error("a suffix lookalike's answer was learned")
	}
	// An answer to a question never asked (or with another ID) teaches
	// nothing.
	answer(99, "www.baidu.com", "198.51.100.33")
	ask(4, "www.baidu.com", 1)
	answer(5, "www.baidu.com", "198.51.100.34")
	if learned("198.51.100.33") || learned("198.51.100.34") {
		t.Error("an unremembered answer was learned")
	}
	// An AAAA question is not remembered: its answer carries no A record
	// to learn from, and IPv6 is not tunnelled anyway.
	ask(6, "www.baidu.com", 28)
	answerDirect(6, "www.baidu.com", "198.51.100.35")
	if learned("198.51.100.35") {
		t.Error("an AAAA question's answer was learned")
	}
	// The suffix itself, and a name under the other suffix, do learn.
	ask(7, "baidu.com", 1)
	answerDirect(7, "baidu.com", "198.51.100.36")
	ask(8, "a.b.example.cn", 1)
	answerDirect(8, "a.b.example.cn", "203.0.113.37")
	if !learned("198.51.100.36") || !learned("203.0.113.37") {
		t.Error("a direct name's answer was not learned")
	}
	// In global mode a manual direct rule still wins: steered to the
	// domestic resolver, learned, and placed direct.
	gr, gdirect, _ := testRouter(androidGlobal, true)
	if gr.RouteOutbound(udpPacket(tunSrc, "1.1.1.1", 53000, 53, dnsQuestion(1, "www.baidu.com", 1))) {
		t.Error("global mode tunnelled a manually direct question")
	}
	gr.rewriteInbound(udpPacket("223.5.5.5", tunSrc, 53, 53000, dnsAnswer(1, "www.baidu.com", 300, "198.51.100.40")))
	if gr.RouteOutbound(udpPacket(tunSrc, "198.51.100.40", 42000, 8443, []byte("x"))) {
		t.Error("global mode did not place a manually direct address direct")
	}
	_ = gdirect
}

func TestAndroidDNSParseMalformed(t *testing.T) {
	good := dnsAnswer(7, "www.baidu.com", 60, "198.51.100.20")
	if id, name, addrs, ok := parseDNSResponse(good); !ok || id != 7 || name != "www.baidu.com" ||
		len(addrs) != 1 || addrs[0].addr.String() != "198.51.100.20" || addrs[0].ttl != 60 {
		t.Fatalf("a good answer parsed as %d %q %v %v", id, name, addrs, ok)
	}
	for i := 0; i < len(good); i++ {
		// Every truncation: no panic, and nothing half-learned.
		_, _, _, _ = parseDNSResponse(good[:i])
		_, _, _, _ = parseDNSQuery(good[:i])
	}
	loop := dnsQuestion(1, "www.baidu.com", 1)
	loop[12], loop[13] = 0xC0, 12 // the name points at itself
	if _, _, _, ok := parseDNSQuery(loop); ok {
		t.Error("a pointer loop parsed as a question")
	}
	reserved := dnsQuestion(1, "www.baidu.com", 1)
	reserved[12] = 0x80
	if _, _, _, ok := parseDNSQuery(reserved); ok {
		t.Error("a reserved label type parsed as a question")
	}
}

func TestIPRanges(t *testing.T) {
	r := newIPRanges([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.128.0.0/9"), // inside the first
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("192.169.0.0/16"), // adjacent: merged
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("2001:db8::/32"), // not IPv4: passed over
	})
	for addr, want := range map[string]bool{
		"9.255.255.255": false, "10.0.0.0": true, "10.255.255.255": true,
		"11.0.0.0": false, "192.167.255.255": false, "192.168.0.1": true,
		"192.169.255.255": true, "192.170.0.0": false,
		"203.0.113.7": true, "203.0.113.8": false,
	} {
		if got := r.contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("contains(%s) = %v, want %v", addr, got, want)
		}
	}
	if r.len() != 3 {
		t.Errorf("%d merged ranges, want 3", r.len())
	}
}

func TestSuffixSetAndLoad(t *testing.T) { // smart-domains file
	path := filepath.Join(t.TempDir(), "smart-domains.txt")
	content := "# a comment\n\nBaidu.COM\n.example.cn. \nwww.example.org # trailing\nnot a name!\nfoo_bar.example\ncom\nbaidu\ncn\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	set, skipped, err := loadSuffixFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// com and baidu are bare labels (whole TLDs as suffixes) and are
	// skipped; cn is kept bare.
	if skipped != 3 || len(set) != 5 {
		t.Fatalf("loaded %d suffixes, %d skipped; want 5 and 3 (%v)", len(set), skipped, set)
	}
	for name, want := range map[string]bool{
		"baidu.com": true, "www.baidu.com": true, "notbaidu.com": false,
		"baidu.com.evil.example": false, "a.example.cn": true,
		"www.example.org": true, "example.org": false,
		"anything.cn": true, "anything.com": false, "www.baidu": false,
	} {
		if got := set.contains(name); got != want {
			t.Errorf("contains(%q) = %v, want %v", name, got, want)
		}
	}
	if _, _, err := loadSuffixFile(filepath.Join(t.TempDir(), "absent.txt")); err == nil {
		t.Error("a missing file loaded without error")
	}
}

func TestParseAndroidMode(t *testing.T) {
	for raw, want := range map[string]androidMode{
		"": androidSplit, "split": androidSplit, " Global ": androidGlobal, "direct": androidDirect,
	} {
		got, err := parseAndroidMode(raw)
		if err != nil || got != want {
			t.Errorf("parseAndroidMode(%q) = %v, %v; want %v", raw, got, err, want)
		}
	}
	if _, err := parseAndroidMode("rule"); err == nil {
		t.Error("an unknown mode parsed without error")
	}
}

func dstOf(pkt []byte) string { return netip.AddrFrom4([4]byte(pkt[16:20])).String() }
func srcOf(pkt []byte) string { return netip.AddrFrom4([4]byte(pkt[12:16])).String() }

// DNS steering: the resolver that answers is chosen by the name, not by
// the address the system was configured with, and the answer comes back
// from the address that was addressed.
func TestAndroidDNSSteering(t *testing.T) {
	r, direct, _ := testRouter(androidSplit, true)

	// A foreign name asked of the domestic resolver (the old system-DNS
	// leak): rewritten to the tunnel resolver and tunnelled.
	q := udpPacket(tunSrc, "223.5.5.5", 53001, 53, dnsQuestion(1, "www.google.com", 1))
	if !r.RouteOutbound(q) {
		t.Fatal("a foreign question was not tunnelled")
	}
	if dstOf(q) != "1.1.1.1" {
		t.Fatalf("a foreign question was tunnelled to %s, want 1.1.1.1", dstOf(q))
	}
	ans := udpPacket("1.1.1.1", tunSrc, 53, 53001, dnsAnswer(1, "www.google.com", 60, "198.51.100.50"))
	r.RouteInbound(ans)
	if srcOf(ans) != "223.5.5.5" {
		t.Fatalf("the answer came from %s, want the addressed 223.5.5.5", srcOf(ans))
	}

	// A direct name asked of a foreign resolver: rewritten to the
	// domestic resolver and direct, the answer restored likewise.
	q = udpPacket(tunSrc, "8.8.8.8", 53002, 53, dnsQuestion(2, "www.baidu.com", 1))
	if r.RouteOutbound(q) {
		t.Fatal("a direct question was tunnelled")
	}
	if got := dstOf(direct.pkts[len(direct.pkts)-1]); got != "223.5.5.5" {
		t.Fatalf("a direct question went direct to %s, want 223.5.5.5", got)
	}
	ans = udpPacket("223.5.5.5", tunSrc, 53, 53002, dnsAnswer(2, "www.baidu.com", 60, "198.51.100.51"))
	r.rewriteInbound(ans)
	if srcOf(ans) != "8.8.8.8" {
		t.Fatalf("the answer came from %s, want the addressed 8.8.8.8", srcOf(ans))
	}

	// An unparseable question is tunnelled, never asked in the clear.
	q = udpPacket(tunSrc, "223.5.5.5", 53003, 53, []byte{0, 1, 2, 3})
	if !r.RouteOutbound(q) || dstOf(q) != "1.1.1.1" {
		t.Fatalf("an unparseable question: tunnelled to %s, want the tunnel to 1.1.1.1", dstOf(q))
	}

	// The LAN's own resolver is left alone: placed by address (direct in
	// split), unrewritten either way.
	q = udpPacket(tunSrc, "192.168.1.1", 53004, 53, dnsQuestion(3, "www.google.com", 1))
	if r.RouteOutbound(q) || dstOf(direct.pkts[len(direct.pkts)-1]) != "192.168.1.1" {
		t.Fatal("a LAN resolver question was steered or tunnelled in split mode")
	}

	// TCP DNS to a public resolver: tunnelled whole to 1.1.1.1, the
	// reply's source restored.
	syn := tcpPacket(tunSrc, "223.5.5.5", 53005, 53, tcpSYN)
	if !r.RouteOutbound(syn) || dstOf(syn) != "1.1.1.1" {
		t.Fatalf("TCP DNS: tunnelled to %s, want the tunnel to 1.1.1.1", dstOf(syn))
	}
	rep := tcpPacket("1.1.1.1", tunSrc, 53, 53005, tcpSYN|tcpACK)
	r.rewriteInbound(rep)
	if srcOf(rep) != "223.5.5.5" {
		t.Fatalf("the TCP DNS reply came from %s, want 223.5.5.5", srcOf(rep))
	}

	// Global: a manually direct name is still asked direct (manual
	// rules override the mode); an unruled name goes through the tunnel.
	gr, gdirect, _ := testRouter(androidGlobal, true)
	q = udpPacket(tunSrc, "8.8.8.8", 53006, 53, dnsQuestion(4, "www.baidu.com", 1))
	if gr.RouteOutbound(q) || len(gdirect.pkts) != 1 || dstOf(gdirect.pkts[0]) != "223.5.5.5" {
		t.Fatalf("global: a manually direct question was not steered direct")
	}
	q = udpPacket(tunSrc, "223.5.5.5", 53006, 53, dnsQuestion(4, "www.google.com", 1))
	if !gr.RouteOutbound(q) || dstOf(q) != "1.1.1.1" {
		t.Fatalf("global: an unruled question was tunnelled to %s, want 1.1.1.1", dstOf(q))
	}

	// Direct mode: nothing is steered.
	dr, ddirect, _ := testRouter(androidDirect, true)
	q = udpPacket(tunSrc, "223.5.5.5", 53007, 53, dnsQuestion(5, "www.google.com", 1))
	if dr.RouteOutbound(q) || dstOf(ddirect.pkts[len(ddirect.pkts)-1]) != "223.5.5.5" {
		t.Fatal("direct mode steered a question")
	}
}

// Tunnel-bound QUIC is refused with an ICMP port-unreachable so the
// application falls back to TCP; direct QUIC is untouched.
func TestAndroidQUICRefusal(t *testing.T) {
	r, direct, back := testRouter(androidSplit, true)
	quic := func(dst string, sport uint16) []byte {
		return udpPacket(tunSrc, dst, sport, 443, []byte("x"))
	}
	if r.RouteOutbound(quic("198.51.100.9", 40001)) {
		t.Fatal("split: foreign QUIC was tunnelled")
	}
	if len(*back) != 1 {
		t.Fatalf("split: %d refusals, want 1", len(*back))
	}
	ref := (*back)[0]
	if ref[9] != 1 || ref[20] != 3 || ref[21] != 3 || srcOf(ref) != "198.51.100.9" || dstOf(ref) != tunSrc {
		t.Fatalf("split: the refusal is not an ICMP port-unreachable from the destination: %v", ref[:28])
	}
	if len(direct.pkts) != 0 {
		t.Fatal("split: foreign QUIC went direct")
	}
	// Domestic and private QUIC goes direct, unrefused.
	for _, dst := range []string{"203.0.113.9", "192.168.1.1"} {
		if r.RouteOutbound(quic(dst, 40002)) {
			t.Errorf("split: QUIC to %s was tunnelled", dst)
		}
	}
	if len(direct.pkts) != 2 || len(*back) != 1 {
		t.Errorf("split: %d direct, %d refusals; want 2 and 1", len(direct.pkts), len(*back))
	}
	// TCP 443 is not QUIC: tunnelled as before.
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.9", 40003, 443, tcpSYN)) {
		t.Error("split: TCP 443 was not tunnelled")
	}

	// Global: everything tunnel-bound is refused, domestic included; a
	// private destination is not refused (it is placed as global places
	// it: the tunnel).
	gr, _, gback := testRouter(androidGlobal, true)
	for _, dst := range []string{"198.51.100.9", "203.0.113.9"} {
		if gr.RouteOutbound(quic(dst, 40004)) {
			t.Errorf("global: QUIC to %s was tunnelled", dst)
		}
	}
	if len(*gback) != 2 {
		t.Errorf("global: %d refusals, want 2", len(*gback))
	}
	if !gr.RouteOutbound(quic("192.168.1.1", 40005)) {
		t.Error("global: private QUIC was refused")
	}

	// Direct mode: QUIC goes direct like everything else.
	dr, ddirect, dback := testRouter(androidDirect, true)
	if dr.RouteOutbound(quic("198.51.100.9", 40006)) || len(ddirect.pkts) != 1 || len(*dback) != 0 {
		t.Error("direct: QUIC was not simply direct")
	}
}

// A private IPv6 destination goes direct whatever route.ipv6 says; a
// global one is still refused under block.
func TestAndroidIPv6PrivateDirect(t *testing.T) {
	udp6 := func(dst string) []byte {
		u := make([]byte, 8)
		binary.BigEndian.PutUint16(u[0:], 40000)
		binary.BigEndian.PutUint16(u[2:], 443)
		return ipv6Packet(17, "fd00::2", dst, u)
	}
	for _, mode := range []androidMode{androidSplit, androidGlobal} {
		r, direct, back := testRouter(mode, true) // block
		for _, dst := range []string{"fd00::1", "fc12:3456::1", "fe80::1", "::1"} {
			if r.RouteOutbound(udp6(dst)) {
				t.Errorf("%s/block: IPv6 to %s was tunnelled", mode, dst)
			}
		}
		if len(direct.pkts) != 4 || len(*back) != 0 {
			t.Errorf("%s/block: %d direct, %d refusals; want 4 and 0", mode, len(direct.pkts), len(*back))
		}
		if r.RouteOutbound(udp6("2606:4700:4700::1111")) || len(direct.pkts) != 4 || len(*back) != 1 {
			t.Errorf("%s/block: a global IPv6 destination was not refused", mode)
		}
		// Multicast is dropped, not refused and not direct.
		if r.RouteOutbound(udp6("ff02::fb")) || len(direct.pkts) != 4 || len(*back) != 1 {
			t.Errorf("%s/block: multicast IPv6 was not simply dropped", mode)
		}
	}
}

// Under route.ipv6 = block an AAAA question is answered NODATA on the
// spot, so the application falls back to IPv4 instead of waiting on an
// IPv6 refusal; under direct it is steered like any other question.
func TestAndroidAAAAAnsweredNoData(t *testing.T) {
	r, direct, back := testRouter(androidSplit, true)
	for _, name := range []string{"www.google.com", "www.baidu.com"} {
		q := udpPacket(tunSrc, "223.5.5.5", 53010, 53, dnsQuestion(9, name, 28))
		if r.RouteOutbound(q) {
			t.Fatalf("%s: an AAAA question was tunnelled under block", name)
		}
	}
	if len(direct.pkts) != 0 {
		t.Fatal("an AAAA question went direct under block")
	}
	if len(*back) != 2 {
		t.Fatalf("%d NODATA answers, want 2", len(*back))
	}
	ans := (*back)[0]
	if srcOf(ans) != "223.5.5.5" || dstOf(ans) != tunSrc {
		t.Fatalf("the answer is %s -> %s, want 223.5.5.5 -> %s", srcOf(ans), dstOf(ans), tunSrc)
	}
	msg := ans[28:]
	if binary.BigEndian.Uint16(msg[0:]) != 9 || binary.BigEndian.Uint16(msg[2:])&0x8000 == 0 ||
		binary.BigEndian.Uint16(msg[2:])&0x000f != 0 || binary.BigEndian.Uint16(msg[6:]) != 0 {
		t.Fatalf("not a NOERROR empty answer: %v", msg[:12])
	}
	// route.ipv6 = direct: the question is steered as usual.
	dr, ddirect, dback := testRouter(androidSplit, false)
	q := udpPacket(tunSrc, "8.8.8.8", 53011, 53, dnsQuestion(10, "www.baidu.com", 28))
	if dr.RouteOutbound(q) || len(ddirect.pkts) != 1 || len(*dback) != 0 {
		t.Fatal("AAAA under ipv6=direct was not steered direct")
	}
}

// Manual rules override every mode, and smart DNS is only the
// fallback under them.
func TestAndroidManualRulesAndSmart(t *testing.T) {
	manual, err := parseManualRules([]string{
		"suffix,proxy.example,proxy",
		"suffix,block.example,block",
		"cidr,198.51.100.0/24,direct",
		"cidr,203.0.113.128/25,block",
		"cidr,2001:db8::/32,direct",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseManualRules([]string{"cidr,999.0.0.0/24,direct"}); err == nil {
		t.Error("a bad CIDR rule parsed")
	}
	if _, err := parseManualRules([]string{"list,cn.txt,direct"}); err == nil {
		t.Error("a list rule parsed in android rules")
	}
	for _, mode := range []androidMode{androidSplit, androidGlobal, androidDirect} {
		direct := &recordingInjector{}
		var back [][]byte
		ranges := newIPRanges([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
		r := newAndroidRouter(mode, true, ranges, manual, suffixSet{"smart.example": true},
			func(pkt []byte) error { back = append(back, append([]byte(nil), pkt...)); return nil })
		r.direct = direct
		// Manual CIDR direct beats global, block beats the China range.
		if r.RouteOutbound(udpPacket(tunSrc, "198.51.100.9", 40000, 8443, []byte("x"))) {
			t.Errorf("%s: manual direct CIDR was tunnelled", mode)
		}
		if r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.200", 40001, 443, tcpSYN)) {
			t.Errorf("%s: manual block CIDR was tunnelled", mode)
		}
		if len(back) == 0 || back[len(back)-1][33]&tcpRST == 0 {
			t.Errorf("%s: blocked TCP got no reset", mode)
		}
		// Manual proxy name: DNS through the tunnel, answer learned
		// into the tunnel even on a China-range address.
		q := udpPacket(tunSrc, "223.5.5.5", 53000, 53, dnsQuestion(1, "www.proxy.example", 1))
		if !r.RouteOutbound(q) || dstOf(q) != "1.1.1.1" {
			t.Errorf("%s: manual proxy question not tunnelled to 1.1.1.1", mode)
		}
		r.RouteInbound(udpPacket("1.1.1.1", tunSrc, 53, 53000, dnsAnswer(1, "www.proxy.example", 300, "203.0.113.9")))
		if !r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.9", 40002, 443, tcpSYN)) {
			t.Errorf("%s: manual proxy address was not tunnelled", mode)
		}
		// Manual block name: NODATA, nothing direct or tunnelled.
		before := len(direct.pkts)
		q = udpPacket(tunSrc, "8.8.8.8", 53001, 53, dnsQuestion(2, "ads.block.example", 1))
		if r.RouteOutbound(q) || len(direct.pkts) != before {
			t.Errorf("%s: blocked name was not answered in place", mode)
		}
		// Manual direct IPv6 CIDR beats IPv6 block.
		u := make([]byte, 8)
		binary.BigEndian.PutUint16(u[0:], 40000)
		binary.BigEndian.PutUint16(u[2:], 8443)
		before = len(direct.pkts)
		if r.RouteOutbound(ipv6Packet(17, "fd00::2", "2001:db8::1", u)) || len(direct.pkts) != before+1 {
			t.Errorf("%s: manual direct IPv6 CIDR did not go direct", mode)
		}
	}
	// Smart fallback (split only): a geosite name is asked direct,
	// a China answer learned direct, a foreign answer learned proxy.
	r, direct, _ := testRouter(androidSplit, true)
	q := udpPacket(tunSrc, "8.8.8.8", 53010, 53, dnsQuestion(3, "www.example.cn", 1))
	if r.RouteOutbound(q) || dstOf(direct.pkts[len(direct.pkts)-1]) != "223.5.5.5" {
		t.Fatal("smart name was not asked of the domestic resolver")
	}
	r.rewriteInbound(udpPacket("223.5.5.5", tunSrc, 53, 53010, dnsAnswer(3, "www.example.cn", 300, "198.51.100.60")))
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.60", 40003, 443, tcpSYN)) {
		t.Error("smart foreign answer was not learned into the tunnel")
	}
}

// GitHub is blacklisted foreign: an updated geosite:cn carrying it must
// not steer its DNS to the domestic resolver or learn a China mirror
// answer direct (the smart-DNS github-direct report).
func TestAndroidSmartGithubNeverDirect(t *testing.T) {
	direct := &recordingInjector{}
	ranges := newIPRanges([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	r := newAndroidRouter(androidSplit, true, ranges, nil,
		suffixSet{"github.com": true, "example.cn": true},
		func(pkt []byte) error { return nil })
	r.direct = direct
	q := udpPacket(tunSrc, "223.5.5.5", 53020, 53, dnsQuestion(7, "api.github.com", 1))
	if !r.RouteOutbound(q) || dstOf(q) != "1.1.1.1" {
		t.Fatalf("github question tunnelled to %s, want tunnel to 1.1.1.1", dstOf(q))
	}
	if len(direct.pkts) != 0 {
		t.Fatal("github question went direct")
	}
	// A China-range answer is learned into the tunnel, not direct.
	r.rewriteInbound(udpPacket("1.1.1.1", tunSrc, 53, 53020,
		dnsAnswer(7, "api.github.com", 300, "203.0.113.9")))
	if !r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.9", 40010, 443, tcpSYN)) {
		t.Error("github China-mirror address was placed direct")
	}
	if len(direct.pkts) != 0 {
		t.Error("github flow went direct")
	}
	// The generated smart file drops github lines at load, too.
	path := filepath.Join(t.TempDir(), "smart-domains.txt")
	if err := os.WriteFile(path, []byte("github.com\napi.github.com\nbaidu.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, skipped, err := loadSuffixFile(path)
	if err != nil || skipped != 2 || set.contains("api.github.com") || !set.contains("baidu.com") {
		t.Errorf("loadSuffixFile github: set=%v skipped=%d err=%v", set, skipped, err)
	}
}

// A core restart under the applications (smart DNS toggled, node
// switched) kills the engine state their pooled TCP sockets were
// ended in. Their next packet is an orphan: no SYN, connection this
// router never saw. It must be reset at once so the application
// reconnects fresh, not blackholed until its own timeout or an
// application restart.
func TestAndroidOrphanTCPReset(t *testing.T) {
	r, direct, back := testRouter(androidSplit, true)
	// Orphan to a tunnel address: reset, not tunnelled, not direct.
	if r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.9", 41000, 443, tcpACK)) {
		t.Fatal("orphan TCP was tunnelled")
	}
	if len(direct.pkts) != 0 {
		t.Fatal("orphan TCP went direct")
	}
	if len(*back) != 1 || (*back)[0][33]&tcpRST == 0 || srcOf((*back)[0]) != "198.51.100.9" {
		t.Fatalf("orphan TCP got no reset from its destination: %v", *back)
	}
	// Its retransmit is reset too.
	if r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.9", 41000, 443, tcpACK)) || len(*back) != 2 {
		t.Fatal("orphan retransmit was not reset")
	}
	// A fresh SYN on the same tuple is a new connection: placed
	// afresh (tunnel here), and its continuation follows it.
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.9", 41000, 443, tcpSYN)) {
		t.Fatal("fresh SYN on an orphan tuple was not tunnelled")
	}
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.9", 41000, 443, tcpACK)) {
		t.Fatal("continuation of the fresh connection was reset")
	}
	if len(*back) != 2 {
		t.Fatal("fresh connection got a reset")
	}
	// Orphan to a direct-range address: reset, not injected direct.
	if r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.9", 41001, 443, tcpACK)) {
		t.Fatal("direct orphan TCP was tunnelled")
	}
	if len(direct.pkts) != 0 || len(*back) != 3 || (*back)[2][33]&tcpRST == 0 {
		t.Fatal("direct orphan TCP was injected or got no reset")
	}
	// An orphan reset is dropped silently, never answered.
	if r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.10", 41002, 443, tcpRST|tcpACK)) || len(*back) != 3 {
		t.Fatal("orphan RST was answered")
	}
	// A connection begun here is no orphan: SYN then ACK, both ways.
	if !r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.11", 41003, 443, tcpSYN)) ||
		!r.RouteOutbound(tcpPacket(tunSrc, "198.51.100.11", 41003, 443, tcpACK)) {
		t.Fatal("a live tunnel connection was reset")
	}
	if r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.11", 41004, 443, tcpSYN)) ||
		r.RouteOutbound(tcpPacket(tunSrc, "203.0.113.11", 41004, 443, tcpACK)) {
		t.Fatal("a live direct connection was tunnelled")
	}
	if len(direct.pkts) != 2 || len(*back) != 3 {
		t.Fatalf("live connections: direct %d, resets %d, want 2 and 3", len(direct.pkts), len(*back))
	}
	// TCP DNS: an orphan is reset; a connection begun here steers
	// its continuation through the tunnel as before.
	if r.RouteOutbound(tcpPacket(tunSrc, "8.8.8.8", 41005, 53, tcpACK)) || len(*back) != 4 {
		t.Fatal("orphan TCP DNS was not reset")
	}
	if !r.RouteOutbound(tcpPacket(tunSrc, "8.8.8.8", 41006, 53, tcpSYN)) ||
		!r.RouteOutbound(tcpPacket(tunSrc, "8.8.8.8", 41006, 53, tcpACK)) {
		t.Fatal("live TCP DNS was not tunnelled")
	}
	if len(*back) != 4 {
		t.Fatal("live TCP DNS got a reset")
	}
	// UDP has no orphan state: placed by address as before.
	if !r.RouteOutbound(udpPacket(tunSrc, "198.51.100.12", 41007, 8443, []byte("x"))) {
		t.Fatal("UDP was not tunnelled")
	}
}

// Smart DNS off (no table loaded) must not probe or learn: the
// unknown-name tunnel probe is part of smart, and leaving it running
// kept classifying addresses after the user turned smart off.
func TestAndroidSmartOffDoesNotLearn(t *testing.T) {
	ranges := newIPRanges([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	for _, smart := range []suffixSet{nil, {"example.cn": true}} {
		direct := &recordingInjector{}
		r := newAndroidRouter(androidSplit, true, ranges, nil, smart,
			func(pkt []byte) error { return nil })
		r.direct = direct
		q := udpPacket(tunSrc, "8.8.8.8", 53030, 53, dnsQuestion(11, "www.unknown.example", 1))
		if !r.RouteOutbound(q) || dstOf(q) != "1.1.1.1" {
			t.Fatalf("smart=%v: unknown question not tunnelled to 1.1.1.1", smart)
		}
		r.rewriteInbound(udpPacket("1.1.1.1", tunSrc, 53, 53030,
			dnsAnswer(11, "www.unknown.example", 300, "203.0.113.50")))
		if len(smart) == 0 && len(r.learned) != 0 {
			t.Errorf("smart off learned %v, want nothing learned", r.learned)
		}
		if len(smart) > 0 && len(r.learned) == 0 {
			t.Error("smart on did not probe-learn the unknown name")
		}
	}
}

// Smart DNS failure: geosite questions to the domestic resolver that
// keep going unanswered trip smart-dns-failed once, so the app can
// turn smart off instead of hanging every domestic name. A smart
// answer resets the count.
func TestAndroidSmartDnsFailure(t *testing.T) {
	ask := func(r *androidRouter, id uint16, sport uint16) {
		q := udpPacket(tunSrc, "8.8.8.8", sport, 53, dnsQuestion(id, "www.example.cn", 1))
		if r.RouteOutbound(q) {
			t.Fatal("smart question was tunnelled")
		}
	}
	// Six unanswered, spanning the window: failed.
	r, _, _ := testRouter(androidSplit, true)
	now := time.Now()
	r.now = func() time.Time { return now }
	for i := 0; i < 6; i++ {
		ask(r, uint16(20+i), uint16(53100+i))
	}
	now = now.Add(smartFailSpan + time.Second)
	r.RouteOutbound(udpPacket(tunSrc, "198.51.100.9", 41010, 8443, []byte("x")))
	if !r.smartFailed {
		t.Fatal("six unanswered smart questions did not trip smart-dns-failed")
	}
	// One answered of six: the answer resets, five failures remain
	// under the threshold.
	r, _, _ = testRouter(androidSplit, true)
	r.now = func() time.Time { return now }
	for i := 0; i < 6; i++ {
		ask(r, uint16(30+i), uint16(53200+i))
	}
	r.rewriteInbound(udpPacket("223.5.5.5", tunSrc, 53, 53200,
		dnsAnswer(30, "www.example.cn", 300, "203.0.113.60")))
	now = now.Add(smartFailSpan + time.Second)
	r.RouteOutbound(udpPacket(tunSrc, "198.51.100.9", 41011, 8443, []byte("x")))
	if r.smartFailed {
		t.Fatal("a smart answer did not reset the failure count")
	}
	if r.smartFailures != 5 {
		t.Fatalf("smartFailures=%d, want 5", r.smartFailures)
	}
	// Smart off: no questions are steered direct, nothing to fail.
	direct := &recordingInjector{}
	ranges := newIPRanges([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	off := newAndroidRouter(androidSplit, true, ranges, nil, nil,
		func(pkt []byte) error { return nil })
	off.direct = direct
	off.now = func() time.Time { return now }
	for i := 0; i < 6; i++ {
		q := udpPacket(tunSrc, "8.8.8.8", uint16(53300+i), 53,
			dnsQuestion(uint16(40+i), "www.example.cn", 1))
		if !off.RouteOutbound(q) {
			t.Fatal("smart-off question was not tunnelled")
		}
	}
	now = now.Add(smartFailSpan + time.Second)
	off.RouteOutbound(udpPacket(tunSrc, "198.51.100.9", 41012, 8443, []byte("x")))
	if off.smartFailed {
		t.Fatal("smart off tripped smart-dns-failed")
	}
}

func tcp6Packet(src, dst string, sport, dport uint16, flags byte) []byte {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:], sport)
	binary.BigEndian.PutUint16(t[2:], dport)
	t[12] = 5 << 4
	t[13] = flags
	return ipv6Packet(6, src, dst, t)
}

// IPv6 direct orphans get the same reset as IPv4: after a core rebuild
// a pooled IPv6 socket's next packet must not be injected into a
// netstack that never saw its SYN. A connection begun here (SYN first)
// is injected as before, private and public-direct alike.
func TestAndroidOrphanTCP6DirectReset(t *testing.T) {
	r, direct, back := testRouter(androidSplit, true)
	// Private IPv6 goes direct even with block on: orphan ACK reset.
	if r.RouteOutbound(tcp6Packet("fd00::2", "fd00::9", 42000, 443, tcpACK)) {
		t.Fatal("v6 orphan tunnelled")
	}
	if len(direct.pkts) != 0 || len(*back) != 1 || (*back)[0][53]&tcpRST == 0 {
		t.Fatalf("v6 private orphan: direct %d back %d, want 0 and 1 RST", len(direct.pkts), len(*back))
	}
	// Retransmit reset too; fresh SYN on the tuple injected, then ACK.
	if r.RouteOutbound(tcp6Packet("fd00::2", "fd00::9", 42000, 443, tcpACK)) || len(*back) != 2 {
		t.Fatal("v6 orphan retransmit not reset")
	}
	if r.RouteOutbound(tcp6Packet("fd00::2", "fd00::9", 42000, 443, tcpSYN)) ||
		r.RouteOutbound(tcp6Packet("fd00::2", "fd00::9", 42000, 443, tcpACK)) {
		t.Fatal("live v6 direct connection tunnelled")
	}
	if len(direct.pkts) != 2 || len(*back) != 2 {
		t.Fatalf("live v6: direct %d resets %d, want 2 and 2", len(direct.pkts), len(*back))
	}
	// Orphan RST is never answered.
	if r.RouteOutbound(tcp6Packet("fd00::2", "fd00::10", 42001, 443, tcpRST|tcpACK)) || len(*back) != 2 {
		t.Fatal("v6 orphan RST was answered")
	}
	// Direct mode, public IPv6: orphan reset, live connection injected.
	r2, direct2, back2 := testRouter(androidDirect, false)
	if r2.RouteOutbound(tcp6Packet("2001:db8::2", "2001:db8::9", 42002, 443, tcpACK)) {
		t.Fatal("v6 direct-mode orphan tunnelled")
	}
	if len(direct2.pkts) != 0 || len(*back2) != 1 || (*back2)[0][53]&tcpRST == 0 {
		t.Fatalf("v6 direct-mode orphan: direct %d back %d, want 0 and 1 RST", len(direct2.pkts), len(*back2))
	}
	if r2.RouteOutbound(tcp6Packet("2001:db8::2", "2001:db8::9", 42003, 443, tcpSYN)) ||
		r2.RouteOutbound(tcp6Packet("2001:db8::2", "2001:db8::9", 42003, 443, tcpACK)) {
		t.Fatal("live v6 direct-mode connection tunnelled")
	}
	if len(direct2.pkts) != 2 {
		t.Fatalf("live v6 direct-mode: direct %d, want 2", len(direct2.pkts))
	}
}

func TestAndroidRefusalTokenBucket(t *testing.T) {
	now := time.Now()
	r := &androidRouter{now: func() time.Time { return now }}
	take := func(n int) int {
		got := 0
		for i := 0; i < n; i++ {
			if r.takeRefusalToken() {
				got++
			}
		}
		return got
	}
	// The whole burst passes at once; the next one is refused.
	if got := take(refusalBurst + 1); got != refusalBurst {
		t.Fatalf("burst: %d tokens, want %d", got, refusalBurst)
	}
	// One second refills exactly refusalPerSec, no more.
	now = now.Add(time.Second)
	if got := take(refusalPerSec + 1); got != refusalPerSec {
		t.Fatalf("after 1s: %d tokens, want %d", got, refusalPerSec)
	}
	// A long idle refills only up to the burst cap.
	now = now.Add(time.Hour)
	if got := take(refusalBurst + 1); got != refusalBurst {
		t.Fatalf("after idle: %d tokens, want cap %d", got, refusalBurst)
	}
}
