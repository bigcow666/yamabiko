// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/nat"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/yamabiko/internal/names"
)

// The Android TUN router: the PacketRouter of RunAndroidTun. The desktop
// client leaves the split to the routing table (netcfg.SetupSplitRoutes
// keeps the direct CIDRs off the adapter); an Android VpnService hands the
// core every packet instead, so the split is decided here, per packet:
//
//   - split (android.mode = "split", the default): a destination in the
//     direct ranges (the built-in China list while route.china-direct holds,
//     route.direct, and the private/reserved ranges the desktop routes
//     never send into the adapter) or learned from a direct domain's DNS
//     answer (below) goes to the direct engine — a netstack that ends the
//     flow here and re-dials it on a protected socket, bypassing the VPN.
//     Everything else is tunnelled.
//   - global: everything unicast is tunnelled, the direct ranges included.
//   - direct: everything goes to the direct engine. The tunnel still runs
//     (its control plane and statistics stay live); it carries nothing.
//
// A connection is placed by its first packet and stays where it was placed
// (the flow table below), so a learned address expiring, or being learned
// late, never moves a connection under way. A TCP packet with no SYN for a
// connection this router has never seen is an orphan of a previous run:
// the core was restarted under the applications (a settings change kills
// and rebuilds the TUN), their pooled sockets still think they are
// established, and the stream/direct engine state that ended those
// connections died with the old run. Placing such a packet by address
// blackholes it — tunnelled as a packet it meets a NAT mapping and a
// server connection that are not its own, injected direct it meets a
// netstack with no such connection — and the application hangs on the
// pooled socket until its own timeout, minutes later, or until the
// application itself is restarted. It is answered with a reset instead,
// so the socket dies at once and the application reconnects fresh. The
// same holds for a connection forgotten after the flow idle bound: a
// reset and a fresh connection beat a blackhole. Smart DNS failure is
// reported the same spirit: geosite questions asked of the domestic
// resolver that keep going unanswered (the resolver unreachable, its
// answers refused) would hang every domestic name while the tunnel
// itself is fine, so after enough consecutive failures with no smart
// answer at all the router logs smart-dns-failed once and the
// application turns smart DNS off and restarts the core without it.
// UDP has no such state
// to orphan — a fresh relay carries it — and is placed as before.
//
// Manual rules (android.rules, the route.rules line format:
// suffix|domain|keyword,NAME,direct|proxy|block and
// cidr,RANGE,direct|proxy|block) override the mode in every mode:
// a name ruled direct is resolved by the domestic resolver and its
// answers are learned direct, a name ruled proxy is resolved through
// the tunnel and its answers are learned into the tunnel (a China
// address included), a name ruled block is answered NODATA, and a
// ruled address range is placed as ruled whatever the mode says.
// Without a manual rule a question is rewritten to 1.1.1.1 and
// tunnelled in split and global mode, so a foreign name is never
// asked in the clear on the local network; direct mode leaves DNS
// alone. The answer's source is rewritten back to the resolver the
// application addressed. A question to a private or reserved
// resolver (the LAN's own) is left alone and placed by address.
// DNS over TCP cannot be steered by name — the name is not in the
// SYN — so a public TCP resolver is rewritten to 1.1.1.1 and
// tunnelled whole outside direct mode; it teaches the learning
// nothing, as DoH and DoT do not, and a name resolved before the
// core started is only as direct as its address is.
//
// QUIC (UDP to port 443) bound for the tunnel is refused here with an ICMP
// port-unreachable in split and global mode, so the application falls back
// to TCP at once: tunnelled QUIC rides the stream layer badly and its
// congestion control fights the tunnel's. QUIC placed direct — a domestic
// or learned address in split mode, a private address anywhere, and
// everything in direct mode — is untouched.
//
// IPv6 is never tunnelled (the tunnel carries IPv4). A private IPv6
// destination — loopback, link-local, a unique-local (ULA) address —
// always goes to the direct engine: it is this network's own, and no exit
// can reach it. While route.ipv6 = "block" (the default,
// relay.Config.BlockIPv6) and the mode is split or global, any other IPv6
// packet is refused here — a reset for TCP, an ICMPv6 "no route" for the
// rest, as the desktop client's sink does — so applications fall back to
// IPv4. With route.ipv6 = "direct", and in direct mode either way, IPv6
// goes to the direct engine and leaves by the underlying network: outside
// the tunnel, as the desktop's "direct" leaves it on the physical
// interface.

type androidMode int

const (
	androidSplit androidMode = iota
	androidGlobal
	androidDirect
)

func (m androidMode) String() string {
	switch m {
	case androidGlobal:
		return "global"
	case androidDirect:
		return "direct"
	default:
		return "split"
	}
}

// parseAndroidMode is the android.mode key; unset means split.
func parseAndroidMode(raw string) (androidMode, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", "split":
		return androidSplit, nil
	case "global":
		return androidGlobal, nil
	case "direct":
		return androidDirect, nil
	default:
		return androidSplit, fmt.Errorf("android.mode must be \"split\", \"global\" or \"direct\", got %q", raw)
	}
}

// privateDirect are the IPv4 ranges that stay direct in split mode whatever
// the China list says: the desktop's split routes never send them into the
// adapter, and an exit cannot reach this phone's LAN or loopback anyway.
var privateDirect = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "240.0.0.0/4",
}

// privateRanges is privateDirect as a set, for the decisions that turn on
// an address being this network's own whatever the mode: a LAN resolver is
// not steered, and QUIC to a private address is not refused.
var privateRanges = func() *ipRanges {
	var prefixes []netip.Prefix
	for _, c := range privateDirect {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	return newIPRanges(prefixes)
}()

// The resolvers DNS steering rewrites to: a direct name is asked of the
// domestic one on the direct engine, everything else of the tunnel one
// through the tunnel (see the package comment above).
var (
	dnsDirectResolver = netip.MustParseAddr("223.5.5.5")
	dnsTunnelResolver = netip.MustParseAddr("1.1.1.1")
)

// foreignSuffixes never go direct, whatever the generated smart-domain
// file or the China IP ranges say: updated geosite CN lists carry
// googleapis.com/gstatic.com/doubleclick.net (their China mirrors) and
// github.com, so steering asked 223.5.5.5, learned a China mirror
// address, and placed the flow direct — where UDP 443 was dialled
// direct and refused in a reconnect loop instead of being refused here
// to force TCP through the tunnel, and GitHub simply went direct.
// These names are always tunnelled and resolved through the tunnel,
// unless a manual rule says otherwise.
var foreignSuffixes = suffixSet{
	"google.com": true, "googleapis.com": true, "gstatic.com": true,
	"googlevideo.com": true, "googleusercontent.com": true,
	"googlesyndication.com": true, "doubleclick.net": true,
	"youtube.com": true, "ytimg.com": true,
	"facebook.com": true, "fbcdn.net": true, "instagram.com": true,
	"twitter.com": true, "telegram.org": true,
	"github.com": true, "githubusercontent.com": true,
	"githubassets.com": true, "github.io": true, "github.dev": true,
	"github.blog": true,
}

func isForeignName(name string) bool { return foreignSuffixes.contains(name) }

// ipRanges is a set of IPv4 ranges as merged [lo, hi] intervals, looked up
// by binary search: the China list alone is some nine thousand CIDRs, and
// this is asked of every packet.
type ipRanges struct {
	lo, hi []uint32
}

func newIPRanges(prefixes []netip.Prefix) *ipRanges {
	type span struct{ lo, hi uint32 }
	spans := make([]span, 0, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		lo := binary.BigEndian.Uint32(p.Masked().Addr().AsSlice())
		hi := lo
		if bits := p.Bits(); bits < 32 {
			hi |= uint32(1)<<(32-bits) - 1
		}
		spans = append(spans, span{lo, hi})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].lo < spans[j].lo })
	r := &ipRanges{}
	for _, s := range spans {
		if n := len(r.lo); n > 0 && s.lo <= r.hi[n-1]+1 {
			if s.hi > r.hi[n-1] {
				r.hi[n-1] = s.hi
			}
			continue
		}
		r.lo = append(r.lo, s.lo)
		r.hi = append(r.hi, s.hi)
	}
	return r
}

func (r *ipRanges) contains(a netip.Addr) bool {
	if r == nil || !a.Is4() {
		return false
	}
	v := binary.BigEndian.Uint32(a.AsSlice())
	i := sort.Search(len(r.lo), func(i int) bool { return r.lo[i] > v }) - 1
	return i >= 0 && v <= r.hi[i]
}

func (r *ipRanges) len() int {
	if r == nil {
		return 0
	}
	return len(r.lo)
}

// suffixSet is the direct domains: name is under a suffix when it is the
// suffix or ends in "."+suffix, checked by walking the name's labels, so
// the file may hold a hundred thousand lines and a question still costs
// a handful of map lookups.
type suffixSet map[string]bool

func (s suffixSet) contains(name string) bool {
	for name != "" {
		if s[name] {
			return true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = rest
	}
	return false
}

// loadSuffixFile reads a generated suffix list (android.smart-domains,
// extracted from geosite:cn by the application): one domain suffix a
// line, blank lines and #-comments passed over, a leading dot taken
// off, case folded. A line that is not a plausible name, a bare TLD
// other than cn and the Chinese IDN TLDs, and a foreign-blacklist
// name are skipped and counted, not fatal: one bad line in a
// generated file must not lose the rest.
func loadSuffixFile(path string) (set suffixSet, skipped int, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	set = suffixSet{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		line = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(line), "."), ".")
		if line == "" {
			continue
		}
		if !plausibleName(line) || isForeignName(line) {
			skipped++
			continue
		}
		if !strings.Contains(line, ".") && line != "cn" && !strings.HasPrefix(line, "xn--") {
			skipped++
			continue
		}
		set[line] = true
	}
	return set, skipped, nil
}

func plausibleName(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c >= 0x80:
		default:
			return false
		}
	}
	return true
}

// manualRules is android.rules parsed: name rules in the official
// names.Rules (most specific wins), address rules as prefixes (the
// longest matching prefix wins, a later rule winning a tie).
type manualRules struct {
	names *names.Rules
	cidrs []manualCIDR
	count int
}

type manualCIDR struct {
	prefix  netip.Prefix
	verdict names.Verdict
}

// parseManualRules reads android.rules lines in the route.rules
// format. A bad line is an error, not a skip: the application writes
// these from what the user typed and validates first, so a line that
// does not parse here is a bug, and silently dropping it would send
// that traffic the other way without a word.
func parseManualRules(raw []string) (*manualRules, error) {
	m := &manualRules{names: names.NewRules()}
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind := strings.ToLower(ruleKind(line))
		switch kind {
		case "suffix", "domain-suffix", "domain", "full", "keyword", "domain-keyword":
			if err := m.names.Add(line, ""); err != nil {
				return nil, fmt.Errorf("android.rules: %w", err)
			}
		case "cidr", "ip-cidr", "ip":
			parts := strings.SplitN(line, ",", 3)
			if len(parts) != 3 {
				return nil, fmt.Errorf("android.rules: rule %q must be cidr,RANGE,direct|proxy|block", line)
			}
			value := strings.TrimSpace(parts[1])
			verdict, ok := names.ParseVerdict(parts[2])
			if !ok {
				return nil, fmt.Errorf("android.rules: rule %q must end in direct, proxy or block", line)
			}
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				addr, aerr := netip.ParseAddr(value)
				if aerr != nil {
					return nil, fmt.Errorf("android.rules: rule %q has invalid CIDR %q", line, value)
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			m.cidrs = append(m.cidrs, manualCIDR{prefix.Masked(), verdict})
		default:
			return nil, fmt.Errorf("android.rules: rule %q has invalid type %q (suffix, domain, keyword or cidr)", line, kind)
		}
		m.count++
	}
	return m, nil
}

func (m *manualRules) len() int {
	if m == nil {
		return 0
	}
	return m.count
}

func (m *manualRules) nameVerdict(name string) names.Verdict {
	if m == nil || name == "" {
		return names.None
	}
	verdict, _ := m.names.Match(name)
	return verdict
}

func (m *manualRules) cidrVerdict(addr netip.Addr) names.Verdict {
	if m == nil {
		return names.None
	}
	verdict := names.None
	best := -1
	for _, c := range m.cidrs {
		if c.prefix.Contains(addr) && c.prefix.Bits() >= best {
			best = c.prefix.Bits()
			verdict = c.verdict
		}
	}
	return verdict
}

const (
	learnMin   = 5 * time.Minute  // a learned address stays direct at least this long, whatever its TTL
	learnMax   = time.Hour        // and at most this long: the name will be asked again by then
	pendingTTL = 30 * time.Second // a DNS question remembered this long for its answer
	maxPending = 4096
	maxLearned = 65536
	maxFlows   = 65536
)

// dnsKey ties a question to its answer: the transaction ID and the two
// sockets, as the question had them.
type dnsKey struct {
	id       uint16
	src, dst netip.AddrPort
}

type androidRouter struct {
	mode      androidMode
	blockIPv6 bool
	direct    injector           // the direct engine
	streams   *streamRouter      // nil: tunnelled TCP stays packets
	writeBack func([]byte) error // to the adapter: IPv6 refusals
	ranges    *ipRanges
	manual    *manualRules
	smart     suffixSet // geosite:cn suffixes for smart DNS (split mode)
	now       func() time.Time
	dnsDirect *nat.DNSSteer // rewrites direct questions to dnsDirectResolver, and their answers back
	dnsTunnel *nat.DNSSteer // and the rest to dnsTunnelResolver

	mu      sync.Mutex
	flows   map[flowKey]*flowState // flowState.verdict is the placement here
	learned map[netip.Addr]learnedEntry
	pending map[dnsKey]pendingEntry
	// names is address -> name from DNS answers seen on the way back,
	// for the connection log only: a flow's destination reads as a name
	// instead of a bare address. It steers nothing.
	names      map[netip.Addr]nameEntry
	sweep      time.Time
	steerSweep time.Time
	refuseTok  float64 // the refusal rate limit (IPv6 and QUIC), as relay's sink keeps it
	refuseLast time.Time
	// Smart-DNS failure accounting: consecutive geosite questions to
	// the domestic resolver that went unanswered, and when the first
	// of them was asked. A smart answer resets both. smartFailed is
	// the once-per-run report latch.
	smartFailures  int
	smartFailFirst time.Time
	smartFailed    bool
	smartCheckAt   time.Time
	// Refusal logging aggregate: first refusal of a kind logs at once,
	// the rest count up for one summary line (see logRefusal).
	refuseLogAt      time.Time
	refuseHeldQUIC   int
	refuseHeldV6     int
	refuseHeldBlock  int
	refuseHeldOrphan int

	nDirect, nTunnel, nDrop, nLearned    atomic.Uint64
	nDNSDirect, nDNSTunnel, nQUICRefused atomic.Uint64
}

// learnedEntry is an address a manual name rule's DNS answer named,
// and where traffic to it goes until the entry expires.
type learnedEntry struct {
	verdict names.Verdict
	until   time.Time
}

// pendingEntry is a remembered DNS question: the verdict its name
// was ruled, so its answer can be learned under that verdict.
type pendingEntry struct {
	verdict names.Verdict // None with smart set: classify by answer address
	smart   bool
	// smartDirect: a geosite question asked of the domestic resolver,
	// the ones smart-DNS failure accounting watches. A tunnel probe
	// failing is the tunnel failing, not smart.
	smartDirect bool
	asked       time.Time
	failCounted bool
	until       time.Time
}

func newAndroidRouter(mode androidMode, blockIPv6 bool, ranges *ipRanges, manual *manualRules, smart suffixSet, writeBack func([]byte) error) *androidRouter {
	return &androidRouter{
		mode: mode, blockIPv6: blockIPv6, ranges: ranges, manual: manual, smart: smart,
		writeBack: writeBack, now: time.Now,
		dnsDirect: nat.NewDNSSteer(dnsDirectResolver),
		dnsTunnel: nat.NewDNSSteer(dnsTunnelResolver),
		flows:     make(map[flowKey]*flowState), learned: make(map[netip.Addr]learnedEntry),
		pending: make(map[dnsKey]pendingEntry), names: make(map[netip.Addr]nameEntry),
	}
}

var _ relay.PacketRouter = (*androidRouter)(nil)

// RouteOutbound places one packet read from the adapter: true tunnels it
// (by way of the streams, when they take it), false means the router has
// dealt with it — injected into the direct engine, refused, or dropped.
func (r *androidRouter) RouteOutbound(pkt []byte) bool {
	if len(pkt) == 0 {
		return false
	}
	switch pkt[0] >> 4 {
	case 6:
		return r.route6(pkt)
	case 4:
		if len(pkt) < 20 {
			r.nDrop.Add(1)
			return false
		}
	default:
		r.nDrop.Add(1)
		return false
	}
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))
	if dst.IsMulticast() || dst == netip.MustParseAddr("255.255.255.255") {
		r.nDrop.Add(1) // neither the tunnel nor a dial can carry these
		return false
	}
	// An orphan TCP packet (no SYN, connection never seen: a previous
	// run's pooled socket) is reset at once, DNS included — see the
	// package comment. A reset answering a reset is never sent.
	if orphan, rst := r.tcpOrphan(pkt); orphan {
		r.nDrop.Add(1)
		if !rst {
			r.logRefusal("ORPHAN", dst)
			if reply := reset4(pkt); reply != nil && r.writeBack != nil {
				_ = r.writeBack(reply)
			}
		}
		return false
	}
	r.checkSmartFailures()
	// DNS is steered by name, unless a manual address rule names the
	// resolver itself: that rule is the placement, unsteered.
	if r.manual.cidrVerdict(dst) == names.None {
		if handled, tunnel := r.steerDNS(pkt, dst); handled {
			if tunnel {
				return r.toTunnel(pkt)
			}
			return false // injected direct, or answered/refused, by steerDNS
		}
	}
	switch r.placedVerdict(pkt, dst) {
	case names.Direct:
		r.nDirect.Add(1)
		r.direct.Inject(pkt)
		return false
	case names.Block:
		r.refuseBlocked(pkt, dst)
		return false
	default: // proxy: the tunnel
		if r.refuseQUIC(pkt, dst) {
			return false
		}
		return r.toTunnel(pkt)
	}
}

// tcpOrphan says whether pkt is a TCP packet with no SYN for a
// connection this router has never seen — an orphan of a previous run
// (see the package comment) — and whether it is itself a reset. An
// orphan is remembered as a closing blocked flow, so its retransmits
// are reset too without re-deciding, and the sweep forgets it after
// the closing bound. A known flow's last-seen is refreshed here only
// for the flows placedVerdict never sees (steered TCP DNS); the rest
// refresh there as before.
func (r *androidRouter) tcpOrphan(pkt []byte) (orphan, rst bool) {
	k, flags, ok := tcpFlow(pkt)
	if !ok || flags&tcpSYN != 0 {
		return false, false
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.flows[k]; f != nil {
		f.last = now
		if flags&(tcpFIN|tcpRST) != 0 {
			f.closing = true
		}
		if f.verdict == names.Block && f.closing {
			// A remembered orphan: still orphan, until the sweep
			// forgets it and a retransmit is decided afresh.
			return true, flags&tcpRST != 0
		}
		return false, false
	}
	if len(r.flows) < maxFlows {
		r.flows[k] = &flowState{verdict: names.Block, closing: true, last: now}
	}
	if now.Sub(r.sweep) >= flowSweep {
		r.sweepLocked(now)
	}
	return true, flags&tcpRST != 0
}

// recordTCPFlow remembers a TCP connection steerDNS places itself
// (TCP DNS to the tunnel resolver), so its continuation packets are
// not mistaken for orphans above.
func (r *androidRouter) recordTCPFlow(pkt []byte) {
	k, flags, ok := tcpFlow(pkt)
	if !ok || flags&tcpSYN == 0 {
		return
	}
	now := r.now()
	r.mu.Lock()
	if f := r.flows[k]; f == nil || (f.verdict == names.Block && f.closing) {
		// No flow yet, or only a remembered orphan on this tuple:
		// this SYN is a fresh connection, not the orphan's.
		if len(r.flows) < maxFlows || f != nil {
			r.flows[k] = &flowState{verdict: names.Proxy, last: now}
		}
	}
	r.mu.Unlock()
}

// refuseBlocked refuses a packet a manual rule blocks: a reset for
// TCP, an ICMP port-unreachable for UDP, a plain drop for the rest,
// so the application fails at once instead of waiting out a timeout.
func (r *androidRouter) refuseBlocked(pkt []byte, dst netip.Addr) {
	r.nDrop.Add(1)
	r.logRefusal("BLOCK", dst)
	if reply := reset4(pkt); reply != nil && r.writeBack != nil {
		_ = r.writeBack(reply)
		return
	}
	if reply := r.refuse4(pkt); reply != nil && r.writeBack != nil {
		_ = r.writeBack(reply)
	}
}

// reset4 builds the TCP reset answering pkt, from the address it was
// going to: RST|ACK acknowledging the SYN (or the segment) it answers.
// Nil when pkt is not a well-formed IPv4 TCP packet.
func reset4(pkt []byte) []byte {
	if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return nil
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return nil
	}
	seg := pkt[ihl:]
	out := make([]byte, 40)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:], 40)
	out[8], out[9] = 64, 6
	copy(out[12:16], pkt[16:20]) // from the destination
	copy(out[16:20], pkt[12:16]) // back to the sender
	copy(out[20:22], seg[2:4])   // its port
	copy(out[22:24], seg[0:2])   // the sender's port
	seq := binary.BigEndian.Uint32(seg[4:])
	ack := binary.BigEndian.Uint32(seg[8:])
	if seg[13]&tcpACK != 0 {
		// Answering a segment that acknowledged: the reset's sequence
		// is what it acknowledged, and it acknowledges nothing.
		binary.BigEndian.PutUint32(out[24:], ack)
		out[33] = tcpRST
	} else {
		binary.BigEndian.PutUint32(out[28:], seq+1)
		out[33] = tcpRST | tcpACK
	}
	out[32] = 5 << 4
	binary.BigEndian.PutUint16(out[10:], ipChecksum(out[:20]))
	binary.BigEndian.PutUint16(out[36:], tcpChecksum(out))
	return out
}

// tcpChecksum is the TCP checksum of an IPv4 packet, pseudo-header
// included.
func tcpChecksum(pkt []byte) uint16 {
	sum := uint32(6) + uint32(len(pkt)-20)
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i:]))
	}
	body := pkt[20:]
	for i := 0; i+1 < len(body); i += 2 {
		if i == 16 {
			continue // the checksum field itself
		}
		sum += uint32(binary.BigEndian.Uint16(body[i:]))
	}
	if len(body)%2 != 0 {
		sum += uint32(body[len(body)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// steerDNS places a DNS packet by the name it asks about: handled says
// the packet was DNS to a public resolver and has been dealt with —
// rewritten to the resolver that should answer it, answered NODATA
// (a blocked name, or AAAA under IPv6 block) — and tunnel says that
// resolver is reached through the tunnel. A direct question is
// injected into the direct engine here; a tunnel one is left for the
// caller to tunnel. Anything else is not handled and is placed by
// address as before. A manual name rule steers in every mode; without
// one, split and global tunnel the question and direct mode leaves it.
// The smart fallback below (geosite names asked domestically, unknown
// names probed through the tunnel and classified by answer) runs only
// while a smart table is loaded: with smart DNS off the application
// writes no table, and no question is probed or learned from — off is
// off, not merely unsteered.
func (r *androidRouter) steerDNS(pkt []byte, dst netip.Addr) (handled, tunnel bool) {
	if privateRanges.contains(dst) {
		return false, false // the LAN's own resolver: left alone
	}
	if dport, payload, ok := udpDstPort(pkt); ok && dport == 53 {
		_, name, qtype, parsed := parseDNSQuery(payload)
		verdict := names.None
		if parsed {
			verdict = r.manual.nameVerdict(name)
		}
		if verdict == names.Block {
			// A blocked name does not exist: NODATA at once, so the
			// application stops instead of resolving and retrying.
			if reply := dnsNoDataReply(pkt, payload); reply != nil && r.writeBack != nil {
				_ = r.writeBack(reply)
			}
			r.nDrop.Add(1)
			r.logRefusal("BLOCK", dst)
			return true, false
		}
		if parsed && qtype == 28 && r.blockIPv6 && r.mode != androidDirect {
			// IPv6 is refused in this mode, so an AAAA answer only sends
			// the application to an address it cannot use, to wait on the
			// refusal. Answer NODATA here instead: no IPv6 address, fall
			// back to the A record at once. (route.ipv6 = "direct" lets
			// the question through: IPv6 leaves by the underlying network
			// there.) TCP DNS cannot be answered this way; its AAAA
			// answers meet the refusal, a reset, which is prompt.
			if reply := dnsNoDataReply(pkt, payload); reply != nil && r.writeBack != nil {
				_ = r.writeBack(reply)
			}
			r.nDrop.Add(1)
			return true, false
		}
		r.sweepSteers()
		switch verdict {
		case names.Direct:
			r.dnsDirect.Query(pkt) // rewrites to the domestic resolver
			r.sniffQuery(pkt, verdict)
			r.nDNSDirect.Add(1)
			r.nDirect.Add(1)
			r.direct.Inject(pkt)
			return true, false
		case names.Proxy:
			r.dnsTunnel.Query(pkt)
			r.sniffQuery(pkt, verdict)
			r.nDNSTunnel.Add(1)
			return true, true
		}
		if r.mode == androidDirect {
			return false, false // unruled DNS in direct mode: as addressed
		}
		if r.mode == androidSplit && parsed && !isForeignName(name) && r.smart.contains(name) {
			// Smart fallback: a geosite:cn name is asked of the
			// domestic resolver direct, so it gets its domestic CDN
			// answer; the answer is learned per address (China
			// address direct, anything else tunnelled), so a mirror
			// or foreign answer never drags the flow direct by name
			// alone. Manual rules above win over this.
			r.dnsDirect.Query(pkt)
			r.sniffSmart(pkt, true)
			r.nDNSDirect.Add(1)
			r.nDirect.Add(1)
			r.direct.Inject(pkt)
			return true, false
		}
		r.dnsTunnel.Query(pkt)
		if r.mode == androidSplit && parsed && len(r.smart) > 0 {
			// Smart probe: an unknown name is resolved through the
			// tunnel (never in the clear) and its answer classified
			// per address for the flows that follow. Only while
			// smart DNS is on (a table is loaded): off must not
			// keep learning addresses behind the user's back.
			r.sniffSmart(pkt, false)
		}
		r.nDNSTunnel.Add(1)
		return true, true
	}
	if k, _, ok := tcpFlow(pkt); ok && k.dst.Port() == 53 {
		if r.mode == androidDirect {
			return false, false
		}
		// The name is not in the SYN, so TCP DNS cannot be split by it:
		// the whole connection goes to the tunnel resolver rather than
		// asking a foreign name in the clear.
		r.sweepSteers()
		r.recordTCPFlow(pkt)
		r.dnsTunnel.Query(pkt)
		r.nDNSTunnel.Add(1)
		return true, true
	}
	return false, false
}

// udpDstPort is a UDP packet's destination port and payload.
func udpDstPort(pkt []byte) (dport uint16, payload []byte, ok bool) {
	_, dst, payload, ok := udpPayload(pkt)
	return dst.Port(), payload, ok
}

// dnsNoDataReply builds the empty NOERROR answer to the DNS question in
// payload, carried by pkt: from the resolver addressed, to the asker, the
// question echoed and no records. Nil when the question cannot be echoed.
func dnsNoDataReply(pkt, payload []byte) []byte {
	_, off, ok := dnsName(payload, 12)
	if !ok || off+4 > len(payload) || len(pkt) < 28 {
		return nil
	}
	msg := make([]byte, 0, off+4)
	msg = append(msg, payload[:off+4]...)
	flags := uint16(0x8000 | 0x0080)                       // QR, RA
	flags |= binary.BigEndian.Uint16(payload[2:]) & 0x0100 // keep RD
	binary.BigEndian.PutUint16(msg[2:], flags)
	binary.BigEndian.PutUint16(msg[4:], 1) // one question
	binary.BigEndian.PutUint16(msg[6:], 0) // no answers
	binary.BigEndian.PutUint16(msg[8:], 0)
	binary.BigEndian.PutUint16(msg[10:], 0)

	ihl := int(pkt[0]&0x0f) * 4
	out := make([]byte, 20+8+len(msg))
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	out[8], out[9] = 64, 17
	copy(out[12:16], pkt[16:20]) // from the resolver addressed
	copy(out[16:20], pkt[12:16]) // to the asker
	binary.BigEndian.PutUint16(out[20:], 53)
	copy(out[22:24], pkt[ihl:ihl+2]) // the asker's port
	binary.BigEndian.PutUint16(out[24:], uint16(8+len(msg)))
	copy(out[28:], msg)
	binary.BigEndian.PutUint16(out[10:], ipChecksum(out[:20]))
	binary.BigEndian.PutUint16(out[26:], udpChecksum(out))
	return out
}

// ipChecksum is the IPv4 header checksum of hdr, its field taken as zero.
func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// udpChecksum is the UDP checksum of an IPv4 packet, pseudo-header
// included; a computed zero is sent as 0xffff, as zero means none.
func udpChecksum(pkt []byte) uint16 {
	sum := uint32(17) + uint32(len(pkt)-20)
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i:]))
	}
	body := pkt[20:]
	for i := 0; i+1 < len(body); i += 2 {
		if i == 6 {
			continue // the checksum field itself
		}
		sum += uint32(binary.BigEndian.Uint16(body[i:]))
	}
	if len(body)%2 != 0 {
		sum += uint32(body[len(body)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if c := ^uint16(sum); c != 0 {
		return c
	}
	return 0xffff
}

// sweepSteers drops steer mappings idle past any answer's arrival, at most
// every flowSweep: the flow sweep only runs in split mode, and a TCP
// mapping must outlive its connection's quiet spells, so the idle bound is
// generous. The steers bound their own size regardless.
func (r *androidRouter) sweepSteers() {
	now := r.now()
	r.mu.Lock()
	due := now.Sub(r.steerSweep) >= flowSweep
	if due {
		r.steerSweep = now
	}
	r.mu.Unlock()
	if due {
		// Thirty minutes, matching the TCP flow table: a TCP DNS
		// connection idle longer than the cleanup loses its steer
		// mapping, and its next answer arrives from the rewritten
		// resolver instead of the one the application addressed —
		// a connected socket drops it and the lookup hangs. The
		// mappings are a few dozen bytes each and size-bounded.
		r.dnsDirect.Cleanup(30 * time.Minute)
		r.dnsTunnel.Cleanup(30 * time.Minute)
	}
}

// refuseQUIC refuses a tunnel-bound UDP packet to port 443 (QUIC) with an
// ICMP port-unreachable, rate-limited as the IPv6 refusals are, and says
// whether it did. A private destination is never refused: it is this
// network's own, wherever the mode would have sent it.
func (r *androidRouter) refuseQUIC(pkt []byte, dst netip.Addr) bool {
	if privateRanges.contains(dst) {
		return false
	}
	if dport, _, ok := udpDstPort(pkt); !ok || dport != 443 {
		return false
	}
	r.nDrop.Add(1)
	r.nQUICRefused.Add(1)
	r.logRefusal("QUIC", dst)
	if reply := r.refuse4(pkt); reply != nil && r.writeBack != nil {
		_ = r.writeBack(reply)
	}
	return true
}

// refuse4 is refuse6 for IPv4 QUIC: a rate-limited ICMP port-unreachable.
func (r *androidRouter) refuse4(pkt []byte) []byte {
	if !r.takeRefusalToken() {
		return nil
	}
	return nat.Unreachable4(pkt)
}

// The refusals' shared rate limit: a burst of 64, then 64 a second.
// A refusal the bucket denies is a silent drop; the app then waits
// out its own QUIC/IPv6 timeout before falling back to TCP/IPv4.
const (
	refusalBurst  = 64 // tokens the bucket holds
	refusalPerSec = 64 // tokens refilled per second
)

// takeRefusalToken is the refusals' shared rate limit: a burst of
// refusalBurst, then refusalPerSec a second.
func (r *androidRouter) takeRefusalToken() bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuseLast.IsZero() {
		r.refuseTok = refusalBurst
	} else if r.refuseTok += refusalPerSec * now.Sub(r.refuseLast).Seconds(); r.refuseTok > refusalBurst {
		r.refuseTok = refusalBurst
	}
	r.refuseLast = now
	if r.refuseTok < 1 {
		return false
	}
	r.refuseTok--
	return true
}

func (r *androidRouter) route6(pkt []byte) bool {
	if len(pkt) >= 40 {
		dst := netip.AddrFrom16([16]byte(pkt[24:40]))
		if dst.IsMulticast() || dst.IsUnspecified() {
			r.nDrop.Add(1) // neither the tunnel nor a dial can carry these
			return false
		}
		// A manual address rule places IPv6 too, except proxy: the
		// tunnel carries IPv4 only, so a proxied IPv6 destination
		// falls through to the mode's IPv6 handling below.
		switch r.manual.cidrVerdict(dst) {
		case names.Direct:
			return r.injectDirect6(pkt, dst)
		case names.Block:
			r.nDrop.Add(1)
			r.logRefusal("BLOCK", dst)
			if reply := r.refuse6(pkt); reply != nil && r.writeBack != nil {
				_ = r.writeBack(reply)
			}
			return false
		}
		if r.mode == androidDirect || !r.blockIPv6 || isPrivate6(dst) {
			return r.injectDirect6(pkt, dst)
		}
	} else if r.mode == androidDirect || !r.blockIPv6 {
		r.nDirect.Add(1)
		r.direct.Inject(pkt)
		return false
	}
	r.nDrop.Add(1)
	if len(pkt) >= 40 {
		r.logRefusal("IPv6", netip.AddrFrom16([16]byte(pkt[24:40])))
	}
	if reply := r.refuse6(pkt); reply != nil && r.writeBack != nil {
		_ = r.writeBack(reply)
	}
	return false
}

// injectDirect6 hands an IPv6 packet to the direct engine, with the
// same orphan rule as IPv4: a TCP packet with no SYN for a connection
// this router never saw is a previous run's pooled socket (core
// rebuilt under the applications) and is reset at once, not injected
// into a netstack that has no such connection to blackhole it. A SYN
// records the flow so its continuation is known. (Block mode needs no
// help: refuse6 already resets. Extension headers tcpFlow cannot read
// are injected as before.)
func (r *androidRouter) injectDirect6(pkt []byte, dst netip.Addr) bool {
	if k, flags, ok := tcpFlow(pkt); ok {
		now := r.now()
		r.mu.Lock()
		f := r.flows[k]
		switch {
		case flags&tcpSYN != 0 && flags&tcpACK == 0:
			// Fresh connection (or a reconnect on a remembered
			// orphan's tuple): record it and inject.
			if len(r.flows) < maxFlows || f != nil {
				r.flows[k] = &flowState{stream: true, verdict: names.Direct, last: now}
			}
		case f == nil:
			if len(r.flows) < maxFlows {
				r.flows[k] = &flowState{verdict: names.Block, closing: true, last: now}
			}
			r.mu.Unlock()
			r.nDrop.Add(1)
			if flags&tcpRST == 0 {
				r.logRefusal("ORPHAN", dst)
				if reply := nat.Reset6(pkt); reply != nil && r.writeBack != nil {
					_ = r.writeBack(reply)
				}
			}
			return false
		case f.verdict == names.Block && f.closing:
			f.last = now
			r.mu.Unlock()
			r.nDrop.Add(1)
			if flags&tcpRST == 0 {
				r.logRefusal("ORPHAN", dst)
				if reply := nat.Reset6(pkt); reply != nil && r.writeBack != nil {
					_ = r.writeBack(reply)
				}
			}
			return false
		default:
			f.last = now
			if flags&(tcpFIN|tcpRST) != 0 {
				f.closing = true
			}
		}
		r.mu.Unlock()
	}
	r.nDirect.Add(1)
	r.direct.Inject(pkt)
	return false
}

// isPrivate6 says whether an IPv6 destination is this network's own —
// loopback, link-local or unique-local (ULA, fc00::/7) — and so goes
// direct whatever route.ipv6 says: the tunnel carries IPv4, and no exit
// can reach the phone's LAN.
func isPrivate6(dst netip.Addr) bool {
	return dst.IsLoopback() || dst.IsLinkLocalUnicast() || dst.IsPrivate()
}

// refuse6 is relay's v6Sink, kept here because that sink only wraps a TUN
// device: a reset for TCP, a rate-limited ICMPv6 "no route" for the rest.
func (r *androidRouter) refuse6(pkt []byte) []byte {
	if rst := nat.Reset6(pkt); rst != nil {
		return rst
	}
	if !r.takeRefusalToken() {
		return nil
	}
	return nat.Unreachable6(pkt)
}

// placedVerdict says where this packet's connection goes, placing it
// by its destination if this is the first packet seen: a manual
// address rule first, then an address learned from a manual name
// rule's answer, then the name the address was learned under, then
// the mode (split: the direct ranges direct, the rest tunnelled;
// global: tunnelled; direct: direct). A foreign name on a China
// mirror address still tunnels unless a manual rule says otherwise.
// Non-TCP/UDP packets belong to no connection and are placed by
// address each time. A connection stays where it was placed.
func (r *androidRouter) placedVerdict(pkt []byte, dst netip.Addr) names.Verdict {
	k, flags, ok := tcpFlow(pkt)
	if !ok {
		k, ok = udpFlow(pkt)
		flags = 0
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if ok {
		if f := r.flows[k]; f != nil && f.verdict == names.Block && f.closing &&
			flags&tcpSYN != 0 && flags&tcpACK == 0 {
			// A fresh SYN on a remembered orphan's tuple (the
			// application reconnected at once on the same port):
			// place it afresh below, not under the orphan's block.
			// A manually blocked tuple re-decides to block there.
			delete(r.flows, k)
		}
		if f := r.flows[k]; f != nil {
			f.last = now
			if flags&(tcpFIN|tcpRST) != 0 {
				f.closing = true
			}
			if now.Sub(r.sweep) >= flowSweep {
				r.sweepLocked(now)
			}
			return f.verdict
		}
	}
	verdict := r.verdictLocked(dst, now)
	if ok {
		f := &flowState{stream: verdict == names.Direct, verdict: verdict, last: now}
		if flags&(tcpFIN|tcpRST) != 0 {
			f.closing = true
		}
		if len(r.flows) < maxFlows {
			r.flows[k] = f
		}
	}
	if now.Sub(r.sweep) >= flowSweep {
		r.sweepLocked(now)
	}
	return verdict
}

// verdictLocked is placedVerdict's decision for a new connection,
// with r.mu held.
func (r *androidRouter) verdictLocked(dst netip.Addr, now time.Time) names.Verdict {
	if verdict := r.manual.cidrVerdict(dst); verdict != names.None {
		return verdict
	}
	// The foreign blacklist outranks a learned address: a smart answer
	// that named a China mirror for github.com (learned direct before
	// the name was blacklisted, or by an old core) must not keep the
	// flow direct. A manual name rule still wins over the blacklist.
	// Otherwise the name an address was seen under never places it by
	// itself: learnNames trusts any answer for display, and a spoofed
	// one must not move traffic.
	if e, ok := r.names[dst]; ok && !now.After(e.until) {
		if isForeignName(e.name) && r.mode != androidDirect && r.manual.nameVerdict(e.name) == names.None {
			return names.Proxy // a foreign name on a China mirror address still tunnels (and its QUIC is refused)
		}
	}
	if e, ok := r.learned[dst]; ok {
		if now.After(e.until) {
			delete(r.learned, dst)
		} else {
			return e.verdict
		}
	}
	switch r.mode {
	case androidDirect:
		return names.Direct
	case androidGlobal:
		return names.Proxy
	default:
		if r.ranges.contains(dst) {
			return names.Direct
		}
		return names.Proxy
	}
}

func (r *androidRouter) sweepLocked(now time.Time) {
	r.sweep = now
	for k, f := range r.flows {
		idle := now.Sub(f.last)
		if idle > flowIdle || (f.closing && idle > flowClosing) || (k.udp && idle > udpIdle) {
			delete(r.flows, k)
		}
	}
	for a, e := range r.learned {
		if now.After(e.until) {
			delete(r.learned, a)
		}
	}
	for k, e := range r.pending {
		if now.After(e.until) {
			delete(r.pending, k)
		}
	}
	for a, e := range r.names {
		if now.After(e.until) {
			delete(r.names, a)
		}
	}
}

func (r *androidRouter) toTunnel(pkt []byte) bool {
	if r.streams != nil {
		if !r.streams.RouteOutbound(pkt) {
			r.nTunnel.Add(1) // carried as a stream: still the tunnel's
			return false
		}
	}
	r.nTunnel.Add(1)
	return true
}

// RouteInbound reads a packet arriving from the tunnel for a DNS answer
// to learn from, restores a steered answer's source, and always delivers
// it.
func (r *androidRouter) RouteInbound(pkt []byte) bool {
	r.rewriteInbound(pkt)
	return true
}

// rewriteInbound is what every packet on its way back to the adapter gets,
// from the tunnel, the direct engine and the stream engine alike: a DNS
// answer is learned from first, while its source is still the resolver
// that answered (the one the question was remembered under), and then a
// steered answer's source is restored to the resolver the application
// addressed.
func (r *androidRouter) rewriteInbound(pkt []byte) {
	r.learnNames(pkt)
	r.sniffResponse(pkt)
	r.dnsDirect.Reply(pkt)
	r.dnsTunnel.Reply(pkt)
}

// nameEntry is one learned address->name mapping for the connection log.
type nameEntry struct {
	name  string
	until time.Time
}

const maxNames = 8192

// learnNames records the A records of any DNS answer on its way back to
// the adapter — direct, tunnelled, either mode — so the connection log
// can name a flow's destination. Unlike sniffResponse this trusts the
// answer for display only; it moves no traffic, so no remembered
// question is required. Names resolved over DoH/DoT never pass here and
// their flows log as bare addresses.
func (r *androidRouter) learnNames(pkt []byte) {
	src, _, payload, ok := udpPayload(pkt)
	if !ok || src.Port() != 53 {
		return
	}
	_, name, addrs, ok := parseDNSResponse(payload)
	if !ok || name == "" || len(addrs) == 0 {
		return
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.names) >= maxNames {
		for a, e := range r.names {
			if now.After(e.until) {
				delete(r.names, a)
			}
		}
	}
	for _, a := range addrs {
		hold := time.Duration(a.ttl) * time.Second
		if hold < 30*time.Second {
			hold = 30 * time.Second
		}
		if hold > 10*time.Minute {
			hold = 10 * time.Minute // display only; a reused address must not keep a stale name
		}
		if len(r.names) < maxNames {
			r.names[a.addr] = nameEntry{name, now.Add(hold)}
		}
	}
}

// nameOf is the name learned for an address, or "" — the netstack
// connection log's resolver.
func (r *androidRouter) nameOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.names[a.Unmap()]
	if !ok || r.now().After(e.until) {
		return ""
	}
	return e.name
}

// logRefusal logs a QUIC/IPv6 refusal without flooding: the first of a
// burst at once (with its destination), then one aggregate line per
// thirty seconds counting what was held. An application that ignores
// the refusal and keeps retrying reads as a count, which is itself the
// diagnosis (it will not fall back).
func (r *androidRouter) logRefusal(kind string, dst netip.Addr) {
	now := r.now()
	r.mu.Lock()
	if now.Sub(r.refuseLogAt) < 30*time.Second {
		switch kind {
		case "QUIC":
			r.refuseHeldQUIC++
		case "BLOCK":
			r.refuseHeldBlock++
		case "ORPHAN":
			r.refuseHeldOrphan++
		default:
			r.refuseHeldV6++
		}
		r.mu.Unlock()
		return
	}
	heldQUIC, heldV6, heldBlock, heldOrphan := r.refuseHeldQUIC, r.refuseHeldV6, r.refuseHeldBlock, r.refuseHeldOrphan
	r.refuseHeldQUIC, r.refuseHeldV6, r.refuseHeldBlock, r.refuseHeldOrphan = 0, 0, 0, 0
	r.refuseLogAt = now
	r.mu.Unlock()
	if heldQUIC+heldV6+heldBlock+heldOrphan > 0 {
		log.Printf("[conn] 拒绝聚合: 期间另拒绝 QUIC %d 次, IPv6 %d 次, 手动规则拦截 %d 次, 旧连接重置 %d 次 (ICMP/RST 逼回退, 应用若不回退会一直重连)",
			heldQUIC, heldV6, heldBlock, heldOrphan)
	}
	if kind == "ORPHAN" {
		log.Printf("[conn] 重置旧连接 tcp %s 原因=核心重启后旧连接已失效 (RST 逼应用重连, 不用重启应用)", dst)
	} else if kind == "BLOCK" {
		log.Printf("[conn] 拦截 %s 原因=手动分流规则 block", dst)
	} else if kind == "QUIC" {
		log.Printf("[conn] 拒绝 QUIC udp %s:443 原因=隧道方向QUIC拒绝(ICMP port-unreachable) 逼TCP回退", dst)
	} else {
		log.Printf("[conn] 拒绝 IPv6 %s 原因=IPv6拦截(RST/ICMPv6) 逼IPv4回退", dst)
	}
}

// sniffQuery remembers a DNS question about a manually ruled name,
// so its answer can be recognised and learned under that verdict.
// Called after steering, so the question is remembered under the
// resolver that will answer it.
func (r *androidRouter) sniffQuery(pkt []byte, verdict names.Verdict) {
	if verdict == names.None || verdict == names.Block {
		return
	}
	src, dst, payload, ok := udpPayload(pkt)
	if !ok || dst.Port() != 53 {
		return
	}
	id, name, qtype, ok := parseDNSQuery(payload)
	if !ok || qtype != 1 || r.manual.nameVerdict(name) != verdict {
		return
	}
	now := r.now()
	r.mu.Lock()
	if len(r.pending) >= maxPending {
		r.sweepLocked(now)
	}
	if len(r.pending) < maxPending {
		r.pending[dnsKey{id, src, dst}] = pendingEntry{verdict: verdict, until: now.Add(pendingTTL)}
	}
	r.mu.Unlock()
}

// sniffResponse learns the A records of an answer to a remembered
// question, under the verdict the name was ruled. It is called on
// every packet on its way back to the adapter — from the tunnel, the
// direct engine and the stream engine alike — and only a remembered
// question's answer teaches it anything, so an unsolicited or spoofed
// answer cannot move an address.
// sniffSmart remembers a smart-DNS question (geosite direct or
// tunnel probe) so its answer can be classified per address.
func (r *androidRouter) sniffSmart(pkt []byte, direct bool) {
	src, dst, payload, ok := udpPayload(pkt)
	if !ok || dst.Port() != 53 {
		return
	}
	id, _, qtype, ok := parseDNSQuery(payload)
	if !ok || qtype != 1 {
		return
	}
	now := r.now()
	r.mu.Lock()
	if len(r.pending) >= maxPending {
		r.sweepLocked(now)
	}
	if len(r.pending) < maxPending {
		r.pending[dnsKey{id, src, dst}] = pendingEntry{
			smart: true, smartDirect: direct, asked: now,
			until: now.Add(pendingTTL)}
	}
	r.mu.Unlock()
}

// checkSmartFailures counts geosite questions to the domestic
// resolver still unanswered smartFailAfter after they were asked. A
// SERVFAIL or NODATA answer carries no A record and never reaches
// sniffResponse's success reset, so it counts as unanswered here —
// a handful of genuinely empty names cannot trip the threshold
// while real answers keep resetting it. At smartFailThreshold
// consecutive failures spanning smartFailSpan with no smart answer
// at all, it logs smart-dns-failed once per run; the application
// turns smart DNS off, prompts, and restarts the core without it.
// Throttled to once a second; called on the outbound path, so it
// runs while applications are retrying the failing names.
const (
	smartFailAfter     = 6 * time.Second
	smartFailThreshold = 6
	smartFailSpan      = 10 * time.Second
)

func (r *androidRouter) checkSmartFailures() {
	if len(r.smart) == 0 {
		return
	}
	now := r.now()
	r.mu.Lock()
	if r.smartFailed || now.Sub(r.smartCheckAt) < time.Second {
		r.mu.Unlock()
		return
	}
	r.smartCheckAt = now
	for key, e := range r.pending {
		if e.smartDirect && !e.failCounted && now.After(e.asked.Add(smartFailAfter)) {
			e.failCounted = true
			r.pending[key] = e
			if r.smartFailures == 0 || e.asked.Before(r.smartFailFirst) {
				r.smartFailFirst = e.asked
			}
			r.smartFailures++
		}
	}
	failed := r.smartFailures >= smartFailThreshold &&
		!r.smartFailFirst.IsZero() && now.Sub(r.smartFailFirst) >= smartFailSpan
	failures := r.smartFailures
	if failed {
		r.smartFailed = true
	}
	r.mu.Unlock()
	if failed {
		log.Printf("smart-dns-failed: 智能 DNS 解析失败 (国内解析连续 %d 次无应答), 自动关闭智能 DNS", failures)
	}
}

func (r *androidRouter) sniffResponse(pkt []byte) {
	if r.manual.len() == 0 && len(r.smart) == 0 {
		return // nothing remembered a question: manual off, smart off
	}
	src, dst, payload, ok := udpPayload(pkt)
	if !ok || src.Port() != 53 {
		return
	}
	id, name, addrs, ok := parseDNSResponse(payload)
	if !ok || len(addrs) == 0 {
		return
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	key := dnsKey{id, dst, src} // the question's sockets, reversed
	entry, remembered := r.pending[key]
	if !remembered || now.After(entry.until) {
		return
	}
	delete(r.pending, key)
	if entry.smartDirect {
		// The domestic resolver answered: smart DNS is alive,
		// whatever earlier questions went unanswered.
		r.smartFailures = 0
		r.smartFailFirst = time.Time{}
	}
	if !entry.smart && r.manual.nameVerdict(name) != entry.verdict {
		return
	}
	if entry.smart && r.manual.nameVerdict(name) != names.None {
		return // a manual rule outranks the smart classification
	}
	if len(r.learned) >= maxLearned {
		r.sweepLocked(now)
	}
	for _, a := range addrs {
		hold := time.Duration(a.ttl) * time.Second
		if hold < learnMin {
			hold = learnMin
		}
		if hold > learnMax {
			hold = learnMax
		}
		if len(r.learned) < maxLearned {
			if _, had := r.learned[a.addr]; !had {
				r.nLearned.Add(1)
			}
			verdict := entry.verdict
			if entry.smart {
				// Classify by address: a China/private answer goes
				// direct, anything else stays in the tunnel. A
				// blacklisted foreign name (github.com and kin) is
				// never learned direct, whatever mirror address a
				// domestic answer named for it.
				verdict = names.Proxy
				if !isForeignName(name) &&
					(r.ranges.contains(a.addr) || privateRanges.contains(a.addr)) {
					verdict = names.Direct
				}
			}
			r.learned[a.addr] = learnedEntry{verdict, now.Add(hold)}
		}
	}
}

// udpPayload reads an IPv4/IPv6 UDP packet's sockets and payload. IPv4
// fragments past the first and IPv6 extension headers are not read, as
// tcpFlow and udpFlow do not read them.
func udpPayload(pkt []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	k, ok := udpFlow(pkt)
	if !ok {
		return src, dst, nil, false
	}
	off := 40
	if pkt[0]>>4 == 4 {
		off = int(pkt[0]&0x0f) * 4
	}
	if len(pkt) < off+8 {
		return src, dst, nil, false
	}
	return k.src, k.dst, pkt[off+8:], true
}

// ---- the DNS wire, as much of it as the sniffing reads ----

type dnsAddr struct {
	addr netip.Addr
	ttl  uint32
}

// parseDNSQuery reads a standard query: its ID, its one question's name
// (lower case, no trailing dot) and type.
func parseDNSQuery(msg []byte) (id uint16, name string, qtype uint16, ok bool) {
	if len(msg) < 12 {
		return 0, "", 0, false
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 != 0 || flags>>11&0xF != 0 { // a response, or not a standard query
		return 0, "", 0, false
	}
	name, off, ok := dnsName(msg, 12)
	if !ok || binary.BigEndian.Uint16(msg[4:]) != 1 || off+4 > len(msg) {
		return 0, "", 0, false
	}
	return binary.BigEndian.Uint16(msg), name, binary.BigEndian.Uint16(msg[off:]), true
}

// parseDNSResponse reads a response: its ID, its question's name, and the
// A records of its answer section, whatever name each is under (an answer
// reached through aliases lists them under the last alias).
func parseDNSResponse(msg []byte) (id uint16, name string, addrs []dnsAddr, ok bool) {
	if len(msg) < 12 {
		return 0, "", nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return 0, "", nil, false
	}
	name, off, ok := dnsName(msg, 12)
	if !ok || off+4 > len(msg) {
		return 0, "", nil, false
	}
	off += 4
	for n := int(binary.BigEndian.Uint16(msg[6:])); n > 0; n-- {
		_, next, ok := dnsName(msg, off)
		if !ok || next+10 > len(msg) {
			return 0, "", nil, false
		}
		typ := binary.BigEndian.Uint16(msg[next:])
		class := binary.BigEndian.Uint16(msg[next+2:])
		ttl := binary.BigEndian.Uint32(msg[next+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8:]))
		data := next + 10
		if data+rdlen > len(msg) {
			return 0, "", nil, false
		}
		if typ == 1 && class == 1 && rdlen == 4 {
			addrs = append(addrs, dnsAddr{netip.AddrFrom4([4]byte(msg[data : data+4])), ttl})
		}
		off = data + rdlen
	}
	return binary.BigEndian.Uint16(msg), name, addrs, true
}

// dnsName reads the name at off, following compression pointers, and
// returns it lower-cased with the offset just past it in the message.
func dnsName(msg []byte, off int) (name string, next int, ok bool) {
	var b strings.Builder
	jumped := false
	for hops := 0; hops < 32; hops++ {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				next = off + 1
			}
			return b.String(), next, true
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, false
			}
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = int(l&0x3F)<<8 | int(msg[off+1])
		case l&0xC0 != 0:
			return "", 0, false // the two reserved label types
		default:
			need := b.Len() + l
			if b.Len() > 0 {
				need++
			}
			if off+1+l > len(msg) || need > 253 {
				return "", 0, false
			}
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			for _, c := range msg[off+1 : off+1+l] {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b.WriteByte(c)
			}
			off += 1 + l
		}
	}
	return "", 0, false // a loop of pointers
}
