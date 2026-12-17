// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package approute decides, per network flow, how it should leave the machine:
// proxied through the tsubasa tunnel (the default), sent direct out the
// physical NIC, or "smart" (tunnelled, but with DNS pointed at an overseas
// resolver). The decision is driven by which application owns the flow — looked
// up from the OS connection table via internal/procmatch — matched against the
// user's three app buckets (the GUI's drag board: direct / smart / proxy).
//
// This is the brain of model-B per-app routing: it turns a raw IP packet into a
// Bucket. The data plane — what to DO with each bucket (forward into the tunnel
// vs. NAT out locally, and DNS steering for smart) — lives in the TUN/router
// layer that consumes these decisions.
package approute

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/yamabiko/internal/procmatch"
)

// Bucket is where a flow should be sent.
type Bucket uint8

const (
	Proxy  Bucket = iota // through the tsubasa tunnel (default)
	Direct               // bypass the tunnel, out the physical NIC
	Smart                // tunnelled, but resolved via an overseas DNS
)

func (b Bucket) String() string {
	switch b {
	case Direct:
		return "direct"
	case Smart:
		return "smart"
	default:
		return "proxy"
	}
}

// Policy maps an application (by lower-cased exe base name, e.g. "chrome.exe")
// to a Bucket, and optionally a destination to a Bucket via domain-suffix and
// IP/CIDR rules (GEOSITE/GEOIP-style). Precedence: app rule > destination rule >
// default. Apps and destinations that match nothing fall to the default bucket.
type Policy struct {
	buckets     map[string]Bucket
	domainRules map[string]Bucket // host or any subdomain of it -> bucket
	cidrRules   []cidrRule        // destination IP ranges -> bucket
	def         Bucket
}

type cidrRule struct {
	prefix netip.Prefix
	bucket Bucket
}

// NewPolicy builds a policy from the three configured app lists. An app present
// in more than one list resolves to the strongest intent (direct > smart >
// proxy) — though the GUI keeps each app in exactly one column. Names are
// normalised to their lower-cased base name, so `C:\X\Chrome.exe` and
// `chrome.exe` both match a flow owned by chrome.
func NewPolicy(direct, smart, proxy []string) *Policy {
	p := &Policy{buckets: make(map[string]Bucket), domainRules: make(map[string]Bucket), def: Proxy}
	// Load weakest-first so a stronger intent overwrites on conflict.
	for _, n := range proxy {
		if k := normalize(n); k != "" {
			p.buckets[k] = Proxy
		}
	}
	for _, n := range smart {
		if k := normalize(n); k != "" {
			p.buckets[k] = Smart
		}
	}
	for _, n := range direct {
		if k := normalize(n); k != "" {
			p.buckets[k] = Direct
		}
	}
	return p
}

// Lookup returns the bucket configured for an app and whether it was listed.
func (p *Policy) Lookup(app string) (Bucket, bool) {
	if p == nil {
		return Proxy, false
	}
	b, ok := p.buckets[normalize(app)]
	return b, ok
}

// Default is the bucket used for unlisted or unknown apps.
func (p *Policy) Default() Bucket {
	if p == nil {
		return Proxy
	}
	return p.def
}

// Empty reports whether no apps and no destination rules are configured, so the
// router can skip all work and behave exactly like the plain split tunnel.
func (p *Policy) Empty() bool {
	return p == nil || (len(p.buckets) == 0 && len(p.domainRules) == 0 && len(p.cidrRules) == 0)
}

// AddDomainRule routes a destination host — and any subdomain of it — to bucket
// (e.g. "google.com" matches "www.google.com"). Used for GEOSITE-style lists.
func (p *Policy) AddDomainRule(domain string, b Bucket) {
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	if domain != "" {
		p.domainRules[domain] = b
	}
}

// AddCIDRRule routes a destination IP range to bucket (GEOIP-style).
func (p *Policy) AddCIDRRule(prefix netip.Prefix, b Bucket) {
	if prefix.IsValid() {
		p.cidrRules = append(p.cidrRules, cidrRule{prefix.Masked(), b})
	}
}

// MatchDomain returns the bucket for a destination host: an exact match, else
// the closest parent-domain rule (a.b.example.com → b.example.com → example.com).
func (p *Policy) MatchDomain(host string) (Bucket, bool) {
	if p == nil || len(p.domainRules) == 0 {
		return Proxy, false
	}
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	for h != "" {
		if b, ok := p.domainRules[h]; ok {
			return b, true
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return Proxy, false
}

// MatchIP returns the bucket for a destination IP (first matching CIDR rule).
func (p *Policy) MatchIP(ip netip.Addr) (Bucket, bool) {
	if p == nil {
		return Proxy, false
	}
	for _, r := range p.cidrRules {
		if r.prefix.Contains(ip) {
			return r.bucket, true
		}
	}
	return Proxy, false
}

// normalize reduces a name to its lower-cased final path element.
func normalize(name string) string {
	name = strings.TrimSpace(name)
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(name)
}

// Tuple is the 5-tuple of an IP flow, as parsed from a TUN packet.
type Tuple struct {
	Proto            procmatch.Proto
	SrcIP, DstIP     netip.Addr
	SrcPort, DstPort uint16
}

// ParseIPv4 extracts the 5-tuple from an IPv4 TCP/UDP packet (as read off the
// TUN, i.e. starting at the IP header). ok is false for non-IPv4, non-TCP/UDP
// (ICMP, etc.) or truncated packets — the router sends those to the default
// bucket. IPv4 fragments are deliberately rejected: without reassembly only
// the first fragment has ports, so classifying fragments independently could
// split one flow across different exits.
func ParseIPv4(pkt []byte) (Tuple, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return Tuple{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+4 {
		return Tuple{}, false
	}
	total := int(pkt[2])<<8 | int(pkt[3])
	if total < ihl+4 || total != len(pkt) {
		return Tuple{}, false
	}
	flagsOffset := uint16(pkt[6])<<8 | uint16(pkt[7])
	if flagsOffset&0x3fff != 0 { // MF flag or non-zero fragment offset
		return Tuple{}, false
	}
	var proto procmatch.Proto
	switch pkt[9] {
	case 6:
		proto = procmatch.TCP
	case 17:
		proto = procmatch.UDP
	default:
		return Tuple{}, false
	}
	return Tuple{
		Proto:   proto,
		SrcIP:   netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}),
		DstIP:   netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}),
		SrcPort: uint16(pkt[ihl])<<8 | uint16(pkt[ihl+1]),
		DstPort: uint16(pkt[ihl+2])<<8 | uint16(pkt[ihl+3]),
	}, true
}

// Decision is the routing verdict for a flow.
type Decision struct {
	Bucket Bucket
	App    string // owning app's base name, "" if unknown
	Listed bool   // true if the app matched a configured bucket (else default)
}

// Router classifies flows: it owns the policy, a process matcher, and a bounded
// per-flow decision cache so a flow's bucket is computed once and stays stable
// for its lifetime (a connection must not flip buckets mid-stream).
type Router struct {
	policy *Policy
	match  procmatch.Matcher
	now    func() time.Time
	mu     sync.Mutex
	cache  map[Tuple]*list.Element
	recent list.List // front is most recently used
}

type cachedDecision struct {
	tuple    Tuple
	decision Decision
	lastSeen time.Time
}

// maxCache bounds the decision cache. Least-recently-used flows are evicted,
// preserving stable routing for active flows even under high connection churn.
// cacheIdle matches the flow tables' thirty minutes: expiring a quiet
// long-lived connection's decision reclassifies it mid-stream, and if the
// owning process no longer matches then, its bucket flips under it.
const (
	maxCache  = 8192
	cacheIdle = 30 * time.Minute
)

// NewRouter builds a classifier over a policy and a process matcher.
func NewRouter(p *Policy, m procmatch.Matcher) *Router {
	return &Router{policy: p, match: m, now: time.Now, cache: make(map[Tuple]*list.Element)}
}

// Decide classifies a flow by its 5-tuple, caching the result. The owning app
// is matched on the SOURCE endpoint — the local application's IP:port.
func (r *Router) Decide(t Tuple) Decision {
	now := r.now()
	r.mu.Lock()
	if elem, ok := r.cache[t]; ok {
		cached := elem.Value.(cachedDecision)
		if now.Sub(cached.lastSeen) <= cacheIdle {
			cached.lastSeen = now
			elem.Value = cached
			r.recent.MoveToFront(elem)
			r.mu.Unlock()
			return cached.decision
		}
		delete(r.cache, t)
		r.recent.Remove(elem)
	}
	r.mu.Unlock()

	d := Decision{Bucket: r.policy.Default()}
	if r.match != nil {
		if proc, ok := r.match.Lookup(t.SrcIP, t.SrcPort, t.Proto); ok {
			d.App = proc.Name
			if b, listed := r.policy.Lookup(proc.Name); listed {
				d.Bucket, d.Listed = b, true
			}
		}
	}
	// App rules win; otherwise a destination-IP rule (GEOIP-style) decides.
	if !d.Listed {
		if b, ok := r.policy.MatchIP(t.DstIP); ok {
			d.Bucket = b
		}
	}

	r.mu.Lock()
	// Another caller may have classified the same flow while this one was
	// consulting the process table. Keep the first verdict for consistency.
	if elem, ok := r.cache[t]; ok {
		cached := elem.Value.(cachedDecision)
		cached.lastSeen = now
		elem.Value = cached
		r.recent.MoveToFront(elem)
		d = cached.decision
		r.mu.Unlock()
		return d
	}
	if len(r.cache) >= maxCache {
		oldest := r.recent.Back()
		delete(r.cache, oldest.Value.(cachedDecision).tuple)
		r.recent.Remove(oldest)
	}
	r.cache[t] = r.recent.PushFront(cachedDecision{tuple: t, decision: d, lastSeen: now})
	r.mu.Unlock()
	return d
}

// ParseIP extracts the 5-tuple from an IPv4 or IPv6 TCP/UDP packet. ok is false
// for non-TCP/UDP or truncated packets. IPv6 with extension headers is not
// parsed (v1 reads the transport header immediately after the 40-byte header).
func ParseIP(pkt []byte) (Tuple, bool) {
	if len(pkt) < 1 {
		return Tuple{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return ParseIPv4(pkt)
	case 6:
		return parseIPv6(pkt)
	}
	return Tuple{}, false
}

func parseIPv6(pkt []byte) (Tuple, bool) {
	const hdr = 40
	if len(pkt) < hdr+4 {
		return Tuple{}, false
	}
	payloadLen := int(pkt[4])<<8 | int(pkt[5])
	if payloadLen < 4 || hdr+payloadLen != len(pkt) {
		return Tuple{}, false
	}
	var proto procmatch.Proto
	switch pkt[6] { // next header
	case 6:
		proto = procmatch.TCP
	case 17:
		proto = procmatch.UDP
	default:
		return Tuple{}, false
	}
	var s, d [16]byte
	copy(s[:], pkt[8:24])
	copy(d[:], pkt[24:40])
	return Tuple{
		Proto:   proto,
		SrcIP:   netip.AddrFrom16(s),
		DstIP:   netip.AddrFrom16(d),
		SrcPort: uint16(pkt[hdr])<<8 | uint16(pkt[hdr+1]),
		DstPort: uint16(pkt[hdr+2])<<8 | uint16(pkt[hdr+3]),
	}, true
}

// DecidePacket parses an IPv4/IPv6 packet and classifies it. ok is false (with
// the default bucket) for packets it cannot parse.
func (r *Router) DecidePacket(pkt []byte) (Decision, bool) {
	t, ok := ParseIP(pkt)
	if !ok {
		return Decision{Bucket: r.policy.Default()}, false
	}
	return r.Decide(t), true
}
