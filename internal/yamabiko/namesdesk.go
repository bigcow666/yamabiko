// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
)

// The names desk: DNS questions read on the adapter, and each name sent the way
// its rule, or a probe, says. See internal/names.
var (
	defaultDomesticDNS = []string{"223.5.5.5", "119.29.29.29"}
	defaultProbeDNS    = []string{"8.8.8.8", "8.8.4.4"}
)

// defaultProbeSubnet is the network in China a probe asks for. The probe tells
// the resolver this network and not the user's own: the resolver learns only
// that the question is about a client somewhere in China. 101.80.0.0/24 is a
// consumer network there; of the networks tried, it is the one CDNs answer
// most like a domestic resolver does.
const defaultProbeSubnet = "101.80.0.0/24"

type namesConfig struct {
	Enabled  bool
	Auto     bool
	Remember bool // keep what probes found across restarts, encrypted
	Domestic []netip.Addr
	Probe    []netip.Addr
	Subnet   netip.Prefix
	// ServeStale keeps answers that come through the tunnel and gives them
	// again, for this long past their TTL while they are renewed; 0 keeps none.
	ServeStale time.Duration
}

// defaultServeStale: RFC 8767 suggests keeping stale answers a day or three
// for when no resolver answers; given at once on every question, as here, an
// hour bounds how long an address a name has left may be handed out.
const defaultServeStale = time.Hour

func ipv4List(d *conf.Doc, key string, def []string) ([]netip.Addr, error) {
	raw := def
	if d.Has(key) {
		raw = d.Strs(key)
	}
	var out []netip.Addr
	for _, s := range raw {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := parseIPv4ConfigAddr(key, s, "")
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func parseNamesConfig(d *conf.Doc) (namesConfig, error) {
	c := namesConfig{Enabled: d.Bool("names.enabled", true), Auto: d.Bool("names.auto", true), Remember: d.Bool("names.remember", true)}
	var err error
	if c.Domestic, err = ipv4List(d, "names.domestic", defaultDomesticDNS); err != nil {
		return c, err
	}
	if c.Probe, err = ipv4List(d, "names.probe", defaultProbeDNS); err != nil {
		return c, err
	}
	raw := strings.TrimSpace(d.Str("names.subnet", defaultProbeSubnet))
	c.Subnet, err = netip.ParsePrefix(raw)
	if err != nil || !c.Subnet.Addr().Is4() || c.Subnet.Bits() < 16 || c.Subnet.Bits() > 24 {
		// No narrower than a /24 (RFC 7871 section 11.1): a probe is not to
		// name anyone's address. No wider than a /16, or a CDN answers for a
		// province rather than a network.
		return c, fmt.Errorf("names.subnet must be an IPv4 network from /16 to /24, got %q", raw)
	}
	c.Subnet = c.Subnet.Masked()
	c.ServeStale = defaultServeStale
	if raw := strings.TrimSpace(d.Str("names.serve-stale", "")); raw != "" {
		v, err := time.ParseDuration(raw)
		if err != nil || v < 0 {
			return c, fmt.Errorf("names.serve-stale must be a duration of 0 or more (0 keeps no answers), got %q", raw)
		}
		c.ServeStale = v
	}
	if c.Enabled && len(c.Domestic) == 0 {
		return c, fmt.Errorf("names.domestic is empty: names to go direct have nobody to ask")
	}
	if c.Enabled && c.Auto && len(c.Probe) == 0 {
		return c, fmt.Errorf("names.probe is empty: with names.auto on, probes have nobody to ask")
	}
	return c, nil
}

// ruleKind is a route.rules line's first field.
func ruleKind(line string) string {
	kind, _, _ := strings.Cut(strings.TrimSpace(line), ",")
	return strings.TrimSpace(kind)
}

// splitRules parts route.rules into the rules about addresses and those about
// names.
func splitRules(raw []string) (addrRules, nameRules []string) {
	for _, line := range raw {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if names.IsNameRule(ruleKind(line)) {
			nameRules = append(nameRules, line)
		} else {
			addrRules = append(addrRules, line)
		}
	}
	return addrRules, nameRules
}

// nameRules reads the rules about names in a config whose file is at cfgPath:
// list files are found beside it.
func nameRules(d *conf.Doc, cfgPath string) (*names.Rules, error) {
	_, lines := splitRules(d.Strs("route.rules"))
	lanes, err := lanesFromDoc(d)
	if err != nil {
		return nil, err
	}
	r := names.NewRules(laneNames(lanes)...)
	dir := "."
	if cfgPath != "" {
		dir = filepath.Dir(cfgPath)
	}
	for _, line := range lines {
		if err := r.Add(line, dir); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// deskParts is what main hands the desk.
type deskParts struct {
	cfg       namesConfig
	rules     *names.Rules
	direct    []string     // the prefixes the split routes send outside the tunnel
	skip      []netip.Addr // addresses never to route: servers and resolvers
	refuse6   bool
	physIndex int
	physName  string
	write     func([]byte) error
	hosts     names.HostRouter
	logf      func(string, ...any)
	// Where the two resolvers' sockets are opened, when not as below: a run
	// whose adapter is the system's opens the probes' inside the tunnel itself.
	domesticDial, probeDial func(ctx context.Context, network, address string) (net.Conn, error)
}

// newDesk builds the desk and the two resolvers it asks.
func newDesk(p deskParts) (*names.Desk, error) {
	set, err := names.NewSet(p.direct)
	if err != nil {
		return nil, err
	}
	skip := make(map[netip.Addr]bool, len(p.skip))
	for _, a := range p.skip {
		skip[a] = true
	}
	port53 := func(list []netip.Addr) []netip.AddrPort {
		var out []netip.AddrPort
		for _, a := range list {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
		return out
	}
	domestic := &names.UDPResolver{Servers: port53(p.cfg.Domestic), Stagger: 300 * time.Millisecond}
	if p.physIndex > 0 {
		// Bound to the physical interface: the question stays outside the
		// tunnel whatever the routes say.
		dialer := netstack.NewBoundDialer(p.physIndex, p.physName)
		domestic.Dial = dialer.DialContext
	}
	if p.domesticDial != nil {
		domestic.Dial = p.domesticDial
	}
	// Asked through the tunnel: a plain socket, which the system routes in.
	probe := &names.UDPResolver{Servers: port53(p.cfg.Probe), Stagger: 500 * time.Millisecond,
		Dial: (&net.Dialer{}).DialContext}
	if p.probeDial != nil {
		probe.Dial = p.probeDial
	}
	return names.New(names.Options{
		Rules:      p.rules,
		Direct:     set,
		Skip:       func(a netip.Addr) bool { return skip[a] },
		Auto:       p.cfg.Auto,
		Refuse6:    p.refuse6,
		Domestic:   domestic,
		Tunnel:     probe,
		Subnet:     p.cfg.Subnet,
		Own:        func(port uint16) bool { return probe.Owns(port) || domestic.Owns(port) },
		Routes:     p.hosts,
		ServeStale: p.cfg.ServeStale,
		ToApp:      p.write,
		Logf:       p.logf,
	}), nil
}

// runDesk runs the desk until ctx ends, then takes out its routes; the
// returned func waits for that. With a cache, what the desk's probes find is
// kept every ten minutes when there is something new, and when it stops.
func runDesk(ctx context.Context, desk *names.Desk, hosts *netcfg.HostRoutes, cache *namesCache) (wait func()) {
	done := make(chan struct{})
	if cache != nil {
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := cache.save(desk, false); err != nil {
						log.Printf("yamabiko: names: what the probes found could not be kept: %v", err)
					}
				}
			}
		}()
	}
	go func() {
		desk.Run(ctx)
		if cache != nil {
			if err := cache.save(desk, false); err != nil {
				log.Printf("yamabiko: names: what the probes found could not be kept: %v", err)
			}
		}
		if hosts != nil {
			hosts.Close()
		}
		close(done)
	}()
	return func() { <-done }
}

// openNamesCache gives the desk what an earlier run's probes found, and
// returns the cache to keep this run's in. With names.remember off it keeps
// nothing, and removes what an earlier run kept: turned off, nothing of the
// sites visited is left on disk.
func openNamesCache(desk *names.Desk, nc namesConfig, direct []string, data, key string) *namesCache {
	if !nc.Remember {
		for _, p := range []string{data, key} {
			if err := os.Remove(p); err == nil {
				log.Printf("yamabiko: names: names.remember is off; removed %s", p)
			}
		}
		return nil
	}
	c := &namesCache{data: data, keyPath: key, fingerprint: cacheFingerprint(nc, direct)}
	n, err := c.load(desk)
	switch {
	case err != nil:
		log.Printf("yamabiko: names: what an earlier run's probes found is not used (%v); starting afresh", err)
	case n > 0:
		log.Printf("yamabiko: names: %d names and sites sorted by an earlier run's probes, kept encrypted in %s", n, data)
	}
	return c
}
