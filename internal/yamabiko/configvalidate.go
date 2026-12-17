// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/yamabiko/internal/approute"
	"github.com/AFK-in-RL/yamabiko/internal/names"
)

const maxYamabikoMTU = 65535

// validateYamabikoDoc catches config errors that would make the next yamabiko
// start fail, without touching TUN devices, routes, DNS, or the network.
func validateYamabikoDoc(d *conf.Doc) error {
	arrayKeys := map[string]bool{
		"server": true, "exits": true, "nodes": true, "dns": true,
		"route.direct": true, "route.rules": true,
		"apps.direct": true, "apps.smart": true, "apps.proxy": true,
		"subscription.nodes": true,
		"names.domestic":     true, "names.probe": true,
		"socks.allow": true, "socks.no-key": true,
		"gateway.lan": true, "android.rules": true,
	}
	for _, key := range d.Keys() {
		if !knownKeys[key] && !strings.HasPrefix(key, socksKeysTable) && !strings.HasPrefix(key, lanesTable) {
			return fmt.Errorf("unknown config key %q", key)
		}
		if d.IsArray(key) && !arrayKeys[key] {
			return fmt.Errorf("config key %q must be a scalar", key)
		}
	}
	tp, err := parseYamabikoTransport(d.Str("transport", "udp"))
	if err != nil {
		return err
	}
	win, err := relay.ParseWindowIPTotal(d.Str("window", "auto"))
	if err != nil {
		return fmt.Errorf("window: %w", err)
	}
	pol, err := relay.ParsePolicy(d.Str("policy", "auto"))
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	mtu, err := docInt(d, "mtu", 1452)
	if err != nil {
		return err
	}
	tunMTU, err := docInt(d, "tun-mtu", 1380)
	if err != nil {
		return err
	}
	paths, err := docInt(d, "paths", 1)
	if err != nil {
		return err
	}
	if paths < 1 || paths > crypto.MaxPaths {
		return fmt.Errorf("paths must be 1 to %d, got %d", crypto.MaxPaths, paths)
	}
	if err := validateMTURange("tun-mtu", tunMTU); err != nil {
		return err
	}
	for _, key := range []string{"keepalive", "report", "autotune"} {
		v, err := docDuration(d, key)
		if err != nil {
			return err
		}
		if v < 0 {
			return fmt.Errorf("%s must not be negative", key)
		}
	}
	for _, key := range []string{
		"calibrate", "pmtu", "verbose", "tcp-insecure", "reorder",
		"fec.enabled", "fec.harq", "cc.enabled", "cc.compete", "obfs.enabled",
		"route.china-direct", "apps.enabled", "names.enabled", "names.auto", "names.remember",
		"streams.tcp", "streams.udp", "gateway.enabled",
	} {
		if _, err := docBool(d, key); err != nil {
			return err
		}
	}

	fecGen, err := docInt(d, "fec.gen", 16)
	if err != nil {
		return err
	}
	fecMin, err := docInt(d, "fec.min", 1)
	if err != nil {
		return err
	}
	fecTarget, err := docFloat(d, "fec.target", 0)
	if err != nil {
		return err
	}
	cfg := relay.Config{
		PSK: make([]byte, crypto.PSKSize), // a stand-in: only the shape is checked here
		Win: win, MaxWire: mtu, Policy: pol,
		FEC: relay.FECConfig{Enabled: d.Bool("fec.enabled", false), MaxGen: fecGen, MinRedundancy: fecMin, ResidualTarget: fecTarget, HARQ: d.Bool("fec.harq", true)},
		CC:  d.Bool("cc.enabled", false), CCCompete: d.Bool("cc.compete", false),
		Obfs: d.Bool("obfs.enabled", false), ObfsPrefix: d.Str("obfs.prefix", "none"),
		Transport: relayTransportForYamabiko(tp),
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	nodes, err := nodesFromDoc(d)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		nb := shapeNode(cfg, n, cfg.PSK)
		if err := nb.Cfg.Validate(); err != nil {
			return fmt.Errorf("node %q config: %w", n.Name, err)
		}
	}
	if len(nodes) == 0 && configPassword(d) == "" {
		return fmt.Errorf("password required (TSUBASA_PASSWORD env or password in config)")
	}

	if err := validateEndpointList(d); err != nil {
		return err
	}
	tunAddr := strings.TrimSpace(d.Str("tun-addr", ""))
	if tunAddr == "" {
		if strings.TrimSpace(d.Str("socks-listen", "")) == "" {
			return fmt.Errorf("tun-addr required")
		}
		tunAddr = "10.9.0.2/24" // SOCKS mode's internal netstack default
	}
	tunPrefix, err := netip.ParsePrefix(tunAddr)
	if err != nil {
		return fmt.Errorf("tun-addr: %w", err)
	}
	if !usableIPv4Host(tunPrefix) {
		return fmt.Errorf("tun-addr must identify a usable IPv4 host prefix")
	}
	for _, raw := range d.Strs("route.direct") {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("route.direct contains invalid IPv4 CIDR %q", raw)
		}
	}
	if _, err := parseRouteIPv6(d.Str("route.ipv6", "")); err != nil {
		return err
	}
	if _, err := parseAndroidMode(d.Str("android.mode", "")); err != nil {
		return err
	}
	if _, err := parseManualRules(d.Strs("android.rules")); err != nil {
		return err
	}
	if _, err := dnsServers(d); err != nil {
		return err
	}
	for _, key := range []string{"control", "metrics", "socks-listen"} {
		if addr := strings.TrimSpace(d.Str(key, "")); addr != "" {
			if err := validateListenAddress(addr, false); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	if err := validateSocksAccess(d); err != nil {
		return err
	}
	if _, err := prefixList(d, "gateway.lan"); err != nil {
		return err
	}
	if d.Bool("gateway.enabled", false) && strings.TrimSpace(d.Str("socks-listen", "")) != "" {
		return fmt.Errorf("gateway.enabled needs the network adapter (tun-addr), not socks-listen")
	}
	lanes, err := validateLanes(d)
	if err != nil {
		return err
	}
	p := approute.NewPolicy(d.Strs("apps.direct"), d.Strs("apps.smart"), d.Strs("apps.proxy"))
	addrRules, nameRuleLines := splitRules(d.Strs("route.rules"))
	_, addrRules, err = splitLaneRules(addrRules, lanes) // those that name a lane are the lanes'
	if err != nil {
		return err
	}
	if err := applyRules(p, addrRules); err != nil {
		return err
	}
	for _, line := range nameRuleLines {
		if err := names.CheckRule(line, laneNames(lanes)...); err != nil {
			return fmt.Errorf("route rule: %w", err)
		}
	}
	if _, err := parseNamesConfig(d); err != nil {
		return err
	}
	if !p.Empty() || d.Has("apps.smart-dns") {
		if _, err := parseIPv4ConfigAddr("apps.smart-dns", d.Str("apps.smart-dns", "1.1.1.1"), "1.1.1.1"); err != nil {
			return err
		}
	}
	return nil
}

func usableIPv4Host(pfx netip.Prefix) bool {
	addr := pfx.Addr()
	if !pfx.IsValid() || pfx.Bits() == 0 || !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == netip.MustParseAddr("255.255.255.255") {
		return false
	}
	// /31 point-to-point links and /32 host routes have no reserved network or
	// broadcast endpoint. Wider IPv4 subnets do.
	if pfx.Bits() <= 30 {
		network := pfx.Masked().Addr().As4()
		candidate := addr.As4()
		if candidate == network {
			return false
		}
		broadcast := network
		for bit := pfx.Bits(); bit < 32; bit++ {
			broadcast[bit/8] |= 1 << (7 - bit%8)
		}
		if candidate == broadcast {
			return false
		}
	}
	return true
}

func validateEndpointList(d *conf.Doc) error {
	nodes, err := nodesFromDoc(d)
	if err != nil {
		return err
	}
	if len(nodes) > 0 {
		seen := make(map[string]bool, len(nodes))
		for _, n := range nodes {
			if seen[n.Name] {
				return fmt.Errorf("duplicate node name %q", n.Name)
			}
			seen[n.Name] = true
			if n.Password == "" && configPassword(d) == "" {
				return fmt.Errorf("node %q has no password and no global password is configured", n.Name)
			}
		}
		if active := strings.TrimSpace(d.Str("active", "")); active != "" && !seen[active] {
			return fmt.Errorf("active node %q does not exist", active)
		}
		if strings.TrimSpace(d.Str("socks-listen", "")) != "" {
			return fmt.Errorf("socks-listen needs exits/server; nodes are not supported in socks mode yet")
		}
		return nil
	}
	if d.Has("exits") {
		count := 0
		seen := make(map[string]bool)
		for _, raw := range d.Strs("exits") {
			name, addr, ok := strings.Cut(raw, "=")
			name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
			if !ok || name == "" || addr == "" {
				return fmt.Errorf("exit %q must be name=host:port", raw)
			}
			if err := validateHostPort(addr); err != nil {
				return fmt.Errorf("exit %q: %w", name, err)
			}
			if seen[name] {
				return fmt.Errorf("duplicate exit name %q", name)
			}
			seen[name] = true
			count++
		}
		if count > 0 {
			if active := strings.TrimSpace(d.Str("active", "")); active != "" && !seen[active] {
				return fmt.Errorf("active exit %q does not exist", active)
			}
			return nil
		}
		return fmt.Errorf("exits must contain at least one name=host:port entry")
	}
	count := 0
	seen := make(map[string]bool)
	for _, raw := range d.Strs("server") {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if err := validateHostPort(addr); err != nil {
			return fmt.Errorf("server %q: %w", raw, err)
		}
		if seen[addr] {
			return fmt.Errorf("duplicate server %q", addr)
		}
		seen[addr] = true
		count++
	}
	if count == 0 {
		return fmt.Errorf(`no exits configured (set exits=["name=host:port",...] or server="host:port")`)
	}
	if active := strings.TrimSpace(d.Str("active", "")); active != "" && !seen[active] {
		return fmt.Errorf("active server %q does not exist", active)
	}
	return nil
}

func validateHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("must be host:port")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn <= 0 || pn > 0xFFFF {
		return fmt.Errorf("bad port %q", port)
	}
	return nil
}

func validateListenAddress(addr string, loopbackOnly bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn <= 0 || pn > 0xffff {
		return fmt.Errorf("bad port %q", port)
	}
	if !loopbackOnly {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("unauthenticated proxy must listen on loopback")
	}
	return nil
}

func docInt(d *conf.Doc, key string, def int) (int, error) {
	if !d.Has(key) {
		return def, nil
	}
	raw := strings.TrimSpace(d.Str(key, ""))
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", key, raw)
	}
	return n, nil
}

func docFloat(d *conf.Doc, key string, def float64) (float64, error) {
	if !d.Has(key) {
		return def, nil
	}
	raw := strings.TrimSpace(d.Str(key, ""))
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number, got %q", key, raw)
	}
	return f, nil
}

func docBool(d *conf.Doc, key string) (bool, error) {
	if !d.Has(key) {
		return false, nil
	}
	raw := strings.TrimSpace(d.Str(key, ""))
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be boolean, got %q", key, raw)
	}
	return v, nil
}

func docDuration(d *conf.Doc, key string) (time.Duration, error) {
	if !d.Has(key) || strings.TrimSpace(d.Str(key, "")) == "" {
		return 0, nil
	}
	raw := strings.TrimSpace(d.Str(key, ""))
	v, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration, got %q: %w", key, raw, err)
	}
	return v, nil
}

func validateMTURange(key string, mtu int) error {
	if mtu <= 0 || mtu > maxYamabikoMTU {
		return fmt.Errorf("%s %d out of range 1..%d", key, mtu, maxYamabikoMTU)
	}
	return nil
}
