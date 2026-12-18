// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/AFK-in-RL/tsubasa/conf"
)

// cfgFields is the structured, GUI-friendly view of a yamabiko config. The
// control plane serves it as JSON (GET /config/fields) so the GUI can render a
// per-feature form, and accepts it back (POST /config/fields) to compose the
// TOML. The password is deliberately NOT a field — it is preserved from the
// existing file on write, so it never round-trips through the UI. The
// control token is the same: carried unexported so a rewrite preserves it
// without the form ever seeing it.
type cfgFields struct {
	Exits       []string `json:"exits"`
	Nodes       []string `json:"nodes"` // structured per-node URIs (tsubasa://…)
	Active      string   `json:"active"`
	TunAddr     string   `json:"tun_addr"`
	Tun         string   `json:"tun"`
	TunMTU      int      `json:"tun_mtu"`
	MTU         int      `json:"mtu"`
	Transport   string   `json:"transport"`
	TCPSNI      string   `json:"tcp_sni"`
	TCPInsecure bool     `json:"tcp_insecure"`
	SocksListen string   `json:"socks_listen"`
	Window      string   `json:"window"`
	Policy      string   `json:"policy"`
	Calibrate   bool     `json:"calibrate"`
	PMTU        bool     `json:"pmtu"`
	Keepalive   string   `json:"keepalive"`
	Report      string   `json:"report"`
	Autotune    string   `json:"autotune"`
	Verbose     bool     `json:"verbose"`
	FECEnabled  bool     `json:"fec_enabled"`
	FECGen      int      `json:"fec_gen"`
	FECMin      int      `json:"fec_min"`
	FECTarget   float64  `json:"fec_target"` // 0: unset, the relay default applies
	FECHARQ     bool     `json:"fec_harq"`
	CCEnabled   bool     `json:"cc_enabled"`
	CCCompete   bool     `json:"cc_compete"`
	ObfsEnabled bool     `json:"obfs_enabled"`
	ObfsPrefix  string   `json:"obfs_prefix"`
	ChinaDirect bool     `json:"china_direct"`
	Direct      []string `json:"direct"`
	RouteRules  []string `json:"route_rules"`
	// RouteIPv6 is "block" (refuse IPv6 while the tunnel is up; the default) or
	// "direct". DNS lists the resolvers handed to the TUN adapter: absent means
	// the defaults, and an empty list leaves the system's DNS alone, so the two
	// must stay apart on the way through the form.
	RouteIPv6 string   `json:"route_ipv6"`
	DNS       []string `json:"dns"`
	Control   string   `json:"control"`
	Metrics   string   `json:"metrics"`
	Reorder   bool     `json:"reorder"`
	Paths     int      `json:"paths"`
	// Per-app routing (model B). AppsEnabled turns the per-flow router on;
	// AppsSmartDNS is the overseas resolver smart-bucket DNS is steered to. The
	// three buckets hold exe names: direct = bypass tunnel; smart = overseas DNS
	// + tunnel; proxy = fully tunnelled. Persisted from the GUI's drag board.
	AppsEnabled  bool     `json:"apps_enabled"`
	AppsSmartDNS string   `json:"apps_smart_dns"`
	AppsDirect   []string `json:"apps_direct"`
	AppsSmart    []string `json:"apps_smart"`
	AppsProxy    []string `json:"apps_proxy"`
	// The subscription the nodes were last fetched from: its address, when
	// (RFC 3339, UTC), and the nodes it gave then. Those are what the next
	// update replaces; nodes added by hand are not among them and stay.
	// The names desk ([names]). Absent fields leave the key out of the file,
	// so that its default holds; a client that does not know them does not
	// turn the desk off by leaving them out.
	NamesEnabled  *bool    `json:"names_enabled,omitempty"`
	NamesAuto     *bool    `json:"names_auto,omitempty"`
	NamesRemember *bool    `json:"names_remember,omitempty"`
	NamesDomestic []string `json:"names_domestic,omitempty"`
	NamesProbe    []string `json:"names_probe,omitempty"`
	NamesSubnet   string   `json:"names_subnet,omitempty"`
	NamesStale    string   `json:"names_serve_stale,omitempty"`
	// [streams] and the inbound's access ([socks], [socks-keys]); absent
	// stays absent, as for the names desk.
	StreamsTCP *bool             `json:"streams_tcp,omitempty"`
	StreamsUDP *bool             `json:"streams_udp,omitempty"`
	SocksAllow []string          `json:"socks_allow,omitempty"`
	SocksNoKey []string          `json:"socks_no_key,omitempty"`
	SocksKeys  map[string]string `json:"socks_keys,omitempty"`
	// [lanes]: lane -> the node it is set to.
	Lanes map[string]string `json:"lanes,omitempty"`
	// [gateway]: absent stays absent.
	GatewayEnabled *bool    `json:"gateway_enabled,omitempty"`
	GatewayLAN     []string `json:"gateway_lan,omitempty"`
	// [android]: the Android TUN split; absent stays absent, so the
	// defaults (split, no manual rules) hold.
	AndroidMode  string   `json:"android_mode,omitempty"`
	AndroidRules []string `json:"android_rules,omitempty"`
	AndroidSmart string   `json:"android_smart_domains,omitempty"`
	SubURL       string   `json:"sub_url"`
	SubUpdated   string   `json:"sub_updated"`
	SubNodes     []string `json:"sub_nodes"`
	// controlToken is the control-token key, preserved across a rewrite
	// and never served: unexported, so neither direction of the JSON
	// form carries it.
	controlToken string
}

// fieldsFromDoc reads a parsed config into the structured field set.
func fieldsFromDoc(d *conf.Doc) cfgFields {
	exits := d.Strs("exits")
	if len(exits) == 0 {
		// The form persists this field as named `exits`, so convert legacy
		// server= entries to the equivalent name=address representation. Keeping
		// the address as the name also preserves an `active = "host:port"` value.
		for _, server := range d.Strs("server") {
			server = strings.TrimSpace(server)
			if server != "" {
				exits = append(exits, server+"="+server)
			}
		}
	}
	return cfgFields{
		Exits:          exits,
		Nodes:          d.Strs("nodes"),
		Active:         d.Str("active", ""),
		TunAddr:        d.Str("tun-addr", ""),
		Tun:            d.Str("tun", "yamabiko0"),
		TunMTU:         d.Int("tun-mtu", 1380),
		MTU:            d.Int("mtu", 1452),
		Transport:      d.Str("transport", "udp"),
		TCPSNI:         d.Str("tcp-sni", ""),
		TCPInsecure:    d.Bool("tcp-insecure", false),
		SocksListen:    d.Str("socks-listen", ""),
		Window:         d.Str("window", "auto"),
		Policy:         d.Str("policy", "auto"),
		Calibrate:      d.Bool("calibrate", true),
		PMTU:           d.Bool("pmtu", true),
		Keepalive:      d.Str("keepalive", "15s"),
		Report:         d.Str("report", ""),
		Autotune:       d.Str("autotune", ""),
		Verbose:        d.Bool("verbose", false),
		FECEnabled:     d.Bool("fec.enabled", false),
		FECGen:         d.Int("fec.gen", 16),
		FECMin:         d.Int("fec.min", 1),
		FECTarget:      d.Float("fec.target", 0),
		FECHARQ:        d.Bool("fec.harq", true),
		CCEnabled:      d.Bool("cc.enabled", false),
		CCCompete:      d.Bool("cc.compete", false),
		ObfsEnabled:    d.Bool("obfs.enabled", false),
		ObfsPrefix:     d.Str("obfs.prefix", "none"),
		ChinaDirect:    d.Bool("route.china-direct", true),
		Direct:         d.Strs("route.direct"),
		RouteRules:     d.Strs("route.rules"),
		RouteIPv6:      d.Str("route.ipv6", routeIPv6Block),
		DNS:            dnsField(d),
		Control:        d.Str("control", ""),
		Metrics:        d.Str("metrics", ""),
		Reorder:        d.Bool("reorder", true),
		Paths:          d.Int("paths", 1),
		AppsEnabled:    d.Bool("apps.enabled", false),
		AppsSmartDNS:   d.Str("apps.smart-dns", "1.1.1.1"),
		AppsDirect:     d.Strs("apps.direct"),
		AppsSmart:      d.Strs("apps.smart"),
		AppsProxy:      d.Strs("apps.proxy"),
		NamesEnabled:   boolField(d, "names.enabled"),
		NamesAuto:      boolField(d, "names.auto"),
		NamesRemember:  boolField(d, "names.remember"),
		NamesDomestic:  strsField(d, "names.domestic"),
		NamesProbe:     strsField(d, "names.probe"),
		NamesSubnet:    d.Str("names.subnet", ""),
		NamesStale:     d.Str("names.serve-stale", ""),
		StreamsTCP:     boolField(d, "streams.tcp"),
		StreamsUDP:     boolField(d, "streams.udp"),
		SocksAllow:     strsField(d, "socks.allow"),
		SocksNoKey:     strsField(d, "socks.no-key"),
		GatewayEnabled: boolField(d, "gateway.enabled"),
		GatewayLAN:     strsField(d, "gateway.lan"),
		AndroidMode:    d.Str("android.mode", ""),
		AndroidRules:   strsField(d, "android.rules"),
		AndroidSmart:   d.Str("android.smart-domains", ""),
		SubURL:         d.Str("subscription.url", ""),
		SubUpdated:     d.Str("subscription.updated", ""),
		SubNodes:       d.Strs("subscription.nodes"),
		SocksKeys:      socksKeys(d),
		Lanes:          lanesField(d),
		controlToken:   d.Str("control-token", ""),
	}
}

// lanesField is [lanes] for the form; a table that cannot be read is left
// out, and the validation of what the form sends back says why.
func lanesField(d *conf.Doc) map[string]string {
	lanes, _ := lanesFromDoc(d)
	return lanes
}

// boolField is a boolean key that is in the file, or nil when it is not.
func boolField(d *conf.Doc, key string) *bool {
	if !d.Has(key) {
		return nil
	}
	v := d.Bool(key, false)
	return &v
}

// strsField is a list key that is in the file (never nil then, even empty), or
// nil when it is not.
func strsField(d *conf.Doc, key string) []string {
	if !d.Has(key) {
		return nil
	}
	return append([]string{}, d.Strs(key)...)
}

// dnsField is the `dns` key for the form: the configured list, or the defaults
// spelled out when the key is absent. Never nil, so a form that sends it back
// unchanged keeps what it was shown.
func dnsField(d *conf.Doc) []string {
	if d.Has("dns") {
		return append([]string{}, d.Strs("dns")...)
	}
	return append([]string{}, defaultDNS...)
}

// composeTOML renders the field set as a yamabiko.toml. password (read from the
// existing file) is re-emitted so editing via the form never drops it.
func composeTOML(f cfgFields, password string) string {
	var b strings.Builder
	q := strconv.Quote
	arr := func(items []string) string {
		parts := make([]string, 0, len(items))
		for _, s := range items {
			if s = strings.TrimSpace(s); s != "" {
				parts = append(parts, q(s))
			}
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	b.WriteString("# yamabiko.toml — written by the yamabiko control panel\n")
	if password != "" {
		fmt.Fprintf(&b, "password = %s\n", q(password))
	}
	if len(f.Exits) > 0 {
		fmt.Fprintf(&b, "exits  = %s\n", arr(f.Exits))
	}
	if len(f.Nodes) > 0 {
		fmt.Fprintf(&b, "nodes  = %s\n", arr(f.Nodes))
	}
	if f.Active != "" {
		fmt.Fprintf(&b, "active = %s\n", q(f.Active))
	}
	fmt.Fprintf(&b, "tun-addr = %s\n", q(f.TunAddr))
	fmt.Fprintf(&b, "tun      = %s\n", q(f.Tun))
	fmt.Fprintf(&b, "tun-mtu  = %d\n", f.TunMTU)
	fmt.Fprintf(&b, "mtu      = %d\n", f.MTU)
	tp := strings.TrimSpace(f.Transport)
	if tp == "" {
		tp = "udp"
	}
	fmt.Fprintf(&b, "transport = %s\n", q(tp))
	if f.TCPSNI != "" {
		fmt.Fprintf(&b, "tcp-sni = %s\n", q(f.TCPSNI))
	}
	if f.TCPInsecure {
		fmt.Fprintf(&b, "tcp-insecure = true\n")
	}
	if f.SocksListen != "" {
		fmt.Fprintf(&b, "socks-listen = %s\n", q(f.SocksListen))
	}
	if f.DNS != nil { // absent stays absent: the defaults apply; empty is written, and turns it off
		fmt.Fprintf(&b, "dns = %s\n", arr(f.DNS))
	}
	fmt.Fprintf(&b, "window   = %s\n", q(f.Window))
	fmt.Fprintf(&b, "policy   = %s\n", q(f.Policy))
	fmt.Fprintf(&b, "calibrate = %v\n", f.Calibrate)
	fmt.Fprintf(&b, "pmtu      = %v\n", f.PMTU)
	fmt.Fprintf(&b, "reorder   = %v\n", f.Reorder)
	if f.Paths > 1 {
		fmt.Fprintf(&b, "paths     = %d\n", f.Paths)
	}
	if f.Keepalive != "" {
		fmt.Fprintf(&b, "keepalive = %s\n", q(f.Keepalive))
	}
	if f.Report != "" {
		fmt.Fprintf(&b, "report   = %s\n", q(f.Report))
	}
	if f.Autotune != "" {
		fmt.Fprintf(&b, "autotune = %s\n", q(f.Autotune))
	}
	if f.Verbose {
		fmt.Fprintf(&b, "verbose  = true\n")
	}
	if f.Control != "" {
		fmt.Fprintf(&b, "control  = %s\n", q(f.Control))
	}
	if f.Metrics != "" {
		fmt.Fprintf(&b, "metrics  = %s\n", q(f.Metrics))
	}
	if f.controlToken != "" {
		fmt.Fprintf(&b, "control-token = %s\n", q(f.controlToken))
	}
	fmt.Fprintf(&b, "\n[fec]\nenabled = %v\ngen = %d\nmin = %d\n", f.FECEnabled, f.FECGen, f.FECMin)
	if f.FECTarget != 0 { // unset stays unset, so the default applies
		fmt.Fprintf(&b, "target = %v\n", f.FECTarget)
	}
	fmt.Fprintf(&b, "harq = %v\n", f.FECHARQ) // on unless turned off, so an off must be written out
	fmt.Fprintf(&b, "\n[cc]\nenabled = %v\ncompete = %v\n", f.CCEnabled, f.CCCompete)
	fmt.Fprintf(&b, "\n[obfs]\nenabled = %v\nprefix = %s\n", f.ObfsEnabled, q(f.ObfsPrefix))
	fmt.Fprintf(&b, "\n[route]\nchina-direct = %v\n", f.ChinaDirect)
	if len(f.Direct) > 0 {
		fmt.Fprintf(&b, "direct = %s\n", arr(f.Direct))
	}
	if len(f.RouteRules) > 0 {
		fmt.Fprintf(&b, "rules = %s\n", arr(f.RouteRules))
	}
	if v := strings.TrimSpace(f.RouteIPv6); v != "" {
		fmt.Fprintf(&b, "ipv6 = %s\n", q(v))
	}
	smartDNS := f.AppsSmartDNS
	if smartDNS == "" {
		smartDNS = "1.1.1.1"
	}
	fmt.Fprintf(&b, "\n[apps]\nenabled = %v\nsmart-dns = %s\ndirect = %s\nsmart = %s\nproxy = %s\n",
		f.AppsEnabled, q(smartDNS), arr(f.AppsDirect), arr(f.AppsSmart), arr(f.AppsProxy))
	if f.NamesEnabled != nil || f.NamesAuto != nil || f.NamesRemember != nil || f.NamesDomestic != nil || f.NamesProbe != nil || strings.TrimSpace(f.NamesSubnet) != "" || strings.TrimSpace(f.NamesStale) != "" {
		b.WriteString("\n[names]\n")
		if f.NamesEnabled != nil {
			fmt.Fprintf(&b, "enabled = %v\n", *f.NamesEnabled)
		}
		if f.NamesAuto != nil {
			fmt.Fprintf(&b, "auto = %v\n", *f.NamesAuto)
		}
		if f.NamesRemember != nil {
			fmt.Fprintf(&b, "remember = %v\n", *f.NamesRemember)
		}
		if f.NamesDomestic != nil {
			fmt.Fprintf(&b, "domestic = %s\n", arr(f.NamesDomestic))
		}
		if f.NamesProbe != nil {
			fmt.Fprintf(&b, "probe = %s\n", arr(f.NamesProbe))
		}
		if v := strings.TrimSpace(f.NamesSubnet); v != "" {
			fmt.Fprintf(&b, "subnet = %s\n", q(v))
		}
		if v := strings.TrimSpace(f.NamesStale); v != "" {
			fmt.Fprintf(&b, "serve-stale = %s\n", q(v))
		}
	}
	if f.StreamsTCP != nil || f.StreamsUDP != nil {
		b.WriteString("\n[streams]\n")
		if f.StreamsTCP != nil {
			fmt.Fprintf(&b, "tcp = %v\n", *f.StreamsTCP)
		}
		if f.StreamsUDP != nil {
			fmt.Fprintf(&b, "udp = %v\n", *f.StreamsUDP)
		}
	}
	if f.SocksAllow != nil || f.SocksNoKey != nil {
		b.WriteString("\n[socks]\n")
		if f.SocksAllow != nil {
			fmt.Fprintf(&b, "allow = %s\n", arr(f.SocksAllow))
		}
		if f.SocksNoKey != nil {
			fmt.Fprintf(&b, "no-key = %s\n", arr(f.SocksNoKey))
		}
	}
	if f.GatewayEnabled != nil || f.GatewayLAN != nil {
		b.WriteString("\n[gateway]\n")
		if f.GatewayEnabled != nil {
			fmt.Fprintf(&b, "enabled = %v\n", *f.GatewayEnabled)
		}
		if f.GatewayLAN != nil {
			fmt.Fprintf(&b, "lan = %s\n", arr(f.GatewayLAN))
		}
	}
	if strings.TrimSpace(f.AndroidMode) != "" || f.AndroidRules != nil || strings.TrimSpace(f.AndroidSmart) != "" {
		b.WriteString("\n[android]\n")
		if v := strings.TrimSpace(f.AndroidMode); v != "" {
			fmt.Fprintf(&b, "mode = %s\n", q(v))
		}
		if f.AndroidRules != nil {
			fmt.Fprintf(&b, "rules = %s\n", arr(f.AndroidRules))
		}
		if v := strings.TrimSpace(f.AndroidSmart); v != "" {
			fmt.Fprintf(&b, "smart-domains = %s\n", q(v))
		}
	}
	if len(f.Lanes) > 0 {
		b.WriteString("\n[lanes]\n")
		for _, n := range laneNames(f.Lanes) {
			fmt.Fprintf(&b, "%s = %s\n", n, q(strings.TrimSpace(f.Lanes[n])))
		}
	}
	if len(f.SocksKeys) > 0 {
		names := make([]string, 0, len(f.SocksKeys))
		for n := range f.SocksKeys {
			names = append(names, n)
		}
		sort.Strings(names)
		b.WriteString("\n[socks-keys]\n")
		for _, n := range names {
			fmt.Fprintf(&b, "%s = %s\n", n, q(f.SocksKeys[n]))
		}
	}
	if strings.TrimSpace(f.SubURL) != "" {
		fmt.Fprintf(&b, "\n[subscription]\nurl = %s\n", q(strings.TrimSpace(f.SubURL)))
		if f.SubUpdated != "" {
			fmt.Fprintf(&b, "updated = %s\n", q(f.SubUpdated))
		}
		fmt.Fprintf(&b, "nodes = %s\n", arr(f.SubNodes))
	}
	return b.String()
}
