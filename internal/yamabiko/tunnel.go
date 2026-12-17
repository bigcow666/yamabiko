// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/nat"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/yamabiko/internal/chnroute"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
)

// The adapter mode where the adapter is the system's.
//
// On a desktop yamabiko opens the adapter, and changes the system's routes and
// resolvers itself. A phone lets an application do neither: its VPN service
// owns the adapter, hands the application every packet that goes into it and
// takes back the packets for it, and is told once which address, routes and
// resolvers the adapter is to have. RunTunnel is the client for that: the same
// tunnel, names, streams and lanes as the command has with its own adapter,
// over a device that is only read and written, with no call that changes the
// system.
//
// What differs for want of routes of its own:
//
//   - What goes outside the tunnel. The system is asked to keep the direct
//     networks outside the adapter (TunnelSettings.Outside), and a packet for
//     one of them that arrives all the same -- the system did not take the
//     list, or route.split = "client" asked for none -- is sent out from here:
//     a userspace stack ends the connection and opens it again on a socket of
//     this program's, which a VPN service keeps outside its own adapter.
//   - A single address the names desk sends the other way than its network.
//     Towards the outside, it is sent out from here in the same manner.
//     Towards the tunnel, it can be honoured only where the packet arrives:
//     with the system keeping the network outside it does not, the desk is
//     told so, and the address goes where its network goes.
//   - The probes of the names desk are asked from a stack of this program's
//     inside the tunnel: its own sockets would go outside.

// TunnelSettings is what the system's adapter is to be given before packets
// flow.
type TunnelSettings struct {
	Address string   `json:"address"` // the adapter's IPv4 address
	Prefix  int      `json:"prefix"`  // the length of its network's prefix
	MTU     int      `json:"mtu"`
	DNS     []string `json:"dns"`     // resolvers the system is to ask, by way of the adapter; none leaves the system's as they are
	Outside []string `json:"outside"` // IPv4 networks to keep outside the adapter: the servers, and the direct networks unless route.split = "client"
	IPv6    bool     `json:"ipv6"`    // take IPv6 into the adapter as well, where it is refused, so that nothing goes beside the tunnel
}

// TunnelOptions is what the program that holds the adapter says of itself.
type TunnelOptions struct {
	// StateDir is a directory of the program's own where what the names
	// desk's probes found is kept between runs. Empty keeps nothing.
	StateDir string
}

// Tunnel is a running tunnel, as RunTunnel's ready is given it.
type Tunnel struct {
	control http.Handler
}

// Control asks the control plane as a local program would over HTTP -- GET
// /status, POST /switch?exit=NAME, POST /switch?exit=NAME&lane=LANE, GET
// /names, GET /logs -- without a port being open: it returns the status code
// and the answer's body. A run in a phone's VPN service is asked this way by
// its application; a port on the loopback would answer every application on
// the phone.
func (t *Tunnel) Control(method, target string, body []byte) (status int, answer []byte) {
	req, err := http.NewRequest(method, "http://127.0.0.1"+target, bytes.NewReader(body))
	if err != nil {
		return http.StatusBadRequest, []byte(err.Error())
	}
	req.RemoteAddr = "127.0.0.1:0"
	w := &answerWriter{header: http.Header{}, status: http.StatusOK}
	t.control.ServeHTTP(w, req)
	return w.status, w.body.Bytes()
}

type answerWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *answerWriter) Header() http.Header         { return w.header }
func (w *answerWriter) WriteHeader(code int)        { w.status = code }
func (w *answerWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

// Ways route.split may be set.
const (
	splitSystem = "system" // the system keeps the direct networks outside the adapter (the default)
	splitClient = "client" // every packet comes in, and the client sends the direct ones out itself
)

func parseRouteSplit(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", splitSystem:
		return splitSystem, nil
	case splitClient:
		return splitClient, nil
	default:
		return "", fmt.Errorf("route.split must be %q or %q, got %q", splitSystem, splitClient, raw)
	}
}

// RunTunnel runs the adapter mode of a configuration given as text over dev,
// an adapter the system owns: what goes into the adapter is read from dev and
// what is for it is written to dev. It opens no adapter and changes no route
// and no resolver; ready is called once the tunnel is up, with what the
// system's adapter must be given and with the tunnel to ask about itself.
//
// It returns when ctx is done (nil) or when the tunnel cannot start or go on
// (the reason). Messages go to the standard logger.
//
// The configuration is the command's for the adapter mode, with these limits:
// no socks-listen, no gateway, no rules by application ([apps], and address
// rules that say smart or proxy); the transports are udp and tcp; control and
// metrics are not listened on (Tunnel.Control answers instead); and the
// password comes from the text.
func RunTunnel(ctx context.Context, config []byte, dev relay.PacketIO, opt TunnelOptions, ready func(TunnelSettings, *Tunnel)) error {
	doc, err := conf.Parse(config)
	if err != nil {
		return err
	}
	if strings.TrimSpace(doc.Str("socks-listen", "")) != "" {
		return errors.New("the configuration sets socks-listen: that is the proxy mode, which has no adapter")
	}
	if doc.Bool("gateway.enabled", false) {
		return errors.New("gateway.enabled needs an adapter of yamabiko's own")
	}
	if doc.Bool("apps.enabled", false) || len(doc.Strs("apps.direct"))+len(doc.Strs("apps.smart"))+len(doc.Strs("apps.proxy")) > 0 {
		return errors.New("rules by application ([apps]) need a system that says whose a connection is: not where the adapter is the system's")
	}
	pre, err := prepare(doc, false)
	if err != nil {
		return err
	}
	switch pre.tp {
	case yamabikoTransportUDP, yamabikoTransportTCP:
	default:
		return fmt.Errorf("transport = %q is not available where the adapter is the system's: udp or tcp", pre.tp)
	}
	split, err := parseRouteSplit(doc.Str("route.split", ""))
	if err != nil {
		return err
	}
	// The system keeps this program's own sockets outside its adapter: none is
	// bound to an interface, and none needs a route.
	cfg := pre.cfg
	cfg.Control, probeControl = nil, nil
	nodes, exitNames, addrs := pre.nodes, pre.exitNames, pre.addrs
	activeNode, haveNode, activeNodeBuild := pre.activeNode, pre.haveNode, pre.activeNodeBuild
	activeNodeBuild.Cfg.Control = nil

	tunPrefix, err := netip.ParsePrefix(pre.tunAddr)
	if err != nil {
		return fmt.Errorf("tun-addr: %w", err)
	}
	mtu := doc.Int("tun-mtu", 1380)

	ctx, stop := context.WithCancel(ctx)
	defer stop()

	if haveNode {
		a, rerr := net.ResolveUDPAddr("udp", activeNodeBuild.Addr)
		if rerr != nil {
			return fmt.Errorf("node %q address %q: %v", activeNode.Name, activeNodeBuild.Addr, rerr)
		}
		addrs = []*net.UDPAddr{a}
	}
	servers := slices.Clone(addrs)
	if haveNode {
		servers = append(servers, resolveNodes(ctx, nodes, activeNode.Name)...)
	}

	// The direct networks: the built-in list, the config's own, and the
	// address rules that say direct. Rules that name a lane are the lanes'.
	var direct []string
	if doc.Bool("route.china-direct", true) {
		direct = append(direct, chnroute.CIDRs()...)
	}
	direct = append(direct, doc.Strs("route.direct")...)
	lanes, _ := lanesFromDoc(doc) // validated by prepare
	addrRules, _ := splitRules(doc.Strs("route.rules"))
	_, addrRules, _ = splitLaneRules(addrRules, lanes)
	for _, line := range addrRules {
		parts := strings.SplitN(line, ",", 3)
		if len(parts) != 3 || !strings.EqualFold(strings.TrimSpace(parts[2]), "direct") {
			return fmt.Errorf("route rule %q: where the adapter is the system's an address rule says direct or names a lane", line)
		}
		direct = append(direct, strings.TrimSpace(parts[1]))
	}
	directSet, err := names.NewSet(direct)
	if err != nil {
		return err
	}

	sys := newSystemDevice(dev, blockIPv6(doc))
	toApps := sys.toApps

	// Direct connections end in a stack here and are opened again outside.
	outside, err := netstack.New(uint32(mtu), &net.Dialer{Timeout: 15 * time.Second}, toApps)
	if err != nil {
		return fmt.Errorf("direct engine: %v", err)
	}
	go outside.Run(ctx)
	defer outside.Close()
	dr := &directRouter{static: directSet, engine: outside, hosts: map[netip.Addr]bool{}}
	if split == splitSystem {
		dr.kept = directSet // the system keeps these outside: an address among them cannot be brought in
	}

	// The names desk, its probes asked from a stack of this program's inside
	// the tunnel.
	var desk *names.Desk
	waitDesk := func() {}
	nc, err := parseNamesConfig(doc)
	if err != nil {
		return err
	}
	if nc.Enabled {
		rules, err := nameRules(doc, "")
		if err != nil {
			return err
		}
		inside, err := netstack.NewOriginator(uint32(mtu), tunPrefix.Addr(), netip.Addr{}, sys.fromHere)
		if err != nil {
			return fmt.Errorf("names: %v", err)
		}
		go inside.Run(ctx)
		defer inside.Close()
		sys.toHere = inside.Inject
		skip := append(append(append([]netip.Addr(nil), nc.Domestic...), nc.Probe...), dnsOrNone(doc)...)
		for _, a := range servers {
			if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
				skip = append(skip, ip)
			}
		}
		desk, err = newDesk(deskParts{
			cfg: nc, rules: rules, direct: direct, skip: skip, refuse6: blockIPv6(doc),
			write: toApps, hosts: dr, logf: log.Printf,
			domesticDial: (&net.Dialer{}).DialContext,
			probeDial: func(ctx context.Context, network, address string) (net.Conn, error) {
				c, err := inside.DialContext(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return sys.own(c), nil
			},
		})
		if err != nil {
			return fmt.Errorf("names: %v", err)
		}
		var cache *namesCache
		if opt.StateDir != "" {
			cache = openNamesCache(desk, nc, direct, filepath.Join(opt.StateDir, "names.cache"), filepath.Join(opt.StateDir, "names.key"))
		}
		waitDesk = runDesk(ctx, desk, nil, cache)
		log.Printf("yamabiko: names desk ON — %d rules, auto=%v, domestic %v, probes ask %v for %v", rules.Len(), nc.Auto, nc.Domestic, nc.Probe, nc.Subnet)
	}
	defer func() { stop(); waitDesk() }()

	// TCP for the tunnel as streams, as with an adapter of yamabiko's own.
	streams := newStreamRouter(nil, doc.Bool("streams.tcp", true), doc.Bool("streams.udp", false))
	streamEngine, err := netstack.New(uint32(mtu), streams, toApps)
	if err != nil {
		return fmt.Errorf("stream engine: %v", err)
	}
	streams.engine = streamEngine
	go streamEngine.Run(ctx)
	defer streamEngine.Close()

	// The desk reads a question first; what is direct leaves next; the streams
	// take what both leave for the tunnel.
	if desk != nil {
		sys.routers = append(sys.routers, desk)
	}
	sys.routers = append(sys.routers, dr, streams)
	go sys.pump(ctx)

	mux := relay.NewTunMuxOn(sys)
	port := mux.Port()
	mux.Activate(port)
	muxEnded := make(chan error, 1)
	go func() { muxEnded <- mux.Run(ctx) }()

	clientCtx, stopFirst := context.WithCancel(ctx)
	keepalive := doc.Dur("keepalive", 15*time.Second)
	insecure := doc.Bool("tcp-insecure", false)
	var client relay.Transport
	switch {
	case haveNode:
		client = nodeClient(activeNodeBuild, addrs[0], port, insecure, keepalive)
		exitNames = []string{activeNode.Name}
		log.Printf("yamabiko: node %q via %s (tcp=%v obfs=%v)", activeNode.Name, activeNodeBuild.Addr, activeNodeBuild.UseTCP, activeNodeBuild.Cfg.Obfs)
	case pre.tp == yamabikoTransportTCP:
		var tlsConf *tls.Config
		if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
			tlsConf = streamconn.ClientTLSConfig(sni, insecure)
		}
		client = relay.NewStreamPacketClient(port, relay.StreamDialer(addrs[0].String(), tlsConf), cfg)
	default:
		client = relay.NewPacketClient(port, addrs, cfg, keepalive)
	}
	if err := client.Start(clientCtx); err != nil {
		stopFirst()
		return err
	}
	live := newMovingTunnel(ctx, mux, client, port, stopFirst, movingParts{
		doc: doc, cfg: cfg, nodes: nodes, haveNode: haveNode, active: exitNames[0],
		exitNames: exitNames, addrs: addrs, pinned: servers, keepalive: keepalive,
		hosts: func() *netcfg.HostRoutes { return nil }, systemAdapter: true,
	})
	streams.setOpener(live)
	if len(lanes) > 0 {
		_, routing, _ := laneRoutingOf(doc, desk) // validated by prepare
		if desk != nil {
			live.moved = func(string) { desk.DropAnswers() }
		}
		live.setLanes(lanes, routing)
		mux.Place(live.place)
		for _, name := range laneNames(lanes) {
			log.Printf("yamabiko: lane %q is set to %q", name, lanes[name])
		}
	}

	settings := TunnelSettings{
		Address: tunPrefix.Addr().String(), Prefix: tunPrefix.Bits(), MTU: mtu,
		DNS: []string{}, Outside: []string{}, IPv6: blockIPv6(doc),
	}
	for _, a := range dnsOrNone(doc) {
		settings.DNS = append(settings.DNS, a.String())
	}
	for _, a := range servers {
		if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
			settings.Outside = append(settings.Outside, netip.PrefixFrom(ip, 32).String())
		}
	}
	if split == splitSystem {
		settings.Outside = append(settings.Outside, direct...)
	}
	log.Printf("yamabiko: the system's adapter: %s/%d mtu %d, %d networks to keep outside (route.split = %q), resolvers %v",
		settings.Address, settings.Prefix, settings.MTU, len(settings.Outside), split, settings.DNS)
	if ready != nil {
		ready(settings, &Tunnel{control: newControl(live, live.names, "", nil, outside, desk, stop)})
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-muxEnded:
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("the system's adapter: %v", err)
	}
}

// systemDevice is the system's adapter as the tunnel's clients read and write
// it: what the applications send, after the routers have had it, and beside
// it what this program asks from inside the tunnel itself.
type systemDevice struct {
	dev     relay.PacketIO
	routers relay.Routers
	refuse6 bool
	v6      v6Refuser

	fromApps chan []byte // read from the adapter, for the tunnel
	inside   chan []byte // sent from a stack of this program's, for the tunnel
	failed   chan error
	wait     *time.Timer

	wmu    sync.Mutex
	toHere func(pkt []byte) // gives that stack a packet from the tunnel
	ports  sync.Map         // the UDP ports its sockets send from
}

func newSystemDevice(dev relay.PacketIO, refuse6 bool) *systemDevice {
	t := time.NewTimer(time.Hour)
	t.Stop()
	return &systemDevice{dev: dev, refuse6: refuse6, fromApps: make(chan []byte, 512), inside: make(chan []byte, 64), failed: make(chan error, 1), wait: t}
}

// pump reads the adapter until ctx ends or the adapter fails. IPv6 is never
// carried: refused when the config says so, dropped otherwise.
func (d *systemDevice) pump(ctx context.Context) {
	for ctx.Err() == nil {
		pkt, err := d.dev.ReadPacket()
		if err != nil {
			if errors.Is(err, relay.ErrNoPacket) {
				continue
			}
			select {
			case d.failed <- err:
			default:
			}
			return
		}
		if len(pkt) == 0 {
			continue
		}
		if pkt[0]>>4 == 6 {
			if d.refuse6 {
				if reply := d.v6.refuse(pkt, time.Now()); reply != nil {
					_ = d.toApps(reply)
				}
			}
			continue
		}
		if !d.routers.RouteOutbound(pkt) {
			continue
		}
		select {
		case d.fromApps <- append([]byte(nil), pkt...):
		default: // the tunnel is not keeping up: dropped, as a full queue would
		}
	}
}

// fromHere takes a packet a stack of this program's sends into the tunnel.
func (d *systemDevice) fromHere(pkt []byte) error {
	select {
	case d.inside <- append([]byte(nil), pkt...):
	default:
	}
	return nil
}

// own notes the port of a socket opened inside the tunnel from here, so that
// its answers come back to here and not to the applications.
func (d *systemDevice) own(c net.Conn) net.Conn {
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		port := uint16(ua.Port)
		d.ports.Store(port, struct{}{})
		return &ownedConn{Conn: c, release: func() { d.ports.Delete(port) }}
	}
	return c
}

type ownedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *ownedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (d *systemDevice) ReadPacket() ([]byte, error) {
	select {
	case p := <-d.inside:
		return p, nil
	case p := <-d.fromApps:
		return p, nil
	default:
	}
	d.wait.Reset(time.Second)
	defer func() {
		if !d.wait.Stop() {
			select {
			case <-d.wait.C:
			default:
			}
		}
	}()
	select {
	case p := <-d.inside:
		return p, nil
	case p := <-d.fromApps:
		return p, nil
	case err := <-d.failed:
		return nil, err
	case <-d.wait.C:
		return nil, relay.ErrNoPacket
	}
}

// WritePacket takes a packet from the tunnel: for the stack of this program's
// when it answers one of its sockets, else for the applications, after the
// routers.
func (d *systemDevice) WritePacket(pkt []byte) error {
	if d.toHere != nil && d.forHere(pkt) {
		d.toHere(pkt)
		return nil
	}
	if !d.routers.RouteInbound(pkt) {
		return nil
	}
	return d.toApps(pkt)
}

// forHere reports whether pkt is a UDP datagram to a port a socket of this
// program's sends from.
func (d *systemDevice) forHere(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+4 {
		return false
	}
	_, ok := d.ports.Load(uint16(pkt[ihl+2])<<8 | uint16(pkt[ihl+3]))
	return ok
}

// toApps writes a packet to the adapter, towards the applications: the
// tunnel, the desk and the stacks all do.
func (d *systemDevice) toApps(pkt []byte) error {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	return d.dev.WritePacket(pkt)
}

func (d *systemDevice) Close() error { return nil } // the adapter is the system's to close

// v6Refuser answers an IPv6 packet so that its sender fails at once and falls
// back to IPv4: a TCP segment with a reset, anything else with an ICMPv6 "no
// route", those at no more than 64 a second (as relay does for its own
// adapter).
type v6Refuser struct {
	tokens float64
	last   time.Time
}

func (s *v6Refuser) refuse(pkt []byte, now time.Time) []byte {
	if rst := nat.Reset6(pkt); rst != nil {
		return rst
	}
	const burst = 64
	if s.last.IsZero() {
		s.tokens = burst
	} else if s.tokens += burst * now.Sub(s.last).Seconds(); s.tokens > burst {
		s.tokens = burst
	}
	s.last = now
	reply := nat.Unreachable6(pkt)
	if reply == nil || s.tokens < 1 {
		return nil
	}
	s.tokens--
	return reply
}

// directRouter sends out from here what is not for the tunnel, and holds the
// names desk's single addresses, which on a desktop are routes of the system:
// where the system's routes cannot be changed, the address a name is to go by
// is looked up here for each packet.
type directRouter struct {
	static *names.Set // the direct networks
	kept   *names.Set // those the system keeps outside the adapter: their packets do not come here
	engine interface{ Inject(pkt []byte) }

	mu    sync.Mutex
	hosts map[netip.Addr]bool // single addresses: true through the tunnel, false outside
}

// Set is names.HostRouter: addr goes through the tunnel, or outside it.
func (r *directRouter) Set(addr netip.Addr, viaTunnel bool) error {
	if viaTunnel && r.kept.Contains(addr) {
		return fmt.Errorf("the system keeps the network of %v outside the adapter (route.split = %q sends everything in)", addr, splitClient)
	}
	r.mu.Lock()
	r.hosts[addr] = viaTunnel
	r.mu.Unlock()
	return nil
}

// Clear is names.HostRouter.
func (r *directRouter) Clear(addr netip.Addr) error {
	r.mu.Lock()
	delete(r.hosts, addr)
	r.mu.Unlock()
	return nil
}

func (r *directRouter) outside(addr netip.Addr) bool {
	r.mu.Lock()
	via, single := r.hosts[addr]
	r.mu.Unlock()
	if single {
		return !via
	}
	return r.static.Contains(addr)
}

func (r *directRouter) RouteOutbound(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return true
	}
	if !r.outside(netip.AddrFrom4([4]byte(pkt[16:20]))) {
		return true
	}
	r.engine.Inject(pkt) // TCP and UDP; anything else for an address outside is dropped
	return false
}

func (r *directRouter) RouteInbound([]byte) bool { return true }
