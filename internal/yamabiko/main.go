// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package yamabiko is tsubasa's client, the whole of the command of that name
// (cmd/yamabiko calls Main) and what other programs build on (RunProxy): a TUN
// split-tunnel VPN, or a SOCKS/HTTP proxy, configured from a
// TOML file. It carries the whole IP flow over the tsubasa wire (dodging the
// path's drop window, recovering loss with FEC), and keeps domestic addresses
// (a built-in list) on the direct path while sending everything else through
// the tunnel — so routing
// "just works" for the common case. Rules by application and by name refine
// it (see the README).
//
// Linux (/dev/net/tun) and Windows (Wintun) are supported; needs root on Linux
// or Administrator on Windows. On Windows, place wintun.dll (from wintun.net)
// next to yamabiko.exe.
//
//	TSUBASA_PASSWORD=… yamabiko -config /etc/tsubasa/yamabiko.toml
//
// (named after the Tōhoku Shinkansen やまびこ — a mountain echo — to match tsubasa.)
package yamabiko

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/tun"
	"github.com/AFK-in-RL/tsubasa/version"
	"github.com/AFK-in-RL/yamabiko/internal/appengine"
	"github.com/AFK-in-RL/yamabiko/internal/approute"
	"github.com/AFK-in-RL/yamabiko/internal/chnroute"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
	"github.com/AFK-in-RL/yamabiko/internal/procmatch"
	"github.com/AFK-in-RL/yamabiko/internal/subscribe"
)

// knownKeys is every config key yamabiko reads. Unknown keys are rejected so a
// typo cannot silently disable a security or routing setting.
var knownKeys = map[string]bool{
	"password": true, "server": true, "tun-addr": true, "tun": true,
	"tun-mtu": true, "mtu": true, "window": true, "policy": true,
	"calibrate": true, "pmtu": true, "keepalive": true, "report": true,
	"autotune": true, "verbose": true, "metrics": true,
	"exits": true, "active": true, "control": true, "control-token": true, "nodes": true,
	"fec.enabled": true, "fec.gen": true, "fec.min": true, "fec.target": true, "fec.harq": true,
	"cc.enabled": true, "cc.compete": true,
	"obfs.enabled": true, "obfs.prefix": true,
	"route.china-direct": true, "route.direct": true, "route.rules": true, "route.ipv6": true,
	"dns":          true,
	"apps.enabled": true, "apps.smart-dns": true,
	"apps.direct": true, "apps.smart": true, "apps.proxy": true,
	"transport": true, "tcp-sni": true, "tcp-insecure": true,
	"socks-listen": true, "reorder": true, "paths": true,
	"subscription.url": true, "subscription.updated": true, "subscription.nodes": true,
	"names.enabled": true, "names.auto": true, "names.domestic": true, "names.probe": true, "names.subnet": true,
	"names.remember": true, "names.serve-stale": true,
	"streams.tcp": true, "streams.udp": true,
	"socks.allow": true, "socks.no-key": true, // and socks-keys.<device>, lanes.<lane>
	"gateway.enabled": true, "gateway.lan": true,
	"android.mode": true, "android.rules": true, "android.smart-domains": true, "android.direct-domains": true,
}

// prepared is what a configuration comes to before anything is started.
type prepared struct {
	cfg             relay.Config
	nodes           []subscribe.Node
	exitNames       []string
	addrs           []*net.UDPAddr
	tunAddr         string
	tunName         string
	tp              string
	activeNode      subscribe.Node
	haveNode        bool
	activeNodeBuild nodeBuild
}

// prepare checks a configuration and works out what it asks for: the relay's
// settings, the exits or nodes, the node in use. It starts nothing, and what
// is wrong with the configuration is returned, not printed: the command
// prints it and exits, a program using the package decides for itself.
func prepare(doc *conf.Doc, verbose bool) (*prepared, error) {
	return prepareResolving(doc, verbose, nil)
}

// prepareResolving is prepare with the exits' names resolved by resolve
// (host:port to address) instead of the system resolver as it stands: the
// Android TUN run resolves through protected sockets, so a name is not
// asked of a resolver the tunnel would carry. nil is the system resolver.
func prepareResolving(doc *conf.Doc, verbose bool, resolve func(addr string) (*net.UDPAddr, error)) (*prepared, error) {
	if err := validateYamabikoDoc(doc); err != nil {
		return nil, fmt.Errorf("invalid config: %v", err)
	}

	// Password: env wins over the file, so it can stay out of the config.
	pw := configPassword(doc)

	// Exits come from either the structured `nodes` list (each node self-contained
	// — its own server/password/transport/obfs) or the legacy `exits`/`server`
	// keys (sharing the global password). `nodes` takes precedence.
	nodes, err := nodesFromDoc(doc)
	if err != nil {
		return nil, err
	}
	if pw == "" {
		if len(nodes) == 0 {
			return nil, errors.New("password required (TSUBASA_PASSWORD env or password= in config)")
		}
		for _, n := range nodes {
			if n.Password == "" {
				return nil, fmt.Errorf("node %q has no password and no global password is configured", n.Name)
			}
		}
	}
	var exitNames []string
	var addrs []*net.UDPAddr
	if len(nodes) > 0 {
		for _, n := range nodes {
			exitNames = append(exitNames, n.Name)
		}
	} else {
		var err error
		exitNames, addrs, err = parseExitsResolving(doc, resolve)
		if err != nil {
			return nil, err
		}
	}
	tunAddr := doc.Str("tun-addr", "")
	if tunAddr == "" && strings.TrimSpace(doc.Str("socks-listen", "")) == "" {
		return nil, errors.New("tun-addr required (e.g. tun-addr = \"10.9.0.2/24\")")
	}

	win, err := relay.ParseWindowIPTotal(doc.Str("window", "auto"))
	if err != nil {
		return nil, fmt.Errorf("window: %v", err)
	}
	pol, err := relay.ParsePolicy(doc.Str("policy", "auto"))
	if err != nil {
		return nil, fmt.Errorf("policy: %v", err)
	}
	tp, err := parseYamabikoTransport(doc.Str("transport", "udp"))
	if err != nil {
		return nil, err
	}

	cfg := relay.Config{
		PSK: pskFor(pw), Win: win, MaxWire: doc.Int("mtu", 1452), Policy: pol,
		Calibrate: doc.Bool("calibrate", true),
		FEC:       relay.FECConfig{Enabled: doc.Bool("fec.enabled", false), MaxGen: doc.Int("fec.gen", 16), MinRedundancy: doc.Int("fec.min", 1), ResidualTarget: doc.Float("fec.target", 0), HARQ: doc.Bool("fec.harq", true)},
		CC:        doc.Bool("cc.enabled", false), CCCompete: doc.Bool("cc.compete", false),
		Obfs: doc.Bool("obfs.enabled", false), ObfsPrefix: doc.Str("obfs.prefix", "none"),
		Reorder:   doc.Bool("reorder", true),
		Paths:     doc.Int("paths", 1),
		BlockIPv6: blockIPv6(doc),
		Transport: relayTransportForYamabiko(tp),
		Autotune:  doc.Dur("autotune", 0), Report: doc.Dur("report", 0),
	}
	cfg.Measure = cfg.CC || cfg.Autotune > 0 || cfg.Report > 0
	cfg.Calib.DiscoverMTU = doc.Bool("pmtu", true)
	if verbose || doc.Bool("verbose", false) {
		cfg.Logger = log.New(log.Writer(), "yamabiko ", log.LstdFlags|log.Lmsgprefix)
		cfg.Calib.Logger = cfg.Logger
	}
	if cfg.Report > 0 {
		cfg.OnReport = func(s string) { fmt.Print(s) }
	}
	// With the adapter, the host's traffic goes into the tunnel, and the
	// tunnel's own wire must not: see wireControl.
	tunName := doc.Str("tun", "yamabiko0")
	if strings.TrimSpace(doc.Str("socks-listen", "")) == "" {
		cfg.Control = wireControl(tunName)
		probeControl = cfg.Control
	}
	activeNode, haveNode := pickNode(nodes, doc.Str("active", ""))
	if len(nodes) > 0 && !haveNode {
		return nil, fmt.Errorf("active node %q does not exist", doc.Str("active", ""))
	}
	activeNodeBuild := nodeBuild{}
	if haveNode {
		activeNodeBuild = applyNode(cfg, activeNode, cfg.PSK)
		if err := activeNodeBuild.Cfg.Validate(); err != nil {
			return nil, fmt.Errorf("node %q config: %v", activeNode.Name, err)
		}
	} else if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &prepared{cfg: cfg, nodes: nodes, exitNames: exitNames, addrs: addrs, tunAddr: tunAddr, tunName: tunName,
		tp: tp, activeNode: activeNode, haveNode: haveNode, activeNodeBuild: activeNodeBuild}, nil
}

func Main() {
	cfgPath := flag.String("config", "", "path to yamabiko.toml (default: ./yamabiko.toml then /etc/tsubasa/yamabiko.toml)")
	verbose := flag.Bool("v", false, "verbose logging (also config: verbose = true)")
	showVersion := flag.Bool("version", false, "print the version and the wire protocol it speaks, and exit")
	newKey := flag.String("new-key", "", "make a key for the named device to use the SOCKS/HTTP proxy from the local network, add it to the config, print it, and exit")
	flag.Parse()
	if *showVersion {
		version.Print("yamabiko")
		return
	}
	log.SetOutput(logOutput(os.Stderr))

	path := *cfgPath
	if path == "" {
		path = findConfig()
	}
	if path == "" {
		log.Fatal("yamabiko: no config found (pass -config, or put yamabiko.toml in . or /etc/tsubasa/)")
	}
	if *newKey != "" {
		if err := newSocksKey(path, *newKey); err != nil {
			log.Fatalf("yamabiko: -new-key: %v", err)
		}
		return
	}
	doc, err := conf.ParseFile(path)
	if err != nil {
		log.Fatalf("yamabiko: %v", err)
	}
	pre, err := prepare(doc, *verbose)
	if err != nil {
		log.Fatalf("yamabiko: %v", err)
	}
	cfg, nodes, exitNames, addrs := pre.cfg, pre.nodes, pre.exitNames, pre.addrs
	tunAddr, tunName, tp := pre.tunAddr, pre.tunName, pre.tp
	activeNode, haveNode, activeNodeBuild := pre.activeNode, pre.haveNode, pre.activeNodeBuild

	// SOCKS/HTTP "system proxy" mode: no TUN, no admin — a netstack originates
	// proxied connections over the tunnel. Mutually exclusive with the TUN path.
	if socksAddr := strings.TrimSpace(doc.Str("socks-listen", "")); socksAddr != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runSocksMode(ctx, doc, cfg, addrs, exitNames, socksAddr, path, nil); err != nil {
			log.Fatalf("yamabiko: socks mode: %v", err)
		}
		return
	}

	dev, err := tun.Open(tunName)
	if err != nil {
		log.Fatalf("yamabiko: open TUN (needs root on Linux / Administrator on Windows): %v", err)
	}
	defer dev.Close()
	if err := netcfg.SetupTun(dev.Name(), tunAddr, doc.Int("tun-mtu", 1380)); err != nil {
		log.Fatalf("yamabiko: configure %s: %v", dev.Name(), err)
	}
	log.Printf("yamabiko: %s up, addr %s mtu %d", dev.Name(), tunAddr, doc.Int("tun-mtu", 1380))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Per-app routing (model B), opt-in via apps.enabled. When on, each TUN
	// packet is classified by its owning app (procmatch) into a bucket
	// (approute): smart flows get their DNS steered to an overseas resolver;
	// direct flows bypass the tunnel through the native netstack; if the physical
	// interface cannot be resolved they safely fall back to the tunnel.
	// Off (default) => the plain split tunnel, byte-for-byte unchanged.
	var engine *appengine.Engine
	var nsEngine *netstack.Engine
	// The physical interface is found now, before SetupSplitRoutes makes the
	// TUN the default route, so that the lookup still resolves to it.
	physIdx, physName := physicalInterface()
	rulesRaw, _ := splitRules(doc.Strs("route.rules"))
	lanes, _ := lanesFromDoc(doc)                    // validated at startup
	_, rulesRaw, _ = splitLaneRules(rulesRaw, lanes) // the address rules that name a lane are not the engine's
	if doc.Bool("apps.enabled", false) || len(rulesRaw) > 0 {
		pol := approute.NewPolicy(doc.Strs("apps.direct"), doc.Strs("apps.smart"), doc.Strs("apps.proxy"))
		if err := applyRules(pol, rulesRaw); err != nil {
			log.Fatalf("yamabiko: %v", err)
		}
		if !pol.Empty() && !procmatch.Supported() {
			// Without a way to tell whose a connection is, and without a way to
			// send one out of the physical interface, the rules would be
			// ignored or loop back into the tunnel. Say so now.
			log.Fatalf("yamabiko: routing by application ([apps], and the rules in route.rules that are not about names) is not available on %s; route.direct keeps networks off the tunnel", runtime.GOOS)
		}
		if !pol.Empty() {
			resolver, err := parseIPv4ConfigAddr("apps.smart-dns", doc.Str("apps.smart-dns", "1.1.1.1"), "1.1.1.1")
			if err != nil {
				log.Fatalf("yamabiko: %v", err)
			}
			sinks := appengine.Sinks{}
			// Native "direct" engine: a gVisor netstack terminates direct flows
			// and re-dials them out the physical NIC, bypassing the TUN.
			if idx, name := physIdx, physName; idx > 0 {
				ns, nserr := netstack.New(uint32(doc.Int("tun-mtu", 1380)),
					netstack.NewBoundDialer(idx, name),
					func(p []byte) error { _, e := dev.Write(p); return e })
				if nserr != nil {
					log.Printf("yamabiko: netstack init: %v (direct -> proxy)", nserr)
				} else {
					nsEngine = ns
					go ns.Run(ctx)
					sinks.ToDirect = func(p []byte) error { ns.Inject(p); return nil }
					log.Printf("yamabiko: native direct engine on physical iface %s (#%d)", name, idx)
				}
			} else {
				log.Print("yamabiko: no physical interface found; direct -> proxy")
			}
			engine = appengine.New(approute.NewRouter(pol, procmatch.New()), netip.Addr{}, resolver, sinks)
			log.Printf("yamabiko: per-app routing ON — smart-dns=%s", resolver)
		}
	}
	if nsEngine != nil {
		defer nsEngine.Close()
	}

	// The node's server is resolved now, once: the split routes pin this
	// address outside the tunnel, and the names desk must leave it alone.
	if haveNode {
		a, rerr := net.ResolveUDPAddr("udp", activeNodeBuild.Addr)
		if rerr != nil {
			log.Fatalf("yamabiko: node %q address %q: %v", activeNode.Name, activeNodeBuild.Addr, rerr)
		}
		addrs = []*net.UDPAddr{a}
	}
	// What the split routes keep outside the tunnel: the exits, or every node
	// that resolves now, so that a move to another node needs no route then.
	pinned := slices.Clone(addrs)
	if haveNode {
		pinned = append(pinned, resolveNodes(ctx, nodes, activeNode.Name)...)
	}
	// Split tunnel: China (+ any user extras) stay direct; everything else goes
	// through the tunnel.
	chinaDirect := doc.Bool("route.china-direct", true)
	var direct []string
	if chinaDirect {
		direct = append(direct, chnroute.CIDRs()...)
	}
	direct = append(direct, doc.Strs("route.direct")...)

	// The names desk reads the DNS questions on the adapter and sends each name
	// the way its rule or a probe says (internal/names).
	var desk *names.Desk
	var deskHosts *netcfg.HostRoutes // the desk's single-address routes, which a move to a new node shares
	var waitDesk = func() {}
	nc, err := parseNamesConfig(doc) // validated at startup
	if err != nil {
		log.Fatalf("yamabiko: %v", err)
	}
	if nc.Enabled {
		rules, err := nameRules(doc, path)
		if err != nil {
			log.Fatalf("yamabiko: %v", err)
		}
		hosts, err := netcfg.NewHostRoutes(dev.Name())
		if err != nil {
			log.Fatalf("yamabiko: names: %v", err)
		}
		deskHosts = hosts
		skip := append(append(append([]netip.Addr(nil), nc.Domestic...), nc.Probe...), dnsOrNone(doc)...)
		for _, a := range pinned {
			if ip, ok := netip.AddrFromSlice(a.IP.To4()); ok {
				skip = append(skip, ip)
			}
		}
		desk, err = newDesk(deskParts{
			cfg: nc, rules: rules, direct: direct, skip: skip, refuse6: blockIPv6(doc),
			physIndex: physIdx, physName: physName,
			write: func(p []byte) error { _, e := dev.Write(p); return e },
			hosts: hosts,
			logf:  log.Printf,
		})
		if err != nil {
			log.Fatalf("yamabiko: names: %v", err)
		}
		cacheData, cacheKeyPath := cachePaths(dev.Name())
		cache := openNamesCache(desk, nc, direct, cacheData, cacheKeyPath)
		waitDesk = runDesk(ctx, desk, hosts, cache)
		log.Printf("yamabiko: names desk ON — %d rules, auto=%v, domestic %v, probes ask %v for %v, tunnel answers kept %v past their TTL",
			rules.Len(), nc.Auto, nc.Domestic, nc.Probe, nc.Subnet, nc.ServeStale)
	}
	defer func() { stop(); waitDesk() }()
	// New TCP connections bound for the tunnel go as streams when the exit
	// takes them: a userspace stack ends them here and the exit opens its own.
	// streams.tcp / streams.udp: false keeps TCP / UDP in the tunnel as packets,
	// as before streams, whatever the exit takes. UDP stays a packet by default:
	// the tunnel's FEC and HARQ recover its losses, which datagrams on streams,
	// sent once, do not (on an emulated path losing 7.5% each way, 14-18% of
	// echoed datagrams lost against none in the tunnel).
	streamsTCP, streamsUDP := doc.Bool("streams.tcp", true), doc.Bool("streams.udp", false)
	streams := newStreamRouter(nil, streamsTCP, streamsUDP)
	streamEngine, err := netstack.New(uint32(doc.Int("tun-mtu", 1380)), streams,
		func(p []byte) error { _, e := dev.Write(p); return e })
	if err != nil {
		log.Fatalf("yamabiko: stream engine: %v", err)
	}
	streams.engine = streamEngine
	go streamEngine.Run(ctx)
	defer streamEngine.Close()
	// The desk sees a question before the per-application engine may steer it,
	// and an answer after the engine has undone that; the streams take what
	// both leave for the tunnel.
	routers := relay.Routers{}
	if desk != nil {
		routers = append(routers, desk)
	}
	if engine != nil {
		routers = append(routers, engine)
	}
	cfg.Router = append(routers, streams)
	if haveNode {
		// activeNodeBuild was derived before the routers existed; keep the
		// per-node copy in sync so nodes mode does not bypass them.
		activeNodeBuild.Cfg.Router = cfg.Router
	}

	// One reader of the device for every client this run will have: a move
	// to another exit or node leaves the connections under way on the client
	// they began on (relay.TunMux, liveClient).
	mux := relay.NewTunMux(dev, cfg)
	port := mux.Port()
	mux.Activate(port)
	go func() {
		if err := mux.Run(ctx); err != nil && ctx.Err() == nil {
			log.Printf("yamabiko: reading %s: %v", dev.Name(), err)
		}
	}()
	clientCtx, stopFirst := context.WithCancel(ctx)
	keepalive := doc.Dur("keepalive", 15*time.Second)

	// The transport value was validated before any TUN or route changes.
	var client relay.Transport
	started := false                             // the auto case calls Start() itself (to detect UDP failure)
	if !haveNode && tp != yamabikoTransportTCP { // a node's client says so itself (nodeClient)
		if w := relay.ObfsWarning(cfg.Obfs, addrs[0].String()); w != "" {
			log.Printf("yamabiko: %s", w)
		}
	}
	switch {
	case haveNode:
		// Structured per-node path: build from the active node's own server/
		// password/transport/obfs. A move to another node builds its client
		// beside this one (liveClient).
		n, nb := activeNode, activeNodeBuild
		client = nodeClient(nb, addrs[0], port, doc.Bool("tcp-insecure", false), keepalive)
		exitNames = []string{n.Name}
		log.Printf("yamabiko: node %q via %s (tcp=%v obfs=%v)", n.Name, nb.Addr, nb.UseTCP, nb.Cfg.Obfs)
	case tp == yamabikoTransportTCP:
		var tlsConf *tls.Config
		if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
			tlsConf = streamconn.ClientTLSConfig(sni, doc.Bool("tcp-insecure", false))
		}
		client = relay.NewStreamPacketClient(port, relay.StreamDialerControl(addrs[0].String(), tlsConf, cfg.Control), cfg)
		log.Printf("yamabiko: transport=tcp (tls=%v) -> %s", tlsConf != nil, addrs[0])
	case tp == yamabikoTransportAutoTCP:
		// Try UDP first; if it doesn't establish quickly (UDP blocked/QoS'd),
		// give up and fall back to the TCP stream transport to the same server.
		udpCtx, udpCancel := context.WithCancel(clientCtx)
		defer udpCancel()
		udpCli := relay.NewPacketClient(port, addrs, cfg, keepalive)
		udpDone := make(chan error, 1)
		go func() { udpDone <- udpCli.Start(udpCtx) }()
		select {
		case err := <-udpDone:
			if err != nil {
				log.Fatalf("yamabiko: %v", err)
			}
			client = udpCli
			log.Printf("yamabiko: transport=auto -> UDP established (%s)", addrs[0])
		case <-time.After(8 * time.Second):
			udpCancel() // stop the UDP handshake retries
			<-udpDone
			udpCli.Wait()
			var tlsConf *tls.Config
			if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
				tlsConf = streamconn.ClientTLSConfig(sni, doc.Bool("tcp-insecure", false))
			}
			sc := relay.NewStreamPacketClient(port, relay.StreamDialerControl(addrs[0].String(), tlsConf, cfg.Control), cfg)
			if err := sc.Start(clientCtx); err != nil {
				log.Fatalf("yamabiko: transport=auto TCP fallback: %v", err)
			}
			client = sc
			log.Printf("yamabiko: transport=auto -> UDP timed out, using TCP (tls=%v) -> %s", tlsConf != nil, addrs[0])
		}
		started = true
	case tp == yamabikoTransportFakeTCP || tp == yamabikoTransportFakeTCPAuto:
		client = relay.NewPacketClient(port, addrs, cfg, keepalive)
		log.Printf("yamabiko: transport=%s -> %s", tp, addrs[0])
	default:
		client = relay.NewPacketClient(port, addrs, cfg, keepalive)
	}
	log.Printf("yamabiko: %s <-> exits %v (active %s, calibrate=%v fec=%v obfs=%v)", dev.Name(), exitNames, exitNames[0], cfg.Calibrate, cfg.FEC.Enabled, cfg.Obfs)
	if !started { // the auto case already Start()ed its chosen transport
		if err := client.Start(clientCtx); err != nil {
			log.Fatalf("yamabiko: %v", err)
		}
	}
	live := newMovingTunnel(ctx, mux, client, port, stopFirst, movingParts{
		doc: doc, cfgPath: path, cfg: cfg, nodes: nodes, haveNode: haveNode, active: exitNames[0],
		exitNames: exitNames, addrs: addrs, pinned: pinned, keepalive: keepalive,
		hosts: func() *netcfg.HostRoutes { return deskHosts }, devName: dev.Name(),
	})
	streams.setOpener(live) // the streams of the client a connection goes by
	if len(lanes) > 0 {
		// Lanes: each is set to a node whose client runs beside the active
		// one, and a rule that names a lane sends its names there.
		_, routing, _ := laneRoutingOf(doc, desk) // validated at startup
		if desk == nil && len(routing.nets) == 0 {
			log.Print("yamabiko: [lanes]: names are not read (names.enabled = false) and no address rule names a lane: nothing goes by one")
		}
		if desk != nil {
			live.moved = func(string) { desk.DropAnswers() } // asked from the lane's old exit
		}
		live.setLanes(lanes, routing)
		mux.Place(live.place)
		for _, name := range laneNames(lanes) {
			log.Printf("yamabiko: lane %q is set to %q", name, lanes[name])
		}
	}
	if so, ok := client.(streamOpener); ok {
		if so.StreamsAvailable() {
			do, _ := so.(datagramOpener)
			log.Printf("yamabiko: the exit takes streams: new TCP connections %s; UDP flows %s",
				map[bool]string{true: "end here and the exit opens them", false: "go as packets (streams.tcp = false)"}[streamsTCP],
				map[bool]string{true: "go as datagrams on streams", false: "go as packets"}[streamsUDP && do != nil && do.DatagramsAvailable()])
		}
	}
	if engine != nil {
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					// Thirty minutes, matching the flow tables: the
					// NAT cleanup at five dropped the mapping of a
					// direct connection idle that long, and its
					// next packet was re-NATed (or its replies
					// unmatched) mid-connection.
					engine.Maintain(30 * time.Minute)
				}
			}
		}()
	}
	if addr := doc.Str("metrics", ""); addr != "" {
		stop, err := metrics.Serve(addr, live.Stats, live.Hops)
		if err != nil {
			log.Fatalf("yamabiko: metrics: %v", err)
		}
		defer stop()
		log.Printf("yamabiko: metrics at http://%s/ (Prometheus at /metrics)", addr)
	}
	if addr := doc.Str("control", ""); addr != "" {
		// No token on the desktop: the panel talks to this plane without
		// one, and localGuard is its boundary, as before. control-token
		// is the Android runs' credential (shared loopback there).
		stopControl, err := runControl(addr, live, live.names, path, engine, nsEngine, desk, stop, "")
		if err != nil {
			log.Fatalf("yamabiko: control: %v", err)
		}
		defer stopControl()
		log.Printf("yamabiko: control plane at http://%s/ (/status · POST /switch?exit=NAME · /logs · POST /quit)", addr)
	}

	// Existing on-link routes (LAN, the tun subnet) are more specific than the
	// tunnel's /1 halves, so they keep working untouched.
	revert, err := netcfg.SetupSplitRoutes(direct, dev.Name(), pinned)
	if err != nil {
		log.Fatalf("yamabiko: split-route setup: %v", err)
	}
	defer revert()
	log.Printf("yamabiko: split tunnel up — %d direct CIDRs (china-direct=%v), default via %s",
		len(direct), chinaDirect, dev.Name())
	for _, a := range pinned {
		logWirePath(cfg.Control, a, dev.Name())
	}

	// The tunnel carries IPv4. Unless told otherwise, keep the host's IPv6 from
	// leaving beside it: route it into the TUN, where the client refuses it and
	// applications fall back to IPv4.
	if blockIPv6(doc) {
		if undo, err := netcfg.SinkIPv6(dev.Name()); err != nil {
			log.Printf("yamabiko: IPv6 is NOT kept off the physical interface (%v); if this host has IPv6, it bypasses the tunnel", err)
		} else {
			defer undo()
			log.Printf("yamabiko: IPv6 (%s) is refused while the tunnel is up; route.ipv6 = \"direct\" lets it bypass the tunnel instead", netcfg.GlobalIPv6)
		}
	}
	// And names must resolve through the tunnel, or a wrong answer from the
	// local resolver is all the tunnel ever gets to connect to.
	if desk != nil && len(dnsOrNone(doc)) == 0 {
		log.Printf("yamabiko: names: dns = [] leaves the system's resolvers as they are; names are sorted only for questions asked of a resolver the tunnel carries")
	}
	if servers, _ := dnsServers(doc); len(servers) > 0 { // validated at startup
		if undo, err := netcfg.SetupDNS(dev.Name(), servers); err != nil {
			log.Printf("yamabiko: DNS is left as the system has it (%v); names resolve through the tunnel only if the system's resolver is an address routed into it", err)
		} else {
			defer undo()
			log.Printf("yamabiko: DNS via the tunnel: %v (dns = [] leaves the system's resolvers alone)", servers)
		}
	}
	// A gateway for the devices at home: those that use this machine as their
	// gateway go into the tunnel, or out directly, as this machine's own
	// traffic does, their DNS through the names desk.
	if doc.Bool("gateway.enabled", false) {
		undo, err := setupLANGateway(doc, dev.Name(), tunAddr)
		if err != nil {
			log.Fatalf("yamabiko: gateway: %v", err)
		}
		defer undo()
	}

	<-ctx.Done()
}

// parseExits builds the ordered exit list from the config: either `exits`
// ("name=host:port" entries) or a plain `server` (scalar/array; name = addr).
// If `active` names one of them, it is moved first so the client starts there.
func parseExits(d *conf.Doc) (names []string, addrs []*net.UDPAddr, err error) {
	return parseExitsResolving(d, nil)
}

// parseExitsResolving is parseExits with resolve doing the resolving
// (prepareResolving); nil is the system resolver.
func parseExitsResolving(d *conf.Doc, resolve func(addr string) (*net.UDPAddr, error)) (names []string, addrs []*net.UDPAddr, err error) {
	if resolve == nil {
		resolve = func(addr string) (*net.UDPAddr, error) { return net.ResolveUDPAddr("udp", addr) }
	}
	type ex struct{ name, addr string }
	var list []ex
	if d.Has("exits") {
		for _, e := range d.Strs("exits") {
			name, addr, ok := strings.Cut(e, "=")
			name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
			if !ok || name == "" || addr == "" {
				return nil, nil, fmt.Errorf("exit %q must be name=host:port", e)
			}
			list = append(list, ex{name, addr})
		}
	} else {
		for _, s := range d.Strs("server") {
			if s = strings.TrimSpace(s); s != "" {
				list = append(list, ex{s, s}) // name = address
			}
		}
	}
	if len(list) == 0 {
		return nil, nil, fmt.Errorf(`no exits configured (set exits=["name=host:port",...] or server="host:port")`)
	}
	if active := strings.TrimSpace(d.Str("active", "")); active != "" {
		found := false
		for i := range list {
			if list[i].name == active {
				list[0], list[i] = list[i], list[0]
				found = true
				break
			}
		}
		if !found {
			return nil, nil, fmt.Errorf("active exit %q does not exist", active)
		}
	}
	for _, e := range list {
		a, rerr := resolve(e.addr)
		if rerr != nil {
			return nil, nil, fmt.Errorf("resolve exit %q (%s): %w", e.name, e.addr, rerr)
		}
		names = append(names, e.name)
		addrs = append(addrs, a)
	}
	return names, addrs, nil
}

// physicalInterface finds the interface index and name that currently reaches
// the internet — used to pin the native direct engine's sockets to the physical
// NIC. It must be called before the TUN becomes the default route. Returns
// index 0 if it cannot be determined.
func physicalInterface() (index int, name string) {
	c, err := net.Dial("udp", "8.8.8.8:80") // no packets sent; just picks a source
	if err != nil {
		return 0, ""
	}
	defer c.Close()
	local := c.LocalAddr().(*net.UDPAddr).IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, ""
	}
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(local) {
				return ifc.Index, ifc.Name
			}
		}
	}
	return 0, ""
}

// defaultDNS are the resolvers the TUN adapter is given when the config names
// none: two public resolvers outside the China address set, so queries to them
// are routed into the tunnel.
var defaultDNS = []string{"1.1.1.1", "8.8.8.8"}

// dnsOrNone is dnsServers for a config already validated.
func dnsOrNone(d *conf.Doc) []netip.Addr {
	s, _ := dnsServers(d)
	return s
}

// dnsServers is the `dns` key: the resolvers to hand the TUN adapter. Unset means
// defaultDNS; an empty list leaves the system's DNS alone.
func dnsServers(d *conf.Doc) ([]netip.Addr, error) {
	raw := defaultDNS
	if d.Has("dns") {
		raw = d.Strs("dns")
	}
	var out []netip.Addr
	for _, s := range raw {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		a, err := parseIPv4ConfigAddr("dns", s, "")
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

const (
	routeIPv6Block  = "block"  // refuse IPv6 while the tunnel is up (the default)
	routeIPv6Direct = "direct" // leave IPv6 to the physical interface, outside the tunnel
)

// parseRouteIPv6 is the `route.ipv6` key.
func parseRouteIPv6(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", routeIPv6Block:
		return routeIPv6Block, nil
	case routeIPv6Direct:
		return routeIPv6Direct, nil
	default:
		return "", fmt.Errorf("route.ipv6 must be %q or %q, got %q", routeIPv6Block, routeIPv6Direct, raw)
	}
}

func blockIPv6(d *conf.Doc) bool {
	v, _ := parseRouteIPv6(d.Str("route.ipv6", "")) // validated at startup
	return v == routeIPv6Block
}

func parseIPv4ConfigAddr(key, raw, def string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = def
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("%s must be an IPv4 address, got %q", key, raw)
	}
	return addr, nil
}

const (
	yamabikoTransportUDP         = "udp"
	yamabikoTransportTCP         = "tcp"
	yamabikoTransportAutoTCP     = "auto"
	yamabikoTransportFakeTCP     = "faketcp"
	yamabikoTransportFakeTCPAuto = "faketcp-auto"
)

func parseYamabikoTransport(raw string) (string, error) {
	tp := strings.ToLower(strings.TrimSpace(raw))
	if tp == "" {
		tp = yamabikoTransportUDP
	}
	switch tp {
	case yamabikoTransportUDP, yamabikoTransportTCP, yamabikoTransportAutoTCP, yamabikoTransportFakeTCP, yamabikoTransportFakeTCPAuto:
		return tp, nil
	default:
		return "", fmt.Errorf("invalid transport %q (want udp, tcp, auto, faketcp, or faketcp-auto)", raw)
	}
}

func relayTransportForYamabiko(tp string) string {
	switch tp {
	case yamabikoTransportFakeTCP:
		return "faketcp"
	case yamabikoTransportFakeTCPAuto:
		return "auto"
	default:
		return "udp"
	}
}

// findConfig looks for yamabiko.toml in the cwd, then /etc/tsubasa.
func findConfig() string {
	for _, p := range []string{"yamabiko.toml", "/etc/tsubasa/yamabiko.toml"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}
