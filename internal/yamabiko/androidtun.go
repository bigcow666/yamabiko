// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/yamabiko/internal/chnroute"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
)

// RunAndroidTun runs the client on an Android VpnService adapter: fd is
// the established TUN descriptor, carrying raw IP packets both ways, and
// protect is VpnService.protect, run on every socket the core opens —
// the tunnel's wire, the direct engine's dials, the resolver's — so none
// of them rides back into the adapter it serves. It is the desktop TUN
// mode with the adapter, the routes and the DNS handed to it instead of
// made by it: no adapter is opened, no route or setting of the system is
// changed, and the split the desktop leaves to the routing table is
// decided per packet here (androidroute.go).
//
// The configuration is the command's, as text. socks-listen, if set, is
// ignored (the adapter is the inbound); tun-addr may be left out, as
// nothing here configures an adapter with it. android.mode picks the
// split ("split", the default, "global", "direct") and
// android.rules carries manual split rules (suffix|domain|keyword,
// NAME,direct|proxy|block and cidr,RANGE,direct|proxy|block) that
// override the mode. Exits and the active node both work; moving to another
// node is a restart with a new configuration, as in the proxy mode. The
// per-application rules, the names desk, lanes and the LAN gateway are
// the desktop adapter's and do not run here.
//
// ready, when not nil, is called once the tunnel is established and the
// control and metrics listeners, if configured, are up. It returns when
// ctx is done (nil) or when the client cannot start or go on (the
// reason). The descriptor stays the caller's: it is duplicated on entry
// and the duplicate, never the original, is closed on the way out.
// Messages go to the standard logger, as the command's do, with the same
// transport lines the other modes log.
func RunAndroidTun(ctx context.Context, config []byte, fd int, protect func(fd int) bool, ready func()) error {
	if protect == nil {
		return errors.New("android TUN needs a protect callback (VpnService.protect): without it the core's own sockets would ride into its own adapter")
	}
	if fd < 0 {
		return fmt.Errorf("android TUN descriptor %d is not one", fd)
	}
	doc, err := conf.Parse(config)
	if err != nil {
		return err
	}
	if listen := strings.TrimSpace(doc.Str("socks-listen", "")); listen != "" {
		log.Printf("yamabiko: android TUN mode ignores socks-listen %s: the adapter is the inbound", listen)
	}
	if strings.TrimSpace(doc.Str("tun-addr", "")) == "" {
		// prepare wants one; nothing here configures an adapter with it,
		// so the proxy mode's internal default stands in.
		config = append([]byte("tun-addr = \"10.9.0.2/24\"\n"), config...)
		if doc, err = conf.Parse(config); err != nil {
			return err
		}
	}
	mode, err := parseAndroidMode(doc.Str("android.mode", ""))
	if err != nil {
		return err
	}
	// Official simple split: everything tunnels except China/private
	// IP ranges, DNS all resolves via the tunnel — plus the manual
	// android.rules the user typed, which override the mode.
	manual, err := parseManualRules(doc.Strs("android.rules"))
	if err != nil {
		return err
	}
	// Smart DNS fallback (split mode): geosite:cn suffixes the
	// application generated. Absent key or unreadable file means no
	// smart steering, never a failed start: manual rules and the
	// mode still place everything.
	var smart suffixSet
	smartPath := strings.TrimSpace(doc.Str("android.smart-domains", ""))
	if smartPath == "" {
		// Legacy key name: older downloaded cores know it (and ignore
		// the file), so the app writes the smart table path under it
		// and an old core still starts, just without smart DNS.
		smartPath = strings.TrimSpace(doc.Str("android.direct-domains", ""))
	}
	if path := smartPath; path != "" {
		loaded, skipped, lerr := loadSuffixFile(path)
		if lerr != nil {
			log.Printf("yamabiko: smart-domains %s not loaded (%v); smart DNS off", path, lerr)
		} else {
			smart = loaded
			log.Printf("yamabiko: smart-domains %d suffixes loaded (%d skipped)", len(smart), skipped)
		}
	}
	for _, key := range []string{"apps.enabled", "names.enabled", "gateway.enabled"} {
		if doc.Bool(key, false) {
			log.Printf("yamabiko: %s does not run in android TUN mode and is ignored", key)
		}
	}
	if len(doc.Strs("route.rules")) > 0 {
		log.Printf("yamabiko: route.rules does not run in android TUN mode and is ignored (android.mode, route.china-direct, route.direct and android.rules are the split here)")
	}

	pre, err := prepareResolving(doc, false, protectedResolve(protect))
	if err != nil {
		return err
	}
	cfg := pre.cfg
	cfg.Logger = log.Default() // FEC adapt reports (redundancy asked vs repairs sent) land in the app log
	control := protectControl(protect)
	cfg.Control = control
	// The control plane's node checks open their sockets as the client
	// opens its own: protected, or they would measure the way through
	// the tunnel. Cleared on the way out; one run at a time is the
	// caller's to keep (mobile does).
	probeControl = control
	defer func() { probeControl = nil }()

	dup, err := dupFd(fd)
	if err != nil {
		return fmt.Errorf("android TUN descriptor: %w", err)
	}
	file := os.NewFile(uintptr(dup), "android-tun")
	io := &androidPacketIO{file: file, buf: make([]byte, 65536)}

	mtu := uint32(doc.Int("tun-mtu", 1380))
	router := newAndroidRouter(mode, cfg.BlockIPv6, androidDirectRanges(doc), manual, smart, io.writeBack)
	io.router = router
	out := func(pkt []byte) error {
		router.rewriteInbound(pkt)
		return io.writeBack(pkt)
	}
	directEngine, err := netstack.New(mtu, protectedDialer{control}, out)
	if err != nil {
		file.Close()
		return fmt.Errorf("direct engine: %w", err)
	}
	// Per-connection log (establish/close/refusal, rate-limited in the
	// engine) so a disconnect can be read after the fact; the router
	// names destinations from the DNS answers it has seen.
	directEngine.SetConnLog("direct", router.nameOf)
	router.direct = directEngine

	// New TCP connections bound for the tunnel go as streams when the exit
	// takes them, as on the desktop: the stream router sits behind the
	// split router, so it only sees what the split sends to the tunnel,
	// and DNS stays packets for the sniffing above. A stream-transport
	// client carries no streams; the router then passes everything.
	var streamEngine *netstack.Engine
	if doc.Bool("streams.tcp", true) || doc.Bool("streams.udp", false) {
		streams := newStreamRouter(nil, doc.Bool("streams.tcp", true), doc.Bool("streams.udp", false))
		streamEngine, err = netstack.New(mtu, streams, out)
		if err != nil {
			directEngine.Close()
			file.Close()
			return fmt.Errorf("stream engine: %w", err)
		}
		streamEngine.SetConnLog("stream", router.nameOf)
		streams.engine = streamEngine
		router.streams = streams
	}

	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go directEngine.Run(ctx)
	if streamEngine != nil {
		go streamEngine.Run(ctx)
	}
	// One reader of the adapter for every client this run will have, as
	// on the desktop: the split and the direct engine work from the
	// first packet, before the tunnel is up, and the auto transport's
	// fall back to TCP is a move to a fresh port, not a second reader.
	mux := relay.NewTunMuxOn(io)
	muxDone := make(chan error, 1)
	go func() { muxDone <- mux.Run(ctx) }()

	client, err := startAndroidClient(ctx, doc, pre, cfg, mux)
	if err != nil {
		stop()
		<-muxDone
		directEngine.Close()
		if streamEngine != nil {
			streamEngine.Close()
		}
		io.Close()
		return err
	}
	if router.streams != nil {
		if so, ok := client.(streamOpener); ok {
			router.streams.setOpener(so)
			if so.StreamsAvailable() {
				log.Printf("yamabiko: the exit takes streams: new TCP connections end here and the exit opens them")
			}
		}
	}

	// Temporary SOCKS for the app's own updates (excluded from the TUN):
	// opened on demand via the control plane, closed when done.
	updSocks := newUpdateSocks(client)
	updateSocksHook = updSocks
	defer func() {
		updSocks.closeAll()
		if updateSocksHook == updSocks {
			updateSocksHook = nil
		}
	}()

	cleanup := func() {
		updSocks.closeAll()
		stop()
		if w, ok := client.(interface{ Wait() }); ok {
			w.Wait()
		}
		<-muxDone
		directEngine.Close()
		if streamEngine != nil {
			streamEngine.Close()
		}
		io.Close()
		log.Printf("yamabiko: android TUN stopped — %d packets direct, %d tunnelled, %d dropped, %d addresses learned direct, DNS %d direct/%d tunnel, %d QUIC refused",
			router.nDirect.Load(), router.nTunnel.Load(), router.nDrop.Load(), router.nLearned.Load(),
			router.nDNSDirect.Load(), router.nDNSTunnel.Load(), router.nQUICRefused.Load())
	}
	// Loopback is shared with every application on Android, so both
	// local planes take the app's control-token (when it wrote one) as a
	// Bearer credential; without one they keep the loopback guard alone,
	// as a configuration from before the token expects.
	controlToken := strings.TrimSpace(doc.Str("control-token", ""))
	if addr := strings.TrimSpace(doc.Str("metrics", "")); addr != "" {
		stopMetrics, merr := metrics.ServeWithToken(addr, client.Stats, client.Hops, controlToken)
		if merr != nil {
			cleanup()
			return errors.New("metrics: " + merr.Error())
		}
		defer stopMetrics()
		log.Printf("yamabiko: metrics at http://%s/", addr)
	}
	if addr := strings.TrimSpace(doc.Str("control", "")); addr != "" {
		controlExits := pre.exitNames
		if n := client.ServerCount(); n >= 0 && n < len(controlExits) {
			controlExits = controlExits[:n]
		}
		stopControl, cerr := runControl(addr, client, controlExits, "", nil, directEngine, nil, stop, controlToken)
		if cerr != nil {
			cleanup()
			return errors.New("control plane: " + cerr.Error())
		}
		defer stopControl()
		log.Printf("yamabiko: control plane at http://%s/", addr)
	}
	log.Printf("yamabiko: android TUN up — mode=%s mtu=%d china-direct=%v manual-rules=%d smart-domains=%d ipv6=%s exits=%v",
		mode, mtu, doc.Bool("route.china-direct", true), manual.len(), len(smart),
		map[bool]string{true: "refused", false: "direct"}[cfg.BlockIPv6 && mode != androidDirect], pre.exitNames)
	if ready != nil {
		ready()
	}
	select {
	case <-ctx.Done():
		cleanup()
		return nil
	case err := <-muxDone:
		// The adapter failed under us. Put the mux's result back for
		// cleanup's wait, then say why the run ended.
		muxDone <- err
		cleanup()
		if err == nil || errors.Is(err, context.Canceled) {
			return errors.New("the android TUN adapter stopped")
		}
		return err
	}
}

// androidDirectRanges is the split's direct set: the China list while
// route.china-direct holds, route.direct, and the private ranges.
func androidDirectRanges(doc *conf.Doc) *ipRanges {
	var prefixes []netip.Prefix
	add := func(cidrs []string) {
		for _, c := range cidrs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
				prefixes = append(prefixes, p)
			}
		}
	}
	if doc.Bool("route.china-direct", true) {
		add(chnroute.CIDRs())
	}
	add(doc.Strs("route.direct"))
	add(privateDirect)
	return newIPRanges(prefixes)
}

// startAndroidClient builds and starts the tunnel client on a mux port,
// the way the desktop and proxy modes do: the active node, or the exits
// by transport, auto trying UDP for eight seconds before the TCP stream.
// It returns once the tunnel is established.
func startAndroidClient(ctx context.Context, doc *conf.Doc, pre *prepared, cfg relay.Config, mux *relay.TunMux) (relay.Transport, error) {
	keepalive := doc.Dur("keepalive", 15*time.Second)
	port := mux.Port()
	mux.Activate(port)

	if pre.haveNode {
		nb := pre.activeNodeBuild
		nb.Cfg.Control = cfg.Control // protect, whatever prepare put there
		addr, err := protectedResolveFrom(cfg.Control)(nb.Addr)
		if err != nil {
			return nil, fmt.Errorf("node %q address %q: %w", pre.activeNode.Name, nb.Addr, err)
		}
		client := nodeClient(nb, addr, port, doc.Bool("tcp-insecure", false), keepalive)
		log.Printf("yamabiko: node %q via %s (tcp=%v obfs=%v)", pre.activeNode.Name, nb.Addr, nb.UseTCP, nb.Cfg.Obfs)
		if err := client.Start(ctx); err != nil {
			return nil, err
		}
		return client, nil
	}
	if len(pre.addrs) == 0 {
		return nil, errors.New("no exits configured (set exits=[\"name=host:port\",...] or server=\"host:port\")")
	}
	tlsConf := func() *tls.Config {
		if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
			return streamconn.ClientTLSConfig(sni, doc.Bool("tcp-insecure", false))
		}
		return nil
	}
	switch pre.tp {
	case yamabikoTransportTCP:
		tc := tlsConf()
		client := relay.NewStreamPacketClient(port, relay.StreamDialerControl(pre.addrs[0].String(), tc, cfg.Control), cfg)
		log.Printf("yamabiko: transport=tcp (tls=%v) -> %s", tc != nil, pre.addrs[0])
		if err := client.Start(ctx); err != nil {
			return nil, err
		}
		return client, nil
	case yamabikoTransportAutoTCP:
		// udpCancel ends the UDP try on the fall-back paths only: on
		// success the client's context is the run's, by parentage.
		udpCtx, udpCancel := context.WithCancel(ctx)
		udpCli := relay.NewPacketClient(port, pre.addrs, cfg, keepalive)
		udpDone := make(chan error, 1)
		go func() { udpDone <- udpCli.Start(udpCtx) }()
		select {
		case err := <-udpDone:
			if err != nil {
				udpCancel()
				return nil, err
			}
			log.Printf("yamabiko: transport=auto -> UDP established (%s)", pre.addrs[0])
			context.AfterFunc(ctx, udpCancel) // the run's end is the client's
			return udpCli, nil
		case <-ctx.Done():
			udpCancel()
			<-udpDone
			udpCli.Wait()
			return nil, ctx.Err()
		case <-time.After(8 * time.Second):
			udpCancel()
			<-udpDone
			udpCli.Wait()
			mux.Retire(port)
			tcpPort := mux.Port()
			mux.Activate(tcpPort)
			tc := tlsConf()
			sc := relay.NewStreamPacketClient(tcpPort, relay.StreamDialerControl(pre.addrs[0].String(), tc, cfg.Control), cfg)
			if err := sc.Start(ctx); err != nil {
				return nil, err
			}
			log.Printf("yamabiko: transport=auto -> UDP timed out, using TCP (tls=%v) -> %s", tc != nil, pre.addrs[0])
			return sc, nil
		}
	default: // udp, faketcp, faketcp-auto
		if w := relay.ObfsWarning(cfg.Obfs, pre.addrs[0].String()); w != "" {
			log.Printf("yamabiko: %s", w)
		}
		if pre.tp == yamabikoTransportFakeTCP || pre.tp == yamabikoTransportFakeTCPAuto {
			log.Printf("yamabiko: transport=%s -> %s", pre.tp, pre.addrs[0])
		}
		client := relay.NewPacketClient(port, pre.addrs, cfg, keepalive)
		if err := client.Start(ctx); err != nil {
			return nil, err
		}
		return client, nil
	}
}

// protectControl is the net.Dialer.Control shape of protect: run on a
// socket before it connects, it hands the socket's descriptor to
// VpnService.protect. A refusal fails the dial: an unprotected socket
// would ride into the adapter and loop, which is worse than not dialling.
func protectControl(protect func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var refused bool
		err := c.Control(func(fd uintptr) { refused = !protect(int(fd)) })
		if err != nil {
			return err
		}
		if refused {
			return errors.New("yamabiko: VpnService.protect refused a socket (the VPN is gone?)")
		}
		return nil
	}
}

// protectedDialer dials with protect on every socket: the direct engine's
// way out, bypassing the adapter.
type protectedDialer struct {
	control func(network, address string, c syscall.RawConn) error
}

func (d protectedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nd := net.Dialer{Control: d.control}
	return nd.DialContext(ctx, network, addr)
}

// protectedResolve resolves an exit's host:port with protect on the
// resolver's sockets, where the pure Go resolver is the one asking. Where
// the system resolver asks instead (cgo, as gomobile builds), it goes
// through the system's own path, which the VPN does not carry for this
// application; either way the name is not resolved through the tunnel
// that does not exist yet.
func protectedResolve(protect func(fd int) bool) func(addr string) (*net.UDPAddr, error) {
	return protectedResolveFrom(protectControl(protect))
}

func protectedResolveFrom(control func(network, address string, c syscall.RawConn) error) func(addr string) (*net.UDPAddr, error) {
	return func(addr string) (*net.UDPAddr, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 0xffff {
			return nil, fmt.Errorf("bad port %q", portStr)
		}
		if ip := net.ParseIP(host); ip != nil {
			return &net.UDPAddr{IP: ip, Port: port}, nil
		}
		resolver := &net.Resolver{
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				nd := net.Dialer{Control: control, Timeout: 5 * time.Second}
				return nd.DialContext(ctx, network, address)
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ips, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, ipa := range ips {
			if ip4 := ipa.IP.To4(); ip4 != nil {
				return &net.UDPAddr{IP: ip4, Port: port}, nil
			}
		}
		if len(ips) > 0 {
			return &net.UDPAddr{IP: ips[0].IP, Port: port}, nil
		}
		return nil, fmt.Errorf("no address for %q", host)
	}
}

// androidPacketIO is the adapter as a relay.PacketIO: raw IP packets on
// the duplicated descriptor, the split router applied on the way out and
// the DNS sniffing on the way in. ReadPacket waits at most a second, as
// the PacketIO contract asks, and a failed read is reported as no packet
// after a pause rather than an error: the relay loops treat an error as
// a dead session or spin on it, and a descriptor the system has taken
// back is the run's end, which the context already says.
type androidPacketIO struct {
	file   *os.File
	router *androidRouter
	buf    []byte
	closed atomic.Bool
	wmu    sync.Mutex
	panics atomic.Uint64 // recovered packet-path panics, for log throttling
}

// guardPacketRecover logs a panic recovered in the packet path
// (router, engines' Inject, DNS sniffing): these run on relay
// goroutines where an unrecovered panic kills the whole core process
// silently. The packet is dropped, the run goes on, and the panic is
// logged — first one in full, then every thousandth, so a packet that
// panics every time cannot flood the log.
func (a *androidPacketIO) guardPacketRecover(where string, r any) {
	if n := a.panics.Add(1); n == 1 || n%1000 == 0 {
		log.Printf("yamabiko: android TUN %s panic 已兜底 (第 %d 次): %v", where, n, r)
	}
}

func (a *androidPacketIO) ReadPacket() (pkt []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			a.guardPacketRecover("read", r)
			pkt, err = nil, relay.ErrNoPacket
		}
	}()
	start := time.Now()
	for {
		if a.closed.Load() {
			time.Sleep(100 * time.Millisecond)
			return nil, relay.ErrNoPacket
		}
		_ = a.file.SetReadDeadline(time.Now().Add(time.Second))
		n, err := a.file.Read(a.buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, relay.ErrNoPacket
			}
			if !a.closed.Load() {
				log.Printf("yamabiko: android TUN read: %v", err)
				time.Sleep(100 * time.Millisecond)
			}
			return nil, relay.ErrNoPacket
		}
		if n == 0 {
			continue
		}
		pkt := a.buf[:n]
		if a.router.RouteOutbound(pkt) {
			return pkt, nil
		}
		// Dealt with here (direct, refused, dropped): read the next,
		// but hand the loop its context check once a second even under
		// a flood of direct packets.
		if time.Since(start) >= time.Second {
			return nil, relay.ErrNoPacket
		}
	}
}

func (a *androidPacketIO) WritePacket(pkt []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			a.guardPacketRecover("write", r)
			err = nil // drop the packet, keep the run
		}
	}()
	if !a.router.RouteInbound(pkt) {
		return nil
	}
	return a.writeBack(pkt)
}

// writeBack writes one packet to the adapter, whoever produced it: the
// tunnel, the direct or stream engine, or an IPv6 refusal. One writer at
// a time, one Write a packet, and a deadline so a wedged adapter drops
// packets instead of wedging the engines with it.
func (a *androidPacketIO) writeBack(pkt []byte) (err error) {
	// Also the engines' output path (their Run goroutines) and the
	// router's refusals: a panic here must not kill those goroutines.
	defer func() {
		if r := recover(); r != nil {
			a.guardPacketRecover("writeBack", r)
			err = nil
		}
	}()
	a.wmu.Lock()
	defer a.wmu.Unlock()
	if a.closed.Load() {
		return os.ErrClosed
	}
	_ = a.file.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = a.file.Write(pkt)
	return err
}

// Close closes the duplicate descriptor, never the caller's original.
func (a *androidPacketIO) Close() error {
	a.closed.Store(true)
	return a.file.Close()
}

var _ relay.PacketIO = (*androidPacketIO)(nil)
