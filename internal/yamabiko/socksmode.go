// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
	"github.com/AFK-in-RL/yamabiko/internal/socks"
)

// originatorApp bridges the tsubasa client's packet I/O to a netstack Originator:
// packets the originator emits (toward proxied targets) are tunnelled, and
// tunnelled replies are injected back into the stack.
type originatorApp struct {
	ns *netstack.Originator
	q  chan []byte
}

func (a *originatorApp) ReadPacket() ([]byte, error) {
	select {
	case p := <-a.q:
		return p, nil
	case <-time.After(time.Second):
		return nil, relay.ErrNoPacket // the relay loop re-checks its context and reads again
	}
}
func (a *originatorApp) WritePacket(p []byte) error { a.ns.Inject(p); return nil }
func (a *originatorApp) Close() error               { return nil }

// streamOpener is a transport that carries streams (relay.Client over UDP).
type streamOpener interface {
	StreamsAvailable() bool
	OpenStream(addr string) (net.Conn, error)
}

// streamDialer sends a proxied TCP connection as a stream when the session
// carries them -- the exit opens the connection, and the long way is the
// stream layer's, repaired by retransmission -- and through the netstack,
// TCP inside the tunnel, when it does not.
type streamDialer struct {
	streams  streamOpener
	udp      datagramOpener // nil: UDP goes as packets (streams.udp = false, the default)
	fallback socks.Dialer
}

func (d streamDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.udp != nil && (network == "udp" || network == "udp4" || network == "udp6") && d.udp.DatagramsAvailable() {
		f, err := d.udp.OpenUDP(addr)
		if err == nil {
			return &datagramConn{f: f, remote: addr}, nil
		}
		if !errors.Is(err, relay.ErrNoStreams) {
			return nil, err
		}
	}
	if d.streams != nil && (network == "tcp" || network == "tcp4" || network == "tcp6") && d.streams.StreamsAvailable() {
		c, err := d.streams.OpenStream(addr)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, relay.ErrNoStreams) {
			return nil, err
		}
	}
	return d.fallback.DialContext(ctx, network, addr)
}

// runSocksMode runs yamabiko as a local SOCKS5/HTTP proxy with NO TUN (no admin
// needed): a gVisor netstack originates each proxied connection's IP packets out
// over the tsubasa tunnel, and the SOCKS/HTTP inbound feeds it. v1 uses the
// legacy exits/server (addrs[0]) and all non-node transports.
//
// It runs until parent is done or the inbound fails. ready, when not nil, is
// called once the inbound is listening, with the address it listens on.
func runSocksMode(parent context.Context, doc *conf.Doc, cfg relay.Config, addrs []*net.UDPAddr, exitNames []string, socksAddr, cfgPath string, ready func(net.Addr)) error {
	if len(addrs) == 0 {
		return errors.New("socks-listen needs exits/server (nodes not supported in socks mode yet)")
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()

	localPfx, err := socksLocalPrefix(doc)
	if err != nil {
		return errors.New("socks mode needs a valid tun-addr (the inner source address): " + err.Error())
	}
	resolver, err := parseIPv4ConfigAddr("apps.smart-dns", doc.Str("apps.smart-dns", "1.1.1.1"), "1.1.1.1")
	if err != nil {
		return err
	}
	mtu := uint32(doc.Int("tun-mtu", 1380))

	q := make(chan []byte, 512)
	ns, err := netstack.NewOriginator(mtu, localPfx.Addr(), resolver, func(p []byte) error {
		select {
		case q <- append([]byte(nil), p...):
		default: // drop on overflow rather than stall the stack
		}
		return nil
	})
	if err != nil {
		return err
	}
	defer ns.Close()
	go ns.Run(ctx)
	app := &originatorApp{ns: ns, q: q}

	var client relay.Transport
	started := false
	tp, err := parseYamabikoTransport(doc.Str("transport", "udp"))
	if err != nil {
		return err
	}
	cfg.Transport = relayTransportForYamabiko(tp)
	if tp == yamabikoTransportTCP {
		var tlsConf *tls.Config
		if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
			tlsConf = streamconn.ClientTLSConfig(sni, doc.Bool("tcp-insecure", false))
		}
		client = relay.NewStreamPacketClient(app, relay.StreamDialer(addrs[0].String(), tlsConf), cfg)
	} else if tp == yamabikoTransportAutoTCP {
		udpCtx, udpCancel := context.WithCancel(ctx)
		defer udpCancel()
		udpCli := relay.NewPacketClient(app, addrs, cfg, doc.Dur("keepalive", 15*time.Second))
		udpDone := make(chan error, 1)
		go func() { udpDone <- udpCli.Start(udpCtx) }()
		select {
		case err := <-udpDone:
			if err != nil {
				return err
			}
			client = udpCli
			log.Printf("yamabiko: socks transport=auto -> UDP established (%s)", addrs[0])
		case <-time.After(8 * time.Second):
			udpCancel()
			<-udpDone
			udpCli.Wait()
			var tlsConf *tls.Config
			if sni := strings.TrimSpace(doc.Str("tcp-sni", "")); sni != "" {
				tlsConf = streamconn.ClientTLSConfig(sni, doc.Bool("tcp-insecure", false))
			}
			sc := relay.NewStreamPacketClient(app, relay.StreamDialer(addrs[0].String(), tlsConf), cfg)
			if err := sc.Start(ctx); err != nil {
				return err
			}
			client = sc
			log.Printf("yamabiko: socks transport=auto -> UDP timed out, using TCP (tls=%v) -> %s", tlsConf != nil, addrs[0])
		}
		started = true
	} else {
		client = relay.NewPacketClient(app, addrs, cfg, doc.Dur("keepalive", 15*time.Second))
	}
	if !started {
		if err := client.Start(ctx); err != nil {
			return err
		}
	}

	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	socksDone := make(chan error, 1)
	dialer := streamDialer{fallback: ns}
	if do, ok := client.(datagramOpener); ok && doc.Bool("streams.udp", false) {
		dialer.udp = do // SOCKS5 UDP as datagrams on streams, when the config says so
	}
	if so, ok := client.(streamOpener); ok && doc.Bool("streams.tcp", true) {
		dialer.streams = so
		if so.StreamsAvailable() {
			log.Printf("yamabiko: the exit takes streams: proxied TCP ends here and the exit opens the connection")
		}
	}
	access, err := socksAccess(doc)
	if err != nil {
		return err
	}
	access.Logf = log.Printf
	inbound := socks.NewServer(ln, dialer)
	if err := inbound.SetAccess(access); err != nil {
		return err
	}
	go func() { socksDone <- inbound.Run(ctx) }()
	if ready != nil {
		ready(ln.Addr())
	}
	go watchSocksAccess(ctx, cfgPath, inbound, socksAddr)
	log.Printf("yamabiko: SOCKS5/HTTP inbound on %s -> tsubasa exit %s (system-proxy mode, no TUN); serves %s", socksAddr, addrs[0], describeSocksAccess(socksAddr, access))

	// The Android proxy run shares loopback with every application, so
	// its planes take the app's control-token as a Bearer credential.
	// A desktop socks run writes no token and keeps the old behaviour:
	// metrics unguarded, control behind localGuard alone.
	controlToken := strings.TrimSpace(doc.Str("control-token", ""))
	if addr := strings.TrimSpace(doc.Str("metrics", "")); addr != "" {
		var stopMetrics func()
		var err error
		if controlToken != "" {
			stopMetrics, err = metrics.ServeWithToken(addr, client.Stats, client.Hops, controlToken)
		} else {
			stopMetrics, err = metrics.Serve(addr, client.Stats, client.Hops)
		}
		if err != nil {
			return errors.New("metrics: " + err.Error())
		}
		defer stopMetrics()
		log.Printf("yamabiko: metrics at http://%s/", addr)
	}
	if addr := strings.TrimSpace(doc.Str("control", "")); addr != "" {
		controlExits := exitNames
		if n := client.ServerCount(); n >= 0 && n < len(controlExits) {
			controlExits = controlExits[:n]
		}
		stopControl, err := runControl(addr, client, controlExits, cfgPath, nil, nil, nil, stop, controlToken)
		if err != nil {
			return errors.New("control plane: " + err.Error())
		}
		defer stopControl()
		log.Printf("yamabiko: control plane at http://%s/", addr)
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-socksDone:
		if err == nil {
			return errors.New("SOCKS/HTTP server stopped unexpectedly")
		}
		return err
	}
}

func socksLocalPrefix(doc *conf.Doc) (netip.Prefix, error) {
	addr := strings.TrimSpace(doc.Str("tun-addr", ""))
	if addr == "" {
		addr = "10.9.0.2/24"
	}
	return netip.ParsePrefix(addr)
}
