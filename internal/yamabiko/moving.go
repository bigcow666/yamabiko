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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/netcfg"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/yamabiko/internal/subscribe"
)

// movingParts is what a move needs of the run that started.
type movingParts struct {
	doc       *conf.Doc
	cfgPath   string
	cfg       relay.Config // the base: routers, FEC, ...; a node's own settings go over it
	nodes     []subscribe.Node
	haveNode  bool
	active    string
	exitNames []string
	addrs     []*net.UDPAddr // the exits, in order
	pinned    []*net.UDPAddr // outside the tunnel since the start
	keepalive time.Duration
	hosts     func() *netcfg.HostRoutes // the names desk's single-address routes, if it runs
	devName   string
	// systemAdapter: the adapter is the system's, as a phone's VPN service
	// has it. The system keeps this program's own sockets outside it, so a
	// server needs no route to stay outside, and this program has none to give.
	systemAdapter bool
}

// newMovingTunnel wraps the first client so that the run can move: between
// the exits (one password and transport), or between the nodes (each its
// own), as the config has them.
func newMovingTunnel(ctx context.Context, mux *relay.TunMux, first relay.Transport, port *relay.TunPort, cancel context.CancelFunc, p movingParts) *liveClient {
	names := slices.Clone(p.exitNames)
	if p.haveNode {
		names = names[:0]
		for _, n := range p.nodes {
			names = append(names, n.Name)
		}
	}
	l := newLiveClient(ctx, mux, names, p.haveNode, first, port, cancel, p.active)
	insecure := p.doc.Bool("tcp-insecure", false)

	var pinMu sync.Mutex
	pinned := map[netip.Addr]bool{}
	for _, a := range p.pinned {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			pinned[ip.Unmap()] = true
		}
	}
	var own *netcfg.HostRoutes // when the names desk keeps none
	pin := func(a *net.UDPAddr) error {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return fmt.Errorf("bad address %v", a)
		}
		ip = ip.Unmap()
		pinMu.Lock()
		defer pinMu.Unlock()
		if pinned[ip] || p.systemAdapter {
			return nil
		}
		if !ip.Is4() {
			return fmt.Errorf("%v was not resolvable at the start, and an IPv6 server can only be kept outside the tunnel then: restart to use it", ip)
		}
		h := p.hosts()
		if h == nil {
			if own == nil {
				var err error
				if own, err = netcfg.NewHostRoutes(p.devName); err != nil {
					return err
				}
				context.AfterFunc(ctx, own.Close)
			}
			h = own
		}
		if err := h.Set(ip, false); err != nil {
			return err
		}
		pinned[ip] = true
		return nil
	}

	if p.haveNode {
		l.build = func(name string, port *relay.TunPort) (relay.Transport, int, error) {
			nodes := p.nodes
			if p.cfgPath != "" { // as the config says now: a subscription may have changed it
				if d, err := conf.ParseFile(p.cfgPath); err == nil {
					if ns, err := nodesFromDoc(d); err == nil {
						nodes = ns
					}
				}
			}
			i := slices.IndexFunc(nodes, func(n subscribe.Node) bool { return n.Name == name })
			if i < 0 {
				return nil, 0, errors.New("no such node in the config")
			}
			nb := applyNode(p.cfg, nodes[i], p.cfg.PSK)
			if err := nb.Cfg.Validate(); err != nil {
				return nil, 0, err
			}
			a, err := net.ResolveUDPAddr("udp", nb.Addr)
			if err != nil {
				return nil, 0, err
			}
			if err := pin(a); err != nil {
				return nil, 0, err
			}
			if err := wireOutside(nb.Cfg.Control, a, p.devName); err != nil {
				return nil, 0, err
			}
			log.Printf("yamabiko: reaching node %q via %s (tcp=%v obfs=%v)", name, a, nb.UseTCP, nb.Cfg.Obfs)
			return nodeClient(nb, a, port, insecure, p.keepalive), slices.Index(names, name), nil
		}
		return l
	}
	l.build = func(name string, port *relay.TunPort) (relay.Transport, int, error) {
		i := slices.Index(p.exitNames, name)
		if i < 0 || i >= len(p.addrs) {
			return nil, 0, errUnknownTarget
		}
		// The same transport the run settled on, starting at that exit (the
		// others stay its fall-backs, as at the start).
		rot := append(slices.Clone(p.addrs[i:]), p.addrs[:i]...)
		if err := wireOutside(p.cfg.Control, rot[0], p.devName); err != nil {
			return nil, 0, err
		}
		if _, ok := first.(*relay.StreamClient); ok {
			var tlsConf *tls.Config
			if sni := strings.TrimSpace(p.doc.Str("tcp-sni", "")); sni != "" {
				tlsConf = streamconn.ClientTLSConfig(sni, insecure)
			}
			return relay.NewStreamPacketClient(port, relay.StreamDialerControl(rot[0].String(), tlsConf, p.cfg.Control), p.cfg), i, nil
		}
		return relay.NewPacketClient(port, rot, p.cfg, p.keepalive), i, nil
	}
	return l
}

// nodeClient is the client for a node at a resolved address.
func nodeClient(nb nodeBuild, a *net.UDPAddr, port *relay.TunPort, insecure bool, keepalive time.Duration) relay.Transport {
	if nb.UseTCP {
		var tlsConf *tls.Config
		if nb.SNI != "" {
			tlsConf = streamconn.ClientTLSConfig(nb.SNI, insecure)
		}
		// The resolved address, which the routes keep outside the tunnel:
		// resolving the name again on a reconnect could give one they do not.
		return relay.NewStreamPacketClient(port, relay.StreamDialerControl(a.String(), tlsConf, nb.Cfg.Control), nb.Cfg)
	}
	if w := relay.ObfsWarning(nb.Cfg.Obfs, a.String()); w != "" {
		log.Printf("yamabiko: %s", w)
	}
	return relay.NewPacketClient(port, []*net.UDPAddr{a}, nb.Cfg, keepalive)
}

// resolveNodes resolves every node but the active one (resolved already), in
// three seconds at most: those that do not resolve now are kept outside the
// tunnel by a single-address route if the run moves to them.
func resolveNodes(ctx context.Context, nodes []subscribe.Node, active string) []*net.UDPAddr {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	var out []*net.UDPAddr
	var wg sync.WaitGroup
	for _, n := range nodes {
		if n.Name == active {
			continue
		}
		wg.Add(1)
		go func(server string) {
			defer wg.Done()
			host, port, err := net.SplitHostPort(server)
			if err != nil {
				return
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return
			}
			ip := ips[0]
			for _, c := range ips {
				if c.Unmap().Is4() {
					ip = c
					break
				}
			}
			a, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip.Unmap().String(), port))
			if err != nil {
				return
			}
			mu.Lock()
			out = append(out, a)
			mu.Unlock()
		}(n.Server)
	}
	wg.Wait()
	return out
}
