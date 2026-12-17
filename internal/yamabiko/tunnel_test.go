// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
)

// phone stands for a phone's system: what its applications send into the
// adapter comes out of ReadPacket, and what is written to the adapter goes to
// them. The applications are a userspace stack at the adapter's address.
type phone struct {
	out  chan []byte
	apps *netstack.Originator

	mu    sync.Mutex
	given [][]byte // every packet written to the adapter
}

func newPhone(t *testing.T, ctx context.Context) *phone {
	t.Helper()
	p := &phone{out: make(chan []byte, 256)}
	apps, err := netstack.NewOriginator(1380, netip.MustParseAddr("10.9.0.2"), netip.Addr{}, func(pkt []byte) error {
		select {
		case p.out <- append([]byte(nil), pkt...):
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p.apps = apps
	go apps.Run(ctx)
	t.Cleanup(apps.Close)
	return p
}

func (p *phone) ReadPacket() ([]byte, error) {
	select {
	case b := <-p.out:
		return b, nil
	case <-time.After(50 * time.Millisecond):
		return nil, relay.ErrNoPacket
	}
}

func (p *phone) WritePacket(pkt []byte) error {
	p.mu.Lock()
	p.given = append(p.given, append([]byte(nil), pkt...))
	p.mu.Unlock()
	p.apps.Inject(pkt)
	return nil
}

func (p *phone) Close() error { return nil }

// got reports whether a packet matching ok was written to the adapter.
func (p *phone) got(ok func(pkt []byte) bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.given, ok)
}

// fetch gets a page as an application on the phone would: a TCP connection
// from the adapter's address.
func (p *phone) fetch(t *testing.T, addr string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := p.apps.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("a connection from the phone to %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", addr)
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("the page from %s: %v", addr, err)
	}
	_, body, _ := strings.Cut(string(b), "\r\n\r\n")
	return body
}

// tunnelRun is a RunTunnel under way against a test exit.
type tunnelRun struct {
	phone    *phone
	settings TunnelSettings
	tunnel   *Tunnel
	stop     func() error // ends it, and returns what RunTunnel returned
}

// directTCP is how many TCP connections the tunnel has sent out from itself.
func (r *tunnelRun) directTCP(t *testing.T) int {
	t.Helper()
	code, body := r.tunnel.Control("GET", "/status", nil)
	var st struct {
		Active string `json:"active"`
		Direct struct {
			TCP int `json:"tcp"`
		} `json:"direct_engine"`
	}
	if err := json.Unmarshal(body, &st); code != 200 || err != nil || st.Active != "test" {
		t.Fatalf("GET /status: %d %s (%v)", code, body, err)
	}
	return st.Direct.TCP
}

func startTunnel(t *testing.T, password, exit, extra string) *tunnelRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ph := newPhone(t, ctx)
	config := fmt.Sprintf(`
exits = ["test=%s"]
password = %q
tun-addr = "10.9.0.2/24"
dns = ["198.51.100.53"]
window = "none"
calibrate = false
%s`, exit, password, extra)
	type up struct {
		s TunnelSettings
		t *Tunnel
	}
	ready := make(chan up, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunTunnel(ctx, []byte(config), ph, TunnelOptions{}, func(s TunnelSettings, tn *Tunnel) { ready <- up{s, tn} })
	}()
	select {
	case u := <-ready:
		return &tunnelRun{phone: ph, settings: u.s, tunnel: u.t, stop: func() error {
			cancel()
			select {
			case err := <-done:
				return err
			case <-time.After(10 * time.Second):
				return fmt.Errorf("told to stop, the tunnel had not returned after 10 s")
			}
		}}
	case err := <-done:
		t.Fatalf("the tunnel did not start: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the tunnel was not up after 20 s")
	}
	return nil
}

// dnsQuestion is a question for name's address, as a resolver's client sends it.
func dnsQuestion(id uint16, name string) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// The adapter mode over an adapter the system owns: what the system is to
// give the adapter is said; an application's connection goes through the
// tunnel and is opened by the exit; one to a direct network that arrives all
// the same is sent out from here and not through the tunnel; a name ruled
// out is answered at once; IPv6 is refused; the tunnel answers for itself
// without a port; and it ends when told.
func TestRunTunnelCarriesWhatTheSystemHandsIt(t *testing.T) {
	const password = "a test password, not used anywhere else"
	t.Setenv("TSUBASA_PASSWORD", "")
	page := strings.Repeat("the page behind the exit. ", 4000)
	own := ownAddress(t) // the exit opens no connection to its own loopback
	siteLn, err := net.Listen("tcp", net.JoinHostPort(own, "0"))
	if err != nil {
		t.Fatal(err)
	}
	site := &httptest.Server{Listener: siteLn, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, page) })}}
	site.Start()
	defer site.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	srv := relay.NewServer(srvConn, sink.LocalAddr().(*net.UDPAddr), relay.Config{
		PSK: pskFor(password), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Streams: true,
	})
	go srv.Run(ctx)
	exit := srvConn.LocalAddr().String()

	// Through the tunnel.
	r := startTunnel(t, password, exit, `
[route]
china-direct = false
direct = ["203.0.113.0/24"]
rules = ["domain,blocked.example,block"]

[names]
auto = false
`)
	s := r.settings
	if s.Address != "10.9.0.2" || s.Prefix != 24 || s.MTU != 1380 || !slices.Equal(s.DNS, []string{"198.51.100.53"}) || !s.IPv6 {
		t.Fatalf("what the adapter is to be given: %+v", s)
	}
	if !slices.Equal(s.Outside, []string{"127.0.0.1/32", "203.0.113.0/24"}) {
		t.Fatalf("the networks to keep outside the adapter: %v, want the exit and the direct network", s.Outside)
	}
	if got := r.phone.fetch(t, siteLn.Addr().String()); got != page {
		t.Fatalf("the page through the tunnel: %d bytes, want %d", len(got), len(page))
	}
	if n := r.directTCP(t); n != 0 {
		t.Fatalf("%d connections were sent out from here; the page was to come through the tunnel", n)
	}

	// A name the rules block is answered at once: no such name.
	c, err := r.phone.apps.DialContext(context.Background(), "udp", "198.51.100.53:53")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(dnsQuestion(77, "blocked.example")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 512)
	n, err := c.Read(answer)
	c.Close()
	if err != nil || n < 12 || binary.BigEndian.Uint16(answer) != 77 || answer[3]&0x0f != 3 {
		t.Fatalf("the answer about a blocked name: % x (%v), want NXDOMAIN to question 77", answer[:n], err)
	}

	// IPv6 is refused: a TCP segment gets a reset.
	v6 := make([]byte, 60)
	v6[0], v6[5], v6[6], v6[7] = 0x60, 20, 6, 64
	copy(v6[8:24], net.ParseIP("2001:db8::2"))
	copy(v6[24:40], net.ParseIP("2001:db8::1"))
	binary.BigEndian.PutUint16(v6[40:], 50000)
	binary.BigEndian.PutUint16(v6[42:], 443)
	v6[52], v6[53] = 5<<4, 0x02 // a SYN
	r.phone.out <- v6
	waitFor(t, "a reset for the IPv6 connection", func() bool {
		return r.phone.got(func(p []byte) bool { return len(p) == 60 && p[0]>>4 == 6 && p[6] == 6 && p[53]&0x04 != 0 })
	})

	// The control plane without a port.
	if code, body := r.tunnel.Control("POST", "/switch?exit=nowhere", nil); code != http.StatusBadRequest {
		t.Fatalf("a move to an exit that is not there: %d %s", code, body)
	}
	if code, _ := r.tunnel.Control("GET", "/config", nil); code != http.StatusNotFound {
		t.Fatalf("GET /config, with no file behind the configuration: %d", code)
	}
	if err := r.stop(); err != nil {
		t.Fatalf("told to stop, the tunnel returned %v", err)
	}

	// The same page with its address among the direct networks, and every
	// packet coming in (route.split = "client"): sent out from here.
	r = startTunnel(t, password, exit, fmt.Sprintf(`
[route]
china-direct = false
direct = ["%s/32"]
split = "client"

[names]
auto = false
`, own))
	if !slices.Equal(r.settings.Outside, []string{"127.0.0.1/32"}) {
		t.Fatalf("with route.split = \"client\" the networks to keep outside: %v, want the exit alone", r.settings.Outside)
	}
	if got := r.phone.fetch(t, siteLn.Addr().String()); got != page {
		t.Fatalf("the page of a direct network: %d bytes, want %d", len(got), len(page))
	}
	if n := r.directTCP(t); n != 1 {
		t.Fatalf("%d connections were sent out from here, want the one to the direct network", n)
	}
	if err := r.stop(); err != nil {
		t.Fatalf("told to stop, the tunnel returned %v", err)
	}
}

// What cannot be had where the adapter is the system's is said, and nothing
// starts.
func TestRunTunnelRefusesWhatItCannotDo(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	const head = "exits = [\"a=192.0.2.1:9000\"]\npassword = \"x\"\ntun-addr = \"10.9.0.2/24\"\n"
	for _, bad := range []struct{ name, text, want string }{
		{"the proxy mode", head + "socks-listen = \"127.0.0.1:39999\"\n", "socks-listen"},
		{"a transport under TCP headers", head + "transport = \"faketcp\"\n", "udp or tcp"},
		{"rules by application", head + "[apps]\nenabled = true\ndirect = [\"a.exe\"]\n", "[apps]"},
		{"an address rule for an application's group", head + "[route]\nrules = [\"cidr,8.8.8.0/24,smart\"]\n", "direct or names a lane"},
		{"a split that is neither", head + "[route]\nsplit = \"both\"\n", "route.split"},
		{"a gateway", head + "[gateway]\nenabled = true\n", "gateway"},
		{"no address for the adapter", "exits = [\"a=192.0.2.1:9000\"]\npassword = \"x\"\n", "tun-addr"},
		{"not a configuration", "exits = [", ""},
	} {
		err := RunTunnel(context.Background(), []byte(bad.text), &phone{}, TunnelOptions{}, nil)
		if err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: RunTunnel returned %v, want an error naming %q", bad.name, err, bad.want)
		}
	}
}

// The names desk's single addresses, where the system's routes cannot be
// changed: one sent outside leaves from here though its network is the
// tunnel's; one sent into the tunnel stays in though its network is direct,
// unless the system keeps that network outside the adapter, which is said.
func TestSingleAddressesWithoutRoutes(t *testing.T) {
	direct, err := names.NewSet([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	pkt := func(dst string) []byte {
		p := make([]byte, 40)
		p[0], p[9] = 0x45, 6
		a := netip.MustParseAddr(dst).As4()
		copy(p[16:20], a[:])
		return p
	}
	var sent []string
	take := injectFunc(func(p []byte) { sent = append(sent, netip.AddrFrom4([4]byte(p[16:20])).String()) })
	r := &directRouter{static: direct, engine: take, hosts: map[netip.Addr]bool{}}
	in, out := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.9")

	if r.RouteOutbound(pkt(in.String())) || !r.RouteOutbound(pkt(out.String())) {
		t.Fatalf("by their networks: sent out %v", sent)
	}
	if err := r.Set(out, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(in, true); err != nil {
		t.Fatalf("an address of a direct network taken into the tunnel, with every packet coming in: %v", err)
	}
	if r.RouteOutbound(pkt(out.String())) || !r.RouteOutbound(pkt(in.String())) {
		t.Fatalf("by their single addresses: sent out %v", sent)
	}
	_ = r.Clear(out)
	_ = r.Clear(in)
	if !r.RouteOutbound(pkt(out.String())) || r.RouteOutbound(pkt(in.String())) {
		t.Fatalf("cleared, by their networks again: sent out %v", sent)
	}
	if !slices.Equal(sent, []string{in.String(), out.String(), in.String()}) {
		t.Fatalf("what was sent out from here: %v", sent)
	}

	r.kept = direct // the system keeps the direct networks outside the adapter
	if err := r.Set(in, true); err == nil || !strings.Contains(err.Error(), "route.split") {
		t.Fatalf("an address the system keeps outside, to be taken into the tunnel: %v", err)
	}
	if err := r.Set(out, true); err != nil {
		t.Fatalf("an address the system does not keep outside: %v", err)
	}
}

type injectFunc func([]byte)

func (f injectFunc) Inject(p []byte) { f(p) }

// Keys derived elsewhere are taken as they are: the process that has them
// derives none for those passwords.
func TestPrimedKeysAreNotDerivedAgain(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	calls := countDerivations(t)
	config := []byte("password = \"one\"\ntun-addr = \"10.9.0.2/24\"\nnodes = [\"tsubasa://two@198.51.100.1:443#a\", \"tsubasa://one@198.51.100.2:443#b\", \"tsubasa://198.51.100.3:443#c\"]\n")
	keys, err := DeriveKeys(config)
	if err != nil || len(keys) != 2 || *calls != 2 {
		t.Fatalf("DeriveKeys: %d keys, %d derivations, %v; want one for each of the two passwords", len(keys), *calls, err)
	}
	derived.keys = map[string][]byte{} // another process
	if err := PrimeKeys(keys); err != nil {
		t.Fatal(err)
	}
	if string(pskFor("one")) != string(keys["one"]) || string(pskFor("two")) != string(keys["two"]) || *calls != 2 {
		t.Fatalf("after PrimeKeys, %d derivations in all; want the two made before", *calls)
	}
	if err := PrimeKeys(map[string][]byte{"three": []byte("short")}); err == nil {
		t.Fatal("a key of the wrong size was taken")
	}
}

// answerDNS plays the resolvers beyond the exit: the exit hands it each IP
// packet the tunnel carried, and a DNS question among them is answered with
// addr, from the resolver it was sent to. It returns the questions it saw, by
// the resolver asked.
func answerDNS(t *testing.T, beyond *net.UDPConn, addr string) func() map[string][]string {
	t.Helper()
	var mu sync.Mutex
	asked := map[string][]string{}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := beyond.ReadFromUDP(buf)
			if err != nil {
				return
			}
			p := buf[:n]
			if n < 28+17 || p[0] != 0x45 || p[9] != 17 || binary.BigEndian.Uint16(p[22:]) != 53 {
				continue
			}
			q := p[28:]
			end := 12
			var name []string
			for end < len(q) && q[end] != 0 {
				name = append(name, string(q[end+1:end+1+int(q[end])]))
				end += 1 + int(q[end])
			}
			end += 5 // the root label, the type and the class
			if end > len(q) {
				continue
			}
			mu.Lock()
			resolver := net.IP(p[16:20]).String()
			asked[resolver] = append(asked[resolver], strings.Join(name, "."))
			mu.Unlock()
			a := append([]byte(nil), q[:end]...)
			a[2], a[3] = 0x81, 0x80                                  // an answer, recursion available
			copy(a[6:12], []byte{0, 1, 0, 0, 0, 0})                  // one answer, nothing else
			a = append(a, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4) // the name again, A, IN, 60 s, 4 bytes
			a = append(a, net.ParseIP(addr).To4()...)
			out := make([]byte, 28+len(a))
			out[0], out[8], out[9] = 0x45, 64, 17
			binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
			copy(out[12:16], p[16:20])
			copy(out[16:20], p[12:16])
			var sum uint32
			for i := 0; i < 20; i += 2 {
				sum += uint32(binary.BigEndian.Uint16(out[i:]))
			}
			for sum>>16 != 0 {
				sum = sum&0xffff + sum>>16
			}
			binary.BigEndian.PutUint16(out[10:], ^uint16(sum))
			copy(out[20:22], p[22:24])
			copy(out[22:24], p[20:22])
			binary.BigEndian.PutUint16(out[24:], uint16(8+len(a)))
			copy(out[28:], a)
			_, _ = beyond.WriteToUDP(out, from)
		}
	}()
	return func() map[string][]string {
		mu.Lock()
		defer mu.Unlock()
		out := map[string][]string{}
		for k, v := range asked {
			out[k] = slices.Clone(v)
		}
		return out
	}
}

// A name no rule names is sorted by a probe, and where the adapter is the
// system's the probe is asked from inside the tunnel by this program itself:
// its question reaches the probe resolver through the exit, its answer comes
// back to the desk and not to the applications, and the application's own
// question is answered once the probe has said which way the name goes.
func TestProbesAreAskedFromInsideTheTunnel(t *testing.T) {
	const password = "a test password, not used anywhere else"
	t.Setenv("TSUBASA_PASSWORD", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	beyond, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer beyond.Close()
	asked := answerDNS(t, beyond, "198.51.100.7")
	go relay.NewServer(srvConn, beyond.LocalAddr().(*net.UDPAddr), relay.Config{
		PSK: pskFor(password), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Streams: true,
	}).Run(ctx)

	r := startTunnel(t, password, srvConn.LocalAddr().String(), `
[route]
china-direct = false
direct = ["203.0.113.0/24"]

[names]
auto = true
probe = ["192.0.2.53"]
`)
	c, err := r.phone.apps.DialContext(context.Background(), "udp", "198.51.100.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	if _, err := c.Write(dnsQuestion(91, "www.site.example")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 512)
	n, err := c.Read(answer)
	if err != nil || n < 12 || binary.BigEndian.Uint16(answer) != 91 || answer[3]&0x0f != 0 || !strings.HasSuffix(string(answer[:n]), string([]byte{198, 51, 100, 7})) {
		t.Fatalf("the application's answer: % x (%v)", answer[:n], err)
	}
	took := time.Since(start)
	got := asked()
	if !slices.Equal(got["192.0.2.53"], []string{"www.site.example"}) || !slices.Equal(got["198.51.100.53"], []string{"www.site.example"}) {
		t.Fatalf("the questions that reached the resolvers beyond the exit: %v; want the probe's at 192.0.2.53 and the application's at 198.51.100.53", got)
	}
	code, body := r.tunnel.Control("GET", "/status", nil)
	var st struct {
		Names struct {
			Probes  int `json:"probes"`
			Failed  int `json:"probes_failed"`
			Foreign int `json:"foreign"`
		} `json:"names"`
	}
	if err := json.Unmarshal(body, &st); code != 200 || err != nil || st.Names.Probes != 1 || st.Names.Failed != 0 || st.Names.Foreign != 1 {
		t.Fatalf("the desk after the probe: %+v (%d, %v); want one probe, answered, the name sorted foreign", st.Names, code, err)
	}
	// A probe whose answer went astray would hold the application's answer
	// until the probe timed out, a second and a half on.
	if took > time.Second {
		t.Fatalf("the application's answer took %v: the probe's answer did not reach the desk", took)
	}
	if r.phone.got(func(p []byte) bool {
		return len(p) > 28 && p[9] == 17 && net.IP(p[12:16]).Equal(net.IPv4(192, 0, 2, 53))
	}) {
		t.Fatal("the probe's answer was written to the adapter, for the applications")
	}
	if err := r.stop(); err != nil {
		t.Fatalf("told to stop, the tunnel returned %v", err)
	}
}
