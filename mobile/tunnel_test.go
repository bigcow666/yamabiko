// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mobile

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

// flow is the adapter a VPN service would hold: it keeps what it is given.
type flow struct {
	mu    sync.Mutex
	given [][]byte
}

func (f *flow) WritePacket(p []byte) {
	f.mu.Lock()
	f.given = append(f.given, append([]byte(nil), p...))
	f.mu.Unlock()
}

func (f *flow) find(ok func([]byte) bool) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.given {
		if ok(p) {
			return p
		}
	}
	return nil
}

// question is the IPv4 packet of a DNS question for name's address, from the
// adapter's address to a resolver.
func question(id uint16, name string) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	p := make([]byte, 28+len(q))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:16], net.IPv4(10, 9, 0, 2).To4())
	copy(p[16:20], net.IPv4(198, 51, 100, 53).To4())
	binary.BigEndian.PutUint16(p[20:], 50000)
	binary.BigEndian.PutUint16(p[22:], 53)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(q)))
	copy(p[28:], q)
	return p
}

// The calls a VPN service makes, in the order it makes them: the keys from
// the application, start with a configuration and the adapter, packets in and
// out, a question to the tunnel about itself, stop; and what each says when
// made out of turn or with what is wrong.
func TestTunnelStartUseStop(t *testing.T) {
	const password = "a test password, not used anywhere else"
	t.Setenv("TSUBASA_PASSWORD", "")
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
	go relay.NewServer(srvConn, sink.LocalAddr().(*net.UDPAddr), relay.Config{
		PSK: crypto.DerivePSK(password), Win: sizing.Window{}, MaxWire: 1452, Policy: sizing.Auto, Streams: true,
	}).Run(ctx)
	config := fmt.Sprintf(`
exits = ["test=%s"]
password = %q
tun-addr = "10.9.0.2/24"
dns = ["198.51.100.53"]
window = "none"
calibrate = false

[route]
china-direct = false
rules = ["domain,blocked.example,block"]

[names]
auto = false
`, srvConn.LocalAddr(), password)

	// The application derives the keys; the service takes them.
	keys, err := DeriveKeys(config)
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}
	var byPassword map[string]string
	if err := json.Unmarshal([]byte(keys), &byPassword); err != nil || len(byPassword) != 1 {
		t.Fatalf("the keys: %d of them (%v), want the one of the configuration's password", len(byPassword), err)
	}
	if key, _ := base64.StdEncoding.DecodeString(byPassword[password]); string(key) != string(crypto.DerivePSK(password)) {
		t.Fatal("the key DeriveKeys gave is not the password's")
	}
	if err := PrimeKeys(keys); err != nil {
		t.Fatalf("PrimeKeys: %v", err)
	}
	if err := PrimeKeys("not json"); err == nil {
		t.Fatal("keys that are no JSON were taken")
	}

	f := &flow{}
	if TunnelRunning() {
		t.Fatal("a tunnel runs before any was started")
	}
	if _, err := StartTunnel(config, "", nil); err == nil || TunnelRunning() {
		t.Fatalf("no adapter: StartTunnel returned %v, running %v", err, TunnelRunning())
	}
	if _, err := StartTunnel("exits = [", "", f); err == nil || TunnelRunning() {
		t.Fatalf("a configuration that is not one: StartTunnel returned %v, running %v", err, TunnelRunning())
	}
	settings, err := StartTunnel(config, "", f)
	if err != nil {
		t.Fatalf("StartTunnel: %v", err)
	}
	defer StopTunnel()
	var s struct {
		Address string
		Prefix  int
		MTU     int
		DNS     []string
		Outside []string
		IPv6    bool
	}
	if err := json.Unmarshal([]byte(settings), &s); err != nil || s.Address != "10.9.0.2" || s.Prefix != 24 || s.MTU != 1380 ||
		len(s.DNS) != 1 || s.DNS[0] != "198.51.100.53" || len(s.Outside) != 1 || s.Outside[0] != "127.0.0.1/32" || !s.IPv6 {
		t.Fatalf("what the adapter is to be given: %s (%v)", settings, err)
	}
	if !TunnelRunning() {
		t.Fatal("started, and not running")
	}
	if _, err := StartTunnel(config, "", f); err == nil {
		t.Fatal("a second StartTunnel while one runs returned no error")
	}

	// A packet in, and the packet that answers it out: the names desk says
	// at once that a blocked name does not exist.
	InputPacket(question(41, "blocked.example"))
	var answer []byte
	for end := time.Now().Add(5 * time.Second); answer == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		answer = f.find(func(p []byte) bool { return len(p) >= 40 && p[9] == 17 && binary.BigEndian.Uint16(p[20:]) == 53 })
	}
	if answer == nil || binary.BigEndian.Uint16(answer[28:]) != 41 || answer[31]&0x0f != 3 ||
		!net.IP(answer[16:20]).Equal(net.IPv4(10, 9, 0, 2)) || binary.BigEndian.Uint16(answer[22:]) != 50000 {
		t.Fatalf("the answer about a blocked name: % x, want NXDOMAIN to question 41, to the socket that asked", answer)
	}

	var got struct {
		Status int
		Body   string
	}
	if err := json.Unmarshal([]byte(TunnelControl("GET", "/status", "")), &got); err != nil || got.Status != 200 || !strings.Contains(got.Body, `"active": "test"`) {
		t.Fatalf("GET /status of the tunnel: %+v (%v)", got, err)
	}

	StopTunnel()
	if TunnelRunning() {
		t.Fatal("stopped, and running")
	}
	if err := json.Unmarshal([]byte(TunnelControl("GET", "/status", "")), &got); err != nil || got.Status != 503 {
		t.Fatalf("GET /status with no tunnel: %+v (%v)", got, err)
	}
	InputPacket(question(42, "blocked.example")) // with no tunnel: dropped, and no harm
	StopTunnel()                                 // and a second stop does nothing
}
