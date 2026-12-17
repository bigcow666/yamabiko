// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"runtime/debug"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/yamabiko/internal/yamabiko"
)

// The adapter mode behind the calls a phone's VPN service makes. The system
// owns the adapter: the service tells the system what the adapter is to have
// (StartTunnel returns it), gives this package each packet the system reads
// from the adapter (InputPacket), and is given each packet for the adapter
// (PacketFlow.WritePacket). It is the same code the command runs with an
// adapter of its own: yamabiko.RunTunnel.
//
// One tunnel runs at a time, and not beside the proxy of Start.

// PacketFlow is the system's adapter, as the VPN service holds it.
type PacketFlow interface {
	// WritePacket gives the system one IP packet for the applications. The
	// bytes are valid during the call alone: an implementation that keeps
	// them copies them.
	WritePacket(packet []byte)
}

var tunnel struct {
	sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	in      chan []byte
	run     *yamabiko.Tunnel
	lastErr string
}

// flowDevice is the adapter as yamabiko.RunTunnel reads and writes it.
type flowDevice struct {
	in   chan []byte
	flow PacketFlow
	wait *time.Timer
}

func (d *flowDevice) ReadPacket() ([]byte, error) {
	select {
	case p := <-d.in:
		return p, nil
	default:
	}
	d.wait.Reset(time.Second)
	select {
	case p := <-d.in:
		d.wait.Stop()
		return p, nil
	case <-d.wait.C:
		return nil, relay.ErrNoPacket
	}
}

func (d *flowDevice) WritePacket(pkt []byte) error { d.flow.WritePacket(pkt); return nil }
func (d *flowDevice) Close() error                 { return nil }

// StartTunnel runs the tunnel a configuration describes (yamabiko's own TOML
// for the adapter mode: tun-addr and no socks-listen) over flow, and returns
// once the tunnel is up, with what the system's adapter is to be given, as
// JSON: {"address", "prefix", "mtu", "dns": [...], "outside": [...], "ipv6"}.
// outside lists the IPv4 networks to keep outside the adapter. stateDir is a
// directory of the application's own where what the names desk's probes found
// is kept between runs; empty keeps nothing.
//
// It returns an error, and leaves nothing running, if the configuration is
// wrong, if a tunnel is running already, or if the tunnel has not come up
// within twenty seconds.
func StartTunnel(config, stateDir string, flow PacketFlow) (string, error) {
	if flow == nil {
		return "", errors.New("no adapter was given")
	}
	tunnel.Lock()
	if tunnel.cancel != nil {
		tunnel.Unlock()
		return "", errors.New("a tunnel is running already: stop it first")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	in := make(chan []byte, 512)
	tunnel.cancel, tunnel.done, tunnel.in, tunnel.run, tunnel.lastErr = cancel, done, in, nil, ""
	tunnel.Unlock()

	wait := time.NewTimer(time.Hour)
	wait.Stop()
	dev := &flowDevice{in: in, flow: flow, wait: wait}
	type up struct {
		settings yamabiko.TunnelSettings
		run      *yamabiko.Tunnel
	}
	ready := make(chan up, 1)
	failed := make(chan error, 1)
	go func() {
		err := yamabiko.RunTunnel(ctx, []byte(config), dev, yamabiko.TunnelOptions{StateDir: stateDir},
			func(s yamabiko.TunnelSettings, t *yamabiko.Tunnel) { ready <- up{s, t} })
		tunnel.Lock()
		if tunnel.done == done { // not stopped and started again meanwhile
			tunnel.cancel, tunnel.in, tunnel.run = nil, nil, nil
			if err != nil {
				tunnel.lastErr = err.Error()
			}
		}
		tunnel.Unlock()
		failed <- err
		close(done)
	}()

	select {
	case u := <-ready:
		tunnel.Lock()
		if tunnel.done == done {
			tunnel.run = u.run
		}
		tunnel.Unlock()
		b, err := json.Marshal(u.settings)
		if err != nil {
			cancel()
			<-done
			return "", err
		}
		return string(b), nil
	case err := <-failed:
		if err == nil {
			err = errors.New("the tunnel ended before it was up")
		}
		return "", err
	case <-time.After(startWait):
		cancel()
		<-done
		return "", errors.New("the tunnel did not come up in " + startWait.String())
	}
}

// InputPacket takes one IP packet the system read from the adapter. With no
// tunnel running, or one that is not keeping up, the packet is dropped.
func InputPacket(packet []byte) {
	if len(packet) == 0 {
		return
	}
	tunnel.Lock()
	in := tunnel.in
	tunnel.Unlock()
	if in == nil {
		return
	}
	select {
	case in <- append([]byte(nil), packet...): // the caller's bytes are its own again after the call
	default:
	}
}

// StopTunnel ends the tunnel and returns when it has ended. It does nothing
// when none is running.
func StopTunnel() {
	tunnel.Lock()
	cancel, done := tunnel.cancel, tunnel.done
	tunnel.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// TunnelRunning reports whether a tunnel is running.
func TunnelRunning() bool {
	tunnel.Lock()
	defer tunnel.Unlock()
	return tunnel.cancel != nil
}

// TunnelLastError says why the tunnel last ended by itself, or nothing if it
// has not.
func TunnelLastError() string {
	tunnel.Lock()
	defer tunnel.Unlock()
	return tunnel.lastErr
}

// TunnelControl asks the running tunnel about itself, or tells it to change,
// as a local program asks yamabiko's control address: method and target are
// those of the request ("GET", "/status"; "POST", "/switch?exit=NAME";
// "POST", "/switch?exit=NAME&lane=LANE"; "GET", "/names"), body its body. No
// port is opened for this. The answer is JSON: {"status": the HTTP status,
// "body": the answer's body as text}; with no tunnel running the status is
// 503.
func TunnelControl(method, target, body string) string {
	tunnel.Lock()
	run := tunnel.run
	tunnel.Unlock()
	status, answer := 503, []byte("no tunnel is running")
	if run != nil {
		status, answer = run.Control(method, target, []byte(body))
	}
	b, _ := json.Marshal(map[string]any{"status": status, "body": string(answer)})
	return string(b)
}

// DeriveKeys derives the key of every password a configuration names and
// returns them as JSON, each password with its key in base64. A derivation
// takes 64 MiB, more than a VPN service may use: the application derives the
// keys and hands them to its service, which gives them to PrimeKeys before
// StartTunnel.
func DeriveKeys(config string) (string, error) {
	keys, err := yamabiko.DeriveKeys([]byte(config))
	if err != nil {
		return "", err
	}
	out := make(map[string]string, len(keys))
	for password, key := range keys {
		out[password] = base64.StdEncoding.EncodeToString(key)
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// PrimeKeys takes what DeriveKeys returned in another process: the passwords
// in it are not derived again in this one.
func PrimeKeys(keys string) error {
	var in map[string]string
	if err := json.Unmarshal([]byte(keys), &in); err != nil {
		return errors.New("the keys are not what DeriveKeys returns: " + err.Error())
	}
	out := make(map[string][]byte, len(in))
	for password, enc := range in {
		key, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return errors.New("a key is not in base64")
		}
		out[password] = key
	}
	return yamabiko.PrimeKeys(out)
}

// SetMemoryLimit tells the Go runtime how much memory this process is to keep
// within, in megabytes: it then collects sooner as that is neared. A VPN
// service is stopped by the system when it passes its allowance, so it gives a
// figure some way under that. Zero or less sets no limit.
func SetMemoryLimit(megabytes int) {
	if megabytes <= 0 {
		debug.SetMemoryLimit(1<<63 - 1)
		return
	}
	debug.SetMemoryLimit(int64(megabytes) << 20)
}
