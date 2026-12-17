// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package mobile is yamabiko behind the few calls a phone application
// makes: start it with a configuration, ask how it is doing, stop it. It
// is written to be bound with gomobile (the calls take and return only
// strings, numbers, errors and the one callback interface below), and it
// is the same code the command runs: yamabiko.RunProxy for the proxy
// mode, yamabiko.RunAndroidTun for the TUN mode.
//
// One run at a time, proxy or TUN: starting one while the other runs is
// an error, and each is stopped by its own call. The proxy opens no
// adapter and changes nothing of the system: the application sends its
// own traffic to the address it listens on. The TUN run is handed the
// adapter the application's VpnService established, and a Protector to
// keep the core's own sockets out of it.
package mobile

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/version"
	"github.com/AFK-in-RL/yamabiko/internal/yamabiko"
)

// startWait is how long Start waits for the tunnel and the proxy to come up.
const startWait = 20 * time.Second

var state struct {
	sync.Mutex
	cancel    context.CancelFunc
	done      chan struct{} // closed when the run has returned
	listening string
	tun       bool // the run is the TUN mode, not the proxy
	lastErr   string
}

// Start runs the proxy the configuration describes (yamabiko's own TOML, with
// socks-listen set) and returns once it is listening. It returns an error,
// and leaves nothing running, if the configuration is wrong, if a run is
// going already, or if the tunnel has not come up within twenty seconds.
func Start(config string) error {
	return launch(false, "the proxy ended before it was listening",
		func(ctx context.Context, ready func(string)) error {
			return yamabiko.RunProxy(ctx, []byte(config), func(a net.Addr) { ready(a.String()) })
		})
}

// Protector keeps the core's own sockets out of the VPN adapter it
// serves: the application's VpnService.protect, called with each socket's
// descriptor before the socket connects. It must report whether the
// socket was protected; a socket it refuses is not used.
type Protector interface {
	Protect(fd int64) bool
}

// StartTun runs the client on the adapter the application's VpnService
// established: fd is its descriptor, carrying raw IP packets, and p
// protects the core's own sockets from it. The configuration is
// yamabiko's own TOML without socks-listen (one set is ignored);
// android.mode in it picks the split — "split" (the default: domestic
// and direct-domain addresses stay off the tunnel), "global" or
// "direct" — and android.direct-domains names the direct-domain file.
// It returns once the tunnel is established, and returns an error,
// leaving nothing running, if the configuration is wrong, if a run is
// going already, or if the tunnel has not come up within twenty
// seconds. The descriptor stays the application's: the core duplicates
// it and closes only its duplicate, so the application closes its own
// after StopTun returns.
func StartTun(config string, fd int64, p Protector) error {
	if p == nil {
		return errors.New("StartTun needs a Protector (VpnService.protect)")
	}
	if fd < 0 {
		return errors.New("StartTun: the TUN descriptor is not one")
	}
	return launch(true, "the TUN core ended before the tunnel was up",
		func(ctx context.Context, ready func(string)) error {
			return yamabiko.RunAndroidTun(ctx, []byte(config), int(fd),
				func(fd int) bool { return p.Protect(int64(fd)) },
				func() { ready("") })
		})
}

// launch starts a run in its goroutine and waits for it to say it is up
// (with the address it listens on, for the proxy), to fail, or to take
// too long, in which case it is ended and waited for: an error leaves
// nothing running.
func launch(tun bool, ended string, run func(ctx context.Context, ready func(string)) error) error {
	state.Lock()
	if state.cancel != nil {
		what := "a proxy"
		if state.tun {
			what = "the TUN core"
		}
		state.Unlock()
		return errors.New(what + " is running already: stop it first")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	state.cancel, state.done, state.listening, state.tun, state.lastErr = cancel, done, "", tun, ""
	state.Unlock()

	ready := make(chan string, 1)
	failed := make(chan error, 1)
	go func() {
		// A panic in the run must end it as a reported failure, not
		// kill the host process with nothing in the log: the
		// application watches TunRunning and drains Logs, so the
		// panic line and the failure both reach it and it rebuilds.
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					stack := string(debug.Stack())
					if len(stack) > 4096 {
						stack = stack[:4096] + "\n... (stack truncated)"
					}
					log.Printf("yamabiko: core panic 已兜底, 本次运行结束: %v\n%s", r, stack)
					err = fmt.Errorf("core panic: %v", r)
				}
			}()
			err = run(ctx, func(at string) { ready <- at })
		}()
		state.Lock()
		if state.done == done { // not stopped and started again meanwhile
			state.cancel, state.listening, state.tun = nil, "", false
			if err != nil {
				state.lastErr = err.Error()
			}
		}
		state.Unlock()
		failed <- err
		close(done)
	}()

	select {
	case at := <-ready:
		state.Lock()
		if state.done == done {
			state.listening = at
		}
		state.Unlock()
		return nil
	case err := <-failed:
		if err == nil {
			err = errors.New(ended)
		}
		return err
	case <-time.After(startWait):
		cancel()
		<-done
		return errors.New("the tunnel did not come up in " + startWait.String())
	}
}

// Stop ends the proxy and returns when it has ended. It does nothing when
// no proxy is running; a TUN run is ended by StopTun.
func Stop() { stopRun(false) }

// StopTun ends the TUN run and returns when it has ended — the core's
// duplicate of the descriptor closed, the application's own still its to
// close. It does nothing when no TUN run is going.
func StopTun() { stopRun(true) }

func stopRun(tun bool) {
	state.Lock()
	cancel, done := state.cancel, state.done
	if state.tun != tun {
		cancel = nil
	}
	state.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// Running reports whether a run, proxy or TUN, is going.
func Running() bool {
	state.Lock()
	defer state.Unlock()
	return state.cancel != nil
}

// TunRunning reports whether the TUN run is going.
func TunRunning() bool {
	state.Lock()
	defer state.Unlock()
	return state.cancel != nil && state.tun
}

// Listening is the address the proxy listens on (SOCKS5 and HTTP CONNECT), or
// nothing when none is running.
func Listening() string {
	state.Lock()
	defer state.Unlock()
	return state.listening
}

// LastError says why the run last ended by itself, or nothing if it has not.
func LastError() string {
	state.Lock()
	defer state.Unlock()
	return state.lastErr
}

// Version is the release, the wire protocol and what does the error
// correction's arithmetic on this processor.
func Version() string { return version.String("yamabiko") }

// logs keeps the last of what the client logged, for an application that has
// no terminal to show it on.
var logs struct {
	sync.Mutex
	lines []string
}

const keepLines = 500

type logSink struct{}

func (logSink) Write(p []byte) (int, error) {
	logs.Lock()
	logs.lines = append(logs.lines, strings.TrimRight(string(p), "\n"))
	if over := len(logs.lines) - keepLines; over > 0 {
		logs.lines = append(logs.lines[:0], logs.lines[over:]...)
	}
	logs.Unlock()
	return len(p), nil
}

func init() { log.SetOutput(logSink{}) }

// Logs returns what the client has logged since the last call, a line each,
// and forgets it; the last 500 lines are kept between calls.
func Logs() string {
	logs.Lock()
	defer logs.Unlock()
	out := strings.Join(logs.lines, "\n")
	logs.lines = logs.lines[:0]
	return out
}
