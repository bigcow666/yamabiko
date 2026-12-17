// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"

	"github.com/AFK-in-RL/yamabiko/internal/socks"
)

// updateSocks is a temporary SOCKS5 inbound for the app's own update
// traffic (core list/download, app update check, geodata) in Android
// TUN mode. The app itself is excluded from the TUN (loop prevention),
// so its direct GitHub requests bypass the tunnel and hit the wall;
// while an update runs it asks the control plane to open this inbound
// (POST /update-socks/start), uses it as a SOCKS proxy, and closes it
// when done (POST /update-socks/stop). Reference-counted so concurrent
// updates share one listener; the last stop closes it. It listens on
// loopback only, on an ephemeral port, and dials through the tunnel
// streams (the exit opens the connection).
type updateSocks struct {
	dialer socks.Dialer

	mu     sync.Mutex
	ln     net.Listener
	cancel context.CancelFunc
	refs   int
}

// errNoStreamDialer is the fallback when the session carries no streams
// (TCP packet transport): the SOCKS dial fails fast and the app falls
// back to its direct/mirror routes.
type errDialer struct{ err error }

func (d errDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

func newUpdateSocks(client any) *updateSocks {
	d := streamDialer{fallback: errDialer{
		errors.New("yamabiko: update socks needs tunnel streams (TCP transport carries none)")}}
	if so, ok := client.(streamOpener); ok {
		d.streams = so
	}
	if do, ok := client.(datagramOpener); ok {
		d.udp = do
	}
	return &updateSocks{dialer: d}
}

// start opens the listener on first use and returns its port.
func (u *updateSocks) start(ctx context.Context) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ln != nil {
		u.refs++
		return u.ln.Addr().(*net.TCPAddr).Port, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	u.ln, u.cancel, u.refs = ln, cancel, 1
	srv := socks.NewServer(ln, u.dialer)
	go func() { _ = srv.Run(runCtx) }()
	port := ln.Addr().(*net.TCPAddr).Port
	log.Printf("yamabiko: update socks temporary inbound on 127.0.0.1:%d (app updates via tunnel)", port)
	return port, nil
}

// stop drops one reference; the last one closes the listener.
func (u *updateSocks) stop() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.refs > 0 {
		u.refs--
	}
	if u.refs == 0 && u.ln != nil {
		u.cancel()
		_ = u.ln.Close()
		log.Printf("yamabiko: update socks temporary inbound closed")
		u.ln, u.cancel = nil, nil
	}
}

// closeAll tears the listener down regardless of references (run end).
func (u *updateSocks) closeAll() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.ln != nil {
		u.cancel()
		_ = u.ln.Close()
		u.ln, u.cancel, u.refs = nil, nil, 0
	}
}

// updateSocksHook is set by RunAndroidTun for the control plane to
// register /update-socks/*; nil elsewhere (desktop/proxy modes already
// have their own SOCKS inbound or the TUN carries the app).
var updateSocksHook *updateSocks

func registerUpdateSocks(mux *http.ServeMux, ctx context.Context) {
	u := updateSocksHook
	if u == nil {
		return
	}
	mux.HandleFunc("/update-socks/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		port, err := u.start(ctx)
		if err != nil {
			http.Error(w, fmt.Sprintf("update socks: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"port": port})
	})
	mux.HandleFunc("/update-socks/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		u.stop()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
}
