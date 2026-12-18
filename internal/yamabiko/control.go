// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/metrics"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/streamconn"
	"github.com/AFK-in-RL/tsubasa/version"
	"github.com/AFK-in-RL/yamabiko/internal/appengine"
	"github.com/AFK-in-RL/yamabiko/internal/names"
	"github.com/AFK-in-RL/yamabiko/internal/netstack"
	"github.com/AFK-in-RL/yamabiko/internal/procmatch"
	"github.com/AFK-in-RL/yamabiko/internal/qr"
	"github.com/AFK-in-RL/yamabiko/internal/subscribe"
)

// nodeStat is one node's probe result (GET /nodes).
type nodeStat struct {
	Name      string `json:"name"`
	Server    string `json:"server"`
	Transport string `json:"transport"`
	RTTms     int64  `json:"rtt_ms"`
	OK        bool   `json:"ok"`
}

// connView is one row of the live connections table (GET /connections).
type connView struct {
	Proto  string `json:"proto"`
	Local  string `json:"local"`
	Remote string `json:"remote"`
	PID    uint32 `json:"pid"`
	App    string `json:"app"`
}

// runControl starts yamabiko's local control plane (and the seed of its GUI): a
// small HTTP server exposing status, seamless exit switching, and metrics.
//
//	GET  /            -> JSON status (active exit, exits, path stats)
//	GET  /status      -> same
//	POST /switch?exit=NAME -> seamlessly switch the exit, returns new status
//	GET  /metrics     -> Prometheus text
//	GET  /healthz     -> "ok"
//
// checkTargets is every exit the configuration names, as something /nodes can
// try: the `nodes` links, each with its own settings, or failing those the
// `exits` (or `server`) list, which share the file's. valid[i] is false for a
// link that does not parse: its place in the answer is kept, empty.
func checkTargets(d *conf.Doc) (targets []subscribe.Node, valid []bool, err error) {
	uris := d.Strs("nodes")
	if len(uris) > maxConfiguredNodes {
		return nil, nil, fmt.Errorf("nodes exceeds limit of %d", maxConfiguredNodes)
	}
	if len(uris) > 0 {
		targets, valid = make([]subscribe.Node, len(uris)), make([]bool, len(uris))
		for i, uri := range uris {
			if n, perr := subscribe.ParseURI(uri); perr == nil {
				targets[i], valid[i] = n, true
			}
		}
		return targets, valid, nil
	}
	var exits []string
	if d.Has("exits") {
		exits = d.Strs("exits")
	} else {
		for _, s := range d.Strs("server") {
			exits = append(exits, s+"="+s) // its address is its name
		}
	}
	if len(exits) > maxConfiguredNodes {
		return nil, nil, fmt.Errorf("exits exceeds limit of %d", maxConfiguredNodes)
	}
	for _, e := range exits {
		name, addr, ok := strings.Cut(e, "=")
		name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
		targets = append(targets, subscribe.Node{
			Name: name, Server: addr,
			Transport:  d.Str("transport", yamabikoTransportUDP),
			Obfs:       d.Bool("obfs.enabled", false),
			ObfsPrefix: d.Str("obfs.prefix", "none"),
			SNI:        d.Str("tcp-sni", ""),
		})
		valid = append(valid, ok && name != "" && addr != "")
	}
	return targets, valid, nil
}

// pathsJSON is the status entry for a session with several paths: for each,
// whether this end sends the session's traffic on it, and the loss and round
// trip it has measured there. loss (of what this end sent) and recv_loss (of
// what arrived, stream packets included) are absent until there is a figure.
func pathsJSON(paths []link.PathStat) []map[string]any {
	out := make([]map[string]any, len(paths))
	for i, p := range paths {
		e := map[string]any{"id": p.ID, "active": p.Active, "dead": p.Dead, "rtt_ms": p.MinRTT.Milliseconds(), "sent": p.Sent, "received": p.Recv}
		if p.Known {
			e["loss"] = p.Loss
			e["loss_samples"] = p.LossSamples
		}
		if p.RecvKnown {
			e["recv_loss"] = p.RecvLoss
		}
		out[i] = e
	}
	return out
}

// It returns a stop func. The listener is bound synchronously so a bad addr
// fails fast. quit, when there is one, ends yamabiko as an interrupt would
// (POST /quit): the panel has no other way to stop a core it started with
// rights it does not have itself. token, when non-empty (the Android runs,
// where loopback is shared with every other application), is required as
// "Authorization: Bearer <token>" on every endpoint, /healthz included;
// empty keeps the desktop panel's behaviour, localGuard alone.
func runControl(addr string, cli relay.Transport, exits []string, cfgPath string, engine *appengine.Engine, ns *netstack.Engine, desk *names.Desk, quit func(), token string) (func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           tokenGuard(newControl(cli, exits, cfgPath, engine, ns, desk, quit), token),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second, // subscription fetch is bounded to 15s
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("yamabiko: control server stopped: %v", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}

// newControl is the control plane without its listener: what answers the
// requests. A run with no address to listen on -- inside a phone's VPN
// service, where another application could reach a local port -- asks it
// directly (Tunnel.Control), so no token is asked there: the caller is
// in-process. The listener path (runControl) wraps it in tokenGuard.
func newControl(cli relay.Transport, exits []string, cfgPath string, engine *appengine.Engine, ns *netstack.Engine, desk *names.Desk, quit func()) http.Handler {
	var configMu sync.Mutex // serializes config read-modify-write operations
	status := func() map[string]any {
		i := cli.ActiveServer()
		active := ""
		if i >= 0 && i < len(exits) {
			active = exits[i]
		}
		m := map[string]any{
			"active":  active,
			"version": version.Version,
			"exits":   exits,
			"stats":   metrics.Snapshot(cli.Stats(), cli.Hops()),
		}
		if p, ok := cli.(interface{ Paths() []link.PathStat }); ok {
			if paths := p.Paths(); len(paths) > 1 {
				m["paths"] = pathsJSON(paths)
			}
		}
		if engine != nil {
			m["apps"] = engine.Snapshot() // live per-bucket counters
		}
		if ns != nil {
			m["direct_engine"] = ns.Snapshot() // native direct: tcp/udp/dial-fail
		}
		if desk != nil {
			m["names"] = desk.Snapshot()
		}
		if f, ok := cli.(interface{ Finishing() []map[string]any }); ok {
			if old := f.Finishing(); len(old) > 0 {
				m["finishing"] = old // exits or nodes moved from, their connections finishing there
			}
		}
		if lv, ok := cli.(interface{ Lanes() []laneView }); ok {
			if lanes := lv.Lanes(); len(lanes) > 0 {
				m["lanes"] = lanes // each lane, the node it is set to and how that node is doing
			}
		}
		return m
	}
	// reloadNames gives the desk the rules about names in a config just
	// written: they take effect at once. It returns what to add to the answer.
	reloadNames := func(d *conf.Doc) string {
		if desk == nil {
			return ""
		}
		rules, err := nameRules(d, cfgPath)
		if err != nil {
			return "; the rules about names were NOT applied: " + err.Error()
		}
		// The lanes with the rules that name them: a lane that is new is
		// closed until its node answers, one set to another node moves there
		// once it does.
		if ls, ok := cli.(interface {
			setLanes(map[string]string, *laneRouting)
		}); ok {
			if lanes, routing, err := laneRoutingOf(d, desk); err == nil {
				ls.setLanes(lanes, routing)
			}
		}
		if !desk.SetRules(rules) {
			return "" // the same rules: nothing to say, nothing disturbed
		}
		return "; the rules about names took effect at once"
	}
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	mux := http.NewServeMux()
	registerUpdateSocks(mux, context.Background())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, metrics.Prometheus(cli.Stats(), cli.Hops()))
	})
	mux.HandleFunc("/switch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := r.URL.Query().Get("exit")
		// ?lane= sets that lane to the node, and not the exit in use.
		if lane := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lane"))); lane != "" {
			lm, ok := cli.(laneMover)
			if !ok {
				http.Error(w, "this run has no lanes", http.StatusBadRequest)
				return
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(liveStartTimeout + 10*time.Second))
			res, err := lm.MoveLane(lane, name)
			switch {
			case errors.Is(err, errUnknownLane):
				http.Error(w, "unknown lane "+lane, http.StatusBadRequest)
				return
			case errors.Is(err, errUnknownTarget):
				http.Error(w, "unknown exit "+name, http.StatusBadRequest)
				return
			case err != nil:
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if !res.Already && cfgPath != "" {
				configMu.Lock()
				perr := setLaneInConfig(cfgPath, lane, name) // the next run has it there too
				configMu.Unlock()
				if perr != nil {
					log.Printf("yamabiko: lane %q is on %q, but the config still sets it elsewhere: %v", lane, name, perr)
				}
			}
			m := status()
			m["moved"] = res
			writeJSON(w, m)
			return
		}
		// A run that can move does so without a restart: the new exit or node
		// is reached beside the one in use, and taken only once it answers.
		if mv, ok := cli.(mover); ok {
			// A move waits up to liveStartTimeout for the new session: the
			// answer may come later than the server's usual write timeout.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(liveStartTimeout + 10*time.Second))
			res, err := mv.Move(name)
			if err == nil {
				if res.Node && !res.Already && cfgPath != "" {
					configMu.Lock()
					_, _, perr := startOnNode(cfgPath, name) // the next run starts there too
					configMu.Unlock()
					if perr != nil {
						log.Printf("yamabiko: moved to %q, but the config still names the old node: %v", name, perr)
					}
				}
				m := status()
				m["moved"] = res
				writeJSON(w, m)
				return
			}
			if !errors.Is(err, errUnknownTarget) {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		idx := -1
		for i, n := range exits {
			if n == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			// Not an exit this run can move to. A node in the config is one
			// the next run can start on: nodes each have their own password
			// and transport, so moving between them is a restart. Record the
			// choice and say that it waits for one (202).
			if cfgPath == "" {
				http.Error(w, "unknown exit "+name, http.StatusBadRequest)
				return
			}
			configMu.Lock()
			defer configMu.Unlock()
			note, code, err := startOnNode(cfgPath, name)
			if err != nil {
				http.Error(w, err.Error(), code)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, note)
			return
		}
		if err := cli.SwitchTo(idx); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, status())
	})
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		if cfgPath == "" {
			http.Error(w, "no config file (yamabiko was started without -config)", http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			b, err := os.ReadFile(cfgPath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write(b)
		case http.MethodPost:
			b, err := readLimited(r.Body, 1<<20)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			d, err := conf.Parse(b)
			if err != nil { // validate before persisting
				http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := validateYamabikoDoc(d); err != nil {
				http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
				return
			}
			if _, err := nameRules(d, cfgPath); err != nil { // lists are found beside the file
				http.Error(w, "invalid config: "+err.Error(), http.StatusBadRequest)
				return
			}
			// The write and the reload under one lock: two saves at once leave
			// the desk on the rules of the file that won.
			configMu.Lock()
			err = conf.WriteFileAtomic(cfgPath, b, 0o600)
			note := ""
			if err == nil {
				note = reloadNames(d)
			}
			configMu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, fmt.Sprintf(
				"saved %d bytes to %s — exit switching is live; restart yamabiko to apply other changes",
				len(b), cfgPath)+note)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/config/fields", func(w http.ResponseWriter, r *http.Request) {
		if cfgPath == "" {
			http.Error(w, "no config file (started without -config)", http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			d, err := conf.ParseFile(cfgPath)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, fieldsFromDoc(d))
		case http.MethodPost:
			b, err := readLimited(r.Body, 1<<20)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var f cfgFields
			if err := decodeJSONStrict(b, &f); err != nil {
				http.Error(w, "bad JSON: "+err.Error(), http.StatusBadRequest)
				return
			}
			configMu.Lock()
			defer configMu.Unlock()
			existing, err := conf.ParseFile(cfgPath)
			if err != nil {
				http.Error(w, "read existing config: "+err.Error(), http.StatusInternalServerError)
				return
			}
			pw := existing.Str("password", "") // the form never carries the secret
			f.controlToken = existing.Str("control-token", "")
			toml := composeTOML(f, pw)
			d, err := conf.Parse([]byte(toml))
			if err != nil {
				http.Error(w, "composed config invalid: "+err.Error(), http.StatusInternalServerError)
				return
			}
			if err := validateYamabikoDoc(d); err != nil {
				http.Error(w, "composed config invalid: "+err.Error(), http.StatusBadRequest)
				return
			}
			if _, err := nameRules(d, cfgPath); err != nil {
				http.Error(w, "composed config invalid: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err := conf.WriteFileAtomic(cfgPath, []byte(toml), 0o600); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, fmt.Sprintf(
				"saved %d bytes to %s — exit switching is live; restart yamabiko to apply other changes",
				len(toml), cfgPath)+reloadNames(d))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	// GET: the subscription the config remembers. POST: fetch it (?url= or the
	// body names it; with neither, the remembered one is fetched again) and
	// replace the nodes it gave before with the ones it gives now.
	mux.HandleFunc("/subscription", func(w http.ResponseWriter, r *http.Request) {
		if cfgPath == "" {
			http.Error(w, "no config file (started without -config)", http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			configMu.Lock()
			d, err := conf.ParseFile(cfgPath)
			configMu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, map[string]any{
				"url":     d.Str("subscription.url", ""),
				"updated": d.Str("subscription.updated", ""),
				"nodes":   len(d.Strs("subscription.nodes")),
			})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		url := strings.TrimSpace(r.URL.Query().Get("url"))
		if url == "" {
			b, err := readLimited(r.Body, 4096)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			url = strings.TrimSpace(string(b))
		}
		if url == "" {
			configMu.Lock()
			d, err := conf.ParseFile(cfgPath)
			configMu.Unlock()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			url = strings.TrimSpace(d.Str("subscription.url", ""))
		}
		if url == "" {
			http.Error(w, "no subscription to fetch: name one with ?url= or in the request body", http.StatusBadRequest)
			return
		}
		nodes, err := subscribe.Fetch(r.Context(), url)
		if err != nil {
			http.Error(w, "fetch: "+err.Error(), http.StatusBadGateway)
			return
		}
		configMu.Lock()
		defer configMu.Unlock()
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		before := len(d.Strs("nodes"))
		f, dropped := applySubscription(d, url, nodes, time.Now())
		toml := composeTOML(f, d.Str("password", ""))
		d2, err := conf.Parse([]byte(toml))
		if err != nil {
			http.Error(w, "composed config invalid: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if err := validateYamabikoDoc(d2); err != nil {
			http.Error(w, "composed config invalid: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := conf.WriteFileAtomic(cfgPath, []byte(toml), 0o600); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		note := fmt.Sprintf("%d nodes from the subscription, %d in all (%d before); restart yamabiko to use them",
			len(nodes), len(f.Nodes), before)
		if dropped != "" {
			note += fmt.Sprintf(". The exit to start on, %q, is no longer listed: yamabiko will start on the first node", dropped)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, note)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		m := procmatch.New()
		if err := m.Refresh(); err != nil {
			http.Error(w, "refresh process connections: "+err.Error(), http.StatusInternalServerError)
			return
		}
		flows := m.All()
		out := make([]connView, 0, len(flows))
		for _, f := range flows {
			remote := ""
			if f.Proto == procmatch.TCP {
				remote = fmt.Sprintf("%s:%d", f.RemoteIP, f.RemotePort)
			}
			out = append(out, connView{
				Proto:  f.Proto.String(),
				Local:  fmt.Sprintf("%s:%d", f.LocalIP, f.LocalPort),
				Remote: remote,
				PID:    f.Process.PID,
				App:    f.Process.Name,
			})
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("/nodes", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfgPath == "" {
			http.Error(w, "no config file", http.StatusNotFound)
			return
		}
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		targets, valid, err := checkTargets(d)
		if err != nil {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancel()
		out := make([]nodeStat, len(targets))
		type probeJob struct {
			i int
			n subscribe.Node
		}
		jobs := make(chan probeJob)
		var wg sync.WaitGroup
		workers := min(len(targets), 16)
		globalPassword := configPassword(d)
		insecureTLS := d.Bool("tcp-insecure", false)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for job := range jobs {
					n := job.n
					if n.Transport == yamabikoTransportFakeTCP || n.Transport == yamabikoTransportFakeTCPAuto {
						continue // raw fake-TCP probing needs Linux/root; do not mis-probe it as UDP.
					}
					password := n.Password
					if password == "" {
						password = globalPassword
					}
					if password == "" || ctx.Err() != nil { // a key not yet derived costs a fraction of a second: not past the deadline
						continue
					}
					pcfg := relay.Config{PSK: pskFor(password), MaxWire: 1452, Obfs: n.Obfs, ObfsPrefix: n.ObfsPrefix, Control: probeControl}
					var tlsConf *tls.Config
					if n.Transport == yamabikoTransportTCP && n.SNI != "" {
						tlsConf = streamconn.ClientTLSConfig(n.SNI, insecureTLS)
					}
					if rtt, err := relay.Probe(ctx, n.Server, pcfg, n.Transport, tlsConf); err == nil {
						out[job.i].RTTms = rtt.Milliseconds()
						out[job.i].OK = true
					}
				}
			}()
		}
		for i, n := range targets {
			if !valid[i] {
				continue
			}
			out[i] = nodeStat{Name: n.Name, Server: n.Server, Transport: n.Transport}
			jobs <- probeJob{i: i, n: n}
		}
		close(jobs)
		wg.Wait()
		writeJSON(w, out)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if requireGET(w, r) {
			writeJSON(w, status())
		}
	})
	mux.HandleFunc("/logs", logsHandler(coreLog, writeJSON))
	// GET /names: the desk's counters and what became of the names seen lately.
	mux.HandleFunc("/names", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		if desk == nil {
			writeJSON(w, map[string]any{"enabled": false})
			return
		}
		writeJSON(w, map[string]any{"enabled": true, "stats": desk.Snapshot(), "recent": desk.Recent()})
	})
	// GET /names/try?name=N: which way a name would go and why, asking nobody.
	mux.HandleFunc("/names/try", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if desk == nil {
			http.Error(w, "the names desk is off", http.StatusNotFound)
			return
		}
		if name == "" {
			http.Error(w, "name= is missing", http.StatusBadRequest)
			return
		}
		verdict, by := desk.Try(name)
		writeJSON(w, map[string]string{"name": name, "verdict": verdict, "by": by})
	})
	var quitOnce sync.Once
	// The devices that may use the SOCKS/HTTP proxy from the local network:
	// GET lists the keys with the links a device imports them by, POST
	// ?name=N makes one, DELETE ?name=N revokes one. A SOCKS-mode run takes
	// the change within seconds; the config file is kept as it is but for
	// the key's line.
	mux.HandleFunc("/socks/keys", func(w http.ResponseWriter, r *http.Request) {
		if cfgPath == "" {
			http.Error(w, "no config file", http.StatusNotFound)
			return
		}
		configMu.Lock()
		defer configMu.Unlock()
		name := r.URL.Query().Get("name")
		switch r.Method {
		case http.MethodGet:
		case http.MethodPost:
			if _, err := addSocksKey(cfgPath, name); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		case http.MethodDelete:
			if err := removeSocksKey(cfgPath, name); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		keys := socksKeys(d)
		names := make([]string, 0, len(keys))
		for n := range keys {
			names = append(names, n)
		}
		slices.Sort(names)
		list := make([]map[string]any, 0, len(names))
		for _, n := range names {
			list = append(list, map[string]any{"name": n, "links": socksLinks(d, n, keys[n])})
		}
		writeJSON(w, map[string]any{
			"listen": d.Str("socks-listen", ""),
			"keys":   list,
		})
	})
	// GET /socks/qr?name=N&i=K: the K-th link of the key N as a QR code (PNG).
	mux.HandleFunc("/socks/qr", func(w http.ResponseWriter, r *http.Request) {
		if !requireGET(w, r) {
			return
		}
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		name := r.URL.Query().Get("name")
		key, ok := socksKeys(d)[name]
		i, _ := strconv.Atoi(r.URL.Query().Get("i"))
		links := socksLinks(d, name, key)
		if !ok || i < 0 || i >= len(links) {
			http.Error(w, "no such key or link", http.StatusNotFound)
			return
		}
		c, err := qr.Encode([]byte(links[i]))
		if err == nil {
			var b []byte
			if b, err = c.PNG(8, 4); err == nil {
				w.Header().Set("Content-Type", "image/png")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(b)
				return
			}
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
	})
	mux.HandleFunc("/quit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if quit == nil {
			http.Error(w, "this yamabiko cannot be stopped through the control plane", http.StatusNotImplemented)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "stopping\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		quitOnce.Do(func() {
			log.Printf("yamabiko: stopping, asked through the control plane")
			go quit()
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if requireGET(w, r) {
			writeJSON(w, status())
		}
	})

	return localGuard(mux)
}

func decodeJSONStrict(b []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

// tokenGuard requires the control token as a Bearer credential on every
// endpoint when one is configured. Loopback alone does not say which
// local application is calling — on Android every application can reach
// 127.0.0.1 — so the app that started the core proves itself with the
// random token it wrote into the configuration (control-token). An empty
// token disables the check: the desktop panel and configurations written
// before the token existed behave as they always have, localGuard alone.
func tokenGuard(h http.Handler, token string) http.Handler {
	if token == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bearerMatches(r.Header.Get("Authorization"), token) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// bearerMatches reports whether an Authorization header carries exactly
// "Bearer <token>" (scheme case-insensitive). Both sides are hashed
// first so the constant-time compare leaks neither length nor prefix.
func bearerMatches(header, token string) bool {
	scheme, presented, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	presented = strings.TrimSpace(presented)
	if presented == "" || strings.ContainsAny(presented, " \t") {
		return false
	}
	a := sha256.Sum256([]byte(presented))
	b := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// localGuard restricts the control plane to local callers. The privileged API
// (switch exit, rewrite the config file, fetch a subscription URL) must never be
// reachable off-box even if the operator binds `control` to a routable interface,
// nor driveable by a malicious web page in the user's browser (CSRF, e.g.
// <img src=http://127.0.0.1:PORT/switch?exit=...>). It enforces both: a loopback
// peer address, and rejection of cross-site browser requests via the Fetch-Metadata
// and Origin signals (a native GUI / curl sends neither and is unaffected).
func localGuard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackAddr(r.RemoteAddr) {
			http.Error(w, "control plane is loopback-only", http.StatusForbidden)
			return
		}
		// A browser can connect to loopback after a domain's DNS answer changes.
		// Its Host still names that domain, even for a same-origin GET with no
		// Origin header. Reject it before exposing config or control operations.
		if !originIsLoopback("http://" + r.Host) {
			http.Error(w, "control plane requires a loopback host", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			http.Error(w, "cross-site request blocked", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !originIsLoopback(o) {
			http.Error(w, "cross-origin request blocked", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("request body exceeds %d bytes", max)
	}
	return b, nil
}

func requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func loopbackAddr(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func originIsLoopback(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
