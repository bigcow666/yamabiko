// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package metrics serves a tsubasa client's measured path quality over HTTP, for
// observability. It exposes a human-readable JSON snapshot at / and Prometheus
// text at /metrics, plus /healthz. Zero external deps (stdlib net/http).
package metrics

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// Serve starts the metrics HTTP server on addr (e.g. "127.0.0.1:9300"), sourcing
// data from statsFn (required) and hopsFn (optional, may be nil). It returns a
// stop func that shuts the server down. The listener is bound synchronously so a
// bad addr fails fast. No access guard: the desktop caller binds loopback and
// scrapes it locally, as before.
func Serve(addr string, statsFn func() relay.Stats, hopsFn func() []link.HopStatus) (func(), error) {
	return serve(addr, statsFn, hopsFn, "", false)
}

// ServeWithToken is Serve for a caller that shares loopback with other
// applications (Android): every endpoint requires a loopback peer and a
// loopback Host, and, when token is non-empty, an
// "Authorization: Bearer <token>" header matching it (constant-time
// compare; 401 otherwise). An empty token keeps the loopback guard and
// drops only the token check, so a configuration written before the
// token existed still serves the app that owns it.
func ServeWithToken(addr string, statsFn func() relay.Stats, hopsFn func() []link.HopStatus, token string) (func(), error) {
	return serve(addr, statsFn, hopsFn, token, true)
}

func serve(addr string, statsFn func() relay.Stats, hopsFn func() []link.HopStatus, token string, guard bool) (func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(prometheus(statsFn(), hops(hopsFn))))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(jsonSnapshot(statsFn(), hops(hopsFn)))
	})
	handler := http.Handler(mux)
	if guard {
		handler = loopbackTokenGuard(mux, token)
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics: server stopped: %v", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}

// loopbackTokenGuard restricts the metrics server to local callers
// bearing the token: a loopback peer, a loopback Host (a browser whose
// DNS answer changed still names its domain there), and, when token is
// non-empty, a matching Bearer credential on every endpoint.
func loopbackTokenGuard(h http.Handler, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackAddr(r.RemoteAddr) || !loopbackHost(r.Host) {
			http.Error(w, "metrics is loopback-only", http.StatusForbidden)
			return
		}
		if token != "" && !bearerMatches(r.Header.Get("Authorization"), token) {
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

func loopbackAddr(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackHost(host string) bool {
	u, err := url.Parse("http://" + host)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// Prometheus renders a stats snapshot in Prometheus text exposition format, for
// callers that mount their own HTTP server (e.g. yamabiko's control plane).
func Prometheus(s relay.Stats, hs []link.HopStatus) string { return prometheus(s, hs) }

// Snapshot returns a JSON-marshalable view of a stats snapshot (incl. per-hop).
func Snapshot(s relay.Stats, hs []link.HopStatus) any { return jsonSnapshot(s, hs) }

func hops(fn func() []link.HopStatus) []link.HopStatus {
	if fn == nil {
		return nil
	}
	return fn()
}

type hopJSON struct {
	Hop       int     `json:"hop"`
	MinRTTms  float64 `json:"min_rtt_ms"`
	LossPct   float64 `json:"loss_pct"`
	BtlBwMbps float64 `json:"btlbw_mbps"`
	WinLo     int     `json:"window_lo"`
	WinHi     int     `json:"window_hi"`
}

type snapshot struct {
	RTTms     float64 `json:"rtt_ms"`
	MinRTTms  float64 `json:"min_rtt_ms"`
	BtlBwMbps float64 `json:"btlbw_mbps"`
	LossPct   float64 `json:"loss_pct"`
	LossKnown bool    `json:"loss_known"`
	WindowLo  int     `json:"window_lo"`
	WindowHi  int     `json:"window_hi"`
	MaxWire   int     `json:"max_wire"`
	Delivered uint64  `json:"delivered"`
	Recovered uint64  `json:"recovered"`
	// The stream connection's counters (see relay.Stats).
	StreamLost    uint64  `json:"stream_lost"`
	StreamRebuilt uint64  `json:"stream_rebuilt"`
	StreamLossPct float64 `json:"stream_loss_pct"`
	FecDelivered  uint64  `json:"fec_delivered"`
	FecRecovered  uint64  `json:"fec_recovered"`
	FecLossPct    float64 `json:"fec_loss_pct"`
	// The downlink account: dl_expected == dl_direct + dl_recovered +
	// dl_missing, always (see relay.Stats).
	DlExpected  uint64    `json:"dl_expected"`
	DlDirect    uint64    `json:"dl_direct"`
	DlRecovered uint64    `json:"dl_recovered"`
	DlMissing   uint64    `json:"dl_missing"`
	BytesUp     uint64    `json:"bytes_up"`
	BytesDown   uint64    `json:"bytes_down"`
	Secured     bool      `json:"secured"`
	Hops        []hopJSON `json:"hops,omitempty"`
}

func ms(d time.Duration) float64       { return float64(d) / float64(time.Millisecond) }
func mbps(bytesPerSec float64) float64 { return bytesPerSec * 8 / 1e6 }

func jsonSnapshot(s relay.Stats, hs []link.HopStatus) snapshot {
	out := snapshot{
		RTTms: ms(s.LastRTT), MinRTTms: ms(s.MinRTT), BtlBwMbps: mbps(s.BtlBw),
		LossPct: s.Loss * 100, LossKnown: s.LossKnown, WindowLo: s.Window.Lo, WindowHi: s.Window.Hi,
		MaxWire: s.MaxWire, Delivered: s.Delivered, Recovered: s.Recovered,
		StreamLost: s.StreamLost, StreamRebuilt: s.StreamRebuilt,
		StreamLossPct: s.StreamLoss * 100,
		FecDelivered:  s.FecDelivered, FecRecovered: s.FecRecovered,
		FecLossPct: s.FecLoss * 100,
		DlExpected: s.DlExpected, DlDirect: s.DlDirect,
		DlRecovered: s.DlRecovered, DlMissing: s.DlMissing,
		BytesUp: s.BytesUp, BytesDown: s.BytesDown, Secured: s.Secured,
	}
	for _, h := range hs {
		out.Hops = append(out.Hops, hopJSON{
			Hop: h.Hop, MinRTTms: ms(h.MinRTT), LossPct: h.Loss * 100,
			BtlBwMbps: mbps(h.BtlBw), WinLo: h.Win.Lo, WinHi: h.Win.Hi,
		})
	}
	return out
}

// prometheus renders the snapshot as Prometheus text exposition format.
func prometheus(s relay.Stats, hs []link.HopStatus) string {
	var b strings.Builder
	g := func(name, help string, v float64) {
		b.WriteString("# HELP tsubasa_" + name + " " + help + "\n")
		b.WriteString("# TYPE tsubasa_" + name + " gauge\n")
		b.WriteString("tsubasa_" + name + " " + strconv.FormatFloat(v, 'f', -1, 64) + "\n")
	}
	g("rtt_ms", "last measured RTT in milliseconds", ms(s.LastRTT))
	g("min_rtt_ms", "minimum observed RTT in milliseconds", ms(s.MinRTT))
	g("btlbw_mbps", "estimated bottleneck bandwidth in Mbit/s", mbps(s.BtlBw))
	g("loss_ratio", "inbound wire loss ratio 0..1 (stream packets included)", s.Loss)
	g("max_wire", "current max wire payload bytes", float64(s.MaxWire))
	g("window_lo", "drop window low edge (wire bytes)", float64(s.Window.Lo))
	g("window_hi", "drop window high edge (wire bytes)", float64(s.Window.Hi))
	// counters
	b.WriteString("# TYPE tsubasa_delivered_total counter\ntsubasa_delivered_total " + strconv.FormatUint(s.Delivered, 10) + "\n")
	b.WriteString("# TYPE tsubasa_recovered_total counter\ntsubasa_recovered_total " + strconv.FormatUint(s.Recovered, 10) + "\n")
	b.WriteString("# TYPE tsubasa_stream_lost_total counter\ntsubasa_stream_lost_total " + strconv.FormatUint(s.StreamLost, 10) + "\n")
	b.WriteString("# TYPE tsubasa_stream_rebuilt_total counter\ntsubasa_stream_rebuilt_total " + strconv.FormatUint(s.StreamRebuilt, 10) + "\n")
	b.WriteString("# HELP tsubasa_dl_expected_total downlink application data packets accounted for (direct + recovered + missing)\n# TYPE tsubasa_dl_expected_total counter\ntsubasa_dl_expected_total " + strconv.FormatUint(s.DlExpected, 10) + "\n")
	b.WriteString("# HELP tsubasa_dl_direct_total downlink packets that arrived direct\n# TYPE tsubasa_dl_direct_total counter\ntsubasa_dl_direct_total " + strconv.FormatUint(s.DlDirect, 10) + "\n")
	b.WriteString("# HELP tsubasa_dl_recovered_total downlink packets recovered (FEC/tail reconstruction, retransmission filling a hole)\n# TYPE tsubasa_dl_recovered_total counter\ntsubasa_dl_recovered_total " + strconv.FormatUint(s.DlRecovered, 10) + "\n")
	b.WriteString("# HELP tsubasa_dl_missing_total downlink packets charged missing (hole past grace or open at reset/close, FEC source short at finalize)\n# TYPE tsubasa_dl_missing_total counter\ntsubasa_dl_missing_total " + strconv.FormatUint(s.DlMissing, 10) + "\n")
	g("stream_loss_ratio", "share of stream packets lost lately, sender-side", s.StreamLoss)
	b.WriteString("# HELP tsubasa_app_bytes_total the application's bytes through the tunnel\n# TYPE tsubasa_app_bytes_total counter\n")
	b.WriteString(`tsubasa_app_bytes_total{direction="up"} ` + strconv.FormatUint(s.BytesUp, 10) + "\n")
	b.WriteString(`tsubasa_app_bytes_total{direction="down"} ` + strconv.FormatUint(s.BytesDown, 10) + "\n")
	for _, h := range hs {
		lbl := `{hop="` + strconv.Itoa(h.Hop) + `"}`
		b.WriteString("tsubasa_hop_min_rtt_ms" + lbl + " " + strconv.FormatFloat(ms(h.MinRTT), 'f', -1, 64) + "\n")
		b.WriteString("tsubasa_hop_loss_ratio" + lbl + " " + strconv.FormatFloat(h.Loss, 'f', -1, 64) + "\n")
		b.WriteString("tsubasa_hop_btlbw_mbps" + lbl + " " + strconv.FormatFloat(mbps(h.BtlBw), 'f', -1, 64) + "\n")
	}
	return b.String()
}
