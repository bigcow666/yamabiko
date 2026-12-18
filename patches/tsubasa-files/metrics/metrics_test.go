// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package metrics

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

func sampleStats() (relay.Stats, []link.HopStatus) {
	s := relay.Stats{
		LastRTT: 40 * time.Millisecond, MinRTT: 30 * time.Millisecond,
		BtlBw: 12_500_000, // bytes/s -> 100 Mbit/s
		Loss:  0.02, Window: sizing.Window{Lo: 312, Hi: 532},
		MaxWire: 1452, Delivered: 1000, Recovered: 20,
		DlExpected: 1100, DlDirect: 1000, DlRecovered: 80, DlMissing: 20,
		BytesUp: 123456, BytesDown: 7890123, Secured: true,
	}
	hs := []link.HopStatus{{
		Hop: 1, MinRTT: 10 * time.Millisecond, Loss: 0.01,
		BtlBw: 12_500_000, Win: sizing.Window{Lo: 312, Hi: 532},
	}}
	return s, hs
}

func TestJSONSnapshot(t *testing.T) {
	s, hs := sampleStats()
	j := jsonSnapshot(s, hs)
	if j.RTTms != 40 || j.MinRTTms != 30 {
		t.Fatalf("rtt %v/%v", j.RTTms, j.MinRTTms)
	}
	if j.BtlBwMbps != 100 {
		t.Fatalf("btlbw %v Mbps (want 100)", j.BtlBwMbps)
	}
	if j.LossPct != 2 {
		t.Fatalf("loss %v%% (want 2)", j.LossPct)
	}
	if j.WindowLo != 312 || j.WindowHi != 532 {
		t.Fatalf("window [%d,%d]", j.WindowLo, j.WindowHi)
	}
	if len(j.Hops) != 1 || j.Hops[0].Hop != 1 || j.Hops[0].MinRTTms != 10 {
		t.Fatalf("hops %#v", j.Hops)
	}
	if j.DlExpected != 1100 || j.DlDirect != 1000 || j.DlRecovered != 80 || j.DlMissing != 20 {
		t.Fatalf("downlink account %d/%d/%d/%d", j.DlExpected, j.DlDirect, j.DlRecovered, j.DlMissing)
	}
	if j.DlExpected != j.DlDirect+j.DlRecovered+j.DlMissing {
		t.Fatalf("downlink identity broken in snapshot: %+v", j)
	}
	if j.BytesUp != 123456 || j.BytesDown != 7890123 || !j.Secured {
		t.Fatalf("traffic %d up, %d down, secured %v", j.BytesUp, j.BytesDown, j.Secured)
	}
}

func TestPrometheus(t *testing.T) {
	s, hs := sampleStats()
	p := prometheus(s, hs)
	for _, want := range []string{
		"tsubasa_rtt_ms 40",
		"tsubasa_btlbw_mbps 100",
		"tsubasa_loss_ratio 0.02",
		"tsubasa_window_hi 532",
		"tsubasa_delivered_total 1000",
		"tsubasa_recovered_total 20",
		"tsubasa_dl_expected_total 1100",
		"tsubasa_dl_direct_total 1000",
		"tsubasa_dl_recovered_total 80",
		"tsubasa_dl_missing_total 20",
		`tsubasa_app_bytes_total{direction="up"} 123456`,
		`tsubasa_app_bytes_total{direction="down"} 7890123`,
		`tsubasa_hop_min_rtt_ms{hop="1"} 10`,
		"# TYPE tsubasa_rtt_ms gauge",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("prometheus output missing %q\n---\n%s", want, p)
		}
	}
}

// ServeWithToken: every endpoint needs the Bearer token, a non-loopback
// peer or Host is refused outright, and an empty token keeps only the
// loopback guard. Plain Serve (desktop) stays unguarded.
func TestServeWithToken(t *testing.T) {
	stats, hops := sampleStats()
	statsFn := func() relay.Stats { return stats }
	hopsFn := func() []link.HopStatus { return hops }
	const token = "0123456789abcdef0123456789abcdef"

	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		return addr
	}
	get := func(addr, path, auth string) int {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := (&http.Client{Timeout: time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	addr := freeAddr()
	stop, err := ServeWithToken(addr, statsFn, hopsFn, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, path := range []string{"/", "/metrics", "/healthz"} {
		if code := get(addr, path, ""); code != http.StatusUnauthorized {
			t.Errorf("GET %s without token: %d, want 401", path, code)
		}
		if code := get(addr, path, "Bearer wrong-token"); code != http.StatusUnauthorized {
			t.Errorf("GET %s with wrong token: %d, want 401", path, code)
		}
		if code := get(addr, path, "Bearer "+token); code != http.StatusOK {
			t.Errorf("GET %s with token: %d, want 200", path, code)
		}
	}

	// Empty token: loopback alone passes, as a pre-token config expects.
	addr2 := freeAddr()
	stop2, err := ServeWithToken(addr2, statsFn, hopsFn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	if code := get(addr2, "/metrics", ""); code != http.StatusOK {
		t.Errorf("GET /metrics with empty token configured: %d, want 200", code)
	}

	// The guard itself: non-loopback peer or Host is 403 even with the token.
	h := loopbackTokenGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), token)
	for _, tc := range []struct{ remote, host string }{
		{"203.0.113.7:5000", "127.0.0.1:9300"},
		{"127.0.0.1:5000", "evil.example:9300"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = tc.remote
		req.Host = tc.host
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("remote %s host %s: %d, want 403", tc.remote, tc.host, rr.Code)
		}
	}
}
