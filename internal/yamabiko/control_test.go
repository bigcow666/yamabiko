// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/link"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
)

type fakeControlTransport struct {
	active   atomic.Int32
	switches atomic.Int32
}

func (f *fakeControlTransport) Start(context.Context) error { return nil }
func (f *fakeControlTransport) Stats() relay.Stats          { return relay.Stats{} }
func (f *fakeControlTransport) Hops() []link.HopStatus      { return nil }
func (f *fakeControlTransport) ActiveServer() int           { return int(f.active.Load()) }
func (f *fakeControlTransport) ServerCount() int            { return 2 }
func (f *fakeControlTransport) SwitchTo(i int) error {
	f.active.Store(int32(i))
	f.switches.Add(1)
	return nil
}

func TestLocalGuard(t *testing.T) {
	h := localGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	cases := []struct {
		name   string
		remote string
		hdr    map[string]string
		want   int
	}{
		{"loopback v4", "127.0.0.1:5000", nil, http.StatusOK},
		{"loopback v6", "[::1]:5000", nil, http.StatusOK},
		{"remote peer blocked", "203.0.113.7:5000", nil, http.StatusForbidden},
		{"cross-site fetch blocked", "127.0.0.1:5000", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-origin fetch ok", "127.0.0.1:5000", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusOK},
		{"foreign origin blocked", "127.0.0.1:5000", map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"loopback origin ok", "127.0.0.1:5000", map[string]string{"Origin": "http://127.0.0.1:5000"}, http.StatusOK},
		{"localhost origin ok", "127.0.0.1:5000", map[string]string{"Origin": "http://localhost:5000"}, http.StatusOK},
		{"uppercase localhost origin ok", "127.0.0.1:5000", map[string]string{"Origin": "https://LOCALHOST:5000"}, http.StatusOK},
		{"non-http loopback origin blocked", "127.0.0.1:5000", map[string]string{"Origin": "file://localhost"}, http.StatusForbidden},
		{"userinfo origin blocked", "127.0.0.1:5000", map[string]string{"Origin": "http://evil.example@localhost"}, http.StatusForbidden},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "/switch?exit=x", nil)
		req.Host = "127.0.0.1:9301"
		req.RemoteAddr = c.remote
		for k, v := range c.hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, rr.Code, c.want)
		}
	}
}

func TestLocalGuardRejectsReboundHost(t *testing.T) {
	h := localGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, host := range []string{"evil.example:9301", "localhost.evil.example", "192.0.2.1:9301", ""} {
		req := httptest.NewRequest(http.MethodGet, "/config", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		req.Host = host
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("Host %q: status = %d, want 403", host, rr.Code)
		}
	}
	for _, host := range []string{"localhost:9301", "LOCALHOST:9301", "127.0.0.1:9301", "[::1]:9301"} {
		req := httptest.NewRequest(http.MethodGet, "/status", nil)
		req.RemoteAddr = "127.0.0.1:5000"
		req.Host = host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("Host %q: status = %d, want 200", host, rr.Code)
		}
	}
}

func TestControlReadEndpointRequiresGET(t *testing.T) {
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	drain(resp.Body)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /status status = %d, want 405", resp.StatusCode)
	}
	if got := resp.Header.Get("Allow"); got != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", got)
	}
	unknown, err := (&http.Client{Timeout: time.Second}).Get("http://" + addr + "/not-an-endpoint")
	if err != nil {
		t.Fatal(err)
	}
	drain(unknown.Body)
	if unknown.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown endpoint status = %d, want 404", unknown.StatusCode)
	}
}

func TestControlSwitchRequiresPOST(t *testing.T) {
	addr := freeTCPAddr(t)
	tr := &fakeControlTransport{}
	stop, err := runControl(addr, tr, []string{"a", "b"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	client := &http.Client{Timeout: time.Second}
	getResp, err := client.Get("http://" + addr + "/switch?exit=b")
	if err != nil {
		t.Fatal(err)
	}
	drain(getResp.Body)
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /switch status = %d, want 405", getResp.StatusCode)
	}
	if got := tr.switches.Load(); got != 0 {
		t.Fatalf("GET /switch called SwitchTo %d times", got)
	}

	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/switch?exit=b", nil)
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	drain(postResp.Body)
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /switch status = %d, want 200", postResp.StatusCode)
	}
	if got := tr.ActiveServer(); got != 1 {
		t.Fatalf("active server = %d, want 1", got)
	}
}

func TestReadLimitedRejectsOversize(t *testing.T) {
	if _, err := readLimited(strings.NewReader("12345"), 4); err == nil {
		t.Fatal("expected oversize error")
	}
	b, err := readLimited(strings.NewReader("1234"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "1234" {
		t.Fatalf("body = %q, want 1234", b)
	}
}

func TestControlNodesLeavesFakeTCPUnprobed(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + string(os.PathSeparator) + "yamabiko.toml"
	if err := os.WriteFile(cfgPath, []byte(`nodes = ["tsubasa://pw@127.0.0.1:9?transport=faketcp-auto#Fake"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	resp, err := (&http.Client{Timeout: time.Second}).Get("http://" + addr + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /nodes status = %d, want 200", resp.StatusCode)
	}
	var nodes []nodeStat
	if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Name != "Fake" || nodes[0].Transport != "faketcp-auto" {
		t.Fatalf("nodes = %+v", nodes)
	}
	if nodes[0].OK || nodes[0].RTTms != 0 {
		t.Fatalf("fake-TCP node should not be mis-probed as UDP: %+v", nodes[0])
	}
}

func TestControlNodesUsesGlobalPassword(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wire, err := relay.ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	upstream, err := net.ResolveUDPAddr("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	cfg := relay.Config{
		PSK: crypto.DerivePSK("global-probe-password"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
	}
	go relay.NewServer(wire, upstream, cfg).Run(ctx)

	cfgPath := t.TempDir() + string(os.PathSeparator) + "yamabiko.toml"
	contents := "password = \"global-probe-password\"\n" +
		"nodes = [\"tsubasa://" + wire.LocalAddr().String() + "#Global\"]\n"
	if err := os.WriteFile(cfgPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + addr + "/nodes")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var nodes []nodeStat
	if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || !nodes[0].OK {
		t.Fatalf("global-password probe = %+v", nodes)
	}
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func drain(rc io.ReadCloser) {
	_, _ = io.Copy(io.Discard, rc)
	_ = rc.Close()
}

// Exits configured the plain way -- `exits`, or a single `server` -- are checked
// like nodes are, with the file's own password and settings: the panel's service
// board is drawn from this, and most configurations have no node links at all.
func TestControlNodesChecksPlainExits(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wire, err := relay.ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	upstream, err := net.ResolveUDPAddr("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	cfg := relay.Config{
		PSK: crypto.DerivePSK("plain-exit-password"),
		Win: sizing.Window{Lo: 312, Hi: 532}, MaxWire: 1452, Policy: sizing.Auto,
	}
	go relay.NewServer(wire, upstream, cfg).Run(ctx)
	// A port nothing listens on: an exit that does not answer.
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.LocalAddr().String()
	dead.Close()

	check := func(contents string) []nodeStat {
		t.Helper()
		cfgPath := t.TempDir() + string(os.PathSeparator) + "yamabiko.toml"
		if err := os.WriteFile(cfgPath, []byte("password = \"plain-exit-password\"\n"+contents), 0o600); err != nil {
			t.Fatal(err)
		}
		addr := freeTCPAddr(t)
		stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		resp, err := (&http.Client{Timeout: 8 * time.Second}).Get("http://" + addr + "/nodes")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /nodes status = %d", resp.StatusCode)
		}
		var nodes []nodeStat
		if err := json.NewDecoder(resp.Body).Decode(&nodes); err != nil {
			t.Fatal(err)
		}
		return nodes
	}

	nodes := check("exits = [\"near=" + wire.LocalAddr().String() + "\", \"gone=" + deadAddr + "\"]\n")
	if len(nodes) != 2 {
		t.Fatalf("two exits, %d answers: %+v", len(nodes), nodes)
	}
	if nodes[0].Name != "near" || nodes[0].Server != wire.LocalAddr().String() || !nodes[0].OK {
		t.Fatalf("the exit that answers: %+v", nodes[0])
	}
	if nodes[1].Name != "gone" || nodes[1].OK {
		t.Fatalf("the exit that does not: %+v", nodes[1])
	}

	nodes = check("server = \"" + wire.LocalAddr().String() + "\"\n")
	if len(nodes) != 1 || nodes[0].Name != wire.LocalAddr().String() || !nodes[0].OK {
		t.Fatalf("a single server, named by its address: %+v", nodes)
	}
}

func TestLogRingKeepsTheLastLinesNumbered(t *testing.T) {
	r := newLogRing(3)
	fmt.Fprint(r, "one\ntwo\r\nthr")
	if lines, last := r.After(0); last != 2 || len(lines) != 2 || lines[0] != (logLine{1, "one"}) || lines[1] != (logLine{2, "two"}) {
		t.Fatalf("after two lines and a part: %v, last %d", lines, last)
	}
	fmt.Fprint(r, "ee\nfour\nfive\n")
	lines, last := r.After(0)
	want := []logLine{{3, "three"}, {4, "four"}, {5, "five"}}
	if last != 5 || len(lines) != 3 || lines[0] != want[0] || lines[1] != want[1] || lines[2] != want[2] {
		t.Fatalf("the last three of five: %v, last %d", lines, last)
	}
	// Reading on from a line gives what came after it, and nothing when it is
	// the newest.
	if lines, _ := r.After(4); len(lines) != 1 || lines[0] != want[2] {
		t.Fatalf("after 4: %v", lines)
	}
	if lines, last := r.After(5); len(lines) != 0 || lines == nil || last != 5 {
		t.Fatalf("after the newest: %v (nil %v), last %d", lines, lines == nil, last)
	}
	// A number from another run, beyond anything here, gets everything.
	if lines, _ := r.After(6); len(lines) != 3 {
		t.Fatalf("after a number this run never gave: %d lines, want 3", len(lines))
	}
}

func TestLogRingCutsAnEndlessLine(t *testing.T) {
	r := newLogRing(4)
	chunk := strings.Repeat("x", 1000)
	for i := 0; i < 10; i++ {
		fmt.Fprint(r, chunk) // never a newline: must not grow without bound
	}
	if len(r.part) != maxLogLine {
		t.Fatalf("an unfinished line holds %d bytes, want %d", len(r.part), maxLogLine)
	}
	fmt.Fprint(r, "tail\nnext\n")
	lines, _ := r.After(0)
	if len(lines) != 2 || len(lines[0].Text) != maxLogLine || lines[1].Text != "next" {
		t.Fatalf("lines %d, first %d bytes, second %q", len(lines), len(lines[0].Text), lines[len(lines)-1].Text)
	}
}

func TestControlLogs(t *testing.T) {
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_, before := coreLog.After(0)
	fmt.Fprintf(coreLog, "first of the test\nsecond of the test\n")
	get := func(q string) (int, struct {
		Last  uint64    `json:"last"`
		Lines []logLine `json:"lines"`
	}) {
		var out struct {
			Last  uint64    `json:"last"`
			Lines []logLine `json:"lines"`
		}
		resp, err := (&http.Client{Timeout: time.Second}).Get("http://" + addr + "/logs" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, out
	}
	code, got := get(fmt.Sprintf("?after=%d", before))
	if code != http.StatusOK || got.Last != before+2 || len(got.Lines) != 2 ||
		got.Lines[0].Text != "first of the test" || got.Lines[1] != (logLine{before + 2, "second of the test"}) {
		t.Fatalf("GET /logs after %d: %d %+v", before, code, got)
	}
	if code, got := get(fmt.Sprintf("?after=%d", before+1)); code != http.StatusOK || len(got.Lines) != 1 {
		t.Fatalf("reading on from the first: %d %+v", code, got)
	}
	if code, got := get(""); code != http.StatusOK || uint64(len(got.Lines)) < 2 {
		t.Fatalf("GET /logs with no number: %d, %d lines", code, len(got.Lines))
	}
	if code, _ := get("?after=soon"); code != http.StatusBadRequest {
		t.Fatalf("a number that is not one: %d, want 400", code)
	}
	resp, err := (&http.Client{Timeout: time.Second}).Post("http://"+addr+"/logs", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	drain(resp.Body)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /logs: %d, want 405", resp.StatusCode)
	}
}

func TestControlQuit(t *testing.T) {
	post := func(addr, method string) int {
		req, err := http.NewRequest(method, "http://"+addr+"/quit", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Timeout: time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drain(resp.Body)
		return resp.StatusCode
	}
	addr := freeTCPAddr(t)
	asked := make(chan struct{}, 4)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, func() { asked <- struct{}{} }, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// Reading the address must not stop anything.
	if code := post(addr, http.MethodGet); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /quit: %d, want 405", code)
	}
	select {
	case <-asked:
		t.Fatal("a GET stopped yamabiko")
	case <-time.After(100 * time.Millisecond):
	}
	if code := post(addr, http.MethodPost); code != http.StatusOK {
		t.Fatalf("POST /quit: %d, want 200", code)
	}
	select {
	case <-asked:
	case <-time.After(2 * time.Second):
		t.Fatal("POST /quit did not ask yamabiko to stop")
	}
	// Asked again while it is stopping: answered, and not asked twice.
	if code := post(addr, http.MethodPost); code != http.StatusOK {
		t.Fatalf("a second POST /quit: %d, want 200", code)
	}
	select {
	case <-asked:
		t.Fatal("yamabiko was asked to stop twice")
	case <-time.After(150 * time.Millisecond):
	}

	// With nothing to stop it by, it says so.
	addr2 := freeTCPAddr(t)
	stop2, err := runControl(addr2, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	if code := post(addr2, http.MethodPost); code != http.StatusNotImplemented {
		t.Fatalf("POST /quit with no way to stop: %d, want 501", code)
	}
}

// A log that cannot be written to stderr is still written to the ring.
func TestTheLogReachesTheRingWithoutAStderr(t *testing.T) {
	_, before := coreLog.After(0)
	l := log.New(logOutput(failingWriter{}), "", 0)
	l.Print("without a stderr, one")
	l.Print("without a stderr, two")
	lines, _ := coreLog.After(before)
	if len(lines) != 2 || lines[1].Text != "without a stderr, two" {
		t.Fatalf("the ring got %v", lines)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("the handle is invalid") }

// With a control token configured (the Android runs), every endpoint
// requires it as a Bearer credential; without one the plane keeps its
// old behaviour behind localGuard alone.
func TestControlTokenGuard(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	addr := freeTCPAddr(t)
	tr := &fakeControlTransport{}
	stop, err := runControl(addr, tr, []string{"a", "b"}, "", nil, nil, nil, nil, token)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client := &http.Client{Timeout: time.Second}
	do := func(method, path, auth string) int {
		req, err := http.NewRequest(method, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drain(resp.Body)
		return resp.StatusCode
	}
	for _, path := range []string{"/", "/status", "/healthz", "/metrics", "/logs"} {
		if code := do(http.MethodGet, path, ""); code != http.StatusUnauthorized {
			t.Errorf("GET %s without token: %d, want 401", path, code)
		}
		if code := do(http.MethodGet, path, "Bearer wrong-token"); code != http.StatusUnauthorized {
			t.Errorf("GET %s with wrong token: %d, want 401", path, code)
		}
		if code := do(http.MethodGet, path, "Bearer "+token); code != http.StatusOK {
			t.Errorf("GET %s with token: %d, want 200", path, code)
		}
	}
	// Malformed credentials never pass, and a refused switch does not switch.
	for _, auth := range []string{token, "Bearer", "Bearer " + token + " extra", "Basic " + token} {
		if code := do(http.MethodPost, "/switch?exit=b", auth); code != http.StatusUnauthorized {
			t.Errorf("POST /switch with %q: %d, want 401", auth, code)
		}
	}
	if got := tr.switches.Load(); got != 0 {
		t.Fatalf("unauthenticated /switch called SwitchTo %d times", got)
	}
	if code := do(http.MethodPost, "/switch?exit=b", "bearer "+token); code != http.StatusOK {
		t.Errorf("POST /switch with lowercase bearer scheme: %d, want 200", code)
	}
	if got := tr.switches.Load(); got != 1 {
		t.Fatalf("authenticated /switch called SwitchTo %d times, want 1", got)
	}

	// Empty token: the old behaviour, no credential asked.
	addr2 := freeTCPAddr(t)
	stop2, err := runControl(addr2, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	resp, err := client.Get("http://" + addr2 + "/status")
	if err != nil {
		t.Fatal(err)
	}
	drain(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status with no token configured: %d, want 200", resp.StatusCode)
	}
}

// control-token is a known scalar key: a configuration carrying it
// validates, and a rewrite through the fields form preserves it without
// the JSON form ever carrying it.
func TestControlTokenConfigKey(t *testing.T) {
	doc := mustDoc(t, "password = \"pw\"\nserver = \"198.51.100.1:443\"\ntun-addr = \"10.9.0.2/24\"\ncontrol = \"127.0.0.1:9301\"\ncontrol-token = \"0123456789abcdef\"\n")
	if err := validateYamabikoDoc(doc); err != nil {
		t.Fatalf("config with control-token rejected: %v", err)
	}
	again := mustDoc(t, composeTOML(fieldsFromDoc(doc), "pw"))
	if got := again.Str("control-token", ""); got != "0123456789abcdef" {
		t.Fatalf("control-token after fields rewrite = %q, want preserved", got)
	}
	b, err := json.Marshal(fieldsFromDoc(doc))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "0123456789abcdef") {
		t.Fatalf("fields JSON leaks the control token: %s", b)
	}
}
