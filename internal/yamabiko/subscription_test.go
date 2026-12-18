// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/yamabiko/internal/names"
)

// A subscription is fetched, remembered, and fetched again: what it gave
// before is replaced by what it gives now, and the node added by hand stays.
func TestSubscriptionIsRememberedAndUpdated(t *testing.T) {
	var body atomic.Value
	var fail atomic.Bool
	body.Store("tsubasa://a@198.51.100.1:443#n1\ntsubasa://b@198.51.100.2:443#n2\n")
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	defer src.Close()

	cfgPath := filepath.Join(t.TempDir(), "yamabiko.toml")
	const manual = "tsubasa://m@198.51.100.9:443#manual"
	if err := os.WriteFile(cfgPath, []byte("tun-addr = \"10.9.0.2/24\"\nnodes = [\""+manual+"\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	client := &http.Client{Timeout: 5 * time.Second}
	do := func(method, query string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+addr+"/subscription"+query, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	doc := func() *conf.Doc {
		t.Helper()
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateYamabikoDoc(d); err != nil {
			t.Fatalf("the config written does not validate: %v", err)
		}
		return d
	}
	names := func(d *conf.Doc) []string {
		var out []string
		for _, u := range d.Strs("nodes") {
			out = append(out, u[strings.LastIndex(u, "#")+1:])
		}
		return out
	}

	// Nothing remembered, nothing named: there is nothing to fetch.
	if code, msg := do(http.MethodPost, ""); code != http.StatusBadRequest {
		t.Fatalf("POST with no subscription known: %d %s", code, msg)
	}
	if code, msg := do(http.MethodGet, ""); code != http.StatusOK || !strings.Contains(msg, `"url": ""`) {
		t.Fatalf("GET before any: %d %s", code, msg)
	}

	started := time.Now().Add(-time.Second)
	if code, msg := do(http.MethodPost, "?url="+src.URL); code != http.StatusOK {
		t.Fatalf("first fetch: %d %s", code, msg)
	}
	d := doc()
	if got := names(d); !reflect.DeepEqual(got, []string{"manual", "n1", "n2"}) {
		t.Fatalf("nodes after the first fetch: %v", got)
	}
	if got := d.Str("subscription.url", ""); got != src.URL {
		t.Fatalf("remembered address %q, want %q", got, src.URL)
	}
	when, err := time.Parse(time.RFC3339, d.Str("subscription.updated", ""))
	if err != nil || when.Before(started.Truncate(time.Second)) || when.After(time.Now().Add(time.Second)) {
		t.Fatalf("remembered time %q (%v) is not now", d.Str("subscription.updated", ""), err)
	}
	var seen struct {
		URL     string `json:"url"`
		Updated string `json:"updated"`
		Nodes   int    `json:"nodes"`
	}
	_, msg := do(http.MethodGet, "")
	if err := json.Unmarshal([]byte(msg), &seen); err != nil || seen.URL != src.URL || seen.Nodes != 2 || seen.Updated != d.Str("subscription.updated", "") {
		t.Fatalf("GET /subscription: %s (%v)", msg, err)
	}

	// The subscription changes: n1 is gone, n2 has a new password, n3 is new.
	// Fetched again without being named, the config follows all three.
	body.Store("tsubasa://b2@198.51.100.2:443#n2\ntsubasa://c@198.51.100.3:443#n3\n")
	if code, msg := do(http.MethodPost, ""); code != http.StatusOK {
		t.Fatalf("update: %d %s", code, msg)
	}
	d = doc()
	if got := names(d); !reflect.DeepEqual(got, []string{"manual", "n2", "n3"}) {
		t.Fatalf("nodes after the update: %v", got)
	}
	if got := d.Strs("nodes"); got[0] != manual || !strings.Contains(got[1], "b2@") {
		t.Fatalf("the hand-added node or the new password is not there: %v", got)
	}

	// The exit to start on leaves the subscription: the choice is cleared,
	// and said to be, rather than left naming nothing.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append([]byte("active = \"n3\"\n"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := doc().Str("active", ""); got != "n3" {
		t.Fatalf("setup: active = %q", got)
	}
	body.Store("tsubasa://b2@198.51.100.2:443#n2\n")
	code, msg := do(http.MethodPost, "")
	if code != http.StatusOK || !strings.Contains(msg, `"n3"`) {
		t.Fatalf("update that drops the active exit: %d %s", code, msg)
	}
	d = doc()
	if got := names(d); !reflect.DeepEqual(got, []string{"manual", "n2"}) || d.Str("active", "") != "" {
		t.Fatalf("after it: nodes %v, active %q", got, d.Str("active", ""))
	}
	// An exit that stays is not disturbed.
	raw, _ = os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, append([]byte("active = \"manual\"\n"), raw...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, msg := do(http.MethodPost, ""); code != http.StatusOK || strings.Contains(msg, "no longer listed") {
		t.Fatalf("update with the active exit kept: %d %s", code, msg)
	}
	if got := doc().Str("active", ""); got != "manual" {
		t.Fatalf("active = %q, want it left as manual", got)
	}

	// A fetch that fails changes nothing.
	before, _ := os.ReadFile(cfgPath)
	fail.Store(true)
	if code, _ := do(http.MethodPost, ""); code != http.StatusBadGateway {
		t.Fatalf("failed fetch: %d, want 502", code)
	}
	if after, _ := os.ReadFile(cfgPath); string(after) != string(before) {
		t.Fatal("a failed fetch rewrote the config")
	}
	if code, _ := do(http.MethodDelete, ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: %d, want 405", code)
	}
}

// What the config remembers of its subscription survives the settings form,
// which writes the whole file from its fields.
func TestFieldsRoundTripSubscription(t *testing.T) {
	doc := mustDoc(t, `
password = "pw"
tun-addr = "10.9.0.2/24"
nodes = ["tsubasa://m@198.51.100.9:443#manual", "tsubasa://a@198.51.100.1:443#n1"]

[subscription]
url = "https://sub.example/list?token=t"
updated = "2026-12-12T03:04:05Z"
nodes = ["tsubasa://a@198.51.100.1:443#n1"]
`)
	out := composeTOML(fieldsFromDoc(doc), doc.Str("password", ""))
	again, err := conf.Parse([]byte(out))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := validateYamabikoDoc(again); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"subscription.url", "subscription.updated"} {
		if again.Str(key, "") != doc.Str(key, "") || again.Str(key, "") == "" {
			t.Errorf("%s = %q, want %q", key, again.Str(key, ""), doc.Str(key, ""))
		}
	}
	if !reflect.DeepEqual(again.Strs("subscription.nodes"), doc.Strs("subscription.nodes")) {
		t.Errorf("subscription.nodes = %v", again.Strs("subscription.nodes"))
	}
	// A config with no subscription gets no empty table written into it.
	plain := composeTOML(fieldsFromDoc(mustDoc(t, "password = \"pw\"\ntun-addr = \"10.9.0.2/24\"\nserver = \"198.51.100.1:443\"\n")), "pw")
	if strings.Contains(plain, "subscription") {
		t.Errorf("a config without a subscription mentions one:\n%s", plain)
	}
}

// Nodes each have their own password and transport, so the running yamabiko
// cannot move between them. Asked to switch to one, the control plane records
// it as the node to start on and answers that this waits for a restart.
func TestSwitchToAConfiguredNodeWaitsForARestart(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "yamabiko.toml")
	cfg := "tun-addr = \"10.9.0.2/24\"\nactive = \"n1\"\nnodes = [\"tsubasa://a@198.51.100.1:443#n1\", \"tsubasa://b@198.51.100.2:443#n2\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	tr := &fakeControlTransport{}
	// As yamabiko runs with nodes: the one it started on is its only exit.
	stop, err := runControl(addr, tr, []string{"n1"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	post := func(exit string) (int, string) {
		t.Helper()
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Post("http://"+addr+"/switch?exit="+exit, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	active := func() string {
		t.Helper()
		d, err := conf.ParseFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateYamabikoDoc(d); err != nil {
			t.Fatal(err)
		}
		return d.Str("active", "")
	}

	code, msg := post("n2")
	if code != http.StatusAccepted || !strings.Contains(msg, `"n2"`) {
		t.Fatalf("switch to a node not running: %d %s, want 202 naming it", code, msg)
	}
	if got := active(); got != "n2" {
		t.Fatalf("active = %q after it, want n2", got)
	}
	if n := tr.switches.Load(); n != 0 {
		t.Fatalf("the running session was switched %d times; it has nowhere to move", n)
	}
	// A name that is neither an exit nor a node changes nothing.
	if code, _ := post("nowhere"); code != http.StatusBadRequest {
		t.Fatalf("unknown name: %d, want 400", code)
	}
	if got := active(); got != "n2" {
		t.Fatalf("active = %q after an unknown name", got)
	}
	// The exit that is running is switched to as before, and nothing is written.
	before, _ := os.ReadFile(cfgPath)
	if code, _ := post("n1"); code != http.StatusOK {
		t.Fatalf("switch to the running exit: %d, want 200", code)
	}
	if after, _ := os.ReadFile(cfgPath); string(after) != string(before) {
		t.Fatal("a live switch rewrote the config")
	}
	if n := tr.switches.Load(); n != 1 {
		t.Fatalf("live switches: %d, want 1", n)
	}
}

// With plain exits there are no nodes to start on: an unknown name is unknown.
func TestSwitchToAnUnknownExitWithoutNodes(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "yamabiko.toml")
	cfg := "password = \"pw\"\ntun-addr = \"10.9.0.2/24\"\nexits = [\"a=198.51.100.1:443\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Post("http://"+addr+"/switch?exit=b", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	drain(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown exit: %d, want 400", resp.StatusCode)
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != cfg {
		t.Fatal("an unknown exit rewrote the config")
	}
}

// The names endpoints, and the rules about names taking effect when the
// config is saved, without a restart.
func TestControlNames(t *testing.T) {
	get := func(addr, path string) (int, string) {
		t.Helper()
		resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Without a desk.
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, "", nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if code, body := get(addr, "/names"); code != http.StatusOK || !strings.Contains(body, `"enabled": false`) {
		t.Fatalf("/names without a desk: %d %s", code, body)
	}
	if code, _ := get(addr, "/names/try?name=example.com"); code != http.StatusNotFound {
		t.Fatalf("/names/try without a desk: %d", code)
	}
	stop()

	cfgPath := filepath.Join(t.TempDir(), "yamabiko.toml")
	cfg := "password = \"pw\"\ntun-addr = \"10.9.0.2/24\"\nexits = [\"a=198.51.100.1:443\"]\n\n[route]\nrules = [\"suffix,example.com,direct\"]\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := conf.ParseFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := nameRules(d, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	desk := names.New(names.Options{Rules: rules})
	addr = freeTCPAddr(t)
	stop, err = runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, desk, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if code, body := get(addr, "/names"); code != http.StatusOK || !strings.Contains(body, `"enabled": true`) || !strings.Contains(body, `"rules": 1`) {
		t.Fatalf("/names: %d %s", code, body)
	}
	if code, body := get(addr, "/status"); code != http.StatusOK || !strings.Contains(body, `"names"`) {
		t.Fatalf("/status does not carry the desk's counters: %s", body)
	}
	try := func(name string) string {
		t.Helper()
		code, body := get(addr, "/names/try?name="+name)
		if code != http.StatusOK {
			t.Fatalf("/names/try %s: %d %s", name, code, body)
		}
		return body
	}
	if body := try("www.example.com"); !strings.Contains(body, `"verdict": "direct"`) || !strings.Contains(body, `"by": "suffix,example.com,direct"`) {
		t.Fatalf("try: %s", body)
	}
	if code, _ := get(addr, "/names/try"); code != http.StatusBadRequest {
		t.Fatalf("/names/try with no name: %d", code)
	}

	// Saved through the form: the new rule holds at once.
	resp, err := http.Get("http://" + addr + "/config/fields")
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&f); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f["route_rules"] = []string{"suffix,example.com,block"}
	body, _ := json.Marshal(f)
	resp, err = http.Post("http://"+addr+"/config/fields", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	note, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(note), "took effect at once") {
		t.Fatalf("save: %d %s", resp.StatusCode, note)
	}
	if body := try("www.example.com"); !strings.Contains(body, `"verdict": "block"`) {
		t.Fatalf("after the save: %s", body)
	}
	// Saved again with the rules as they are: nothing said of them, since
	// nothing about them changed.
	body2, _ := json.Marshal(f)
	resp, err = http.Post("http://"+addr+"/config/fields", "application/json", strings.NewReader(string(body2)))
	if err != nil {
		t.Fatal(err)
	}
	note, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(note), "names") {
		t.Fatalf("a save with the same rules: %d %s", resp.StatusCode, note)
	}
	// Saved as text, with a list that is not there: refused, since yamabiko
	// would not start on it, and nothing changes.
	before, _ := os.ReadFile(cfgPath)
	raw := strings.Replace(cfg, "suffix,example.com,direct", "list,missing.txt,direct", 1)
	resp, err = http.Post("http://"+addr+"/config", "text/plain", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	note, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(note), "missing.txt") {
		t.Fatalf("save with a missing list: %d %s", resp.StatusCode, note)
	}
	if after, _ := os.ReadFile(cfgPath); string(after) != string(before) {
		t.Fatal("a config naming a missing list was written")
	}
	if body := try("www.example.com"); !strings.Contains(body, `"verdict": "block"`) {
		t.Fatalf("a refused save changed the rules: %s", body)
	}
	// The list put beside the file: saved, and in effect at once.
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), "missing.txt"), []byte("example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post("http://"+addr+"/config", "text/plain", strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	note, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(note), "took effect at once") {
		t.Fatalf("save with the list there: %d %s", resp.StatusCode, note)
	}
	if body := try("www.example.com"); !strings.Contains(body, `"verdict": "direct"`) || !strings.Contains(body, "missing.txt") {
		t.Fatalf("after the list: %s", body)
	}
}
