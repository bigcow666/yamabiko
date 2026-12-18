// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The panel makes a key for a device and revokes it; the config keeps its
// other lines and comments, and a key's name cannot be one already there.
func TestControlManagesDeviceKeys(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	cfg := filepath.Join(t.TempDir(), "yb.toml")
	orig := "# my config\npassword = \"pw\"\nserver = \"127.0.0.1:15300\"\nsocks-listen = \"0.0.0.0:1080\" # for the house\n"
	if err := os.WriteFile(cfg, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfg, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c := &http.Client{Timeout: 5 * time.Second}
	do := func(method, q string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+"/socks/keys"+q, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m
	}
	names := func(m map[string]any) []string {
		var out []string
		for _, k := range m["keys"].([]any) {
			out = append(out, k.(map[string]any)["name"].(string))
		}
		return out
	}

	code, m := do(http.MethodPost, "?name=phone")
	if code != 200 || strings.Join(names(m), ",") != "phone" {
		t.Fatalf("make phone: %d %v", code, m)
	}
	if code, _ := do(http.MethodPost, "?name=phone"); code != 400 {
		t.Fatalf("a second phone: %d", code)
	}
	if code, _ := do(http.MethodPost, "?name=bad%20name"); code != 400 {
		t.Fatalf("a name with a space: %d", code)
	}
	_, m = do(http.MethodPost, "?name=tv")
	if strings.Join(names(m), ",") != "phone,tv" {
		t.Fatalf("keys %v", names(m))
	}
	text, _ := os.ReadFile(cfg)
	if !strings.HasPrefix(string(text), orig) || strings.Count(string(text), "yb_") != 2 {
		t.Fatalf("config after two keys:\n%s", text)
	}
	code, m = do(http.MethodDelete, "?name=phone")
	if code != 200 || strings.Join(names(m), ",") != "tv" {
		t.Fatalf("revoke phone: %d %v", code, m)
	}
	if code, _ := do(http.MethodDelete, "?name=phone"); code != 400 {
		t.Fatalf("revoke it again: %d", code)
	}
	text, _ = os.ReadFile(cfg)
	if !strings.HasPrefix(string(text), orig) || strings.Contains(string(text), "phone") || strings.Count(string(text), "yb_") != 1 {
		t.Fatalf("config after revoking phone:\n%s", text)
	}
	// The QR code of a link, when this machine has a LAN address to give.
	resp, err := c.Get("http://" + addr + "/socks/qr?name=tv&i=0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(lanAddrs()) > 0 && (resp.StatusCode != 200 || !strings.HasPrefix(string(b), "\x89PNG")) {
		t.Fatalf("QR: %d, %d bytes", resp.StatusCode, len(b))
	}
	if resp, err := c.Get("http://" + addr + "/socks/qr?name=phone&i=0"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Fatalf("QR of a revoked key: %d", resp.StatusCode)
		}
	}
}

// A link names an address on a network other devices share: not a tunnel's
// adapter, not an adapter that is not connected.
func TestLANInterface(t *testing.T) {
	for _, c := range []struct {
		name  string
		flags net.Flags
		mac   bool
		want  bool
	}{
		{"ethernet, connected", net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning, true, true},
		{"wi-fi, not connected", net.FlagBroadcast | net.FlagMulticast, true, false},
		{"ethernet, no cable", net.FlagUp | net.FlagBroadcast | net.FlagMulticast, true, false},
		{"a tunnel's adapter on Windows", net.FlagUp | net.FlagRunning, false, false},
		{"a tunnel's adapter on Linux", net.FlagUp | net.FlagPointToPoint | net.FlagMulticast | net.FlagRunning, false, false},
		{"tsubasa's adapter on FreeBSD, a broadcast one", net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning, false, false},
		{"loopback", net.FlagUp | net.FlagLoopback | net.FlagRunning, false, false},
		{"a point-to-point link with a hardware address", net.FlagUp | net.FlagBroadcast | net.FlagPointToPoint | net.FlagRunning, true, false},
	} {
		if got := lanInterface(c.flags, c.mac); got != c.want {
			t.Errorf("%s (%v, hardware address %v): %v, want %v", c.name, c.flags, c.mac, got, c.want)
		}
	}
}
