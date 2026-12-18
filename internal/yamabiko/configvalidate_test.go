// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package yamabiko

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/AFK-in-RL/tsubasa/conf"
)

func TestValidateYamabikoDoc(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	base := `
password = "pw"
server = "127.0.0.1:15300"
tun-addr = "10.9.0.2/24"
`
	if err := validateYamabikoDoc(mustDoc(t, base)); err != nil {
		t.Fatalf("base config should validate: %v", err)
	}
	if err := validateYamabikoDoc(mustDoc(t, base+`transport = "faketcp-auto"`+"\n")); err != nil {
		t.Fatalf("faketcp-auto config should validate: %v", err)
	}
	if err := validateYamabikoDoc(mustDoc(t, base+"[fec]\nenabled = true\ntarget = 0.0001\n")); err != nil {
		t.Fatalf("fec target should validate: %v", err)
	}
	for name, extra := range map[string]string{
		"name and address rules together": "[route]\nrules = [\"cidr,8.8.8.0/24,direct\", \"suffix,example.com,direct\", \"domain,ads.example,block\", \"keyword,cdn,proxy\", \"list,cn.txt,direct\"]\n",
		"names written out":               "[names]\nenabled = true\nauto = true\ndomestic = [\"223.5.5.5\"]\nprobe = [\"8.8.8.8\"]\nsubnet = \"101.80.0.0/16\"\n",
		"names off, nobody to ask":        "[names]\nenabled = false\ndomestic = []\nprobe = []\n",
		"no probes, nobody to probe":      "[names]\nauto = false\nprobe = []\n",
		"a subnet given with host bits":   "[names]\nsubnet = \"101.80.7.9/24\"\n",
	} {
		if err := validateYamabikoDoc(mustDoc(t, base+extra)); err != nil {
			t.Fatalf("%s should validate: %v", name, err)
		}
	}
	for _, c := range []struct {
		name string
		cfg  string
	}{
		{"bad transport", base + `transport = "bogus"` + "\n"},
		{"bad window", base + `window = "560-340"` + "\n"},
		{"bad route rule", base + `
[route]
rules = ["cidr,example.com,proxy"]
`},
		{"bad name rule", base + `
[route]
rules = ["suffix,example.com,smart"]
`},
		{"bad name in a rule", base + `
[route]
rules = ["domain,exa mple.com,direct"]
`},
		{"names subnet too narrow", base + `
[names]
subnet = "101.80.0.0/25"
`},
		{"names subnet too wide", base + `
[names]
subnet = "101.0.0.0/15"
`},
		{"names subnet not IPv4", base + `
[names]
subnet = "2001:db8::/48"
`},
		{"names domestic not IPv4", base + `
[names]
domestic = ["dns.example"]
`},
		{"names domestic empty", base + `
[names]
domestic = []
`},
		{"names probe empty with auto", base + `
[names]
probe = []
`},
		{"names enabled not a bool", base + `
[names]
enabled = "yes"
`},
		{"bad node obfs", `
password = "pw"
nodes = ["tsubasa://pw@127.0.0.1:15300?obfs=bogus#bad"]
tun-addr = "10.9.0.2/24"
`},
		{"bad node faketcp budget", `
nodes = ["tsubasa://pw@127.0.0.1:15300?transport=faketcp&obfs=tls#ft"]
tun-addr = "10.9.0.2/24"
mtu = 80
[fec]
enabled = true
`},
		{"nodes in socks mode", `
password = "pw"
nodes = ["tsubasa://pw@127.0.0.1:15300#n"]
tun-addr = "10.9.0.2/24"
socks-listen = "127.0.0.1:1080"
`},
		{"bad mtu type", strings.Replace(base, `server = "127.0.0.1:15300"`, "mtu = nope\nserver = \"127.0.0.1:15300\"", 1)},
		{"missing tun addr", `password = "pw"` + "\n" + `server = "127.0.0.1:15300"` + "\n"},
		{"network tun address", strings.Replace(base, `tun-addr = "10.9.0.2/24"`, `tun-addr = "10.9.0.0/24"`, 1)},
		{"broadcast tun address", strings.Replace(base, `tun-addr = "10.9.0.2/24"`, `tun-addr = "10.9.0.255/24"`, 1)},
		{"multicast tun address", strings.Replace(base, `tun-addr = "10.9.0.2/24"`, `tun-addr = "224.0.0.1/24"`, 1)},
		{"empty exits does not fall back", base + `exits = []` + "\n"},
		{"negative keepalive", base + `keepalive = "-1s"` + "\n"},
		{"ipv6 tun unsupported", strings.Replace(base, `10.9.0.2/24`, `fd00::2/64`, 1)},
		{"bad direct cidr", base + "[route]\ndirect = [\"not-a-cidr\"]\n"},
		{"bad control address", base + `control = "not-an-address"` + "\n"},
		{"a socks network beyond the private ranges without keys", base + `socks-listen = "0.0.0.0:1080"` + "\n[socks]\nallow = [\"203.0.113.0/24\"]\n"},
		{"a malformed socks key", base + "[socks-keys]\nphone = \"hunter2\"\n"},
		{"a public device needing no socks key", base + "[socks]\nno-key = [\"203.0.113.9\"]\n"},
		{"missing password", strings.Replace(base, `password = "pw"`+"\n", "", 1)},
		{"missing active exit", strings.Replace(base, `server = "127.0.0.1:15300"`, `exits = ["a=127.0.0.1:15300"]`+"\n"+`active = "b"`, 1)},
		{"duplicate exit name", strings.Replace(base, `server = "127.0.0.1:15300"`, `exits = ["a=127.0.0.1:15300", "a=127.0.0.2:15300"]`, 1)},
		{"missing active node", `nodes = ["tsubasa://pw@127.0.0.1:15300#n"]` + "\n" + `active = "missing"` + "\n" + `tun-addr = "10.9.0.2/24"` + "\n"},
		{"duplicate node name", `nodes = ["tsubasa://pw@127.0.0.1:15300#n", "tsubasa://pw@127.0.0.2:15300#n"]` + "\n" + `tun-addr = "10.9.0.2/24"` + "\n"},
		{"unknown key", base + `fec-enabld = true` + "\n"},
		{"unspecified tun", strings.Replace(base, `10.9.0.2/24`, `0.0.0.0/0`, 1)},
		{"array for scalar", base + `transport = ["udp"]` + "\n"},
		{"competitive cc without cc", base + "[cc]\ncompete = true\n"},
		{"fec target not a number", base + "[fec]\ntarget = lots\n"},
		{"fec target out of range", base + "[fec]\ntarget = 1.5\n"},
		{"negative fec target", base + "[fec]\ntarget = -0.001\n"},
		{"fec harq not a bool", base + "[fec]\nharq = maybe\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := validateYamabikoDoc(mustDoc(t, c.cfg)); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestValidateSocksModeAllowsDefaultInnerAddress(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	d, err := conf.Parse([]byte(`
password = "pw"
server = "127.0.0.1:15300"
socks-listen = "127.0.0.1:1080"
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateYamabikoDoc(d); err != nil {
		t.Fatalf("SOCKS config without tun-addr: %v", err)
	}
}

func TestExampleConfigsValidate(t *testing.T) {
	t.Setenv("TSUBASA_PASSWORD", "")
	for _, path := range []string{"../../yamabiko.example.toml", "../../deploy/yamabiko.toml.example"} {
		t.Run(path, func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			d, err := conf.Parse(b)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := validateYamabikoDoc(d); err != nil {
				t.Fatalf("semantic validation: %v", err)
			}
		})
	}
}

func TestControlRejectsSemanticallyInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + string(os.PathSeparator) + "yamabiko.toml"
	valid := []byte(`
password = "pw"
server = "127.0.0.1:15300"
tun-addr = "10.9.0.2/24"
`)
	if err := os.WriteFile(cfgPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a", "b"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	resp, err := postText("http://"+addr+"/config", `
password = "pw"
server = "127.0.0.1:15300"
tun-addr = "10.9.0.2/24"
transport = "bogus"
`)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("POST /config status = %d, want 400", resp.StatusCode)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(valid) {
		t.Fatalf("invalid POST changed config:\n%s", got)
	}
}

func TestControlFieldsDoesNotOverwriteUnreadableConfig(t *testing.T) {
	cfgPath := t.TempDir() + string(os.PathSeparator) + "yamabiko.toml"
	original := []byte("password = \"secret\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := http.Post("http://"+addr+"/config/fields", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("unreadable config was overwritten: %q", got)
	}
}

func TestControlFieldsRejectsUnknownJSONField(t *testing.T) {
	cfgPath := t.TempDir() + string(os.PathSeparator) + "yamabiko.toml"
	original := []byte("password = \"secret\"\nserver = \"127.0.0.1:15300\"\ntun-addr = \"10.9.0.2/24\"\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeTCPAddr(t)
	stop, err := runControl(addr, &fakeControlTransport{}, []string{"a"}, cfgPath, nil, nil, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	resp, err := http.Post("http://"+addr+"/config/fields", "application/json", strings.NewReader(`{"typo_field": true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(original) {
		t.Fatalf("unknown JSON field changed config:\n%s", got)
	}
}

func postText(url, body string) (*http.Response, error) {
	return http.Post(url, "text/plain", strings.NewReader(body))
}
