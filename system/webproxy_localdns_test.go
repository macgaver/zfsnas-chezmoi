package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webproxy"
)

func TestWebProxyIfaceIPs(t *testing.T) {
	in := sdn.Interface{ID: "lan", Device: "eth1", IPv4Mode: "static", IPv4: "192.168.2.3/24",
		VirtualIPs: []sdn.VirtualIP{{Address: "192.168.2.250"}, {Address: "192.168.2.3"}}}
	got := webProxyIfaceIPs(in, func(string) []string { return []string{"192.168.2.3", "10.9.9.9", "fe80::1"} })
	if strings.Join(got, ",") != "192.168.2.3,192.168.2.250,10.9.9.9" {
		t.Fatalf("got %v", got)
	}
	dhcp := sdn.Interface{ID: "w", Device: "eth0", IPv4Mode: "dhcp"}
	if got := webProxyIfaceIPs(dhcp, func(string) []string { return []string{"100.64.1.2"} }); len(got) != 1 || got[0] != "100.64.1.2" {
		t.Fatalf("dhcp: %v", got)
	}
}

func TestWebProxyLocalDNSText(t *testing.T) {
	c := &webproxy.Config{Enabled: true,
		Hosts:    []webproxy.Host{{FQDN: "photos.example.com", Aliases: []string{"pics.example.com"}, Enabled: true}, {FQDN: "off.example.com"}},
		Settings: webproxy.Settings{LocalDNS: []webproxy.LocalDNSTarget{{Interface: "lan", IP: "192.168.2.3"}, {Interface: "iot", IP: "10.20.0.1"}}}}
	txt := webProxyLocalDNSText(c, "")
	for _, want := range []string{"192.168.2.3 photos.example.com pics.example.com\n", "10.20.0.1 photos.example.com pics.example.com\n"} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q in:\n%s", want, txt)
		}
	}
	if strings.Contains(txt, "off.example.com") {
		t.Error("a disabled address is published")
	}
	if d := webProxyLocalDNSText(c, "10.156.105.20"); strings.Count(d, "10.156.105.20 ") != 1 || strings.Contains(d, "192.168.2.3") {
		t.Errorf("direct address: %s", d)
	}
	c.Settings.LocalDNS = nil
	if webProxyLocalDNSText(c, "") != "" {
		t.Error("nothing chosen: no file")
	}
	c.Settings.LocalDNS = []webproxy.LocalDNSTarget{{Interface: "lan", IP: "192.168.2.3"}}
	c.Enabled = false
	if webProxyLocalDNSText(c, "") != "" {
		t.Error("Web Proxy off: no file")
	}
}

// The DHCP supervisor copies the Web Proxy's file into the DNS hosts
// folder, keeps it (it is no network's), and removes it when it goes.
func TestSDNDHCPSupervisorWebProxyHosts(t *testing.T) {
	dir := t.TempDir()
	confDir, hostsDir := filepath.Join(dir, "dhcp.d"), filepath.Join(dir, "hosts.d")
	_ = os.MkdirAll(confDir, 0755)
	_ = os.MkdirAll(hostsDir, 0755)
	src := filepath.Join(dir, "webproxy.hosts")
	_ = os.WriteFile(src, []byte("192.168.2.3 photos.example.com\n"), 0644)
	s := &sdnDHCPSup{confDir: confDir, hostsDir: hostsDir, statusPath: filepath.Join(dir, "st.json"), webProxyHosts: src,
		children: map[string]*sdnDHCPChild{}, start: func(id, path string) (sdnDHCPProc, error) { return &fakeDHCPProc{done: make(chan error)}, nil }}
	s.sync(time.Unix(1800000000, 0))
	s.sync(time.Unix(1800000002, 0))
	if b, _ := os.ReadFile(filepath.Join(hostsDir, sdnWebProxyHostsRun)); string(b) != "192.168.2.3 photos.example.com\n" {
		t.Fatalf("copy: %q", b)
	}
	_ = os.Remove(src)
	s.sync(time.Unix(1800000004, 0))
	if _, err := os.Stat(filepath.Join(hostsDir, sdnWebProxyHostsRun)); !os.IsNotExist(err) {
		t.Fatal("kept after the Web Proxy removed its file")
	}
}

func TestLocalDNSValidation(t *testing.T) {
	c := &webproxy.Config{Settings: webproxy.Settings{LocalDNS: []webproxy.LocalDNSTarget{{Interface: "lan", IP: "fe80::1"}, {Interface: "lan", IP: "192.168.2.3"}}}}
	err := webproxy.Validate(c)
	if err == nil || !strings.Contains(err.Error(), "not an IPv4") || !strings.Contains(err.Error(), "each network once") {
		t.Fatalf("got %v", err)
	}
}
