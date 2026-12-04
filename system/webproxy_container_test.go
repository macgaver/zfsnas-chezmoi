package system

import (
	"archive/tar"
	"bytes"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestWebProxyTar(t *testing.T) {
	files := map[string]string{
		"main.conf":            "events {}\n",
		"servers/photos.conf":  "server {}\n",
		"auth/photos.htpasswd": "anna:$6$x$y\n",
	}
	b, err := webProxyTar(files)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(b))
	got := map[string]int64{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[h.Name] = h.Mode
		if h.Typeflag == tar.TypeReg {
			body, _ := io.ReadAll(tr)
			if string(body) != files[h.Name] {
				t.Errorf("%s: content %q", h.Name, body)
			}
		}
	}
	if got["auth/photos.htpasswd"] != 0640 {
		t.Errorf("htpasswd mode %o, want 0640", got["auth/photos.htpasswd"])
	}
	if got["main.conf"] != 0644 || got["servers/"] == 0 {
		t.Errorf("unexpected entries: %v", got)
	}
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "servers/../../x"} {
		if _, err := webProxyTar(map[string]string{bad: "x"}); err == nil {
			t.Errorf("path %q must be refused", bad)
		}
	}
}

func TestWebProxyNewGenIsRenderable(t *testing.T) {
	// The generation name must pass internal/webproxy's own check.
	re := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	g := WebProxyNewGen(time.Date(2026, 12, 1, 3, 4, 5, 678e6, time.UTC))
	if g != "g20261201-030405-678" || !re.MatchString(g) {
		t.Fatalf("gen %q", g)
	}
	if WebProxyNewGen(time.Now()) == WebProxyNewGen(time.Now().Add(time.Second)) {
		t.Fatal("generations must differ over time")
	}
}

func TestIsSystemInstance(t *testing.T) {
	if !IsSystemInstance(map[string]string{"user.zfsnas.system": "webproxy"}) {
		t.Error("proxy container must be a system instance")
	}
	if IsSystemInstance(map[string]string{"user.zfsnas.tags": "system"}) {
		t.Error("a tag alone (user-settable) must not make an instance a system one")
	}
}

func TestIsPrivateOrULA(t *testing.T) {
	for s, want := range map[string]bool{
		"192.168.2.10": true, "10.43.222.1": true, "172.16.5.1": true, "100.64.1.1": true,
		"fd00:1::5": true, "203.0.113.7": false, "2001:db8::1": false, "8.8.8.8": false,
	} {
		if got := isPrivateOrULA(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v, want %v", s, got, want)
		}
	}
}

func TestPublicIPv4(t *testing.T) {
	pub := publicIPv4()
	in := func(s string) bool {
		a := netip.MustParseAddr(s)
		for _, p := range pub {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "151.101.2.132", "99.79.16.64", "223.255.255.255", "11.0.0.1", "172.32.0.1", "192.169.0.1"} {
		if !in(s) {
			t.Errorf("%s should be public", s)
		}
	}
	for _, s := range []string{"10.43.222.1", "192.168.2.3", "172.16.0.1", "172.31.255.255", "100.64.1.1", "127.0.0.1", "169.254.169.254", "224.0.0.1", "0.1.2.3"} {
		if in(s) {
			t.Errorf("%s must not be public", s)
		}
	}
	if len(pub) > 64 {
		t.Errorf("complement should stay small, got %d prefixes", len(pub))
	}
	// No overlaps.
	for i := range pub {
		for j := i + 1; j < len(pub); j++ {
			if pub[i].Overlaps(pub[j]) {
				t.Errorf("%s overlaps %s", pub[i], pub[j])
			}
		}
	}
}

func TestWebProxyACLRulesAllowOnly(t *testing.T) {
	in, eg := webProxyACLRules([]netip.AddrPort{netip.MustParseAddrPort("10.121.167.132:8080"), netip.MustParseAddrPort("10.121.167.132:8080")},
		netip.MustParseAddr("10.121.167.1"))
	for _, r := range append(in, eg...) {
		if r["action"] != "allow" {
			t.Fatalf("Incus applies reject before allow regardless of order: only allow rules may be used, got %v", r)
		}
	}
	if eg[0]["destination"] != "10.121.167.132" || eg[0]["destination_port"] != "8080" || len(eg) != 5 {
		t.Errorf("targets/DNS/DHCP/internet rules wrong: %v", eg)
	}
	// The lease must be renewable: unicast to the host and the rebind
	// broadcast, both from the leased address.
	dhcp := false
	for _, r := range eg {
		if r["protocol"] == "udp" && r["destination_port"] == "67" && r["destination"] == "10.121.167.1,255.255.255.255" {
			dhcp = true
		}
	}
	if !dhcp {
		t.Errorf("no DHCP renewal rule: %v", eg)
	}
	y := webProxyACLYAML(in, eg)
	if !strings.Contains(y, "egress:\n- state: enabled\n  action: \"allow\"") {
		t.Errorf("yaml shape: %s", y)
	}
}
