package system

import (
	"fmt"
	"strings"
	"testing"

	"zfsnas/internal/webproxy"
)

func pubsString(p []wpPub) string {
	s := ""
	for _, x := range p {
		s += fmt.Sprintf("%s:%d>%d ", x.IP, x.HostPort, x.CtPort)
	}
	return s
}

func TestWebProxyPubs(t *testing.T) {
	c := &webproxy.Config{Enabled: true}
	if got := pubsString(webProxyPubs(c, "192.168.2.3")); got != "192.168.2.3:443>443 192.168.2.3:80>80 " {
		t.Errorf("automatic: %s", got)
	}
	c.Settings.ListenIPs = []string{"192.168.2.254", "10.30.0.1"}
	c.Settings.HTTPSPort, c.Settings.HTTPPort = 9443, 980
	if got := pubsString(webProxyPubs(c, "192.168.2.3")); got != "192.168.2.254:9443>443 192.168.2.254:980>80 10.30.0.1:9443>443 10.30.0.1:980>80 " {
		t.Errorf("chosen: %s", got)
	}
	// Only an internet interface: no address device at all.
	c.Settings.ListenIPs, c.Settings.ListenIfaces = nil, []string{"pppoe0"}
	if got := webProxyPubs(c, "192.168.2.3"); len(got) != 0 {
		t.Errorf("interface only: %s", pubsString(got))
	}
	// Local DNS addresses always get the standard ports too.
	c.Settings.LocalDNS = []webproxy.LocalDNSTarget{{Interface: "lan", IP: "192.168.2.254"}}
	if got := pubsString(webProxyPubs(c, "x")); got != "192.168.2.254:443>443 192.168.2.254:80>80 192.168.2.254:9443>443 192.168.2.254:980>80 " {
		t.Errorf("local dns: %s", got)
	}
}

func TestWebProxyFirewallForwards(t *testing.T) {
	c := &webproxy.Config{Enabled: true}
	if f := webProxyFirewallForwards(c, "10.1.1.5"); f != nil {
		t.Errorf("no interface chosen: %v", f)
	}
	c.Settings.ListenIfaces = []string{"pppoe0"}
	c.Settings.HTTPSPort = 9443
	f := webProxyFirewallForwards(c, "10.1.1.5")
	if len(f) != 2 || f[0].SourcePort != 9443 || f[0].TargetPort != 443 || f[1].SourcePort != 80 || f[1].TargetPort != 80 ||
		f[0].TargetAddr != "10.1.1.5" || len(f[0].Interfaces) != 1 || f[0].Interfaces[0] != "pppoe0" {
		t.Errorf("forwards: %+v", f)
	}
	c.Enabled = false
	if webProxyFirewallForwards(c, "10.1.1.5") != nil {
		t.Error("proxy off: forwards removed")
	}
}

func TestListenSettingsValidation(t *testing.T) {
	c := &webproxy.Config{Settings: webproxy.Settings{HTTPSPort: 8080, HTTPPort: 8080, ListenIPs: []string{"x", "10.0.0.1", "10.0.0.1"}}}
	err := webproxy.Validate(c)
	for _, want := range []string{"different ports", "not an IPv4", "listed twice"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}

