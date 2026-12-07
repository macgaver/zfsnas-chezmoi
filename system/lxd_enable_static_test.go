package system

import (
	"strings"
	"testing"
)

// A static IP set on the appliance's bridge (before enabling virtualization)
// must keep the bridge's own options: without bridge_ports, vmbr0 cannot be
// created at the next boot and the server is offline.
func TestRewriteIfaceStanzaStaticKeepsBridgeOptions(t *testing.T) {
	in := `auto lo
iface lo inet loopback

auto enp5s0
iface enp5s0 inet manual
    post-up sysctl -q -w net/ipv6/conf/enp5s0/disable_ipv6=1 || true

auto vmbr0
iface vmbr0 inet dhcp
    bridge_ports enp5s0
    bridge_stp off
    bridge_fd 0
    post-up sysctl -q -w net/ipv6/conf/vmbr0/disable_ipv6=1 || true
`
	out := rewriteIfaceStanzaStatic(in, "vmbr0", "192.168.2.174/24", "192.168.2.1", []string{"192.168.2.1"})
	for _, want := range []string{
		"iface vmbr0 inet static",
		"    address 192.168.2.174/24",
		"    gateway 192.168.2.1",
		"    dns-nameservers 192.168.2.1",
		"    bridge_ports enp5s0",
		"    bridge_stp off",
		"    bridge_fd 0",
		"iface enp5s0 inet manual",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "inet dhcp") {
		t.Errorf("dhcp stanza left behind:\n%s", out)
	}
	if n := strings.Count(out, "net/ipv6/conf/vmbr0/disable_ipv6"); n != 1 {
		t.Errorf("IPv6-off line for vmbr0 appears %d times, want 1:\n%s", n, out)
	}
	if n := strings.Count(out, "auto vmbr0"); n != 1 {
		t.Errorf("auto vmbr0 appears %d times, want 1:\n%s", n, out)
	}
}

// Re-running on an already-static stanza replaces the old address.
func TestRewriteIfaceStanzaStaticReplacesAddress(t *testing.T) {
	in := "auto vmbr0\niface vmbr0 inet static\n    address 10.0.0.5/24\n    gateway 10.0.0.1\n    bridge_ports eno1\n"
	out := rewriteIfaceStanzaStatic(in, "vmbr0", "10.0.0.9/24", "10.0.0.1", nil)
	if strings.Contains(out, "10.0.0.5") || !strings.Contains(out, "address 10.0.0.9/24") || !strings.Contains(out, "bridge_ports eno1") {
		t.Errorf("unexpected rewrite:\n%s", out)
	}
}
