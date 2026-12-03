package system

import (
	"strings"
	"testing"
)

// IPv4-only: every stanza ZNAS writes outside the Firewall turns IPv6 off.
func TestStanzasTurnIPv6Off(t *testing.T) {
	np := renderInterfacesFile([]liveDeviceSnapshot{{Name: "enp5s0", IsDHCP: true}, {Name: "enp6s0", IPv4: "10.0.0.2/24", Gateway: "10.0.0.1"}})
	for _, d := range []string{"enp5s0", "enp6s0"} {
		if !strings.Contains(np, "net/ipv6/conf/"+d+"/disable_ipv6=1 || true") {
			t.Fatalf("netplan migration, %s:\n%s", d, np)
		}
	}
	if strings.Contains(np, "conf/lo/") {
		t.Fatal("loopback is left alone")
	}
	br := rewriteInterfacesForBridges("auto lo\niface lo inet loopback\n\nauto enp5s0\niface enp5s0 inet dhcp\n",
		[]bridgeCandidate{{NIC: "enp5s0", Bridge: "vmbr0", IsDHCP: true}})
	for _, d := range []string{"enp5s0", "vmbr0"} {
		if strings.Count(br, "net/ipv6/conf/"+d+"/disable_ipv6=1") != 1 {
			t.Fatalf("bridge step, %s:\n%s", d, br)
		}
	}
	st := rewriteIfaceStanzaStatic("auto enp5s0\niface enp5s0 inet dhcp\n", "enp5s0", "10.0.0.2/24", "10.0.0.1", nil)
	if strings.Count(st, "net/ipv6/conf/enp5s0/disable_ipv6=1") != 1 {
		t.Fatalf("static IP:\n%s", st)
	}
	if got := ipv6OffLine("eth0.100"); got != "    post-up sysctl -q -w net/ipv6/conf/eth0.100/disable_ipv6=1 || true\n" {
		t.Fatalf("%q", got)
	}
}

// Interfaces configured before ZNAS was IPv4-only: each IPv4 stanza gets
// the IPv6-off line once; the Firewall's blocks, loopback and PPPoE do not.
func TestAddIPv6OffLines(t *testing.T) {
	in := "source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\nauto enp5s0\niface enp5s0 inet manual\n\n" +
		"auto vmbr0\niface vmbr0 inet static\n    address 10.0.0.2/24\n    bridge_ports enp5s0\n    bridge_fd 0\n\n" +
		"# znas-sdn-start id=x device=br-enp6s0\nauto br-enp6s0\niface br-enp6s0 inet dhcp\n    bridge_ports enp6s0\n# znas-sdn-end\n\n" +
		"auto enp7s0\niface enp7s0 inet dhcp\n    post-up sysctl -w net.ipv6.conf.enp7s0.disable_ipv6=1\n" +
		"iface enp7s0 inet6 auto\n\nauto ppp0\niface ppp0 inet ppp\n    provider x\n"
	out, devs := addIPv6OffLines(in)
	for _, d := range []string{"enp5s0", "vmbr0"} {
		if strings.Count(out, "net/ipv6/conf/"+d+"/disable_ipv6=1") != 1 {
			t.Fatalf("%s:\n%s", d, out)
		}
	}
	if strings.Contains(out, "conf/lo/") || strings.Contains(out, "conf/br-enp6s0/") || strings.Contains(out, "conf/ppp0/") || strings.Count(out, "enp7s0/disable") != 0 {
		t.Fatalf("touched what it must not:\n%s", out)
	}
	if !strings.Contains(out, "    bridge_fd 0\n    post-up sysctl -q -w net/ipv6/conf/vmbr0/disable_ipv6=1 || true\n\n# znas-sdn-start") {
		t.Fatalf("the line goes at the end of its stanza:\n%s", out)
	}
	if again, _ := addIPv6OffLines(out); again != out {
		t.Fatal("not idempotent")
	}
	if got := strings.Join(devs, ","); got != "enp5s0,vmbr0,enp6s0,br-enp6s0,enp7s0" {
		t.Fatalf("devs %s", got)
	}
}
