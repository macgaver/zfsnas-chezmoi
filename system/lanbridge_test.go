package system

import (
	"strings"
	"testing"
)

// The appliance's first-boot file when the port had no link at that moment.
const lanBridgeFixture = `# generated
auto lo
iface lo inet loopback

auto eno1
iface eno1 inet dhcp
    post-up sysctl -q -w net/ipv6/conf/eno1/disable_ipv6=1 || true

auto eno2
iface eno2 inet dhcp
    post-up sysctl -q -w net/ipv6/conf/eno2/disable_ipv6=1 || true
`

func TestNextVMBrName(t *testing.T) {
	if got := nextVMBrName(lanBridgeFixture, map[string]bool{"lo": true}); got != "vmbr0" {
		t.Fatalf("got %s", got)
	}
	content := lanBridgeFixture + "\nauto vmbr0\niface vmbr0 inet manual\n"
	if got := nextVMBrName(content, map[string]bool{"vmbr1": true}); got != "vmbr2" {
		t.Fatalf("got %s, want vmbr2 (vmbr0 in file, vmbr1 live)", got)
	}
}

func TestBuildLANBridgeFileStatic(t *testing.T) {
	p := LANBridgePlan{NIC: "eno1", Bridge: "vmbr0", Mode: "static",
		Address: "192.168.1.50/24", Gateway: "192.168.1.1", DNS: []string{"192.168.1.1"}}
	out, err := buildLANBridgeFile(lanBridgeFixture, p, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"auto eno1\niface eno1 inet manual\n",
		"auto vmbr0\niface vmbr0 inet static\n    address 192.168.1.50/24\n    gateway 192.168.1.1\n    dns-nameservers 192.168.1.1\n",
		"    bridge_ports eno1\n",
		"net/ipv6/conf/vmbr0/disable_ipv6=1",
		"auto eno2\niface eno2 inet dhcp\n", // the other port is untouched
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "iface eno1 inet dhcp") {
		t.Errorf("the port kept its own DHCP stanza:\n%s", out)
	}
	if strings.Contains(out, "hwaddress") || strings.Contains(out, "vlan-aware") {
		t.Errorf("kernel 7 shape expected:\n%s", out)
	}
	if strings.Count(out, "net/ipv6/conf/vmbr0/") != 1 {
		t.Errorf("ipv6 line duplicated:\n%s", out)
	}
	if got := parseHostBridgeConfig([]byte(out), "vmbr0"); got.Mode != "static" || got.Address != "192.168.1.50/24" || len(got.Ports) != 1 {
		t.Errorf("editor reads back %+v", got)
	}
}

func TestBuildLANBridgeFileDHCPAndManual(t *testing.T) {
	p := LANBridgePlan{NIC: "eno2", Bridge: "vmbr1", Mode: "dhcp"}
	out, err := buildLANBridgeFile(lanBridgeFixture, p, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "auto vmbr1\niface vmbr1 inet dhcp\n") || !strings.Contains(out, "iface eno2 inet manual") {
		t.Errorf("dhcp:\n%s", out)
	}
	p.Mode = "manual"
	out, err = buildLANBridgeFile(lanBridgeFixture, p, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "iface vmbr1 inet manual") || strings.Contains(out, "address ") {
		t.Errorf("manual:\n%s", out)
	}
}

func TestLANBridgeScriptOrder(t *testing.T) {
	s := lanBridgeScript(LANBridgePlan{NIC: "eno1", Bridge: "vmbr0", Mode: "static"}, "/x.new", "/x.bak", "")
	down := strings.Index(s, "ifdown --force 'eno1'")
	cp := strings.Index(s, "cp '/x.new'")
	if down < 0 || cp < 0 || down > cp {
		t.Fatalf("the port must go down before the new file is installed:\n%s", s)
	}
	if !strings.Contains(s, "cp '/x.bak'") {
		t.Fatalf("no rollback:\n%s", s)
	}
}

func TestPickOtherDefault(t *testing.T) {
	rs := []ipRouteEntry{{Dst: "default", Gateway: "192.168.1.1", Dev: "eno1"}}
	if got := pickOtherDefault(rs, "eno1"); got != "" {
		t.Fatalf("own route counted: %q", got)
	}
	rs = append(rs, ipRouteEntry{Dst: "default", Gateway: "10.0.0.1", Dev: "vmbr0"})
	if got := pickOtherDefault(rs, "eno1"); got != "vmbr0" {
		t.Fatalf("got %q", got)
	}
}
