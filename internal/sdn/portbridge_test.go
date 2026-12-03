package sdn

import (
	"strings"
	"testing"
)

func portBridgeSample() *Config {
	c := &Config{Settings: Settings{Mode: "router"}, Interfaces: []Interface{
		{ID: "ifwan001", Name: "WAN", Kind: "physical", Device: "eth9", Role: "wan", IPv4Mode: "dhcp"},
		{ID: "if2nodes", Name: "2nodes-link", Kind: "physical", Device: "enp4s0f1", Role: "lan", IPv4Mode: "dhcp", MTU: 9000, AllowVMs: true},
	}}
	c.Normalize()
	return c
}

// A network port with "Allow VMs": its bridge carries the address and the
// traffic; the block goes right after the port's own stanza.
func TestPortBridge_RenderAndSplice(t *testing.T) {
	c := portBridgeSample()
	in := c.Interfaces[1]
	if !in.PortBridged() || in.L3Device() != "br-enp4s0f1" || in.BridgeDevice != "br-enp4s0f1" {
		t.Fatalf("%+v l3 %s", in, in.L3Device())
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	file := "auto lo\niface lo inet loopback\n\nauto enp4s0f1\niface enp4s0f1 inet manual\n\nauto eth9\niface eth9 inet dhcp\n"
	out := SpliceOwned(file, c.Interfaces)
	want := "iface enp4s0f1 inet manual\n\n" + BlockStart + " id=if2nodes device=br-enp4s0f1\nauto br-enp4s0f1\niface br-enp4s0f1 inet dhcp\n" +
		"    pre-up ip link set enp4s0f1 mtu 9000\n    pre-up ip link set enp4s0f1 up\n    bridge_ports enp4s0f1\n"
	if !strings.Contains(out, want) || !strings.Contains(out, "    mtu 9000\n") || !strings.Contains(out, "    bridge_hw enp4s0f1\n") {
		t.Fatalf("block:\n%s", out)
	}
	if strings.Index(out, "br-enp4s0f1") > strings.Index(out, "iface eth9") {
		t.Fatalf("the bridge must come right after its port:\n%s", out)
	}
	if SpliceOwned(out, nil) != file {
		t.Fatalf("not reversible:\n%s", SpliceOwned(out, nil))
	}
	if got := strings.Join(OwnedIfaces(out), ","); got != "br-enp4s0f1" {
		t.Fatalf("owned %s", got)
	}
	got, err := Compile(c, testEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `iifname "br-enp4s0f1" jump`) || strings.Contains(got, `iifname "enp4s0f1" jump`) {
		t.Fatalf("the rules must see the bridge:\n%s", chainBody(got, "input"))
	}
	// Disabled: no block.
	c.Interfaces[1].Disabled = true
	if SpliceOwned(file, c.Interfaces) != file {
		t.Fatal("a disabled port keeps no bridge")
	}
}

func TestPortBridge_Validate(t *testing.T) {
	c := portBridgeSample()
	c.Interfaces = append(c.Interfaces, Interface{ID: "ifbr0001", Name: "Bridge", Kind: "bridge", Device: "vmbr0", Role: "lan", IPv4Mode: "none", AllowVMs: true})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "a VLAN or a network port only") {
		t.Fatalf("bridge: %v", err)
	}
	c = portBridgeSample()
	c.Interfaces = append(c.Interfaces, Interface{ID: "ifppp001", Name: "PPP", Kind: "pppoe", Parent: "enp4s0f1", Role: "wan", PPPoEUser: "u", PPPoEPassword: "p"})
	c.Normalize()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot also carry a PPPoE link") {
		t.Fatalf("pppoe: %v", err)
	}
	// A device already named like the bridge.
	c = portBridgeSample()
	c.Interfaces = append(c.Interfaces, Interface{ID: "ifbr0002", Name: "B", Kind: "bridge", Device: "br-enp4s0f1", Role: "lan", IPv4Mode: "none"})
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("clash: %v", err)
	}
}

// The management port carrying VMs: anti-lockout follows its bridge.
func TestPortBridge_AntiLockout(t *testing.T) {
	c := portBridgeSample()
	c.Settings.MgmtInterface, c.Settings.AntiLockout = "enp4s0f1", true
	got, err := Compile(c, testEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `iifname "br-enp4s0f1" tcp dport`) || strings.Contains(got, `iifname "enp4s0f1" tcp dport`) {
		t.Fatalf("anti-lockout:\n%s", chainBody(got, "input"))
	}
	if s := SafeModeRuleset(c, testEnv); !strings.Contains(s, `iifname "br-enp4s0f1" tcp dport`) {
		t.Fatalf("safe mode:\n%s", s)
	}
}
