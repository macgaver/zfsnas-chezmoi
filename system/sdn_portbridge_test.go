package system

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"zfsnas/internal/sdn"
)

// portBridgeEnv: enp5s0 (labBase's LAN, DHCP) in a fixture interfaces file,
// readdressing recorded instead of run.
func portBridgeEnv(t *testing.T) (*recorder, string, *[]HostBridgeConfig) {
	rec, dir := sdnTestEnv(t)
	_ = os.WriteFile(hostInterfacesPath, []byte("auto lo\niface lo inet loopback\n\nauto enp5s0\niface enp5s0 inet dhcp\n"), 0644)
	var set []HostBridgeConfig
	old := sdnSetAddressing
	sdnSetAddressing = func(c HostBridgeConfig) error {
		set = append(set, c)
		rec.cmds = append(rec.cmds, "readdress "+c.Name+" "+c.Mode)
		// What the host-bridge editor does to the stanza's header.
		re := regexp.MustCompile(`(?m)^iface ` + c.Name + ` inet \S+$`)
		b := re.ReplaceAll(mustRead(hostInterfacesPath), []byte("iface "+c.Name+" inet "+c.Mode))
		return os.WriteFile(hostInterfacesPath, b, 0644)
	}
	t.Cleanup(func() { sdnSetAddressing = old })
	return rec, dir, &set
}

func allowVMs(c *sdn.Config) *sdn.Config {
	c.Interfaces[0].AllowVMs = true
	c.Normalize()
	return c
}

// brif fakes a live bridge with these ports.
func brif(t *testing.T, br string, ports ...string) {
	d := filepath.Join(sdnSysClassNet, br, "brif")
	_ = os.RemoveAll(d)
	_ = os.MkdirAll(d, 0755)
	for _, p := range ports {
		_ = os.MkdirAll(filepath.Join(d, p), 0755)
	}
}

// Ticking "Allow VMs" on a port: the port loses its address, then its
// bridge comes up with it.
func TestSDNApply_PortBridgeOn(t *testing.T) {
	rec, _, set := portBridgeEnv(t)
	if _, err := SDNApply(labBase(), allowVMs(labBase()), sdnEnv); err != nil {
		t.Fatal(err)
	}
	if len(*set) != 1 || (*set)[0].Name != "enp5s0" || (*set)[0].Mode != "manual" {
		t.Fatalf("port readdress %+v", *set)
	}
	dn, ra, up, br := rec.index("ifdown --force enp5s0"), rec.index("readdress enp5s0 manual"), rec.index("ifup enp5s0"), rec.index("ifup br-enp5s0")
	if dn < 0 || ra < 0 || up < 0 || br < 0 || !(dn < ra && ra < up && up < br) {
		t.Fatalf("order: %v", rec.cmds)
	}
	b, _ := os.ReadFile(hostInterfacesPath)
	if !strings.Contains(string(b), "iface br-enp5s0 inet dhcp\n") || !strings.Contains(string(b), "bridge_ports enp5s0") {
		t.Fatalf("file:\n%s", b)
	}
}

// Unticking it: the bridge goes, then the port gets its address back —
// refused while a VM or container NIC is still in the bridge.
func TestSDNApply_PortBridgeOff(t *testing.T) {
	rec, _, set := portBridgeEnv(t)
	on := allowVMs(labBase())
	if _, err := SDNApply(labBase(), on, sdnEnv); err != nil {
		t.Fatal(err)
	}
	brif(t, "br-enp5s0", "enp5s0", "tap1a2b")
	*set, rec.cmds = nil, nil
	if _, err := SDNApply(on, labBase(), sdnEnv); err == nil || !strings.Contains(err.Error(), "1 VM or container network card still uses it") {
		t.Fatalf("err %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Fatalf("nothing may change: %v", rec.cmds)
	}
	brif(t, "br-enp5s0", "enp5s0")
	if _, err := SDNApply(on, labBase(), sdnEnv); err != nil {
		t.Fatal(err)
	}
	down, ra := rec.index("ifdown --force br-enp5s0"), rec.index("readdress enp5s0 dhcp")
	if down < 0 || ra < 0 || down > ra {
		t.Fatalf("order: %v", rec.cmds)
	}
	b, _ := os.ReadFile(hostInterfacesPath)
	if strings.Contains(string(b), "br-enp5s0") {
		t.Fatalf("bridge left in the file:\n%s", b)
	}
	// A revert never stops on it.
	brif(t, "br-enp5s0", "enp5s0", "tap1a2b")
	sdnBestEffortLinks = true
	defer func() { sdnBestEffortLinks = false }()
	if _, err := SDNApply(on, labBase(), sdnEnv); err != nil {
		t.Fatalf("revert: %v", err)
	}
}

// A bridge bounced for a new address gets its VM NICs back.
func TestSDNApply_PortBridgeKeepsGuests(t *testing.T) {
	rec, _, set := portBridgeEnv(t)
	on := allowVMs(labBase())
	if _, err := SDNApply(labBase(), on, sdnEnv); err != nil {
		t.Fatal(err)
	}
	brif(t, "br-enp5s0", "enp5s0", "tap1a2b", "veth9")
	*set, rec.cmds = nil, nil
	st := allowVMs(labBase())
	st.Interfaces[0].IPv4Mode, st.Interfaces[0].IPv4 = "static", "192.168.2.10/24"
	if _, err := SDNApply(on, st, sdnEnv); err != nil {
		t.Fatal(err)
	}
	if len(*set) != 0 {
		t.Fatalf("the port must not be readdressed: %+v", *set)
	}
	down, up, re1, re2 := rec.index("ifdown --force br-enp5s0"), rec.index("ifup br-enp5s0"),
		rec.index("ip link set tap1a2b master br-enp5s0"), rec.index("ip link set veth9 master br-enp5s0")
	if down < 0 || up < 0 || re1 < 0 || re2 < 0 || !(down < up && up < re1) {
		t.Fatalf("order: %v", rec.cmds)
	}
}

// Another bridge already holds the port (#200): refused up front.
func TestSDNApply_PortBridgePortTaken(t *testing.T) {
	rec, _, _ := portBridgeEnv(t)
	_ = os.MkdirAll(filepath.Join(sdnSysClassNet, "enp5s0"), 0755)
	_ = os.MkdirAll(filepath.Join(sdnSysClassNet, "vmbr0"), 0755)
	_ = os.Symlink("../vmbr0", filepath.Join(sdnSysClassNet, "enp5s0", "master"))
	if _, err := SDNApply(labBase(), allowVMs(labBase()), sdnEnv); err == nil || !strings.Contains(err.Error(), "is a port of bridge vmbr0") {
		t.Fatalf("err %v", err)
	}
	if len(rec.cmds) != 0 {
		t.Fatalf("nothing may change: %v", rec.cmds)
	}
}

// Turning the Firewall off keeps the port's bridge as a host bridge: the
// server's address and the VMs on it stay.
func TestSDNRestorePreSDN_KeepsPortBridge(t *testing.T) {
	rec, dir, set := portBridgeEnv(t)
	st := sdn.Store{Dir: dir}
	pre, _ := os.ReadFile(hostInterfacesPath)
	on := allowVMs(labBase())
	on.Interfaces[0].Name = "LAN\nx"
	if _, err := SDNApply(labBase(), on, sdnEnv); err != nil {
		t.Fatal(err)
	}
	_ = st.SaveConfirmed(on)
	*set, rec.cmds = nil, nil
	if err := SDNRestorePreSDN(st, sdn.State{Enabled: true, PreSDNInterfaces: string(pre)}, false); err != nil {
		t.Fatal(err)
	}
	if rec.index("ifdown --force br-enp5s0") >= 0 || len(*set) != 0 {
		t.Fatalf("the bridge must stay up and its port without address: %v %+v", rec.cmds, *set)
	}
	b := string(mustRead(hostInterfacesPath))
	if strings.Contains(b, sdn.BlockStart) || !strings.Contains(b, "# Bridge of LAN x, kept when the Firewall was turned off\nauto br-enp5s0\niface br-enp5s0 inet dhcp\n") {
		t.Fatalf("file:\n%s", b)
	}
	if firewallOwnedNames()["br-enp5s0"] {
		t.Fatal("no longer the Firewall's")
	}
	// Right after enabling (verbatim revert), everything goes as it was.
	_ = os.WriteFile(hostInterfacesPath, pre, 0644)
	if _, err := SDNApply(labBase(), on, sdnEnv); err != nil {
		t.Fatal(err)
	}
	rec.cmds = nil
	if err := SDNRestorePreSDN(st, sdn.State{Enabled: true, PreSDNInterfaces: string(pre)}, true); err != nil {
		t.Fatal(err)
	}
	if rec.index("ifdown --force br-enp5s0") < 0 || string(mustRead(hostInterfacesPath)) != string(pre) {
		t.Fatalf("verbatim: %v\n%s", rec.cmds, mustRead(hostInterfacesPath))
	}
}
