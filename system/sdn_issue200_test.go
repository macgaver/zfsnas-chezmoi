package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #200: turning VMs & Containers on must not bridge a port the Firewall
// manages; the others are bridged and numbered from vmbr0.
func TestWithoutFirewallPorts(t *testing.T) {
	cands := []bridgeCandidate{{NIC: "eno1", Bridge: "vmbr0"}, {NIC: "eno2", Bridge: "vmbr1"}, {NIC: "eno3", Bridge: "vmbr2"}}
	kept, skipped := withoutFirewallPorts(cands, map[string]bool{"eno1": true, "vmbr9": true})
	if strings.Join(skipped, ",") != "eno1" || len(kept) != 2 || kept[0].NIC != "eno2" || kept[0].Bridge != "vmbr0" || kept[1].Bridge != "vmbr1" {
		t.Fatalf("kept %+v skipped %v", kept, skipped)
	}
	if kept, skipped := withoutFirewallPorts(cands, nil); len(kept) != 3 || len(skipped) != 0 || kept[2].Bridge != "vmbr2" {
		t.Fatalf("no Firewall: %+v %v", kept, skipped)
	}
}

// #200: a Firewall port since put into a bridge is not readdressed (that
// fails); Apply says what happened and how to fix it.
func TestSDNApply_PortNowInABridge(t *testing.T) {
	_, _ = sdnTestEnv(t)
	_ = os.WriteFile(hostInterfacesPath, []byte("auto enp5s0\niface enp5s0 inet manual\n\nauto vmbr0\niface vmbr0 inet static\n    address 192.168.2.10/24\n    bridge_ports enp5s0\n"), 0644)
	_ = os.MkdirAll(filepath.Join(sdnSysClassNet, "vmbr0"), 0755)
	_ = os.MkdirAll(filepath.Join(sdnSysClassNet, "enp5s0"), 0755)
	_ = os.Symlink("../vmbr0", filepath.Join(sdnSysClassNet, "enp5s0", "master"))
	called := false
	old := sdnSetAddressing
	sdnSetAddressing = func(c HostBridgeConfig) error { called = true; return nil }
	t.Cleanup(func() { sdnSetAddressing = old })
	c := labBase()
	c.Interfaces[0].IPv4Mode, c.Interfaces[0].IPv4, c.Interfaces[0].Gateway = "static", "192.168.2.10/24", "192.168.2.1"
	_, err := SDNApply(c, c, sdnEnv)
	if err == nil || !strings.Contains(err.Error(), "is now a port of bridge vmbr0") || !strings.Contains(err.Error(), "Move to vmbr0") {
		t.Fatalf("err %v", err)
	}
	if called {
		t.Fatal("the member port must not be readdressed")
	}
	if sdnBridgeOf("enp5s0") != "vmbr0" || sdnBridgeOf("vmbr0") != "" {
		t.Fatal("sdnBridgeOf")
	}
}
