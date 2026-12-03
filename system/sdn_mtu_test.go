package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zfsnas/internal/sdn"
)

func TestSetStanzaMTU(t *testing.T) {
	f := "auto enp5s0f1\niface enp5s0f1 inet manual\n    post-up x\n\nauto vmbr1\niface vmbr1 inet static\n    address 10.0.0.5/24\n    mtu 1500\n    bridge_ports enp5s0f1\n"
	got := setStanzaMTU(setStanzaMTU(f, "enp5s0f1", 9000), "vmbr1", 9000)
	want := "auto enp5s0f1\niface enp5s0f1 inet manual\n    mtu 9000\n    post-up x\n\nauto vmbr1\niface vmbr1 inet static\n    mtu 9000\n    address 10.0.0.5/24\n    bridge_ports enp5s0f1\n"
	if got != want {
		t.Fatalf("set:\n%q\nwant\n%q", got, want)
	}
	if again := setStanzaMTU(got, "vmbr1", 9000); again != got {
		t.Fatal("not idempotent")
	}
	if back := setStanzaMTU(setStanzaMTU(got, "vmbr1", 0), "enp5s0f1", 0); strings.Contains(back, "mtu") || !strings.Contains(back, "    post-up x\n\nauto vmbr1") {
		t.Fatalf("remove:\n%s", back)
	}
	if add := setStanzaMTU(f, "enp9s0", 9000); !strings.HasSuffix(add, "auto enp9s0\niface enp9s0 inet manual\n    mtu 9000\n"+ipv6OffLine("enp9s0")) {
		t.Fatalf("port without stanza:\n%s", add)
	}
}

// 2026-12-03: a direct link between two hosts adopted the existing bridge vmbr1 with
// MTU 9000; neither vmbr1 nor its port were changed. Now: both, in the
// file and live, the port first.
func TestSDNApplyMTU_AdoptedBridge(t *testing.T) {
	rec, _ := sdnTestEnv(t)
	_ = os.WriteFile(hostInterfacesPath, []byte("auto enp5s0f1\niface enp5s0f1 inet manual\n\nauto vmbr1\niface vmbr1 inet static\n    address 10.128.254.5/24\n    bridge_ports enp5s0f1\n"), 0644)
	for _, d := range []string{"enp5s0f1", "vmbr1"} {
		_ = os.MkdirAll(filepath.Join(sdnSysClassNet, d), 0755)
		_ = os.WriteFile(filepath.Join(sdnSysClassNet, d, "mtu"), []byte("1500\n"), 0644)
	}
	c := &sdn.Config{Interfaces: []sdn.Interface{{ID: "if2nodes", Name: "2nodes-link", Kind: "bridge", Device: "vmbr1", IPv4Mode: "static", IPv4: "10.128.254.5/24", MTU: 9000}}}
	var res SDNApplyResult
	sdnApplyMTU(nil, c, &res, true)
	p, b := rec.index("ip link set dev enp5s0f1 mtu 9000"), rec.index("ip link set dev vmbr1 mtu 9000")
	if p < 0 || b < 0 || p > b {
		t.Fatalf("live: %v", rec.cmds)
	}
	f := string(mustRead(hostInterfacesPath))
	if strings.Count(f, "    mtu 9000\n") != 2 {
		t.Fatalf("file:\n%s", f)
	}
	// Already right: nothing more.
	for _, d := range []string{"enp5s0f1", "vmbr1"} {
		_ = os.WriteFile(filepath.Join(sdnSysClassNet, d, "mtu"), []byte("9000\n"), 0644)
	}
	rec.cmds = nil
	sdnApplyMTU(c, c, &res, true)
	if len(rec.cmds) != 0 {
		t.Fatalf("nothing to do: %v", rec.cmds)
	}
	// MTU taken out: back to the default.
	off := &sdn.Config{Interfaces: []sdn.Interface{c.Interfaces[0]}}
	off.Interfaces[0].MTU = 0
	sdnApplyMTU(c, off, &res, true)
	if rec.index("ip link set dev vmbr1 mtu 1500") < 0 || strings.Contains(string(mustRead(hostInterfacesPath)), "mtu") {
		t.Fatalf("removal: %v\n%s", rec.cmds, mustRead(hostInterfacesPath))
	}
	if len(res.Warnings) != 0 {
		t.Fatal(res.Warnings)
	}
}

func TestSDNApplyMTU_Incus(t *testing.T) {
	_, _ = sdnTestEnv(t)
	var got []string
	old := sdnIncusSetMTU
	sdnIncusSetMTU = func(n string, m int) error {
		got = append(got, n+"="+map[bool]string{true: "set", false: "unset"}[m > 0])
		return nil
	}
	t.Cleanup(func() { sdnIncusSetMTU = old })
	c := &sdn.Config{Interfaces: []sdn.Interface{{ID: "ifinc001", Name: "V800", Kind: "incus", Device: "vmbr0-800", MTU: 9000}}}
	var res SDNApplyResult
	sdnApplyMTU(nil, c, &res, true)
	if strings.Join(got, ",") != "vmbr0-800=set" {
		t.Fatal(got)
	}
}
