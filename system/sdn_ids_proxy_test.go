package system

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zfsnas/internal/sdn"
)

func TestSDNIDSProxyAdvice(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldOn, oldNet, oldState, oldConf := sdnConfigDir, sdnWebProxyOn, sdnIDSProxyNetwork, sdnIDSState, sdnIDSConf
	t.Cleanup(func() {
		sdnConfigDir, sdnWebProxyOn, sdnIDSProxyNetwork, sdnIDSState, sdnIDSConf = oldDir, oldOn, oldNet, oldState, oldConf
	})
	sdnConfigDir, sdnIDSState, sdnIDSConf = dir, filepath.Join(dir, "state.json"), filepath.Join(dir, "suricata.yaml")
	on := true
	sdnWebProxyOn = func() bool { return on }
	sdnIDSProxyNetwork = func() (sdn.IDSNetwork, bool) { return sdn.IDSNetwork{Name: "host-nat", Subnet: "10.0.3.0/24"}, true }

	c := &sdn.Config{}
	c.IDS.Enabled = true
	c.IDS.Categories = []string{"emerging-exploit"}
	a, ok := SDNIDSProxyAdviceFor(c)
	if !ok || len(a.Categories) != 4 || a.Network == nil || len(a.Items()) != 5 {
		t.Fatalf("defaults: %v %+v", ok, a)
	}
	// Following the advice leaves nothing to say.
	c.IDS.Categories = append(c.IDS.Categories, a.Categories...)
	c.IDS.Networks = []sdn.IDSNetwork{*a.Network}
	if a, ok = SDNIDSProxyAdviceFor(c); !ok || len(a.Items()) != 0 {
		t.Fatalf("after following it: %+v", a)
	}
	on = false
	if _, ok = SDNIDSProxyAdviceFor(c); ok {
		t.Fatal("no web proxy: no advice")
	}
	// Incus not answering: the address in the current configuration is kept.
	was := incusUsable.Load()
	incusUsable.Store(false)
	defer incusUsable.Store(was)
	if err := os.WriteFile(sdnIDSConf, []byte("x\n"+sdn.IDSProxyMark+"10.0.3.10\nvars:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	on = true
	if p := sdnIDSPathsLive(c); p.Proxy != "10.0.3.10" || strings.Contains(p.Proxy, "\n") {
		t.Fatalf("kept address: %q", p.Proxy)
	}
	on = false
	if p := sdnIDSPathsLive(c); p.Proxy != "" {
		t.Fatal("web proxy off: no address")
	}
}

// Suricata restarts once when the web proxy's address becomes known (portal
// start: Incus answers late) and not again while nothing changes.
func TestSDNIDSFollowProxy(t *testing.T) {
	rec, dir := sdnTestEnv(t)
	oldOn, oldAddr, oldInst, oldConf, oldThr, was := sdnWebProxyOn, sdnIDSProxyAddr, sdnIDSInstalled, sdnIDSConf, sdnIDSThreshold, incusUsable.Load()
	t.Cleanup(func() {
		sdnWebProxyOn, sdnIDSProxyAddr, sdnIDSInstalled, sdnIDSConf, sdnIDSThreshold = oldOn, oldAddr, oldInst, oldConf, oldThr
		incusUsable.Store(was)
	})
	sdnWebProxyOn = func() bool { return true }
	sdnIDSInstalled = func() bool { return true }
	sdnIDSProxyAddr = func() (netip.Addr, bool) { return netip.MustParseAddr("10.0.3.10"), true }
	sdnIDSConf, sdnIDSThreshold = filepath.Join(dir, "suricata.yaml"), filepath.Join(dir, "threshold.config")
	c := &sdn.Config{Interfaces: []sdn.Interface{{ID: "w", Device: "eth9", Role: "wan"}}}
	c.IDS.Enabled = true
	load := func() *sdn.Config { return c }
	restarts := func() (n int) {
		for _, x := range rec.cmds {
			if strings.HasPrefix(x, "systemctl restart") {
				n++
			}
		}
		return
	}
	incusUsable.Store(false)
	if _, _, err := sdnIDSFiles(c); err != nil { // portal start
		t.Fatal(err)
	}
	st := sdn.Store{Dir: dir}
	sdnIDSFollowProxy(st, load)
	if restarts() != 0 {
		t.Fatal("Incus not answering: nothing to do")
	}
	incusUsable.Store(true)
	sdnIDSFollowProxy(st, load)
	b, _ := os.ReadFile(sdnIDSConf)
	if !strings.Contains(string(b), sdn.IDSProxyMark+"10.0.3.10") || restarts() != 1 {
		t.Fatalf("not picked up (%d restarts):\n%s", restarts(), b)
	}
	sdnIDSFollowProxy(st, load)
	if restarts() != 1 {
		t.Fatal("restarted again for nothing")
	}
}
