package system

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zfsnas/internal/ids"
	"zfsnas/internal/sdn"
)

// The web proxy's relayed protocol-decode alerts are dropped by default, kept
// when the setting asks for them, and never touched without a proxy.
func TestSDNIDSRelayNoise(t *testing.T) {
	dir := t.TempDir()
	st := sdn.Store{Dir: dir}
	old, oldAddr := sdnConfigDir, sdnIDSProxyAddr
	sdnConfigDir = dir
	t.Cleanup(func() {
		sdnConfigDir, sdnIDSProxyAddr = old, oldAddr
		sdnIDSRelay.mu.Lock()
		sdnIDSRelay.at, sdnIDSRelay.on, sdnIDSRelay.refreshing = time.Time{}, false, false
		sdnIDSRelay.mu.Unlock()
	})
	proxy, ok := netip.MustParseAddr("10.0.3.10"), true
	sdnIDSProxyAddr = func() (netip.Addr, bool) { return proxy, ok }
	fresh := SDNIDSRelayRefresh

	c := &sdn.Config{}
	c.IDS.Enabled = true
	if err := st.SaveConfirmed(c); err != nil {
		t.Fatal(err)
	}
	fresh()
	if !SDNIDSRelayNoise(ids.CategoryDecode, "10.0.3.10", "10.0.7.4") {
		t.Fatal("default: a relayed decode alert must be dropped")
	}
	if SDNIDSRelayNoise("Web Application Attack", "10.0.3.10", "10.0.7.4") {
		t.Fatal("an attack signature must never be dropped")
	}
	if SDNIDSRelayNoise(ids.CategoryDecode, "203.0.113.9", "10.0.3.10") {
		t.Fatal("the inbound hop from the Internet must be kept")
	}

	c.IDS.ShowProxyRelayDecode = true
	_ = st.SaveConfirmed(c)
	if !SDNIDSRelayNoise(ids.CategoryDecode, "10.0.3.10", "10.0.7.4") {
		t.Fatal("the cached decision must hold until the refresh interval")
	}
	fresh()
	if SDNIDSRelayNoise(ids.CategoryDecode, "10.0.3.10", "10.0.7.4") {
		t.Fatal("show_proxy_relay_decode must keep the alert")
	}

	c.IDS.ShowProxyRelayDecode = false
	_ = st.SaveConfirmed(c)
	ok = false // no web proxy instance
	fresh()
	if SDNIDSRelayNoise(ids.CategoryDecode, "10.0.3.10", "10.0.7.4") {
		t.Fatal("without a web proxy nothing is dropped")
	}
}

// A stuck Incus (the address lookup never returns) must not block the loop
// that reads the alerts, nor start one lookup per alert.
func TestSDNIDSRelayNoise_StuckLookup(t *testing.T) {
	dir := t.TempDir()
	old, oldAddr := sdnConfigDir, sdnIDSProxyAddr
	sdnConfigDir = dir
	c := &sdn.Config{}
	if err := (sdn.Store{Dir: dir}).SaveConfirmed(c); err != nil {
		t.Fatal(err)
	}
	release, finished := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	sdnIDSProxyAddr = func() (netip.Addr, bool) {
		calls.Add(1)
		<-release
		close(finished)
		return netip.Addr{}, false
	}
	sdnIDSRelay.mu.Lock()
	sdnIDSRelay.at, sdnIDSRelay.on, sdnIDSRelay.refreshing = time.Time{}, false, false
	sdnIDSRelay.mu.Unlock()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			SDNIDSRelayNoise(ids.CategoryDecode, "10.0.3.10", "10.0.7.4")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the alert loop waits for the lookup")
	}
	close(release)
	<-finished
	for { // let the refresh store its result before restoring the globals
		sdnIDSRelay.mu.Lock()
		busy := sdnIDSRelay.refreshing
		sdnIDSRelay.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("%d lookups at once", n)
	}
	sdnConfigDir, sdnIDSProxyAddr = old, oldAddr
}
