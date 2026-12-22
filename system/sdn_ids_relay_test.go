package system

import (
	"net/netip"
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
	t.Cleanup(func() { sdnConfigDir, sdnIDSProxyAddr = old, oldAddr; sdnIDSRelay.at = time.Time{} })
	proxy, ok := netip.MustParseAddr("10.0.3.10"), true
	sdnIDSProxyAddr = func() (netip.Addr, bool) { return proxy, ok }
	fresh := func() { sdnIDSRelay.at = time.Time{} }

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
