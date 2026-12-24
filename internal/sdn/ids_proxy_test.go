package sdn

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIDSExternal_ComplementPlusProxy(t *testing.T) {
	home := []string{"192.168.2.0/24", "10.0.7.0/24", "10.0.3.0/24", "10.0.0.0/16"}
	proxy := netip.MustParseAddr("10.0.3.10")
	s := strings.Trim(idsExternal(home, proxy), "[]")
	in := func(ip string) (n int) {
		a := netip.MustParseAddr(ip)
		for _, p := range strings.Split(s, ",") {
			if netip.MustParsePrefix(p).Contains(a) {
				n++
			}
		}
		return
	}
	for ip, want := range map[string]int{
		"203.0.113.9": 1, "0.0.0.1": 1, "255.255.255.255": 1, "192.168.1.255": 1, "192.168.3.0": 1, "10.1.0.0": 1, "9.255.255.255": 1, "2001:db8::1": 1,
		"192.168.2.0": 0, "192.168.2.255": 0, "10.0.7.4": 0, "10.0.3.11": 0, "10.0.3.10": 1,
	} {
		if got := in(ip); got != want {
			t.Errorf("%s is in %d external prefixes, want %d", ip, got, want)
		}
	}
}

func TestRenderSuricataYAML_WebProxy(t *testing.T) {
	plain := RenderSuricataYAML(idsSample(), IDSPaths{})
	if strings.Contains(plain, "xff") || !strings.Contains(plain, `EXTERNAL_NET: "!$HOME_NET"`) {
		t.Fatal("without a web proxy nothing changes")
	}
	y := RenderSuricataYAML(idsSample(), IDSPaths{Proxy: "10.0.3.10"})
	for _, want := range []string{IDSProxyMark + "10.0.3.10\n", "10.0.3.10/32]\"\n", "        header: X-Forwarded-For\n      types:\n"} {
		if !strings.Contains(y, want) {
			t.Errorf("missing %q in\n%s", want, y)
		}
	}
	if bad := RenderSuricataYAML(idsSample(), IDSPaths{Proxy: "x\ny"}); bad != plain {
		t.Error("an invalid proxy address must be left out")
	}
}

func TestIDSRingSize(t *testing.T) {
	for cpus, want := range map[int]int{0: 4000, 4: 4000, 16: 4000, 32: 2000, 64: 1000, 256: 1000} {
		if got := idsRingSize(cpus); got != want {
			t.Errorf("%d CPUs: %d packets, want %d", cpus, got, want)
		}
	}
}
