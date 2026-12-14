package system

import (
	"reflect"
	"testing"
)

func TestPlanBridgeUplinks(t *testing.T) {
	nets := []bridgeUplinkNet{
		{Name: "br-800", Type: "bridge", Managed: true, Config: map[string]string{"bridge.external_interfaces": "eth0-v800"}},
		{Name: "br-500", Type: "bridge", Managed: true, Config: map[string]string{"bridge.external_interfaces": "eth0-v500, eth1-v500"}},
		{Name: "br-old", Type: "bridge", Managed: true, Config: map[string]string{"bridge.external_interfaces": "gone-v400"}},
		{Name: "br-down", Type: "bridge", Managed: true, Config: map[string]string{"bridge.external_interfaces": "eth0-v900"}},
		{Name: "vmbr0", Type: "bridge", Managed: false, Config: map[string]string{"bridge.external_interfaces": "eth9"}},
		{Name: "macv", Type: "macvlan", Managed: true, Config: map[string]string{"bridge.external_interfaces": "eth8"}},
	}
	masters := map[string]string{
		"eth0-v800": "",         // outside its bridge: the boot race
		"eth0-v500": "br-500",   // fine
		"eth1-v500": "other-br", // put elsewhere on purpose: left alone
		"eth0-v900": "",
		"eth9":      "", "eth8": "",
	}
	master := func(p string) (string, bool) { m, ok := masters[p]; return m, ok }
	exists := func(br string) bool { return br != "br-down" }
	todo, missing := planBridgeUplinks(nets, master, exists)
	if want := []uplinkAction{{"eth0-v800", "br-800"}}; !reflect.DeepEqual(todo, want) {
		t.Fatalf("todo %v, want %v", todo, want)
	}
	if want := []uplinkAction{{"gone-v400", "br-old"}}; !reflect.DeepEqual(missing, want) {
		t.Fatalf("missing %v, want %v", missing, want)
	}
}
