package system

import (
	"encoding/json"
	"reflect"
	"testing"
)

// #204: a Firewall WAN on DHCP must not be taken as the primary interface
// that the static-IP prerequisite checks.
func TestPrimaryCandidateNamesSkipsFirewallPorts(t *testing.T) {
	raw := `[
	 {"ifname":"lo","link_type":"loopback","addr_info":[{"family":"inet","local":"127.0.0.1","scope":"host"}]},
	 {"ifname":"eth0","link_type":"ether","master":"vmbr0","addr_info":[]},
	 {"ifname":"eth1","link_type":"ether","addr_info":[{"family":"inet","local":"203.0.113.7","prefixlen":24,"dynamic":true,"scope":"global"}]},
	 {"ifname":"vmbr0","link_type":"ether","addr_info":[{"family":"inet","local":"192.168.1.10","prefixlen":24,"scope":"global"}]},
	 {"ifname":"eth2","link_type":"ether","addr_info":[{"family":"inet","local":"192.168.2.10","prefixlen":24,"dynamic":true,"scope":"global"}]},
	 {"ifname":"host-nat","link_type":"ether","addr_info":[{"family":"inet","local":"10.0.3.1","prefixlen":24,"scope":"global"}]}
	]`
	internal := func(n string) bool { return n == "host-nat" }
	var ifaces []ipAddrLite
	if err := json.Unmarshal([]byte(raw), &ifaces); err != nil {
		t.Fatal(err)
	}

	names, skipped := primaryCandidateNames(ifaces, nil, internal)
	if want := []string{"eth1", "vmbr0", "eth2"}; !reflect.DeepEqual(names, want) || skipped {
		t.Fatalf("no firewall: got %v skipped=%v, want %v", names, skipped, want)
	}

	names, skipped = primaryCandidateNames(ifaces, map[string]bool{"eth1": true, "vmbr0": true}, internal)
	if want := []string{"eth2"}; !reflect.DeepEqual(names, want) || !skipped {
		t.Fatalf("firewall: got %v skipped=%v, want %v", names, skipped, want)
	}

	names, skipped = primaryCandidateNames(ifaces, map[string]bool{"eth1": true, "vmbr0": true, "eth2": true}, internal)
	if len(names) != 0 || !skipped {
		t.Fatalf("all firewall: got %v skipped=%v", names, skipped)
	}
}
