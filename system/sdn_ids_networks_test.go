package system

import (
	"testing"

	"zfsnas/internal/sdn"
)

// Watched Incus networks take their current subnet from Incus; one Incus no
// longer has is not listened on.
func TestSDNIDSLiveNetworks(t *testing.T) {
	was, list := incusUsable.Load(), sdnIncusNetList
	defer func() { incusUsable.Store(was); sdnIncusNetList = list }()
	incusUsable.Store(true)
	sdnIncusNetList = func() ([]LXDNetwork, error) {
		return []LXDNetwork{{Name: "host-nat", Type: "bridge", Managed: true, Config: map[string]string{"ipv4.address": "10.9.8.1/24"}}}, nil
	}
	c := &sdn.Config{}
	c.IDS.Networks = []sdn.IDSNetwork{{Name: "host-nat", Subnet: "10.156.105.1/24"}, {Name: "gone", Subnet: "10.1.1.0/24"}}
	got := sdnIDSLiveNetworks(c)
	if len(got.IDS.Networks) != 1 || got.IDS.Networks[0].Subnet != "10.9.8.0/24" {
		t.Fatalf("live networks %+v", got.IDS.Networks)
	}
	if len(c.IDS.Networks) != 2 {
		t.Fatal("the saved config was changed")
	}
}
