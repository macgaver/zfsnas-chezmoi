package system

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

func TestWebProxyFWGroupCIDRs(t *testing.T) {
	dir := t.TempDir()
	c := &sdn.Config{Groups: []sdn.Group{
		{ID: "fam", Name: "Family", Kind: "hosts", Members: []string{"203.0.113.7", "198.51.100.0/24", "not-an-address"}},
		{ID: "web", Name: "Web ports", Kind: "ports", Members: []string{"443"}},
	}}
	if err := (sdn.Store{Dir: dir}).SaveConfirmed(c); err != nil {
		t.Fatal(err)
	}
	f := WebProxyFWGroupCIDRs(dir)
	ps, err := f("fam")
	if err != nil || len(ps) != 2 || ps[0].String() != "203.0.113.7/32" || ps[1].String() != "198.51.100.0/24" {
		t.Errorf("host group: %v %v", ps, err)
	}
	if ps, _ := f("web"); len(ps) != 0 {
		t.Error("port groups are not address lists")
	}
	if ps, err := f("auto:firehol-level1"); err != nil || len(ps) != 0 {
		t.Errorf("a list not downloaded yet matches nobody without failing the render: %v %v", ps, err)
	}
	gs := WebProxyFWGroups(dir)
	if len(gs) != 1 || gs[0].ID != "fam" || gs[0].Entries != 3 {
		t.Errorf("offered groups %+v", gs)
	}
}

func TestWebProxyBansAutoGroup(t *testing.T) {
	dir := t.TempDir()
	old := sdnConfigDir
	sdnConfigDir = dir
	defer func() { sdnConfigDir = old }()
	_ = webproxy.Save(dir, &webproxy.Config{Enabled: true, Settings: webproxy.Settings{RetentionDays: 90}})
	get := SDNAutoGroupCIDRsFunc(dir)
	v, err := get("wp-blocked")
	if err != nil || len(v) != 0 {
		t.Fatalf("no bans: an empty list, not an error (the set must empty out): %v %v", v, err)
	}
	saveWebProxyBans(dir, map[string]webaccess.Ban{
		"45.155.205.66": {IP: "45.155.205.66", Until: time.Now().Add(time.Hour)},
		"45.155.205.67": {IP: "45.155.205.67", Until: time.Now().Add(-time.Minute)}, // expired
	})
	v, err = get("wp-blocked")
	if err != nil || len(v) != 1 || v[0] != "45.155.205.66/32" && v[0] != "45.155.205.66" {
		t.Fatalf("active bans only: %v %v", v, err)
	}
}

// FireHOL level 1 lists the bogons (10/8, 192.168/16…): the reputation set
// must never contain a private range, or the home network is locked out.
func TestWebProxyReputationDropsBogons(t *testing.T) {
	stats, conf := t.TempDir(), t.TempDir()
	defer func(old string) { geoProxyDir = old }(geoProxyDir)
	geoProxyDir = stats
	rd := filepath.Join(stats, "geo", "reputation")
	os.MkdirAll(rd, 0755)
	os.WriteFile(filepath.Join(rd, "firehol-level1.txt"), []byte("0.0.0.0/8\n10.0.0.0/8\n100.64.0.0/10\n127.0.0.0/8\n169.254.0.0/16\n172.16.0.0/12\n192.168.0.0/16\n224.0.0.0/3\n45.155.205.0/24\n"), 0644)
	_ = conf
	got := webProxyReputation()
	if len(got) != 1 || got[0].String() != "45.155.205.0/24" {
		t.Fatalf("reputation set must keep only public ranges, got %v", got)
	}
}
