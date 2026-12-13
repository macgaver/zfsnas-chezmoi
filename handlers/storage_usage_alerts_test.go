package handlers

import (
	"testing"

	"zfsnas/system"
)

func TestPoolUsedPct(t *testing.T) {
	if pct, _, _ := poolUsedPct(system.Pool{UsableUsed: 92, UsableSize: 100, Alloc: 10, Size: 100}); pct != 92 {
		t.Fatalf("usable: %v", pct)
	}
	if pct, _, _ := poolUsedPct(system.Pool{Alloc: 50, Size: 100}); pct != 50 {
		t.Fatalf("fallback: %v", pct)
	}
	if pct, _, size := poolUsedPct(system.Pool{}); pct != 0 || size != 0 {
		t.Fatal("empty pool")
	}
}

func TestDatasetQuotaUsage(t *testing.T) {
	cases := []struct {
		name string
		d    system.Dataset
		pct  float64
		ok   bool
	}{
		{"no quota", system.Dataset{Depth: 1, Used: 50}, 0, false},
		{"pool root", system.Dataset{Depth: 0, Used: 90, Quota: 100}, 0, false},
		{"quota minus snapshots", system.Dataset{Depth: 1, Used: 90, UsedBySnapshots: 30, Quota: 100}, 60, true},
		{"refquota", system.Dataset{Depth: 1, Refer: 87, RefQuota: 100}, 87, true},
		{"both: fuller wins", system.Dataset{Depth: 1, Used: 50, Quota: 100, Refer: 45, RefQuota: 50}, 90, true},
		{"incus instance", system.Dataset{Depth: 3, Used: 99, Quota: 100, Mountpoint: "/var/lib/incus/storage-pools/default/containers/c1"}, 0, false},
	}
	for _, c := range cases {
		pct, _, _, ok := datasetQuotaUsage(c.d)
		if ok != c.ok || pct != c.pct {
			t.Errorf("%s: got %v %v, want %v %v", c.name, pct, ok, c.pct, c.ok)
		}
	}
}

func TestStorageUsageLiveAlerts(t *testing.T) {
	pools := []*system.Pool{
		&system.Pool{Name: "tank", UsableUsed: 92, UsableSize: 100},
		&system.Pool{Name: "fast", UsableUsed: 84, UsableSize: 100},
	}
	ds := []system.Dataset{
		{Name: "tank/media", Depth: 1, Refer: 86, RefQuota: 100},
		{Name: "tank/docs", Depth: 1, Used: 80, Quota: 100},
	}
	got := storageUsageLiveAlerts(pools, ds, "h")
	if len(got) != 2 {
		t.Fatalf("want 2 alerts, got %+v", got)
	}
	if got[0].ID != "pool-usage" || got[0].Severity != "warn" || got[0].Message != "tank 92%" {
		t.Errorf("pool alert: %+v", got[0])
	}
	if got[1].ID != "dataset-quota" || got[1].Severity != "warn" || got[1].Message != "tank/media 86%" {
		t.Errorf("dataset alert: %+v", got[1])
	}
	// 95% and up turns the alert red.
	red := storageUsageLiveAlerts(
		[]*system.Pool{{Name: "tank", UsableUsed: 96, UsableSize: 100}},
		[]system.Dataset{{Name: "tank/a", Depth: 1, Refer: 86, RefQuota: 100}, {Name: "tank/b", Depth: 1, Refer: 97, RefQuota: 100}}, "h")
	if len(red) != 2 || red[0].Severity != "danger" || red[1].Severity != "danger" || red[1].Message != "tank/b 97%, tank/a 86%" {
		t.Errorf("red alerts: %+v", red)
	}
	if n := storageUsageLiveAlerts(pools[1:], ds[1:], "h"); len(n) != 0 {
		t.Errorf("below 85%% must give nothing: %+v", n)
	}
}

func TestEvalSpaceAlerts(t *testing.T) {
	u := func(pct float64) []spaceUsage { return []spaceUsage{{Key: "pool:tank", Name: "tank", Pct: pct}} }
	st, sends := evalSpaceAlerts(u(81), 80, nil)
	if len(sends) != 1 || !st["pool:tank"] {
		t.Fatal("first crossing must notify")
	}
	if st, sends = evalSpaceAlerts(u(90), 80, st); len(sends) != 0 {
		t.Fatal("still above: no repeat")
	}
	if st, sends = evalSpaceAlerts(u(77), 80, st); len(sends) != 0 || !st["pool:tank"] {
		t.Fatal("within hysteresis: stays armed-off")
	}
	if st, _ = evalSpaceAlerts(u(74), 80, st); st["pool:tank"] {
		t.Fatal("5 points below: re-armed")
	}
	if _, sends = evalSpaceAlerts(u(82), 80, st); len(sends) != 1 {
		t.Fatal("crossing again must notify")
	}
}
