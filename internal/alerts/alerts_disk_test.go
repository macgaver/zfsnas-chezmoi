package alerts

import "testing"

func TestMinVMDiskFullThreshold(t *testing.T) {
	cfg := &AlertConfig{}
	if on, _ := MinVMDiskFullThreshold(cfg); on {
		t.Fatal("enabled with no targets")
	}
	cfg.Ntfy.Enabled = true
	cfg.Ntfy.Events.VMDiskFull = true // threshold 0 → 90
	cfg.Email.Enabled = true
	cfg.Email.Events.VMDiskFull = true
	cfg.Email.Events.VMDiskFullThresholdPct = 80
	cfg.Gotify.Events.VMDiskFull = true // target disabled: ignored
	cfg.Gotify.Events.VMDiskFullThresholdPct = 50
	if on, pct := MinVMDiskFullThreshold(cfg); !on || pct != 80 {
		t.Fatalf("got %v %d", on, pct)
	}
}

func TestMinPoolAndDatasetThresholds(t *testing.T) {
	cfg := &AlertConfig{}
	if on, _ := MinPoolUsageThreshold(cfg); on {
		t.Fatal("pool usage enabled with no targets")
	}
	cfg.Ntfy.Enabled = true
	cfg.Ntfy.Events.PoolUsage = true // threshold 0 → 80
	cfg.Ntfy.Events.DatasetQuota = true
	cfg.Ntfy.Events.DatasetQuotaThresholdPct = 95
	cfg.Email.Enabled = true
	cfg.Email.Events.PoolUsage = true
	cfg.Email.Events.PoolUsageThresholdPct = 90
	if on, pct := MinPoolUsageThreshold(cfg); !on || pct != 80 {
		t.Fatalf("pool: got %v %d", on, pct)
	}
	if on, pct := MinDatasetQuotaThreshold(cfg); !on || pct != 95 {
		t.Fatalf("dataset: got %v %d", on, pct)
	}
	if ev := defaultEventConfig(); !ev.PoolUsage || ev.PoolUsageThresholdPct != 80 || !ev.DatasetQuota || ev.DatasetQuotaThresholdPct != 80 {
		t.Fatalf("defaults: %+v", ev)
	}
}
