package system

import (
	"strings"
	"testing"
)

func TestMemCompFileRoundTrip(t *testing.T) {
	in := memCompFile{Percent: 25, Algo: "zstd", Backing: memOverflowDevPath("tank"), IntervalMin: 15, DailyMB: 5120}
	body := renderMemCompFile(in)
	out, ok := parseMemCompFile(body)
	if !ok || out != in {
		t.Fatalf("round trip:\n%s\ngot %+v ok=%v want %+v", body, out, ok, in)
	}
	// Without overflow, no ZNAS_ keys are written and defaults come back.
	plain := renderMemCompFile(memCompFile{Percent: 10, Algo: "lz4"})
	if strings.Contains(plain, "ZNAS_") {
		t.Fatalf("overflow keys written without overflow:\n%s", plain)
	}
	got, ok := parseMemCompFile(plain)
	if !ok || got.Backing != "" || got.IntervalMin != defaultWBIntervalMin || got.DailyMB != defaultWBDailyMB {
		t.Fatalf("plain parse = %+v", got)
	}
}

func TestParseMemCompFile(t *testing.T) {
	cases := []struct {
		body string
		pct  int
		algo string
		ok   bool
	}{
		{"# Managed by ZNAS\nALGO=lz4\nPERCENT=10\nPRIORITY=100\n", 10, "lz4", true},
		{"ALGO=\"zstd\"\nPERCENT=0\n", 0, "zstd", true},
		{"# only comments\n", 0, "", false},
		{"PERCENT=abc\n", 0, "", false},
	}
	for _, c := range cases {
		f, ok := parseMemCompFile(c.body)
		if f.Percent != c.pct || f.Algo != c.algo || ok != c.ok {
			t.Errorf("parseMemCompFile(%q) = %d,%q,%v want %d,%q,%v", c.body, f.Percent, f.Algo, ok, c.pct, c.algo, c.ok)
		}
	}
	// A daily limit of 0 means "no limit" and must survive parsing.
	f, _ := parseMemCompFile("PERCENT=10\nZNAS_BACKING=/dev/zvol/tank/znas-mem-overflow\nZNAS_WB_DAILY_MB=0\n")
	if f.DailyMB != 0 {
		t.Fatalf("daily 0 parsed as %d", f.DailyMB)
	}
}

func TestPoolFromBacking(t *testing.T) {
	cases := map[string]string{
		"/dev/zvol/tank/znas-mem-overflow":      "tank",
		"/dev/zvol/fast-pool/znas-mem-overflow": "fast-pool",
		"/dev/zvol/tank/vm-disk":                "",
		"/dev/sdb1":                             "",
		"":                                      "",
	}
	for in, want := range cases {
		if got := poolFromBacking(in); got != want {
			t.Errorf("poolFromBacking(%q) = %q want %q", in, got, want)
		}
	}
}

func TestMemOverflowCreateArgs(t *testing.T) {
	args := strings.Join(memOverflowCreateArgs("tank", 2<<30), " ")
	for _, want := range []string{
		"create -V 2147483648", "-b 4K", "compression=off", "primarycache=metadata",
		"secondarycache=none", "logbias=throughput", "dedup=off",
		"com.sun:auto-snapshot=false", "zfsnas:role=mem-overflow", "tank/znas-mem-overflow",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("create args miss %q: %s", want, args)
		}
	}
	// Sparse or refreservation=auto would break the "writes never fail" promise
	// or fail outright on small pools.
	if strings.Contains(args, " -s ") || strings.Contains(args, "refreservation") {
		t.Errorf("create args must be plain thick: %s", args)
	}
}

func TestMemCompDropIn(t *testing.T) {
	on := memCompDropInBody(true)
	for _, want := range []string{"After=zfs-volumes.target", "ExecStartPre=-/bin/sh", "$$ZNAS_BACKING", "/sys/block/zram0/backing_dev"} {
		if !strings.Contains(on, want) {
			t.Errorf("drop-in misses %q:\n%s", want, on)
		}
	}
	// A single "$" would be expanded by systemd itself, to an empty string.
	if strings.Contains(strings.ReplaceAll(on, "$$", ""), "$") {
		t.Errorf("drop-in has an unescaped $:\n%s", on)
	}
	if off := memCompDropInBody(false); strings.Contains(off, "ExecStartPre") || strings.Contains(off, "[Service]") {
		t.Errorf("off drop-in still does something:\n%s", off)
	}
}

func TestWBBudgetPages(t *testing.T) {
	if wbBudgetPages(0) != -1 {
		t.Fatal("0 MB must mean no limit")
	}
	if got := wbBudgetPages(1024); got != 262144 {
		t.Fatalf("1 GiB = %d pages, want 262144", got)
	}
}

func TestLiveZramAlgo(t *testing.T) {
	if got := liveZramAlgo("lzo-rle lzo [lz4] lz4hc zstd deflate 842\n"); got != "lz4" {
		t.Fatalf("got %q", got)
	}
	if got := liveZramAlgo("lzo zstd"); got != "" {
		t.Fatalf("no bracket: got %q", got)
	}
}
