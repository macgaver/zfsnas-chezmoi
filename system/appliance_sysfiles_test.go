package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseMemCompConfig(t *testing.T) {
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
		pct, algo, ok := parseMemCompConfig(c.body)
		if pct != c.pct || algo != c.algo || ok != c.ok {
			t.Errorf("parseMemCompConfig(%q) = %d,%q,%v want %d,%q,%v", c.body, pct, algo, ok, c.pct, c.algo, c.ok)
		}
	}
}

func TestParseSwappinessConfig(t *testing.T) {
	if v, ok := parseSwappinessConfig(swappinessSysctlFile(10)); !ok || v != 10 {
		t.Fatalf("round trip = %d,%v want 10,true", v, ok)
	}
	if _, ok := parseSwappinessConfig("vm.swappiness = 400\n"); ok {
		t.Fatal("out-of-range value accepted")
	}
	if _, ok := parseSwappinessConfig(""); ok {
		t.Fatal("empty file accepted")
	}
}

// Off the appliance nothing is copied into the config dir.
func TestSaveApplianceSysFileHostNoop(t *testing.T) {
	if ApplianceMode() {
		t.Skip("running on an appliance")
	}
	dir := t.TempDir()
	SetApplianceSysFilesDir(dir)
	defer func() { applianceSysDir = "" }()
	saveApplianceSysFile(memCompSavedName, "PERCENT=10\n")
	if _, err := os.Stat(filepath.Join(dir, applianceSysDirName)); !os.IsNotExist(err) {
		t.Fatalf("host wrote an appliance copy: %v", err)
	}
}
