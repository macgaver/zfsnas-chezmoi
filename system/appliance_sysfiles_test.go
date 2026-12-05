package system

import (
	"os"
	"path/filepath"
	"testing"
)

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
