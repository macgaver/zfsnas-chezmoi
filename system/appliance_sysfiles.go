package system

// Memory settings on the USB appliance.
//
// The appliance's root filesystem is rebuilt from the image at every boot, so
// the files the memory settings write (/etc/default/zramswap and the
// swappiness sysctl drop-in) and the zramswap unit's enabled state are lost at
// every reboot or image upgrade. On the appliance only, each successful write
// also keeps a copy in the portal config dir, which persists, and the portal
// re-applies it at startup. This is the same approach as ReapplyS3AtStartup.
// On a regular host nothing changes: the OS files persist and stay the only
// record.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	applianceSysDirName = "appliance-sysfiles"
	memCompSavedName    = "zramswap"
	swappinessSavedName = "swappiness.conf"
)

// applianceSysDir is <config>/appliance-sysfiles, set at startup.
var applianceSysDir string

// SetApplianceSysFilesDir records where the saved copies live.
func SetApplianceSysFilesDir(configDir string) {
	applianceSysDir = filepath.Join(configDir, applianceSysDirName)
}

// saveApplianceSysFile keeps a copy of a system file the portal just wrote.
// No-op off the appliance. A failure is only logged: the setting already
// applies until the next reboot.
func saveApplianceSysFile(name, body string) {
	if applianceSysDir == "" || !ApplianceMode() {
		return
	}
	if err := os.MkdirAll(applianceSysDir, 0o750); err != nil {
		fmt.Printf("[appliance] cannot keep %s for the next boot: %v\n", name, err)
		return
	}
	tmp := filepath.Join(applianceSysDir, name+".tmp")
	if err := os.WriteFile(tmp, []byte(body), 0o640); err != nil {
		fmt.Printf("[appliance] cannot keep %s for the next boot: %v\n", name, err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(applianceSysDir, name)); err != nil {
		fmt.Printf("[appliance] cannot keep %s for the next boot: %v\n", name, err)
	}
}

// parseMemCompConfig reads PERCENT and ALGO from a zramswap config body.
func parseMemCompConfig(body string) (percent int, algo string, ok bool) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "PERCENT":
			n, err := strconv.Atoi(v)
			if err != nil {
				return 0, "", false
			}
			percent, ok = n, true
		case "ALGO":
			algo = v
		}
	}
	return percent, algo, ok
}

// parseSwappinessConfig reads the value from our sysctl drop-in.
func parseSwappinessConfig(body string) (int, bool) {
	for _, line := range strings.Split(body, "\n") {
		k, v, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(k) != "vm.swappiness" {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || validateSwappiness(n) != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// ReapplyApplianceSysFilesAtStartup restores the saved memory compression and
// swappiness settings. It does nothing off the appliance or when nothing was
// saved.
func ReapplyApplianceSysFilesAtStartup() {
	if applianceSysDir == "" || !ApplianceMode() {
		return
	}
	if b, err := os.ReadFile(filepath.Join(applianceSysDir, swappinessSavedName)); err == nil {
		if v, ok := parseSwappinessConfig(string(b)); ok {
			if err := SetSwappiness(v); err != nil {
				fmt.Printf("[appliance] could not restore swappiness %d: %v\n", v, err)
			} else {
				fmt.Printf("[appliance] swappiness %d restored\n", v)
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(applianceSysDir, memCompSavedName)); err == nil {
		pct, algo, ok := parseMemCompConfig(string(b))
		// PERCENT=0 is the saved "off": the image ships the unit disabled, so
		// there is nothing to undo.
		if !ok || pct <= 0 {
			return
		}
		if GetMemCompStatus().Enabled {
			return
		}
		out, err := ApplyMemCompConfig(MemCompConfig{Enabled: true, PercentRAM: pct, Algorithm: algo})
		switch {
		case err != nil:
			fmt.Printf("[appliance] could not restore memory compression: %v\n", err)
		case out.Status != "applied":
			fmt.Printf("[appliance] memory compression not restored: %s\n", out.Message)
		default:
			fmt.Printf("[appliance] memory compression restored (%d%% RAM, %s)\n", pct, algo)
		}
	}
}
