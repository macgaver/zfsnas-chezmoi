package system

// Memory compression (zram-tools) backend.
//
// Single source of truth lives in three OS surfaces:
//   • /etc/default/zramswap        — the persistent config (PERCENT, ALGO)
//   • systemctl is-active zramswap — runtime on/off
//   • /sys/block/zram0/* + /proc/swaps — live counters
//
// We never persist state in ZNAS's config.json: that would just drift
// from the OS the moment an admin runs `dpkg-reconfigure zram-tools` or
// edits the config file by hand.

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	memCompConfigPath = "/etc/default/zramswap"
	memCompService    = "zramswap"
	memCompPackage    = "zram-tools"
)

// MemCompStatus is what GET /api/memcomp/status returns and what the
// MemProcs snapshot embeds for the topbar gauge / dashboard chart.
type MemCompStatus struct {
	Available      bool    `json:"available"`        // zram-tools installed
	Enabled        bool    `json:"enabled"`          // service active + device backed
	PercentRAM     int     `json:"percent_ram"`      // PERCENT= in config (0-100)
	Algorithm      string  `json:"algorithm"`        // ALGO= in config (zstd/lz4/lzo)
	DiskSizeBytes  int64   `json:"disk_size_bytes"`  // /sys/block/zram0/disksize  (configured cap)
	OrigDataBytes  int64   `json:"orig_data_bytes"`  // uncompressed bytes held in zram
	ComprDataBytes int64   `json:"compr_data_bytes"` // compressed bytes physically in RAM
	MemUsedBytes   int64   `json:"mem_used_bytes"`   // total RAM the zram allocator owns (incl. overhead)
	Ratio          float64 `json:"ratio"`            // OrigDataBytes / max(ComprDataBytes, 1)
	SwapUsedBytes  int64   `json:"swap_used_bytes"`  // bytes from /proc/swaps for /dev/zram0
	// Overflow: idle pages moved to a ZFS volume (zram writeback).
	Overflow *OverflowStatus `json:"overflow,omitempty"`
}

// MemCompConfig is the editable surface the UI sends to PUT /api/memcomp/config.
// PercentRAM range is enforced server-side: 5..75. We refuse 0 (use Enabled=false
// instead) and >75 (silly value, would crash the host).
//
// Mode is set by the UI on a *retry* after the backend returned a
// "needs_decision" outcome: "defer" tells us to write the config file but
// leave the live zram device alone (new size takes effect on next boot).
type MemCompConfig struct {
	Enabled    bool   `json:"enabled"`
	PercentRAM int    `json:"percent_ram"`
	Algorithm  string `json:"algorithm"`
	Mode       string `json:"mode,omitempty"` // "" = auto, "defer" = config-only
	// Overflow: nil keeps the current overflow setting.
	Overflow *OverflowConfig `json:"overflow,omitempty"`
}

// MemCompApplyOutcome reports what ApplyMemCompConfig actually did so the
// UI can react with the right messaging:
//
//	"applied"        — config persisted AND device reloaded at the new size
//	"deferred"       — config persisted, device untouched (effective at boot)
//	"needs_decision" — nothing changed; UI shows headroom breakdown and asks
//	                   the user to free memory & retry, or to defer.
type MemCompApplyOutcome struct {
	Status         string `json:"status"`
	Message        string `json:"message"`
	OrigDataBytes  int64  `json:"orig_data_bytes,omitempty"`
	HeadroomBytes  int64  `json:"headroom_bytes,omitempty"`
	PendingPercent int    `json:"pending_percent,omitempty"`
}

// MemCompPrereqsInstalled reports whether the zram-tools package is present.
// `dpkg-query -W -f='${Status}'` returns "install ok installed" for installed
// packages; anything else (including the package being unknown) means missing.
func MemCompPrereqsInstalled() bool {
	out, err := exec.Command("dpkg-query", "-W", "-f=${Status}", memCompPackage).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "install ok installed")
}

// GetMemCompStatus returns a fully-populated status snapshot. Safe to call
// when the package isn't installed (returns Available=false, zeros elsewhere).
func GetMemCompStatus() MemCompStatus {
	s := MemCompStatus{
		Available: MemCompPrereqsInstalled(),
		Algorithm: "zstd",
	}
	// Always read /etc/default/zramswap if it exists; the package writes
	// a default file on install even before we touch it.
	if pct, algo, ok := readMemCompConfigFile(); ok {
		s.PercentRAM = pct
		if algo != "" {
			s.Algorithm = algo
		}
	}
	if s.Available {
		// "Enabled" = the device is actually live, not just whether the
		// systemd unit reports active. zramswap.service is `Type=oneshot`
		// and stays in either "inactive (dead)" or "failed" once its setup
		// script returns — neither of which prevents /dev/zram0 from
		// continuing to serve as a swap device. We've also seen prod
		// hosts where the device was set up by systemd-zram-generator
		// rather than zram-tools, in which case zramswap.service is
		// permanently inactive but the device works fine. So we trust
		// the disksize file: if /sys/block/zram0/disksize > 0 AND the
		// device shows up in /proc/swaps, it's serving as swap.
		s.Enabled = readSysFileInt64("/sys/block/zram0/disksize") > 0 &&
			readZramSwapUsedBytes() >= 0 && // sentinel: device exists in /proc/swaps
			zramInProcSwaps()
	}
	if s.Enabled {
		s.DiskSizeBytes = readSysFileInt64("/sys/block/zram0/disksize")
		s.OrigDataBytes, s.ComprDataBytes, s.MemUsedBytes = readZramMMStat()
		// Older kernels (≤ 5.x) had per-file counters; mm_stat became the
		// canonical interface in newer kernels (Debian 13 ships kernel 6.12
		// where the per-file counters return empty strings). Fall back to
		// the legacy paths only if mm_stat returned zeros — keeps backwards
		// compatibility without hiding the real data on stale kernels.
		if s.OrigDataBytes == 0 && s.ComprDataBytes == 0 {
			s.OrigDataBytes = readSysFileInt64("/sys/block/zram0/orig_data_size")
			s.ComprDataBytes = readSysFileInt64("/sys/block/zram0/compr_data_size")
			s.MemUsedBytes = readSysFileInt64("/sys/block/zram0/mem_used_total")
		}
		if s.ComprDataBytes > 0 {
			s.Ratio = float64(s.OrigDataBytes) / float64(s.ComprDataBytes)
		}
		s.SwapUsedBytes = readZramSwapUsedBytes()
	}
	if s.Available {
		f, _ := readMemCompFileFromDisk()
		s.Overflow = memOverflowStatus(f)
	}
	return s
}

// readZramMMStat parses /sys/block/zram0/mm_stat. Format (kernel 4.10+):
//
//	orig_data_size compr_data_size mem_used_total mem_limit mem_used_max ...
//
// Fields are space-separated, in bytes. We only consume the first three.
// Returns zeros if the file is missing or unreadable.
func readZramMMStat() (orig, compr, memUsed int64) {
	data, err := os.ReadFile("/sys/block/zram0/mm_stat")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0
	}
	orig, _ = strconv.ParseInt(fields[0], 10, 64)
	compr, _ = strconv.ParseInt(fields[1], 10, 64)
	memUsed, _ = strconv.ParseInt(fields[2], 10, 64)
	return orig, compr, memUsed
}

// readTotalSwapUsedBytes returns the sum of "Used" across every swap entry
// in /proc/swaps — zram + on-disk swap partitions/files combined. This is
// the figure we want for the topbar pct readout: working-set pressure that
// has spilled out of physical RAM, regardless of where the pages landed.
func readTotalSwapUsedBytes() int64 {
	f, err := os.Open("/proc/swaps")
	if err != nil {
		return 0
	}
	defer f.Close()
	var totalKB int64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Filename") {
			continue // header
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// fields: Filename Type Size Used Priority
		usedKB, _ := strconv.ParseInt(fields[3], 10, 64)
		totalKB += usedKB
	}
	return totalKB * 1024
}

// ApplyMemCompConfig is the one entrypoint for enable / disable / reconfigure.
// Returns a structured outcome so the handler can distinguish between
// "applied right now", "saved for next reboot", and "user must decide".
//
// The reconfigure path is the dangerous one: shrinking PERCENT (or disabling)
// while zram already holds data forces a swapoff, and swapoff needs somewhere
// to put those pages — physical RAM and other (disk) swap. If neither has
// room, we don't proceed automatically; instead we return needs_decision so
// the UI can surface the choice (free memory and retry, vs defer until reboot).
//
// Note on the systemctl dance: zramswap.service is Type=oneshot
// RemainAfterExit=true. After a previously-failed start the unit sits in
// `failed` state — and `systemctl stop` on a failed oneshot returns 0
// instantly *without* running ExecStop=, so /dev/zram0 is never torn down
// and the next `start` hits EBUSY again. We therefore drive the teardown
// ourselves (swapoff + modprobe -r + reset-failed) instead of relying on
// the unit's stop hook.
func ApplyMemCompConfig(cfg MemCompConfig) (MemCompApplyOutcome, error) {
	if !MemCompPrereqsInstalled() {
		return MemCompApplyOutcome{}, fmt.Errorf("zram-tools is not installed; install it from Prerequisites first")
	}
	if cfg.Enabled {
		if cfg.PercentRAM < 5 || cfg.PercentRAM > 75 {
			return MemCompApplyOutcome{}, fmt.Errorf("percent_ram must be between 5 and 75 (got %d)", cfg.PercentRAM)
		}
		switch cfg.Algorithm {
		case "zstd", "lz4", "lzo":
		default:
			return MemCompApplyOutcome{}, fmt.Errorf("algorithm must be zstd, lz4, or lzo (got %q)", cfg.Algorithm)
		}
	}

	cur := GetMemCompStatus()
	old, _ := readMemCompFileFromDisk()

	// The file to write. Overflow settings are kept unless the request
	// carries them; turning compression off turns overflow off too.
	want := memCompFile{
		Percent: cfg.PercentRAM, Algo: cfg.Algorithm,
		Backing: old.Backing, IntervalMin: old.IntervalMin, DailyMB: old.DailyMB,
	}
	if ov := cfg.Overflow; ov != nil {
		want.Backing = ""
		if ov.Enabled {
			if ov.Pool == "" || strings.ContainsAny(ov.Pool, "/@ \t\n") {
				return MemCompApplyOutcome{}, fmt.Errorf("choose a pool for the overflow volume")
			}
			want.Backing = memOverflowDevPath(ov.Pool)
		}
		if ov.IntervalMin != 0 {
			switch ov.IntervalMin {
			case 15, 30, 60:
				want.IntervalMin = ov.IntervalMin
			default:
				return MemCompApplyOutcome{}, fmt.Errorf("interval_min must be 15, 30 or 60 (got %d)", ov.IntervalMin)
			}
		}
		if ov.DailyLimitMB < 0 || ov.DailyLimitMB > 1024*1024 {
			return MemCompApplyOutcome{}, fmt.Errorf("daily_limit_mb must be between 0 (no limit) and 1048576")
		}
		want.DailyMB = ov.DailyLimitMB
	}
	if !cfg.Enabled {
		want.Percent = 0
		want.Backing = ""
		if want.Algo == "" {
			want.Algo = "zstd"
		}
	}
	oldPool := poolFromBacking(old.Backing)
	newPool := poolFromBacking(want.Backing)
	// A teardown that fails (swapoff cannot place every page: not enough RAM,
	// or a memory-limited cgroup that cannot take its pages back) leaves the
	// old device running, so the files must keep describing it.
	prevBody, _ := os.ReadFile(memCompConfigPath)
	restoreOld := func() {
		if len(prevBody) > 0 {
			cmd := exec.Command("sudo", "tee", memCompConfigPath)
			cmd.Stdin = strings.NewReader(string(prevBody))
			cmd.Run() //nolint:errcheck
			saveApplianceSysFile(memCompSavedName, string(prevBody))
		}
		writeMemCompDropIn(old.Backing != "") //nolint:errcheck
	}

	// Only the schedule or the budget changed: no reset needed.
	// Compared with the live device, not the file: the file can say
	// something else (deferred change, edited by hand).
	if cfg.Enabled && cur.Enabled && cfg.Mode != "defer" &&
		liveZramMatches(want.Percent, want.Algo) &&
		want.Backing == old.Backing && (want.Backing == "" || backingAttached(want.Backing)) {
		if err := writeMemCompConfigFile(want); err != nil {
			return MemCompApplyOutcome{}, err
		}
		memWB.mu.Lock()
		if want.Backing != "" {
			applyWBBudget(want, time.Now())
		}
		memWB.mu.Unlock()
		return MemCompApplyOutcome{Status: "applied", Message: "Applied.", PendingPercent: want.Percent}, nil
	}

	// Any other change on a live device recreates it, and swapoff must put
	// every page somewhere: back into RAM or other (disk) swap. Pages on the
	// overflow volume come back too, so count swap used, not only what zram
	// holds in RAM. If there is no room, ask instead of trying.
	held := cur.OrigDataBytes
	if cur.SwapUsedBytes > held {
		held = cur.SwapUsedBytes
	}
	if cur.Enabled && held > 0 && cfg.Mode != "defer" {
		// Headroom = MemAvailable + free disk swap. Reserve 512 MiB as a
		// kernel safety margin.
		const reserve = int64(512 * 1024 * 1024)
		headroom := readMemAvailableBytes() + readDiskSwapFreeBytes()
		if held > headroom-reserve {
			return MemCompApplyOutcome{
				Status: "needs_decision",
				Message: fmt.Sprintf(
					"%s held in zram, only %s of RAM + disk swap free. Free memory and retry, or apply on next reboot.",
					humanBytes(held), humanBytes(headroom-reserve)),
				OrigDataBytes:  held,
				HeadroomBytes:  headroom - reserve,
				PendingPercent: cfg.PercentRAM,
			}, nil
		}
	}

	// The volume must exist before the device starts (now, or at the next
	// boot when deferred).
	if newPool != "" {
		if err := ensureMemOverflowZvol(newPool, memOverflowSize(want.Percent)); err != nil {
			return MemCompApplyOutcome{}, err
		}
	}

	// Write the config file unconditionally (even on disable, even when
	// deferring) so a future `apt upgrade` of zram-tools doesn't silently
	// re-arm the old setting, and so the next reboot picks up the new value.
	if err := writeMemCompConfigFile(want); err != nil {
		return MemCompApplyOutcome{}, err
	}
	if err := writeMemCompDropIn(want.Backing != ""); err != nil {
		return MemCompApplyOutcome{}, err
	}

	// Defer path: config saved, live device left alone. Persist enable/disable
	// so the new state survives reboot and the boot-time start picks up PERCENT.
	if cfg.Mode == "defer" {
		if cfg.Enabled {
			exec.Command("sudo", "systemctl", "enable", memCompService).Run() //nolint:errcheck
		} else {
			exec.Command("sudo", "systemctl", "disable", memCompService).Run() //nolint:errcheck
		}
		return MemCompApplyOutcome{
			Status:         "deferred",
			Message:        fmt.Sprintf("Saved. New limit (%d%% RAM) takes effect on next reboot.", want.Percent),
			PendingPercent: want.Percent,
		}, nil
	}

	if cfg.Enabled {
		// Tear the device down ourselves rather than via `systemctl stop`,
		// which is a no-op when the unit is in `failed` state (Type=oneshot
		// RemainAfterExit=true). Skipping it on a brand-new enable
		// (cur.Enabled=false) keeps the no-op cheap.
		if cur.Enabled || zramBackingDev() != "" {
			if err := teardownLiveZram(); err != nil {
				restoreOld()
				return MemCompApplyOutcome{}, err
			}
		}
		resetWBState()
		// Now detached: the volume can take its new size.
		if newPool != "" {
			if err := ensureMemOverflowZvol(newPool, memOverflowSize(want.Percent)); err != nil {
				return MemCompApplyOutcome{}, err
			}
		}
		// Sync systemd's view of the unit with reality. Without this,
		// `systemctl start` refuses to run ExecStart= when the unit is
		// still `active` (Type=oneshot RemainAfterExit=true keeps it active
		// after a successful prior start, even after our manual teardown
		// removed the device underneath it). `stop` transitions active→inactive
		// (and runs ExecStop= harmlessly if the device is already gone);
		// `reset-failed` clears the `failed` state if we were in it instead.
		exec.Command("sudo", "systemctl", "stop", memCompService).Run()         //nolint:errcheck
		exec.Command("sudo", "systemctl", "reset-failed", memCompService).Run() //nolint:errcheck

		if out, err := exec.Command("sudo", "systemctl", "start", memCompService).CombinedOutput(); err != nil {
			return MemCompApplyOutcome{}, fmt.Errorf("systemctl start %s: %s\n\n%s",
				memCompService, strings.TrimSpace(string(out)), recentZramJournal())
		}
		// Verify the device actually came up — `systemctl start` on an
		// already-active oneshot is a silent no-op, so a clean exit code
		// alone doesn't prove ExecStart= ran.
		if zramInProcSwaps() && !liveZramMatches(want.Percent, want.Algo) {
			return MemCompApplyOutcome{}, fmt.Errorf(
				"zramswap started but /dev/zram0 did not take the new size or algorithm.\n\n%s", recentZramJournal())
		}
		if !zramInProcSwaps() || readSysFileInt64("/sys/block/zram0/disksize") == 0 {
			return MemCompApplyOutcome{}, fmt.Errorf(
				"zramswap reported started but /dev/zram0 is not active. systemd may have skipped ExecStart=; please retry.\n\n%s",
				recentZramJournal())
		}
		if out, err := exec.Command("sudo", "systemctl", "enable", memCompService).CombinedOutput(); err != nil {
			// Enable failure is non-fatal — the pool is up, but won't survive reboot.
			return MemCompApplyOutcome{}, fmt.Errorf("systemctl enable %s: %s (pool is active but won't survive reboot)",
				memCompService, strings.TrimSpace(string(out)))
		}
		if oldPool != "" && oldPool != newPool {
			if err := destroyMemOverflowZvol(oldPool); err != nil {
				fmt.Printf("[memcomp] %v\n", err)
			}
		}
		if want.Backing != "" {
			if !backingAttached(want.Backing) {
				return MemCompApplyOutcome{}, fmt.Errorf(
					"memory compression is on, but the overflow volume %s could not be attached.\n\n%s",
					memOverflowZvol(newPool), recentZramJournal())
			}
			memWB.mu.Lock()
			applyWBBudget(want, time.Now())
			memWB.mu.Unlock()
		}
	} else {
		exec.Command("sudo", "systemctl", "disable", memCompService).Run() //nolint:errcheck
		if cur.Enabled || zramBackingDev() != "" {
			if err := teardownLiveZram(); err != nil {
				restoreOld()
				return MemCompApplyOutcome{}, err
			}
		}
		resetWBState()
		// Same state-sync rationale as above: without `stop`, the unit can
		// remain `active` after our manual teardown, which would cause a
		// later re-enable to silently no-op.
		exec.Command("sudo", "systemctl", "stop", memCompService).Run()         //nolint:errcheck
		exec.Command("sudo", "systemctl", "reset-failed", memCompService).Run() //nolint:errcheck
		if oldPool != "" {
			if err := destroyMemOverflowZvol(oldPool); err != nil {
				fmt.Printf("[memcomp] %v\n", err)
			}
		}
	}

	return MemCompApplyOutcome{Status: "applied", Message: "Applied.", PendingPercent: want.Percent}, nil
}

// teardownLiveZram swapoffs /dev/zram0 and unloads the zram module so the
// next start can recreate the device at a new size. Both operations have
// "already gone" success conditions we tolerate: swapoff returns ENXIO/EINVAL
// when the device isn't a swap, and modprobe -r returns "is not in" / "not
// found" when the module isn't loaded.
func teardownLiveZram() error {
	if zramInProcSwaps() {
		if out, err := exec.Command("sudo", "swapoff", "/dev/zram0").CombinedOutput(); err != nil {
			msg := strings.TrimSpace(string(out))
			if !strings.Contains(msg, "No such") && !strings.Contains(msg, "Invalid") {
				return fmt.Errorf("swapoff /dev/zram0: %s", msg)
			}
		}
	}
	// Reset the device: frees its memory, releases the overflow volume and
	// lets it be sized again. Unloading the module is not enough on its own:
	// right after swapoff udev briefly opens the device to probe it, the
	// unload fails, and zram-tools then reformats the OLD device at its old
	// size and algorithm ("Device or resource busy" on both writes) while
	// the start still looks successful. So reset with retries, and refuse to
	// go on while the device is still sized.
	if _, err := os.Stat(zramSysDir); err == nil {
		var last error
		for i := 0; i < 20 && readSysFileInt64(zramSysDir+"/disksize") != 0; i++ {
			if last = zramSysWrite("reset", "1"); last != nil {
				time.Sleep(250 * time.Millisecond)
			}
		}
		if readSysFileInt64(zramSysDir+"/disksize") != 0 {
			return fmt.Errorf("/dev/zram0 is still in use and cannot be reset: %v", last)
		}
	}
	return nil
}

// recentZramJournal grabs the last few lines of `journalctl -u zramswap` so
// a generic "Job for zramswap.service failed" surfaces with the actual cause
// (the line systemd hides behind its wrapper). Best-effort — empty string on
// any read failure so the wrapping error message is still returned.
func recentZramJournal() string {
	out, err := exec.Command("journalctl", "-u", memCompService, "--no-pager", "-n", "8").Output()
	if err != nil {
		return ""
	}
	return "Recent journal:\n" + strings.TrimSpace(string(out))
}

// InstallMemCompPrereqs runs `apt-get install -y zram-tools` and streams stdout
// to the supplied callback (one call per line). Returns nil on success.
func InstallMemCompPrereqs(stream func(string)) error {
	AptRefreshIfStale()
	cmd := exec.Command("sudo", "apt-get", "install", "-y", "-q", memCompPackage)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		if stream != nil {
			stream(scanner.Text())
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("apt-get install %s: %w", memCompPackage, err)
	}
	return nil
}

// ── internals ──────────────────────────────────────────────────────────────

// readMemCompConfigFile parses /etc/default/zramswap for PERCENT and ALGO.
// Returns ok=false if the file is missing.
func readMemCompConfigFile() (percent int, algo string, ok bool) {
	b, err := os.ReadFile(memCompConfigPath)
	if err != nil {
		return 0, "", false
	}
	f, _ := parseMemCompFile(string(b))
	return f.Percent, f.Algo, true
}

// writeMemCompConfigFile rewrites /etc/default/zramswap via sudo tee. The
// `tee` path is in the canonical sudoers allowlist for this exact file.
func writeMemCompConfigFile(f memCompFile) error {
	body := renderMemCompFile(f)
	cmd := exec.Command("sudo", "tee", memCompConfigPath)
	cmd.Stdin = strings.NewReader(body)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tee %s: %s", memCompConfigPath, strings.TrimSpace(string(out)))
	}
	saveApplianceSysFile(memCompSavedName, body)
	return nil
}

// isSystemdActive probes `systemctl is-active <unit>` (read-only, no sudo).
func isSystemdActive(unit string) bool {
	out, _ := exec.Command("systemctl", "is-active", unit).Output()
	return strings.TrimSpace(string(out)) == "active"
}

// readSysFileInt64 reads a single integer from a sysfs file; returns 0 on
// any error. Used for the /sys/block/zram0/* counters.
func readSysFileInt64(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// zramInProcSwaps reports whether /dev/zram* is listed in /proc/swaps.
// True ⇒ the kernel has the device armed as a swap device, regardless of
// what systemctl thinks of zramswap.service.
func zramInProcSwaps() bool {
	f, err := os.Open("/proc/swaps")
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) > 0 && strings.HasPrefix(fields[0], "/dev/zram") {
			return true
		}
	}
	return false
}

// readZramSwapUsedBytes scans /proc/swaps for the /dev/zram0 line and returns
// the Used column (KB) as bytes. Returns 0 if zram0 isn't currently a swap.
func readZramSwapUsedBytes() int64 {
	f, err := os.Open("/proc/swaps")
	if err != nil {
		return 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if !strings.HasPrefix(fields[0], "/dev/zram") {
			continue
		}
		usedKB, _ := strconv.ParseInt(fields[3], 10, 64)
		return usedKB * 1024
	}
	return 0
}

// readDiskSwapFreeBytes sums (Size - Used) across every non-zram entry in
// /proc/swaps. Used by the headroom check: when shrinking zram, the kernel
// can relocate pages either back into RAM or into another swap device — so
// disk swap free space counts as headroom, but the zram device we're about
// to tear down does not.
func readDiskSwapFreeBytes() int64 {
	f, err := os.Open("/proc/swaps")
	if err != nil {
		return 0
	}
	defer f.Close()
	var freeKB int64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "Filename") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if strings.HasPrefix(fields[0], "/dev/zram") {
			continue
		}
		size, _ := strconv.ParseInt(fields[2], 10, 64)
		used, _ := strconv.ParseInt(fields[3], 10, 64)
		freeKB += size - used
	}
	return freeKB * 1024
}

// readMemAvailableBytes returns MemAvailable from /proc/meminfo, in bytes.
// Used by the reconfigure-safety check: it's the kernel's own estimate of
// memory we can allocate without going to swap.
func readMemAvailableBytes() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == "MemAvailable:" {
			kb, _ := strconv.ParseInt(fields[1], 10, 64)
			return kb * 1024
		}
	}
	return 0
}

// humanBytes formats a byte count for the user-facing reconfigure error
// message. Stays terse: 4 GB, 850 MB, etc.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/float64(1<<20))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
