package system

// Memory Compression overflow: zram writeback to a ZFS volume.
//
// The zram device stays the only swap device the kernel sees, so reclaim
// only ever writes to RAM. The zvol is zram's backing_dev: pages move there
// only when the portal asks (writeback), from a normal background job, never
// from inside reclaim. A plain swap zvol is avoided on purpose: reclaim
// writing through ZFS can deadlock, because ZFS needs memory to write.
//
// Settings are extra keys in /etc/default/zramswap (zram-tools sources the
// file and ignores them), so the OS file stays the one record:
//
//	ZNAS_BACKING=/dev/zvol/<pool>/znas-mem-overflow
//	ZNAS_WB_INTERVAL_MIN=30
//	ZNAS_WB_DAILY_MB=10240   (0 = no limit)
//
// backing_dev can only be set before the device is sized, and zram-tools
// sizes it in its start script, so a systemd drop-in sets it first
// (memCompDropInBody).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	memOverflowLeaf      = "znas-mem-overflow"
	memOverflowRole      = "mem-overflow"
	memOverflowRoleProp  = "zfsnas:role"
	memOverflowComment   = "Memory Compression overflow (managed by ZNAS)"
	memCompDropInDir     = "/etc/systemd/system/zramswap.service.d"
	memCompDropInPath    = memCompDropInDir + "/znas-overflow.conf"
	zramSysDir           = "/sys/block/zram0"
	zramPageSize         = 4096
	defaultWBIntervalMin = 30
	defaultWBDailyMB     = 10 * 1024
)

// OverflowConfig is the overflow part of PUT /api/memcomp/config.
type OverflowConfig struct {
	Enabled      bool   `json:"enabled"`
	Pool         string `json:"pool"`
	IntervalMin  int    `json:"interval_min"`
	DailyLimitMB int    `json:"daily_limit_mb"`
}

// OverflowStatus is the overflow part of GET /api/memcomp/status.
type OverflowStatus struct {
	Configured        bool     `json:"configured"`
	Pool              string   `json:"pool,omitempty"`
	Zvol              string   `json:"zvol,omitempty"`
	Attached          bool     `json:"attached"`
	SizeBytes         int64    `json:"size_bytes"`
	OnPoolBytes       int64    `json:"on_pool_bytes"`
	ReadBackBytes     int64    `json:"read_back_bytes"`
	WrittenBytes      int64    `json:"written_bytes"`
	IntervalMin       int      `json:"interval_min"`
	DailyLimitMB      int      `json:"daily_limit_mb"`
	WrittenTodayBytes int64    `json:"written_today_bytes"`
	LastRun           int64    `json:"last_run,omitempty"` // unix seconds
	LastWrittenBytes  int64    `json:"last_written_bytes"`
	LastSkip          string   `json:"last_skip,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

// memCompFile is everything /etc/default/zramswap holds for us.
type memCompFile struct {
	Percent     int
	Algo        string
	Backing     string // /dev/zvol/<pool>/znas-mem-overflow, "" = no overflow
	IntervalMin int
	DailyMB     int
}

// parseMemCompFile reads a zramswap config body. ok is false when PERCENT
// is missing or not a number.
func parseMemCompFile(body string) (f memCompFile, ok bool) {
	f.IntervalMin, f.DailyMB = defaultWBIntervalMin, defaultWBDailyMB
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
				return f, false
			}
			f.Percent, ok = n, true
		case "ALGO":
			f.Algo = v
		case "ZNAS_BACKING":
			f.Backing = v
		case "ZNAS_WB_INTERVAL_MIN":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				f.IntervalMin = n
			}
		case "ZNAS_WB_DAILY_MB":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				f.DailyMB = n
			}
		}
	}
	return f, ok
}

// renderMemCompFile is the whole managed /etc/default/zramswap.
func renderMemCompFile(f memCompFile) string {
	var b strings.Builder
	b.WriteString("# Managed by ZNAS — Settings → Virtualization → Memory Compression.\n")
	b.WriteString("# PERCENT=0 means the zram pool is disabled.\n")
	fmt.Fprintf(&b, "ALGO=%s\nPERCENT=%d\nPRIORITY=100\n", f.Algo, f.Percent)
	if f.Backing != "" {
		b.WriteString("# Overflow: idle pages move to this ZFS volume (zram writeback).\n")
		fmt.Fprintf(&b, "ZNAS_BACKING=%s\nZNAS_WB_INTERVAL_MIN=%d\nZNAS_WB_DAILY_MB=%d\n",
			f.Backing, f.IntervalMin, f.DailyMB)
	}
	return b.String()
}

// memCompDropInBody sets zram's backing device before zram-tools sizes the
// device. With no ZNAS_BACKING, or the volume missing (pool not imported,
// key not loaded), it does nothing and zram starts without overflow; the
// leading "-" keeps the unit starting either way. "$$" passes a literal "$"
// to the shell instead of systemd expanding it.
func memCompDropInBody(overflow bool) string {
	if !overflow {
		return "# Managed by ZNAS — Memory Compression overflow is off.\n"
	}
	return `# Managed by ZNAS — Memory Compression overflow.
# zram's backing device must be set before the device is sized.
[Unit]
After=zfs-volumes.target
Wants=zfs-volumes.target

[Service]
ExecStartPre=-/bin/sh -c '[ -n "$$ZNAS_BACKING" ] && [ -b "$$ZNAS_BACKING" ] && modprobe zram && echo "$$ZNAS_BACKING" > /sys/block/zram0/backing_dev'
`
}

func memOverflowZvol(pool string) string { return pool + "/" + memOverflowLeaf }

func memOverflowDevPath(pool string) string { return "/dev/zvol/" + memOverflowZvol(pool) }

// poolFromBacking returns the pool of a ZNAS_BACKING path, or "".
func poolFromBacking(backing string) string {
	rest, ok := strings.CutPrefix(backing, "/dev/zvol/")
	if !ok || !strings.HasSuffix(rest, "/"+memOverflowLeaf) {
		return ""
	}
	return strings.TrimSuffix(rest, "/"+memOverflowLeaf)
}

// memOverflowCreateArgs are the zfs create arguments for the overflow volume.
// Thick (the default for a non-sparse volume): writes can never fail on a
// full pool. refreservation=auto is not passed: with 4K blocks it fails
// "out of space" on small pools.
func memOverflowCreateArgs(pool string, sizeBytes int64) []string {
	return []string{"create", "-V", strconv.FormatInt(sizeBytes, 10),
		"-b", "4K",
		"-o", "compression=off",
		"-o", "primarycache=metadata",
		"-o", "secondarycache=none",
		"-o", "logbias=throughput",
		"-o", "sync=standard",
		"-o", "dedup=off",
		"-o", "com.sun:auto-snapshot=false",
		"-o", memOverflowRoleProp + "=" + memOverflowRole,
		"-o", "zfsnas:comment=" + memOverflowComment,
		memOverflowZvol(pool)}
}

// memOverflowSize is zram's own size rounded up to 1 GiB: zram cannot keep
// more pages than its size, wherever they are.
func memOverflowSize(percent int) int64 {
	total := readMemTotalBytes()
	size := total * int64(percent) / 100
	const gib = int64(1) << 30
	return (size + gib - 1) / gib * gib
}

func readMemTotalBytes() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			return kb * 1024
		}
	}
	return 0
}

// zvolRole returns the zfsnas:role of a volume, or "" (also when missing).
func zvolRole(name string) string {
	out, err := exec.Command("sudo", "zfs", "get", "-H", "-o", "value", memOverflowRoleProp, name).Output()
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(out))
	if v == "-" {
		return ""
	}
	return v
}

func zvolVolsize(name string) int64 {
	out, err := exec.Command("sudo", "zfs", "get", "-Hp", "-o", "value", "volsize", name).Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

// ensureMemOverflowZvol creates the volume, or resizes ours to size. A
// volume of that name that ZNAS did not create is refused. A volume zram is
// using is never resized: that would cut off pages stored on it. The caller
// calls again after tearing zram down.
func ensureMemOverflowZvol(pool string, size int64) error {
	name := memOverflowZvol(pool)
	if cur := zvolVolsize(name); cur > 0 {
		if zvolRole(name) != memOverflowRole {
			return fmt.Errorf("%s exists and was not created by Memory Compression; rename or remove it first", name)
		}
		if cur != size && !backingAttached(memOverflowDevPath(pool)) {
			if out, err := exec.Command("sudo", "zfs", "set", "volsize="+strconv.FormatInt(size, 10), name).CombinedOutput(); err != nil {
				return fmt.Errorf("resize %s: %s", name, strings.TrimSpace(string(out)))
			}
		}
	} else {
		if out, err := exec.Command("sudo", append([]string{"zfs"}, memOverflowCreateArgs(pool, size)...)...).CombinedOutput(); err != nil {
			return fmt.Errorf("create %s: %s", name, strings.TrimSpace(string(out)))
		}
	}
	// The /dev/zvol link appears through udev.
	dev := memOverflowDevPath(pool)
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(dev); err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("%s did not appear", dev)
}

// destroyMemOverflowZvol removes the volume of a pool, only if ours.
func destroyMemOverflowZvol(pool string) error {
	name := memOverflowZvol(pool)
	if zvolVolsize(name) == 0 {
		return nil
	}
	if zvolRole(name) != memOverflowRole {
		return nil
	}
	if out, err := exec.Command("sudo", "zfs", "destroy", name).CombinedOutput(); err != nil {
		return fmt.Errorf("remove %s: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

// writeMemCompDropIn writes (or blanks) the zramswap drop-in and reloads
// systemd when it changed.
func writeMemCompDropIn(overflow bool) error {
	body := memCompDropInBody(overflow)
	if cur, err := os.ReadFile(memCompDropInPath); err == nil && string(cur) == body {
		return nil
	} else if err != nil && !overflow {
		return nil // nothing there, nothing to turn off
	}
	if out, err := exec.Command("sudo", "mkdir", "-p", memCompDropInDir).CombinedOutput(); err != nil {
		return fmt.Errorf("mkdir %s: %s", memCompDropInDir, strings.TrimSpace(string(out)))
	}
	cmd := exec.Command("sudo", "tee", memCompDropInPath)
	cmd.Stdin = strings.NewReader(body)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("tee %s: %s", memCompDropInPath, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("sudo", "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// zramBackingDev is the attached backing device ("" when none).
func zramBackingDev() string {
	b, err := os.ReadFile(zramSysDir + "/backing_dev")
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if v == "none" {
		return ""
	}
	return v
}

// backingAttached reports whether zram0 uses the given /dev/zvol path. zram
// reports the resolved node (/dev/zdN), so both sides are resolved.
func backingAttached(backing string) bool {
	cur := zramBackingDev()
	if cur == "" || backing == "" {
		return false
	}
	want, err := filepath.EvalSymlinks(backing)
	if err != nil {
		return false
	}
	got, err := filepath.EvalSymlinks(cur)
	if err != nil {
		got = cur
	}
	return got == want
}

// readBDStat parses /sys/block/zram0/bd_stat: pages on the backing device
// now, read back, and written, in 4 KiB pages.
func readBDStat() (count, reads, writes int64) {
	b, err := os.ReadFile(zramSysDir + "/bd_stat")
	if err != nil {
		return 0, 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) < 3 {
		return 0, 0, 0
	}
	count, _ = strconv.ParseInt(f[0], 10, 64)
	reads, _ = strconv.ParseInt(f[1], 10, 64)
	writes, _ = strconv.ParseInt(f[2], 10, 64)
	return count, reads, writes
}

func zramSysWrite(attr, value string) error {
	cmd := exec.Command("sudo", "tee", zramSysDir+"/"+attr)
	cmd.Stdin = strings.NewReader(value)
	cmd.Stdout = nil
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s", attr, strings.TrimSpace(string(out)))
	}
	return nil
}

// ── writeback cycle ────────────────────────────────────────────────────────

type wbState struct {
	mu          sync.Mutex
	marked      bool // pages were marked idle by a previous cycle
	lastRun     time.Time
	lastWritten int64 // bytes
	lastSkip    string
	day         string // local date the budget was set for
	writesAtDay int64  // bd_stat writes (pages) when the day started
	budgetPages int64  // budget applied for today, -1 = no limit
	running     bool
}

var memWB wbState

// wbBudgetPages converts a daily MB budget to zram pages; -1 = no limit.
func wbBudgetPages(dailyMB int) int64 {
	if dailyMB <= 0 {
		return -1
	}
	return int64(dailyMB) * 1024 * 1024 / zramPageSize
}

// applyWBBudget arms zram's write limit with what is left of today's budget
// and returns it in pages (-1 = no limit). Called under memWB.mu.
func applyWBBudget(f memCompFile, now time.Time) int64 {
	_, _, writes := readBDStat()
	day := now.Format("2006-01-02")
	if memWB.day != day {
		memWB.day = day
		memWB.writesAtDay = writes
	}
	budget := wbBudgetPages(f.DailyMB)
	memWB.budgetPages = budget
	if budget < 0 {
		zramSysWrite("writeback_limit_enable", "0") //nolint:errcheck
		return -1
	}
	left := budget - (writes - memWB.writesAtDay)
	if left < 0 {
		left = 0
	}
	zramSysWrite("writeback_limit_enable", "1")                  //nolint:errcheck
	zramSysWrite("writeback_limit", strconv.FormatInt(left, 10)) //nolint:errcheck
	return left
}

// wbLowMemory: writeback needs ZFS allocations, so it waits while memory is
// very tight. zram keeps the pages meanwhile.
func wbLowMemory() bool {
	avail := readMemAvailableBytes()
	floor := readMemTotalBytes() / 50
	if floor < 512<<20 {
		floor = 512 << 20
	}
	return avail < floor
}

// RunMemCompWriteback runs one cycle. now=true is the admin's "move idle
// pages now": mark everything and write it out at once. Otherwise pages
// marked at the previous cycle and untouched since are written, then all
// pages are marked for the next one.
func RunMemCompWriteback(now bool) (writtenBytes int64, skip string, err error) {
	f, ok := readMemCompFileFromDisk()
	if !ok || f.Percent <= 0 || f.Backing == "" {
		return 0, "overflow is off", nil
	}
	if !backingAttached(f.Backing) {
		return 0, "the pool volume is not attached", nil
	}
	memWB.mu.Lock()
	if memWB.running {
		memWB.mu.Unlock()
		return 0, "a run is already in progress", nil
	}
	memWB.running = true
	left := applyWBBudget(f, time.Now())
	marked := memWB.marked
	memWB.mu.Unlock()
	defer func() {
		memWB.mu.Lock()
		memWB.running = false
		memWB.lastRun = time.Now()
		memWB.lastWritten = writtenBytes
		memWB.lastSkip = skip
		memWB.mu.Unlock()
	}()

	if left == 0 {
		return 0, "today's write limit is reached", nil
	}
	if wbLowMemory() {
		return 0, "memory is too low to write safely; zram keeps the pages", nil
	}
	if now {
		if err := zramSysWrite("idle", "all"); err != nil {
			return 0, "", err
		}
		marked = true
	}
	_, _, before := readBDStat()
	if marked {
		werr := zramSysWrite("writeback", "idle")
		_, _, after := readBDStat()
		writtenBytes = (after - before) * zramPageSize
		// The limit running out mid-way ends the write with an error: that
		// is the budget doing its job. Any other error with nothing written
		// is a real failure.
		if werr != nil && writtenBytes == 0 && left != 0 {
			return 0, "", werr
		}
	}
	if err := zramSysWrite("idle", "all"); err == nil {
		memWB.mu.Lock()
		memWB.marked = true
		memWB.mu.Unlock()
	}
	return writtenBytes, "", nil
}

// StartMemCompWriteback runs cycles at the configured interval.
func StartMemCompWriteback() {
	go func() {
		for range time.NewTicker(time.Minute).C {
			f, ok := readMemCompFileFromDisk()
			if !ok || f.Percent <= 0 || f.Backing == "" {
				continue
			}
			memWB.mu.Lock()
			due := time.Since(memWB.lastRun) >= time.Duration(f.IntervalMin)*time.Minute
			memWB.mu.Unlock()
			if !due {
				continue
			}
			if _, _, err := RunMemCompWriteback(false); err != nil {
				fmt.Printf("[memcomp] writeback: %v\n", err)
			}
		}
	}()
}

// resetWBState forgets marks and budget after zram was recreated.
func resetWBState() {
	memWB.mu.Lock()
	memWB.marked = false
	memWB.day = ""
	memWB.mu.Unlock()
}

// ── status ─────────────────────────────────────────────────────────────────

func memOverflowStatus(f memCompFile) *OverflowStatus {
	st := &OverflowStatus{IntervalMin: f.IntervalMin, DailyLimitMB: f.DailyMB}
	if f.Backing == "" {
		st.IntervalMin, st.DailyLimitMB = defaultWBIntervalMin, defaultWBDailyMB
		return st
	}
	st.Configured = true
	st.Pool = poolFromBacking(f.Backing)
	if st.Pool != "" {
		st.Zvol = memOverflowZvol(st.Pool)
		st.SizeBytes = zvolVolsize(st.Zvol)
	}
	st.Attached = backingAttached(f.Backing)
	if st.Attached {
		count, reads, writes := readBDStat()
		st.OnPoolBytes = count * zramPageSize
		st.ReadBackBytes = reads * zramPageSize
		st.WrittenBytes = writes * zramPageSize
		memWB.mu.Lock()
		if memWB.day == time.Now().Format("2006-01-02") {
			st.WrittenTodayBytes = (writes - memWB.writesAtDay) * zramPageSize
		}
		memWB.mu.Unlock()
	}
	memWB.mu.Lock()
	if !memWB.lastRun.IsZero() {
		st.LastRun = memWB.lastRun.Unix()
	}
	st.LastWrittenBytes = memWB.lastWritten
	st.LastSkip = memWB.lastSkip
	memWB.mu.Unlock()
	if st.Pool != "" {
		st.Warnings = memOverflowWarnings(st.Pool)
	}
	return st
}

// ── pools ──────────────────────────────────────────────────────────────────

// OverflowPool is one choice in the card's pool picker.
type OverflowPool struct {
	Name      string `json:"name"`
	FreeBytes uint64 `json:"free_bytes"`
	SSD       bool   `json:"ssd"`
	Layout    string `json:"layout"`
	Health    string `json:"health"`
	Encrypted bool   `json:"encrypted"`
	Fits      bool   `json:"fits"`
	Note      string `json:"note,omitempty"`
	NeedBytes int64  `json:"need_bytes"` // size the volume would take
}

// diskRotational reports whether the disk behind a device node spins.
func diskRotational(dev string) bool {
	name := filepath.Base(dev)
	// A partition's parent is the disk directory one level up in sysfs.
	if target, err := filepath.EvalSymlinks("/sys/class/block/" + name); err == nil {
		if _, err := os.Stat(target + "/partition"); err == nil {
			name = filepath.Base(filepath.Dir(target))
		}
	}
	b, err := os.ReadFile("/sys/block/" + name + "/queue/rotational")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

// MemOverflowPools lists the pools the overflow volume can go on, for a
// zram of percent % of RAM.
func MemOverflowPools(percent int) ([]OverflowPool, error) {
	pools, err := GetAllPools()
	if err != nil {
		return nil, err
	}
	need := uint64(memOverflowSize(percent))
	f, _ := readMemCompFileFromDisk()
	current := poolFromBacking(f.Backing)
	out := []OverflowPool{}
	for _, p := range pools {
		op := OverflowPool{Name: p.Name, FreeBytes: p.UsableAvail, Health: p.Health, Layout: p.VdevType, SSD: true, NeedBytes: int64(need)}
		for _, d := range p.MemberDevices {
			if diskRotational(d) {
				op.SSD = false
			}
		}
		if len(p.MemberDevices) == 0 {
			op.SSD = false
		}
		if v, err := exec.Command("sudo", "zfs", "get", "-H", "-o", "value", "encryption", p.Name).Output(); err == nil {
			e := strings.TrimSpace(string(v))
			op.Encrypted = e != "off" && e != "-"
		}
		free := p.UsableAvail
		if p.Name == current {
			free += uint64(zvolVolsize(memOverflowZvol(p.Name))) // ours is replaced
		}
		op.Fits = free >= need+need/10
		switch {
		case p.Health != "ONLINE" && p.Health != "DEGRADED":
			op.Fits = false
			op.Note = "pool is " + strings.ToLower(p.Health)
		case !op.Fits:
			op.Note = "not enough free space"
		}
		out = append(out, op)
	}
	return out, nil
}

// memOverflowWarnings lists what the admin should know about the chosen
// pool: spinning disks, raidz, and recursive replication of the pool root,
// which copies every volume under it, ours included.
func memOverflowWarnings(pool string) []string {
	var w []string
	pools, _ := GetAllPools()
	for _, p := range pools {
		if p.Name != pool {
			continue
		}
		hdd := len(p.MemberDevices) == 0
		for _, d := range p.MemberDevices {
			if diskRotational(d) {
				hdd = true
			}
		}
		if hdd {
			w = append(w, "This pool has spinning disks: pages read back from it are slow. An SSD pool is better.")
		}
		if strings.HasPrefix(p.VdevType, "raidz") {
			w = append(w, "On raidz, 4K blocks use extra space for parity. A mirror or single SSD pool is better.")
		}
	}
	return w
}

// readMemCompFileFromDisk reads /etc/default/zramswap.
func readMemCompFileFromDisk() (memCompFile, bool) {
	b, err := os.ReadFile(memCompConfigPath)
	if err != nil {
		return memCompFile{IntervalMin: defaultWBIntervalMin, DailyMB: defaultWBDailyMB}, false
	}
	return parseMemCompFile(string(b))
}

// cleanupStaleMemOverflow removes overflow volumes ZNAS created that are no
// longer configured and not attached (left by a pool change deferred to
// the next boot, or a crash between steps).
func cleanupStaleMemOverflow(f memCompFile) {
	out, err := exec.Command("sudo", "zfs", "list", "-H", "-t", "volume", "-o", "name,"+memOverflowRoleProp).Output()
	if err != nil {
		return
	}
	keep := ""
	if f.Backing != "" && f.Percent > 0 {
		keep = strings.TrimPrefix(f.Backing, "/dev/zvol/")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fl := strings.Split(line, "\t")
		if len(fl) < 2 || fl[1] != memOverflowRole || fl[0] == keep {
			continue
		}
		if backingAttached("/dev/zvol/" + fl[0]) {
			continue
		}
		if o, err := exec.Command("sudo", "zfs", "destroy", fl[0]).CombinedOutput(); err != nil {
			fmt.Printf("[memcomp] could not remove unused %s: %s\n", fl[0], strings.TrimSpace(string(o)))
		} else {
			fmt.Printf("[memcomp] removed unused overflow volume %s\n", fl[0])
		}
	}
}

// ── startup ────────────────────────────────────────────────────────────────

// ReconcileMemCompAtStartup brings memory compression back to its saved
// state when the portal starts:
//
//   - USB appliance: /etc is reset from the image at every boot. The copy
//     kept in the config dir is put back, and zram is started (with its
//     overflow volume once the pool is imported).
//   - Any host: overflow is configured but zram came up without its volume
//     (pool imported late, encryption key loaded late). zram is recreated
//     with it when memory allows.
//
// Volumes left over from an earlier setting are removed at the end.
func ReconcileMemCompAtStartup() {
	if !MemCompPrereqsInstalled() {
		return
	}
	restored := false
	if applianceSysDir != "" && ApplianceMode() {
		if b, err := os.ReadFile(filepath.Join(applianceSysDir, memCompSavedName)); err == nil {
			restored = restoreApplianceMemComp(string(b))
		}
	}
	f, ok := readMemCompFileFromDisk()
	if !restored && ok && f.Percent > 0 && f.Backing != "" && GetMemCompStatus().Enabled && !backingAttached(f.Backing) {
		if waitForBlockDev(f.Backing, 5*time.Minute) {
			out, err := ApplyMemCompConfig(MemCompConfig{Enabled: true, PercentRAM: f.Percent, Algorithm: f.Algo})
			switch {
			case err != nil:
				fmt.Printf("[memcomp] could not attach the overflow volume: %v\n", err)
			case out.Status != "applied":
				fmt.Printf("[memcomp] overflow volume not attached: %s\n", out.Message)
			default:
				fmt.Println("[memcomp] overflow volume attached")
			}
		} else {
			fmt.Printf("[memcomp] %s is missing: memory compression runs without overflow\n", f.Backing)
		}
	}
	f, _ = readMemCompFileFromDisk()
	cleanupStaleMemOverflow(f)
}

// restoreApplianceMemComp puts the saved zramswap file back and starts zram
// the way a regular host does at boot. Reports whether it started it.
func restoreApplianceMemComp(body string) bool {
	f, ok := parseMemCompFile(body)
	if !ok {
		return false
	}
	if cur, err := os.ReadFile(memCompConfigPath); err != nil || string(cur) != body {
		cmd := exec.Command("sudo", "tee", memCompConfigPath)
		cmd.Stdin = strings.NewReader(body)
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Printf("[appliance] could not restore %s: %s\n", memCompConfigPath, strings.TrimSpace(string(out)))
			return false
		}
	}
	// PERCENT=0 is the saved "off": the image ships the unit disabled.
	if f.Percent <= 0 || GetMemCompStatus().Enabled {
		return false
	}
	if err := writeMemCompDropIn(f.Backing != ""); err != nil {
		fmt.Printf("[appliance] memory compression overflow: %v\n", err)
	}
	if f.Backing != "" && !waitForBlockDev(f.Backing, 5*time.Minute) {
		fmt.Printf("[appliance] %s is missing: memory compression starts without overflow\n", f.Backing)
	}
	exec.Command("sudo", "systemctl", "reset-failed", memCompService).Run() //nolint:errcheck
	if out, err := exec.Command("sudo", "systemctl", "start", memCompService).CombinedOutput(); err != nil {
		fmt.Printf("[appliance] could not restore memory compression: %s\n", strings.TrimSpace(string(out)))
		return false
	}
	exec.Command("sudo", "systemctl", "enable", memCompService).Run() //nolint:errcheck
	resetWBState()
	if f.Backing != "" && backingAttached(f.Backing) {
		memWB.mu.Lock()
		applyWBBudget(f, time.Now())
		memWB.mu.Unlock()
		fmt.Printf("[appliance] memory compression restored (%d%% RAM, %s, overflow on %s)\n", f.Percent, f.Algo, poolFromBacking(f.Backing))
	} else {
		fmt.Printf("[appliance] memory compression restored (%d%% RAM, %s)\n", f.Percent, f.Algo)
	}
	return true
}

// waitForBlockDev waits for a device node to exist (a pool still importing).
func waitForBlockDev(path string, max time.Duration) bool {
	deadline := time.Now().Add(max)
	for {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(5 * time.Second)
	}
}

// IsMemOverflowZvol reports whether name is the Memory Compression overflow
// volume, which only that card may change or remove.
func IsMemOverflowZvol(name string) bool {
	return zvolRole(name) == memOverflowRole
}

// liveZramMatches reports whether /dev/zram0 runs at percent of RAM with
// algo. zram-tools sizes it as MemTotal * PERCENT / 100.
func liveZramMatches(percent int, algo string) bool {
	// zram rounds the size up to a whole page.
	want := (readMemTotalBytes()*int64(percent)/100 + zramPageSize - 1) / zramPageSize * zramPageSize
	if got := readSysFileInt64(zramSysDir + "/disksize"); got != want {
		return false
	}
	b, err := os.ReadFile(zramSysDir + "/comp_algorithm")
	if err != nil {
		return false
	}
	return liveZramAlgo(string(b)) == algo
}

// liveZramAlgo picks the active algorithm out of comp_algorithm, where it is
// the one in brackets: "lzo-rle lzo [lz4] zstd".
func liveZramAlgo(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
			return strings.Trim(f, "[]")
		}
	}
	return ""
}
