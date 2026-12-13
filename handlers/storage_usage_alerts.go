// Space alerts for ZFS storage:
//   - pool_usage: a pool's used share crosses the notification threshold
//     (default 80%).
//   - dataset_quota: a dataset uses N% of its quota (default 80%).
//
// Whatever the notification settings, both also raise a live alert in the
// bottom bar: yellow from 85%, red from 95%.
//
// Notifications go out once when a pool or dataset crosses its threshold and
// are re-armed after it drops 5 points below; the state survives restarts so
// a deploy doesn't repeat them.
package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"zfsnas/internal/alerts"
	"zfsnas/internal/config"
	"zfsnas/system"
)

// Fixed live-alert levels (the bottom bar), independent of notifications:
// yellow from liveWarnPct, red from liveDangerPct.
const (
	liveWarnPct   = 85.0
	liveDangerPct = 95.0
)

// liveSeverity is "danger" when any of the percentages reaches the red level.
func liveSeverity(pcts []float64) string {
	for _, p := range pcts {
		if p >= liveDangerPct {
			return "danger"
		}
	}
	return "warn"
}

// poolUsedPct is the pool's used share as the Pool page shows it: root
// dataset used / (used + avail), falling back to zpool alloc / size.
func poolUsedPct(p system.Pool) (pct float64, used, size uint64) {
	used, size = p.UsableUsed, p.UsableSize
	if size == 0 {
		used, size = p.Alloc, p.Size
	}
	if size == 0 {
		return 0, 0, 0
	}
	return float64(used) / float64(size) * 100, used, size
}

// datasetQuotaUsage returns how full a dataset is against its quota, with
// the same rule as the Datasets page dot: quota is measured without the
// space held by snapshots, refquota against the dataset's own data. When
// both are set the fuller one wins. ok is false when there is no quota to
// measure (none set, pool root, or a dataset Incus manages for an instance,
// which the VM / Container disk alert already covers).
func datasetQuotaUsage(d system.Dataset) (pct float64, used, quota uint64, ok bool) {
	if d.Depth == 0 || incusManagedDataset(d) {
		return 0, 0, 0, false
	}
	if d.Quota > 0 {
		u := d.Used
		if d.UsedBySnapshots < u {
			u -= d.UsedBySnapshots
		} else {
			u = 0
		}
		pct, used, quota, ok = float64(u)/float64(d.Quota)*100, u, d.Quota, true
	}
	if d.RefQuota > 0 {
		if p := float64(d.Refer) / float64(d.RefQuota) * 100; !ok || p > pct {
			pct, used, quota, ok = p, d.Refer, d.RefQuota, true
		}
	}
	return
}

// incusManagedDataset reports a dataset that backs an Incus instance or
// volume (its mountpoint lives under the Incus storage-pools directory).
func incusManagedDataset(d system.Dataset) bool {
	for _, pre := range []string{"/var/lib/incus/", "/var/lib/lxd/", "/var/snap/lxd/"} {
		if strings.HasPrefix(d.Mountpoint, pre) {
			return true
		}
	}
	return false
}

// listPoolDatasets lists the datasets of the given pools, skipping any pool
// that can't be read (exported, locked, faulted).
func listPoolDatasets(pools []*system.Pool) []system.Dataset {
	var all []system.Dataset
	for _, p := range pools {
		ds, err := system.ListDatasets(p.Name)
		if err != nil {
			continue
		}
		all = append(all, ds...)
	}
	return all
}

// storageUsageLiveAlerts builds the bottom-bar alerts: one for pools at
// 85%+ used, one for datasets at 85%+ of their quota. Each is yellow, or red
// when any listed entry reaches 95%.
func storageUsageLiveAlerts(pools []*system.Pool, datasets []system.Dataset, hostname string) []LiveAlert {
	var out []LiveAlert
	var full []string
	var fullPcts []float64
	for _, p := range pools {
		if pct, _, _ := poolUsedPct(*p); pct >= liveWarnPct {
			full = append(full, fmt.Sprintf("%s %.0f%%", p.Name, pct))
			fullPcts = append(fullPcts, pct)
		}
	}
	if len(full) > 0 {
		out = append(out, LiveAlert{
			ID: "pool-usage", Severity: liveSeverity(fullPcts),
			Label: "Pool almost full", Message: strings.Join(full, ", "),
			Page: "pool", System: hostname,
		})
	}
	type near struct {
		name string
		pct  float64
	}
	var ns []near
	for _, d := range datasets {
		if pct, _, _, ok := datasetQuotaUsage(d); ok && pct >= liveWarnPct {
			ns = append(ns, near{d.Name, pct})
		}
	}
	if len(ns) > 0 {
		sort.Slice(ns, func(i, j int) bool { return ns[i].pct > ns[j].pct })
		parts := []string{}
		pcts := []float64{}
		for _, n := range ns {
			pcts = append(pcts, n.pct)
		}
		for i, n := range ns {
			if i == 3 {
				parts = append(parts, fmt.Sprintf("+%d more", len(ns)-3))
				break
			}
			parts = append(parts, fmt.Sprintf("%s %.0f%%", n.name, n.pct))
		}
		out = append(out, LiveAlert{
			ID: "dataset-quota", Severity: liveSeverity(pcts),
			Label: "Dataset near quota limit", Message: strings.Join(parts, ", "),
			Page: "datasets", System: hostname,
		})
	}
	return out
}

// spaceUsage is one measured pool or dataset for the notification check.
type spaceUsage struct {
	Key         string // state key: "pool:<name>" or "ds:<name>"
	Name        string
	Pct         float64
	Used, Total uint64
}

// evalSpaceAlerts returns the new "already notified" set and the entries to
// notify about now. Re-armed once usage is 5 points below the threshold;
// entries no longer measured are forgotten.
func evalSpaceAlerts(usages []spaceUsage, threshold int, alerted map[string]bool) (map[string]bool, []spaceUsage) {
	next := map[string]bool{}
	var sends []spaceUsage
	for _, u := range usages {
		switch {
		case u.Pct >= float64(threshold):
			if !alerted[u.Key] {
				sends = append(sends, u)
			}
			next[u.Key] = true
		case alerted[u.Key] && u.Pct >= float64(threshold-5):
			next[u.Key] = true // hysteresis: not re-armed yet
		}
	}
	return next, sends
}

func storageUsageAlertStatePath() string {
	return filepath.Join(config.Dir(), "storage-usage-alerts.json")
}

// checkStorageUsageAlerts sends the pool_usage and dataset_quota
// notifications. Called from the 5-minute health poller.
func checkStorageUsageAlerts(cfg *alerts.AlertConfig, pools []*system.Pool) {
	poolOn, poolThr := alerts.MinPoolUsageThreshold(cfg)
	dsOn, dsThr := alerts.MinDatasetQuotaThreshold(cfg)

	var state struct {
		Pools    map[string]bool `json:"pools"`
		Datasets map[string]bool `json:"datasets"`
	}
	if b, err := os.ReadFile(storageUsageAlertStatePath()); err == nil {
		_ = json.Unmarshal(b, &state)
	}

	var poolSends, dsSends []spaceUsage
	if poolOn {
		var us []spaceUsage
		for _, p := range pools {
			if pct, used, size := poolUsedPct(*p); size > 0 {
				us = append(us, spaceUsage{"pool:" + p.Name, p.Name, pct, used, size})
			}
		}
		state.Pools, poolSends = evalSpaceAlerts(us, poolThr, state.Pools)
	} else {
		state.Pools = nil
	}
	if dsOn {
		var us []spaceUsage
		for _, d := range listPoolDatasets(pools) {
			if pct, used, quota, ok := datasetQuotaUsage(d); ok {
				us = append(us, spaceUsage{"ds:" + d.Name, d.Name, pct, used, quota})
			}
		}
		state.Datasets, dsSends = evalSpaceAlerts(us, dsThr, state.Datasets)
	} else {
		state.Datasets = nil
	}

	for _, u := range poolSends {
		if err := alerts.Send(alerts.EventPoolUsage,
			fmt.Sprintf("Pool %s is %.0f%% full", u.Name, u.Pct),
			"ZFS Pool Usage Threshold Exceeded",
			fmt.Sprintf("Pool '%s' is %.0f%% full (%s used of %s, alert threshold %d%%). ZFS slows down as a pool fills up, and near 100%% writes and snapshots fail. Free some space (old snapshots, unused datasets) or add a vdev.",
				u.Name, u.Pct, fmtBytesIEC(u.Used), fmtBytesIEC(u.Total), poolThr),
		); err != nil {
			log.Printf("[alerts] pool-usage send for %s: %v", u.Name, err)
		}
	}
	for _, u := range dsSends {
		if err := alerts.Send(alerts.EventDatasetQuota,
			fmt.Sprintf("Dataset %s at %.0f%% of its quota", u.Name, u.Pct),
			"Dataset Quota Threshold Exceeded",
			fmt.Sprintf("Dataset '%s' uses %.0f%% of its quota (%s of %s, alert threshold %d%%). Writes fail once the quota is reached. Free some space or raise the quota (Datasets → Edit).",
				u.Name, u.Pct, fmtBytesIEC(u.Used), fmtBytesIEC(u.Total), dsThr),
		); err != nil {
			log.Printf("[alerts] dataset-quota send for %s: %v", u.Name, err)
		}
	}

	if b, err := json.Marshal(state); err == nil {
		_ = os.WriteFile(storageUsageAlertStatePath(), b, 0600)
	}
}
