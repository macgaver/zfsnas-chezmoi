package system

// Shared location databases (Web Proxy release, phase 1).
//
// The DB-IP / GeoLite2 databases and the reputation lists used to belong to
// the Firewall alone: they live in "<Firewall stats dir>/geo" and the
// Firewall's traffic collector refreshes them daily. The Web Proxy needs the
// same data on boxes that are not routers, so where they live is now decided
// here, by one rule used by every caller:
//
//  1. the Firewall's stats directory, when it is a real (pool) directory —
//     existing installs keep exactly the files they have today;
//  2. else the Web Proxy's stats directory, when one is set;
//  3. else the Firewall's RAM-only directory (today's fallback).
//
// Whoever is running keeps them fresh: the Firewall collector when it runs
// (unchanged), otherwise StartSharedGeoKeeper on behalf of the Web Proxy.

import (
	"log"
	"sync"
	"time"
)

var (
	geoProxyMu  sync.Mutex
	geoProxyDir string // Web Proxy stats directory ("" = not configured)
	// geoKick wakes the keeper at once when a directory appears (otherwise a
	// box whose Web Proxy registers after the keeper's first look would wait
	// an hour with no location data).
	geoKick = make(chan struct{}, 1)
)

// SetWebProxyStatsDir records the Web Proxy's stats directory ("" = none)
// and, when that makes it the home of the shared databases, opens them.
func SetWebProxyStatsDir(dir string) {
	geoProxyMu.Lock()
	changed := geoProxyDir != dir
	geoProxyDir = dir
	geoProxyMu.Unlock()
	if !changed {
		return
	}
	if gd := GeoDirInUse(); gd != "" {
		SDNSetGeoDir(gd)
	}
	select {
	case geoKick <- struct{}{}:
	default:
	}
}

// WebProxyStatsDir returns the Web Proxy stats directory ("" = none).
func WebProxyStatsDir() string {
	geoProxyMu.Lock()
	defer geoProxyMu.Unlock()
	return geoProxyDir
}

// GeoDirFor applies the rule above to a Firewall stats directory (fwDir,
// "" when the Firewall has none) and whether that directory is RAM-only.
// Returns "" when nobody has a directory.
func GeoDirFor(fwDir string, fwRAM bool) string {
	if fwDir != "" && !fwRAM {
		return SDNGeoDir(fwDir)
	}
	if p := WebProxyStatsDir(); p != "" {
		return SDNGeoDir(p)
	}
	if fwDir != "" {
		return SDNGeoDir(fwDir)
	}
	return ""
}

// GeoDirInUse is GeoDirFor for the Firewall's current state.
func GeoDirInUse() string {
	st := SDNTrafficStatusNow()
	return GeoDirFor(st.StatsDir, st.RAMOnly)
}

// RepDirInUse is where the reputation lists live ("" = nowhere yet).
func RepDirInUse() string {
	if gd := GeoDirInUse(); gd != "" {
		return SDNRepDir(gd)
	}
	return ""
}

// geoKeeperDue reports whether the keeper must refresh: only when the
// Firewall collector is not already doing it, a directory exists, and the
// last refresh is a day old.
func geoKeeperDue(fwRunning bool, dir string, last, now time.Time) bool {
	return !fwRunning && dir != "" && now.Sub(last) >= 24*time.Hour
}

var geoKeeperOnce sync.Once

// StartSharedGeoKeeper refreshes the shared databases and reputation lists
// daily while the Firewall collector is not running (it refreshes them
// itself when it runs). Checks hourly; the downloads skip files that are
// still fresh, so a refresh right after the Firewall's costs nothing.
func StartSharedGeoKeeper() {
	geoKeeperOnce.Do(func() {
		go func() {
			var last time.Time
			tick := time.NewTicker(time.Hour)
			defer tick.Stop()
			for {
				st := SDNTrafficStatusNow()
				dir := GeoDirFor(st.StatsDir, st.RAMOnly)
				now := time.Now()
				if geoKeeperDue(st.Running, dir, last, now) {
					last = now
					log.Printf("[geo] updating location databases and reputation lists in %s", dir)
					if err := SDNUpdateGeoDB(dir, now); err != nil {
						log.Printf("[geo] location databases: %v", err)
					}
					if err := SDNUpdateRepLists(SDNRepDir(dir), now); err != nil {
						log.Printf("[geo] reputation lists: %v", err)
					}
					SDNSetGeoDir(dir)
				}
				select {
				case <-tick.C:
				case <-geoKick:
				}
			}
		}()
	})
}
