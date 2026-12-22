package system

import "strings"

// zpoolMember is one device line of `zpool status` output.
type zpoolMember struct {
	Pool, Name, State string
}

var zpoolMemberStates = map[string]bool{
	"ONLINE": true, "DEGRADED": true, "FAULTED": true,
	"OFFLINE": true, "REMOVED": true, "UNAVAIL": true,
}

// zpoolVdevPrefixes name grouping vdevs, which are not devices.
var zpoolVdevPrefixes = []string{"mirror-", "raidz3-", "raidz2-", "raidz1-", "raidz-", "draid", "spare-", "replacing-", "log-", "cache-"}

// zpoolStatusMembers lists the device lines of `zpool status` output (one or
// several pools). Only the config: section is read, so header lines such as
// " state: ONLINE" are never taken for a device; the pool's own line and
// grouping vdevs (mirror-0, raidz3-0, draid…) are skipped too.
func zpoolStatusMembers(out string) []zpoolMember {
	var res []zpoolMember
	pool, inConfig := "", false
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "pool:"):
			pool, inConfig = strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:")), false
			continue
		case trimmed == "config:":
			inConfig = true
			continue
		case strings.HasPrefix(trimmed, "errors:"):
			inConfig = false
			continue
		}
		if !inConfig {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || !zpoolMemberStates[fields[1]] {
			continue // header, "logs"/"cache"/"spares" titles, AVAIL spares
		}
		name := fields[0]
		if name == "NAME" || name == pool || strings.HasSuffix(name, ":") {
			continue
		}
		vdev := false
		for _, p := range zpoolVdevPrefixes {
			if strings.HasPrefix(name, p) {
				vdev = true
				break
			}
		}
		if !vdev {
			res = append(res, zpoolMember{Pool: pool, Name: name, State: fields[1]})
		}
	}
	return res
}
