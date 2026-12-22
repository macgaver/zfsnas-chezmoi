package system

import (
	"reflect"
	"testing"
)

const zpoolStatusSample = `  pool: tank
 state: ONLINE
status: Some supported and requested features are not enabled on the pool.
action: Upgrade the pool using 'zpool upgrade'.
  scan: scrub repaired 0B in 01:02:03 with 0 errors on Sun Dec 13 01:26:04 2026
config:

	NAME                                   STATE     READ WRITE CKSUM
	tank                                   ONLINE       0     0     0
	  raidz3-0                             ONLINE       0     0     0
	    /dev/disk/by-id/ata-DISK_A-part1   ONLINE       0     0     0
	    /dev/sdb1                          ONLINE       0     0     0
	    /dev/sdc1                          DEGRADED     0     0     3
	  mirror-1                             ONLINE       0     0     0
	    /dev/sdd1                          REMOVED      0     0     0
	    /dev/sde1                          ONLINE       0     0     0
	logs
	  /dev/nvme0n1p1                       ONLINE       0     0     0
	cache
	  /dev/nvme0n1p2                       ONLINE       0     0     0
	spares
	  /dev/sdf1                            AVAIL

errors: No known data errors

  pool: backup
 state: DEGRADED
config:

	NAME            STATE     READ WRITE CKSUM
	backup          DEGRADED     0     0     0
	  draid1:3d:5c:0s-0  DEGRADED  0     0     0
	    /dev/sdg    ONLINE       0     0     0

errors: No known data errors
`

// Only device lines of the config section: never the "state:" header, the
// pool's own line, vdev groups (raidz3, draid, mirror) or AVAIL spares.
func TestZpoolStatusMembers(t *testing.T) {
	got := zpoolStatusMembers(zpoolStatusSample)
	want := []zpoolMember{
		{"tank", "/dev/disk/by-id/ata-DISK_A-part1", "ONLINE"},
		{"tank", "/dev/sdb1", "ONLINE"},
		{"tank", "/dev/sdc1", "DEGRADED"},
		{"tank", "/dev/sdd1", "REMOVED"},
		{"tank", "/dev/sde1", "ONLINE"},
		{"tank", "/dev/nvme0n1p1", "ONLINE"},
		{"tank", "/dev/nvme0n1p2", "ONLINE"},
		{"backup", "/dev/sdg", "ONLINE"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}
