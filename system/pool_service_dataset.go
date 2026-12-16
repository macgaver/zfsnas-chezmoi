package system

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// servicePoolDatasetRoot is where a portal data dataset is mounted when the
// pool's own mount folder is closed to the portal user (a pool root shared
// over SMB is often 0770 root:group): the dataset itself would be reachable,
// but not the folder that leads to it.
var servicePoolDatasetRoot = "/var/lib/zfsnas-data"

// serviceDirUsable reports whether the portal can write in dir (swapped in
// tests).
var serviceDirUsable = func(dir string) error {
	f, err := os.CreateTemp(dir, ".znas-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

var poolNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// servicePoolDataset creates <pool>/<name> if needed, makes sure the portal
// can write in it, and returns its mountpoint. When the pool's folder is
// closed to the portal user, the dataset is mounted under
// servicePoolDatasetRoot instead, so the pool's permissions are left alone.
func servicePoolDataset(pool, name string) (string, error) {
	if !poolNameRe.MatchString(pool) {
		return "", fmt.Errorf("invalid pool name %q", pool)
	}
	ds := pool + "/" + name
	if _, err := sdnRun.Run(nil, "zfs", "list", "-H", ds); err != nil {
		if _, err := sdnRun.Run(nil, "zfs", "create", ds); err != nil {
			return "", err
		}
	}
	mp, err := serviceDatasetMountpoint(ds)
	if err != nil {
		return "", err
	}
	serviceDatasetChown(mp)
	if serviceDirUsable(mp) == nil {
		return mp, nil
	}
	alt := filepath.Join(servicePoolDatasetRoot, pool, name)
	if mp != alt {
		if _, err := sdnRun.Run(nil, "zfs", "set", "mountpoint="+alt, ds); err != nil {
			return "", err
		}
		if mp, err = serviceDatasetMountpoint(ds); err != nil {
			return "", err
		}
		serviceDatasetChown(mp)
	}
	if err := serviceDirUsable(mp); err != nil {
		return "", fmt.Errorf("%s is mounted at %s but the portal cannot write there: %v", ds, mp, err)
	}
	return mp, nil
}

func serviceDatasetMountpoint(ds string) (string, error) {
	out, err := sdnRun.Run(nil, "zfs", "get", "-H", "-o", "value", "mountpoint", ds)
	if err != nil {
		return "", err
	}
	mp := strings.TrimSpace(string(out))
	if mp == "" || mp == "none" || mp == "legacy" {
		return "", fmt.Errorf("%s has no mountpoint", ds)
	}
	return mp, nil
}

func serviceDatasetChown(mp string) {
	if os.Getuid() != 0 {
		sdnRun.Run(nil, "chown", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), mp) //nolint:errcheck
	}
}
