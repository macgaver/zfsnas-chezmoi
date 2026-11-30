package system

import (
	"fmt"
	"os/exec"
	"strings"
)

// cloneVolumeName picks the clone's name for one of the source's custom
// volumes, using the same rule as backup clone-restore: "vece-1-data1" for
// clone "vece-2" becomes "vece-2-data1"; a name that does not contain the
// source instance name gets the clone name as a prefix.
func cloneVolumeName(srcInstance, newInstance, vol string) string {
	if strings.Contains(vol, srcInstance) {
		return strings.Replace(vol, srcInstance, newInstance, 1)
	}
	return newInstance + "-" + vol
}

// cloneAttachedBlockVolumes gives a freshly copied instance its own copy of
// every non-shared custom BLOCK volume it inherited from the source.
// `incus copy` duplicates the root disk only; other disk devices are copied
// verbatim, so the clone pointed at the source's volume and Incus refused to
// start it ("Cannot add un-shared custom storage block volume to more than
// one instance"). Filesystem volumes and volumes with security.shared=true
// may legally be attached to several instances and are left shared.
//
// snapName is the instance snapshot the clone was made from ("" for a live
// clone): the volume is then copied from its matching volume snapshot when
// one exists, so the data disk lines up with the root disk. targetPool, when
// set, is where the copies go (same as the root disk); otherwise each copy
// stays in its source pool.
//
// On failure the offending device is removed from the clone so it does not
// keep a reference to the source's disk, and the error names the disk.
func cloneAttachedBlockVolumes(srcInstance, snapName, newInstance, targetPool string) error {
	var inst struct {
		Devices map[string]map[string]string `json:"devices"`
	}
	if err := incusQueryJSON("/1.0/instances/"+newInstance, &inst); err != nil {
		return fmt.Errorf("read clone devices: %w", err)
	}
	var failed []string
	for dev, cfg := range inst.Devices {
		if cfg["type"] != "disk" || cfg["path"] == "/" || cfg["pool"] == "" || cfg["source"] == "" {
			continue
		}
		pool, vol := cfg["pool"], cfg["source"]
		var v struct {
			ContentType string            `json:"content_type"`
			Config      map[string]string `json:"config"`
		}
		if err := incusQueryJSON("/1.0/storage-pools/"+pool+"/volumes/custom/"+vol, &v); err != nil {
			continue // not a custom volume on that pool: nothing to do
		}
		if v.ContentType != "block" || v.Config["security.shared"] == "true" {
			continue
		}
		dstPool := pool
		if targetPool != "" {
			dstPool = targetPool
		}
		newVol := cloneVolumeName(srcInstance, newInstance, vol)
		for i := 2; ; i++ {
			if incusQueryJSON("/1.0/storage-pools/"+dstPool+"/volumes/custom/"+newVol, &struct{}{}) != nil {
				break // free name
			}
			newVol = fmt.Sprintf("%s-%d", cloneVolumeName(srcInstance, newInstance, vol), i)
		}
		src := pool + "/" + vol
		args := []string{"storage", "volume", "copy"}
		if snapName != "" && incusQueryJSON("/1.0/storage-pools/"+pool+"/volumes/custom/"+vol+"/snapshots/"+snapName, &struct{}{}) == nil {
			src += "/" + snapName
		} else {
			// The clone gets its own history from here; don't drag the
			// source volume's snapshots along.
			args = append(args, "--volume-only")
		}
		args = append(args, src, dstPool+"/"+newVol)
		if out, err := exec.Command("incus", args...).CombinedOutput(); err != nil {
			exec.Command("incus", "config", "device", "remove", newInstance, dev).Run() //nolint:errcheck
			failed = append(failed, fmt.Sprintf("%s (%s): %s", dev, vol, strings.TrimSpace(string(out))))
			continue
		}
		if out, err := exec.Command("incus", "config", "device", "set", newInstance, dev,
			"pool="+dstPool, "source="+newVol).CombinedOutput(); err != nil {
			exec.Command("incus", "config", "device", "remove", newInstance, dev).Run() //nolint:errcheck
			failed = append(failed, fmt.Sprintf("%s: copied to %s but could not attach it: %s", dev, newVol, strings.TrimSpace(string(out))))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("clone %s was created, but these data disks could not be copied and were detached from it: %s",
			newInstance, strings.Join(failed, "; "))
	}
	return nil
}
