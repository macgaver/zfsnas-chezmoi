// Package durable writes files that must survive a power cut.
//
// A plain write, even followed by a rename, can sit in memory for a while:
// the USB appliance's settings partition commits only every 60 seconds. Power
// lost in that window leaves an empty file behind. WriteFile returns only
// once the content is on the disk, and the previous content stays in place
// until then.
package durable

import (
	"os"
	"path/filepath"
	"syscall"
)

// WriteFile replaces path with data. Like os.WriteFile it follows a symlink
// and keeps the owner of an existing file; a new one gets the folder's (the portal's one-shot commands run
// as root on files a non-root portal must still read).
func WriteFile(path string, data []byte, perm os.FileMode) error {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		path = p
	}
	dir := filepath.Dir(path)
	// CreateTemp only picks a unique name: the file is then made with the
	// requested mode, under the process umask.
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	f.Close()
	os.Remove(tmp)
	if f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm); err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		fi, serr := os.Stat(path)
		if serr != nil {
			fi, serr = os.Stat(dir)
		}
		if serr == nil && os.Geteuid() == 0 {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				err = f.Chown(int(st.Uid), int(st.Gid))
			}
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	// The directory too, so the new name itself is on the disk.
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
