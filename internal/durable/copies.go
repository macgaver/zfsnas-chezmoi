package durable

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
)

// Settings files are kept three times, next to each other:
//
//	config.json             the live file
//	config.json.old         the same content, written right after each save
//	config.json.last-start  as it was when the portal last started correctly
//
// Load puts a copy back by itself when the live file is missing, empty or
// damaged. A damaged file that still has content is kept as .damaged.
const (
	oldSuffix       = ".old"
	lastStartSuffix = ".last-start"
	damagedSuffix   = ".damaged"
)

// IsCopy reports whether a file name is one of those copies.
func IsCopy(name string) bool {
	return strings.HasSuffix(name, ".json"+oldSuffix) || strings.HasSuffix(name, ".json"+lastStartSuffix) ||
		strings.HasSuffix(name, ".json"+damagedSuffix)
}

// SaveJSON writes a settings file, then its .old copy. Only the live file
// decides about success.
func SaveJSON(path string, data []byte, perm os.FileMode) error {
	if err := WriteFile(path, data, perm); err != nil {
		return err
	}
	if err := WriteFile(path+oldSuffix, data, perm); err != nil {
		log.Printf("[config] recovery copy of %s: %v", path, err)
	}
	return nil
}

// LoadJSON reads a settings file, recovering it from a copy when needed. A
// file with neither content nor copy gives the same result as os.ReadFile.
// lastStart allows the copy of the last start too: not for users and API
// keys, where an older list could bring back a removed account or key.
func LoadJSON(path string, lastStart bool) ([]byte, error) {
	data, err := os.ReadFile(path)
	if (err == nil && json.Valid(data)) || os.IsPermission(err) {
		return data, err
	}
	suffixes := []string{oldSuffix}
	if lastStart {
		suffixes = append(suffixes, lastStartSuffix)
	}
	for _, s := range suffixes {
		good, cerr := os.ReadFile(path + s)
		if cerr != nil || !json.Valid(good) {
			continue
		}
		perm := os.FileMode(0640)
		if fi, serr := os.Stat(path + s); serr == nil {
			perm = fi.Mode().Perm()
		}
		if len(bytes.Trim(data, "\x00 \t\r\n")) > 0 {
			_ = WriteFile(path+damagedSuffix, data, perm)
		}
		log.Printf("[config] %s was missing or damaged: recovered from %s", path, filepath.Base(path)+s)
		if werr := WriteFile(path, good, perm); werr != nil {
			log.Printf("[config] %s: %v", path, werr)
		}
		return good, nil
	}
	return data, err
}

// KeepStartCopies refreshes the copies of every settings file in dir once the
// portal has started correctly with them. It also covers files edited by
// hand and those saved by versions without copies.
func KeepStartCopies(dir string, names ...string) {
	for _, n := range names {
		path := filepath.Join(dir, n)
		data, err := os.ReadFile(path)
		if err != nil || !json.Valid(data) {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil {
			continue
		}
		for _, s := range []string{oldSuffix, lastStartSuffix} {
			if cur, err := os.ReadFile(path + s); err == nil && bytes.Equal(cur, data) {
				continue
			}
			if err := WriteFile(path+s, data, fi.Mode().Perm()); err != nil {
				log.Printf("[config] recovery copy of %s: %v", path, err)
			}
		}
	}
}

// RemoveJSON deletes a settings file on purpose, with its copies.
func RemoveJSON(path string) error {
	for _, s := range []string{oldSuffix, lastStartSuffix} {
		if err := os.Remove(path + s); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return os.Remove(path)
}
