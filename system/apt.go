package system

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Paths and runner are vars so tests can redirect them.
var (
	aptListsDir = "/var/lib/apt/lists"
	aptRun      = func(args ...string) ([]byte, error) {
		cmd := exec.Command("sudo", append([]string{"apt-get"}, args...)...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		return cmd.CombinedOutput()
	}
	aptMu sync.Mutex
)

// aptStaleAfter: an older package list may name versions the archive has
// already replaced (404 on download, as on Ubuntu after a security update).
const aptStaleAfter = time.Hour

// aptListAge is how old the newest package list is (no list: very old).
func aptListAge() time.Duration {
	var newest time.Time
	files, _ := filepath.Glob(filepath.Join(aptListsDir, "*_InRelease"))
	more, _ := filepath.Glob(filepath.Join(aptListsDir, "*_Release"))
	for _, f := range append(files, more...) {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(newest) {
			newest = st.ModTime()
		}
	}
	if newest.IsZero() {
		return 100 * 365 * 24 * time.Hour
	}
	return time.Since(newest)
}

// AptRefreshIfStale runs apt-get update when the package list is older
// than an hour — before installing, so apt asks for versions that exist.
// Failures are logged: the install still tries with the list it has.
func AptRefreshIfStale() {
	aptMu.Lock()
	defer aptMu.Unlock()
	if aptListAge() < aptStaleAfter {
		return
	}
	if out, err := aptRun("update", "-q"); err != nil {
		log.Printf("[apt] update: %v: %s", err, aptTail(out, 3))
	}
}

// aptFetchFailed: apt could not get a package with its current list.
var aptFetchFailed = regexp.MustCompile(`Failed to fetch|Unable to fetch some archives|404\s+Not Found|Unable to locate package|has no installation candidate`)

// AptInstall installs packages (apt-get install -y -q [extra options]
// pkgs…): the package list is refreshed first when stale, and once more
// with a retry when apt still cannot fetch something.
func AptInstall(opts []string, pkgs ...string) ([]byte, error) {
	AptRefreshIfStale()
	args := append(append([]string{"install", "-y", "-q"}, opts...), pkgs...)
	out, err := aptRun(args...)
	if err == nil || !aptFetchFailed.Match(out) {
		return out, err
	}
	aptMu.Lock()
	up, uerr := aptRun("update", "-q")
	aptMu.Unlock()
	if uerr != nil {
		return append(out, up...), err
	}
	return aptRun(args...)
}

// aptTail: the last n non-empty lines of apt's output, on one line.
func aptTail(b []byte, n int) string {
	var keep []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			keep = append(keep, l)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, " | ")
}
