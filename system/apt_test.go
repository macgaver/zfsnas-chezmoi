package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func aptTestEnv(t *testing.T, age time.Duration, run func(args []string) ([]byte, error)) *[]string {
	dir := t.TempDir()
	f := filepath.Join(dir, "archive.ubuntu.com_ubuntu_dists_resolute_InRelease")
	_ = os.WriteFile(f, nil, 0644)
	_ = os.Chtimes(f, time.Now().Add(-age), time.Now().Add(-age))
	var calls []string
	oldDir, oldRun := aptListsDir, aptRun
	aptListsDir = dir
	aptRun = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		return run(args)
	}
	t.Cleanup(func() { aptListsDir, aptRun = oldDir, oldRun })
	return &calls
}

// .5, 2026-12-03: a list older than a security update asked for a
// replaced libevent (404). Stale list: refreshed first.
func TestAptInstall_RefreshesStaleList(t *testing.T) {
	calls := aptTestEnv(t, 3*time.Hour, func([]string) ([]byte, error) { return nil, nil })
	if _, err := AptInstall(nil, "suricata"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*calls, ";") != "update -q;install -y -q suricata" {
		t.Fatalf("%v", *calls)
	}
}

// Fresh list but the download still 404s: refresh, then once more.
func TestAptInstall_RetriesAfterFetchError(t *testing.T) {
	n := 0
	calls := aptTestEnv(t, time.Minute, func(a []string) ([]byte, error) {
		if a[0] == "install" {
			n++
			if n == 1 {
				return []byte("E: Failed to fetch http://x/libevent.deb 404 Not Found"), errors.New("exit 100")
			}
		}
		return nil, nil
	})
	if _, err := AptInstall([]string{"-o", "X=1"}, "nut"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*calls, ";") != "install -y -q -o X=1 nut;update -q;install -y -q -o X=1 nut" {
		t.Fatalf("%v", *calls)
	}
}

// Any other failure is returned as is, without a retry.
func TestAptInstall_OtherErrorNoRetry(t *testing.T) {
	calls := aptTestEnv(t, time.Minute, func(a []string) ([]byte, error) {
		return []byte("E: dpkg was interrupted"), errors.New("exit 100")
	})
	if out, err := AptInstall(nil, "x"); err == nil || !strings.Contains(string(out), "dpkg was interrupted") || len(*calls) != 1 {
		t.Fatalf("%v %s %v", err, out, *calls)
	}
}
