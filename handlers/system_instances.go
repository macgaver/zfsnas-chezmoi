package handlers

import (
	"net/http"
	"strings"

	"zfsnas/system"
)

// systemInstanceAllowed are the write actions Compute may still run on a
// system instance: starting a stopped proxy can only help.
var systemInstanceAllowed = map[string]bool{"start": true}

// systemInstanceCheck is swappable in tests. Once the Web Proxy is disabled
// its page is gone, so a container that could not be deleted with it must be
// removable from Compute.
var systemInstanceCheck = func(name string) bool {
	return system.IsSystemInstanceName(name) && !wpFeatureOff()
}

// GuardSystemInstances refuses every state-changing call under
// /api/lxd/instances/<name>/… (and /api/incus/instances/…) when <name> is a
// portal-owned system instance, so the Web Proxy container cannot be
// edited, stopped, snapshotted-and-restored or deleted from Compute. Reads
// stay allowed (it is visible, read-only).
func GuardSystemInstances(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		for _, prefix := range []string{"/api/lxd/instances/", "/api/incus/instances/"} {
			rest, ok := strings.CutPrefix(r.URL.Path, prefix)
			if !ok {
				continue
			}
			name, action, _ := strings.Cut(rest, "/")
			if name != "" && !systemInstanceAllowed[action] && systemInstanceCheck(name) {
				jsonErr(w, http.StatusConflict, name+" is managed by the Web Proxy: change it from the Web Proxy page")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
