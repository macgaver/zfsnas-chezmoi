package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuardSystemInstances(t *testing.T) {
	defer func(old func(string) bool) { systemInstanceCheck = old }(systemInstanceCheck)
	systemInstanceCheck = func(name string) bool { return name == "znas-proxy" }
	h := GuardSystemInstances(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	cases := []struct {
		method, path string
		want         int
	}{
		{"DELETE", "/api/lxd/instances/znas-proxy", 409},
		{"PUT", "/api/lxd/instances/znas-proxy/config", 409},
		{"POST", "/api/lxd/instances/znas-proxy/stop", 409},
		{"POST", "/api/lxd/instances/znas-proxy/snapshots/s1/restore", 409},
		{"PUT", "/api/lxd/instances/znas-proxy/tags", 409},
		{"POST", "/api/incus/instances/znas-proxy/clone", 409},
		{"POST", "/api/lxd/instances/znas-proxy/start", 204}, // starting it can only help
		{"GET", "/api/lxd/instances/znas-proxy/config", 204}, // visible, read-only
		{"DELETE", "/api/lxd/instances/other", 204},
		{"POST", "/api/lxd/instances/znas-proxy-2/stop", 204},
		{"POST", "/api/webproxy/hosts", 204},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, rec.Code, c.want)
		}
	}
}
