package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A self-signed app certificate: refused like nginx would, explained, and
// still reachable when the admin chose not to verify.
func TestWpFetchTargetCertCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><title>vSphere</title></html>"))
	}))
	defer srv.Close()
	_, _, err := wpFetchTarget(srv.URL+"/", false)
	if err == nil {
		t.Fatal("self-signed certificate accepted with verification on")
	}
	why, ok := wpCertProblem(err)
	if !ok || !strings.Contains(why, "public authority") {
		t.Fatalf("not explained as a certificate problem: %q %v (%v)", why, ok, err)
	}
	st, title, err := wpFetchTarget(srv.URL+"/", true)
	if err != nil || st != 200 || title != "vSphere" {
		t.Fatalf("skip_verify fetch: %d %q %v", st, title, err)
	}
	if _, ok := wpCertProblem(http.ErrHandlerTimeout); ok {
		t.Fatal("a non-certificate error was reported as a certificate problem")
	}
}
