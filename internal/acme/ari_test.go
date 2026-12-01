package acme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestARI(t *testing.T) {
	leaf := &x509.Certificate{AuthorityKeyId: []byte{0x69, 0x88, 0x5b, 0x6b}, SerialNumber: big.NewInt(0x87654321)}
	id, _ := ARICertID(leaf)
	if id != "aYhbaw.AIdlQyE" { // 0x87… has the high bit set: a 0x00 is prepended
		t.Fatalf("cert id %q", id)
	}
	start := time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dir":
			json.NewEncoder(w).Encode(map[string]string{"renewalInfo": srv.URL + "/ri"})
		case "/ri/" + id:
			json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": start.Add(48 * time.Hour)}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	cl := &Client{Directory: srv.URL + "/dir"}
	cl.httpClientOverride = srv.Client()
	win, ok, err := cl.RenewalInfo(context.Background(), leaf)
	if err != nil || !ok || !win.Start.Equal(start) {
		t.Fatalf("window %+v ok=%v err=%v", win, ok, err)
	}
	// A CA without ARI: ok=false, no error.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer srv2.Close()
	cl2 := &Client{Directory: srv2.URL}
	if _, ok, err := cl2.RenewalInfo(context.Background(), leaf); ok || err != nil {
		t.Errorf("no ARI: ok=%v err=%v", ok, err)
	}
}
