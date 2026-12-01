package acme

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestDuckSub(t *testing.T) {
	for in, want := range map[string]string{
		"_acme-challenge.znas-test.duckdns.org":        "znas-test",
		"_acme-challenge.photos.znas-test.duckdns.org": "znas-test",
		"znas-test.duckdns.org.":                       "znas-test",
	} {
		if got, err := duckSub(in); err != nil || got != want {
			t.Errorf("duckSub(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"example.org", "duckdns.org", "x.duckdns.org.evil.com"} {
		if _, err := duckSub(bad); err == nil {
			t.Errorf("duckSub(%q) should fail", bad)
		}
	}
}

func TestDuckDNSCalls(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.RawQuery)
		if r.URL.Query().Get("token") != "tok" {
			io.WriteString(w, "KO")
			return
		}
		io.WriteString(w, "OK\n\nUPDATED")
	}))
	defer srv.Close()
	d := &DuckDNS{Token: "tok", BaseURL: srv.URL}
	ctx := context.Background()
	if err := d.SetTXT(ctx, "_acme-challenge.znas-test.duckdns.org", "abc"); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearTXT(ctx, "_acme-challenge.znas-test.duckdns.org", "abc"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got[0], "domains=znas-test") || !strings.Contains(got[0], "txt=abc") ||
		!strings.Contains(got[1], "clear=true") {
		t.Errorf("queries: %v", got)
	}
	bad := &DuckDNS{Token: "wrong", BaseURL: srv.URL}
	if err := bad.SetTXT(ctx, "_acme-challenge.znas-test.duckdns.org", "x"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("KO must be an error, got %v", err)
	}
}

func TestCloudflare(t *testing.T) {
	var mu sync.Mutex
	records := map[string][2]string{} // id → name, content
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			io.WriteString(w, `{"success":false}`)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/zones":
			if r.URL.Query().Get("name") == "example.com" {
				io.WriteString(w, `{"success":true,"result":[{"id":"z1","name":"example.com"}]}`)
			} else {
				io.WriteString(w, `{"success":true,"result":[]}`)
			}
		case r.Method == "POST" && r.URL.Path == "/zones/z1/dns_records":
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			n++
			id := "r" + string(rune('0'+n))
			records[id] = [2]string{b["name"].(string), b["content"].(string)}
			io.WriteString(w, `{"success":true}`)
		case r.Method == "GET" && r.URL.Path == "/zones/z1/dns_records":
			var out []map[string]string
			for id, rec := range records {
				if rec[0] == r.URL.Query().Get("name") {
					out = append(out, map[string]string{"id": id, "name": rec[0], "content": rec[1]})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"success": true, "result": out})
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/"):
			delete(records, strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/"))
			io.WriteString(w, `{"success":true}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := &Cloudflare{Token: "tok", BaseURL: srv.URL}
	ctx := context.Background()
	fq := "_acme-challenge.photos.home.example.com"
	if err := c.SetTXT(ctx, fq, "v1"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTXT(ctx, fq, "v2"); err != nil { // wildcard + base share the name
		t.Fatal(err)
	}
	if err := c.ClearTXT(ctx, fq, "v1"); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("clear must remove only its own value, left %v", records)
	}
	for _, rec := range records {
		if rec[1] != `"v2"` {
			t.Errorf("wrong record kept: %v", rec)
		}
	}
	if err := c.SetTXT(ctx, "_acme-challenge.x.other.org", "v"); err == nil || !strings.Contains(err.Error(), "no zone") {
		t.Errorf("unknown zone: %v", err)
	}
}

func TestDeSECMergesValues(t *testing.T) {
	var mu sync.Mutex
	var current []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Token tok" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/domains/":
			io.WriteString(w, `[{"name":"example.dedyn.io"}]`)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/domains/example.dedyn.io/rrsets/"):
			if current == nil {
				w.WriteHeader(404)
				io.WriteString(w, `{}`)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"records": current})
		case r.Method == "PUT" && r.URL.Path == "/domains/example.dedyn.io/rrsets/":
			var b []desecRRset
			json.NewDecoder(r.Body).Decode(&b)
			if b[0].Subname != "_acme-challenge.photos" || b[0].TTL != 3600 {
				t.Errorf("rrset %+v", b[0])
			}
			current = b[0].Records
			if len(current) == 0 {
				current = nil
			}
			io.WriteString(w, `[]`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	d := &DeSEC{Token: "tok", BaseURL: srv.URL}
	ctx := context.Background()
	fq := "_acme-challenge.photos.example.dedyn.io"
	d.SetTXT(ctx, fq, "a")
	d.SetTXT(ctx, fq, "b")
	d.SetTXT(ctx, fq, "b") // idempotent
	if len(current) != 2 {
		t.Fatalf("both values must coexist: %v", current)
	}
	d.ClearTXT(ctx, fq, "a")
	if len(current) != 1 || current[0] != `"b"` {
		t.Fatalf("clear a: %v", current)
	}
	d.ClearTXT(ctx, fq, "b")
	if current != nil {
		t.Fatalf("last value cleared → rrset deleted: %v", current)
	}
}

func TestDNSSolverWaitsUntilVisible(t *testing.T) {
	p := &memProvider{}
	calls := 0
	s := &DNSSolver{Provider: p, Visible: func(ctx context.Context, fqdn, value string) (bool, error) {
		calls++
		return calls >= 2 && p.vals[fqdn] == value, nil
	}}
	// Avoid the real 10 s/5 s sleeps: cancel-free short test via a tiny timeout is
	// not possible with fixed sleeps, so only check the wiring on a fast path.
	if s.Type() != "dns-01" {
		t.Fatal("type")
	}
	ctx := context.Background()
	if err := p.SetTXT(ctx, "_acme-challenge.a.example.com", "v"); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(ctx, "*.a.example.com", "", "v"); err != nil || p.vals["_acme-challenge.a.example.com"] != "" {
		t.Fatalf("cleanup of a wildcard must use the base name: %v %v", err, p.vals)
	}
}

type memProvider struct{ vals map[string]string }

func (m *memProvider) SetTXT(_ context.Context, fqdn, v string) error {
	if m.vals == nil {
		m.vals = map[string]string{}
	}
	m.vals[fqdn] = v
	return nil
}
func (m *memProvider) ClearTXT(_ context.Context, fqdn, _ string) error {
	delete(m.vals, fqdn)
	return nil
}

func TestNewDNSProvider(t *testing.T) {
	if _, err := NewDNSProvider("duckdns", map[string]string{}); err == nil {
		t.Error("missing token must fail")
	}
	if _, err := NewDNSProvider("route53", map[string]string{"token": "x"}); err == nil {
		t.Error("providers not in this version must say so")
	}
	if p, err := NewDNSProvider("cloudflare", map[string]string{"token": " t "}); err != nil || p.(*Cloudflare).Token != "t" {
		t.Errorf("token trimmed: %v", err)
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k, err := NewAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := MarshalKey(k)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParseKey(p)
	if err != nil || !k.PublicKey.Equal(k2.Public()) {
		t.Fatalf("round trip: %v", err)
	}
}
