package system

import (
	"crypto/x509"
	"reflect"
	"testing"
	"time"

	"zfsnas/internal/webproxy"
)

func TestWebProxyCertNeeds(t *testing.T) {
	c := &webproxy.Config{
		Domains: []webproxy.Domain{
			{Name: "znas-test.duckdns.org", Challenge: webproxy.ChallengeDNS01, DNSProvider: "duckdns", Wildcard: true},
			{Name: "home.example.com", Challenge: webproxy.ChallengeDNS01, DNSProvider: "cloudflare", Wildcard: true},
			{Name: "web.example.net", Challenge: webproxy.ChallengeHTTP01},
		},
		Hosts: []webproxy.Host{
			{ID: "a", FQDN: "photos.znas-test.duckdns.org", Enabled: true},
			{ID: "b", FQDN: "znas-test.duckdns.org", Enabled: true},          // apex on DuckDNS: never in the wildcard cert
			{ID: "c", FQDN: "deep.sub.znas-test.duckdns.org", Enabled: true}, // two levels: not covered by *.
			{ID: "d", FQDN: "home.example.com", Enabled: true},               // apex on Cloudflare: added to the wildcard cert
			{ID: "e", FQDN: "blog.web.example.net", Aliases: []string{"www.web.example.net"}, Enabled: true},
			{ID: "f", FQDN: "off.web.example.net", Enabled: false},
		},
	}
	got := map[string][]string{}
	for _, n := range WebProxyCertNeeds(c) {
		got[n.Name] = n.Names
	}
	want := map[string][]string{
		"wild.znas-test.duckdns.org":     {"*.znas-test.duckdns.org"},
		"wild.home.example.com":          {"*.home.example.com", "home.example.com"},
		"znas-test.duckdns.org":          {"znas-test.duckdns.org"},
		"deep.sub.znas-test.duckdns.org": {"deep.sub.znas-test.duckdns.org"},
		"blog.web.example.net":           {"blog.web.example.net", "www.web.example.net"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("needs:\n got  %v\n want %v", got, want)
	}
}

func TestCertRenewDue(t *testing.T) {
	nb := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(90 * 24 * time.Hour), DNSNames: []string{"*.x.org"}}
	names := []string{"*.x.org"}
	if certRenewDue(leaf, names, nb.Add(59*24*time.Hour)) {
		t.Error("day 59 of 90: not yet")
	}
	if !certRenewDue(leaf, names, nb.Add(61*24*time.Hour)) {
		t.Error("day 61 of 90: renew (a third left)")
	}
	if !certRenewDue(leaf, []string{"*.x.org", "x.org"}, nb.Add(time.Hour)) {
		t.Error("names changed: renew now")
	}
	short := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(6 * 24 * time.Hour), DNSNames: names}
	if !certRenewDue(short, names, nb.Add(4*24*time.Hour+time.Hour)) {
		t.Error("6-day certificate: renew with 2 days left")
	}
	if !certRenewDue(nil, names, nb) {
		t.Error("missing certificate: issue")
	}
}

func TestCertBackoff(t *testing.T) {
	for f, want := range map[int]time.Duration{0: 0, 1: time.Hour, 2: 2 * time.Hour, 5: 16 * time.Hour, 6: 24 * time.Hour, 40: 24 * time.Hour} {
		if got := certBackoff(f); got != want {
			t.Errorf("backoff(%d) = %v, want %v", f, got, want)
		}
	}
}

func TestWebProxyCredRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if err := WebProxySaveCred(dir, "duckdns-znas-test", map[string]string{"token": "s3cret"}); err != nil {
		t.Fatal(err)
	}
	got, err := WebProxyLoadCred(dir, "duckdns-znas-test")
	if err != nil || got["token"] != "s3cret" {
		t.Fatalf("round trip: %v %v", got, err)
	}
	if err := WebProxySaveCred(dir, "../escape", map[string]string{}); err == nil {
		t.Error("path-like credential names must be refused")
	}
	k1, err := wpAccountKey(dir, "https://acme.example/dir")
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := wpAccountKey(dir, "https://acme.example/dir")
	k3, _ := wpAccountKey(dir, "https://other.example/dir")
	if !reflect.DeepEqual(k1.Public(), k2.Public()) {
		t.Error("the account key must be reused for the same CA")
	}
	if reflect.DeepEqual(k1.Public(), k3.Public()) {
		t.Error("each CA gets its own account key")
	}
}
