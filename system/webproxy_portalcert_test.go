package system

import (
	"testing"

	"zfsnas/internal/webproxy"
)

func TestPortalHostLabel(t *testing.T) {
	for in, want := range map[string]string{"ZNAS40": "znas40", "znas-wpdev.lan": "znas-wpdev", "my_box": "my-box", "": "znas", "--x--": "x"} {
		if got := PortalHostLabel(in); got != want {
			t.Errorf("PortalHostLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPortalCertUsesWildcardWhenThereIsOne(t *testing.T) {
	c := &webproxy.Config{
		Domains: []webproxy.Domain{
			{Name: "example.org", Challenge: webproxy.ChallengeDNS01, DNSProvider: "cloudflare", Wildcard: true},
			{Name: "chezmoi.ca", Challenge: webproxy.ChallengeHTTP01},
		},
		PortalCerts: []webproxy.PortalCert{
			{FQDN: "znas40.example.org"}, {FQDN: "nas2.example.org", For: "link-1"},
			{FQDN: "znas40.chezmoi.ca"},
		},
	}
	got := map[string]CertNeed{}
	for _, n := range WebProxyCertNeeds(c) {
		got[n.Name] = n
	}
	for _, fq := range []string{"znas40.example.org", "nas2.example.org"} {
		if _, ok := got["portal."+fq]; ok {
			t.Errorf("%s: no own certificate expected, the wildcard covers it", fq)
		}
		if src, wild := portalCertSource(c, fq); !wild || src != "wild.example.org" {
			t.Errorf("%s served from %q (wild=%v), want wild.example.org", fq, src, wild)
		}
	}
	if _, ok := got["wild.example.org"]; !ok {
		t.Error("the domain wildcard is needed")
	}
	// HTTP-checked domain: no wildcard possible, one certificate per name.
	n, ok := got["portal.znas40.chezmoi.ca"]
	if !ok || !n.Portal || len(n.Names) != 1 || n.Names[0] != "znas40.chezmoi.ca" {
		t.Errorf("znas40.chezmoi.ca: own certificate expected, got %+v", n)
	}
	if src, wild := portalCertSource(c, "znas40.chezmoi.ca"); wild || src != "portal.znas40.chezmoi.ca" {
		t.Errorf("chezmoi.ca portal served from %q (wild=%v)", src, wild)
	}
}
