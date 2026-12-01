package webproxy

import (
	"strings"
	"testing"
)

func TestChallengeAliasValidation(t *testing.T) {
	for alias, want := range map[string]string{
		"":                              "",
		"chezmoi-acme.duckdns.org":      "",
		"_acme-challenge.home.dedyn.io": "",
		"x.chezmoi.ca":                  "outside chezmoi.ca",
		"not a name":                    "not a valid DNS name",
		"acme.example.org|duckdns":      "duckdns.org names",
	} {
		prov, a := "desec", alias
		if strings.HasSuffix(alias, "|duckdns") {
			prov, a = "duckdns", strings.TrimSuffix(alias, "|duckdns")
		} else if strings.HasSuffix(alias, ".duckdns.org") {
			prov = "duckdns"
		}
		c := &Config{Domains: []Domain{{Name: "chezmoi.ca", Challenge: ChallengeDNS01, DNSProvider: prov, Wildcard: true, ChallengeAlias: a}}}
		err := Validate(c)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if want == "" && strings.Contains(got, "challenge_alias") {
			t.Errorf("%q refused: %s", alias, got)
		}
		if want != "" && !strings.Contains(got, want) {
			t.Errorf("%q: want error %q, got %q", alias, want, got)
		}
	}
}
