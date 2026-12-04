package ids

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleHTTPRule = `alert http any any -> [$HOME_NET,$HTTP_SERVERS] any (msg:"ET EXPLOIT Example Appliance REST RCE Attempt (CVE-2021-22986)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/mgmt/tm/util/bash"; nocase; fast_pattern; http.request_body; content:"|22|command|22 3a 20 22|run|22|"; reference:url,github.com/example/sigs/a.txt; reference:cve,2021-22986; classtype:attempted-admin; sid:2032220; rev:1; metadata:created_at 2021_03_19, cve CVE_2021_22986, confidence Medium, signature_severity Major, tag CISA_KEV, updated_at 2021_03_19, mitre_tactic_id TA0001, mitre_technique_id T1190;)`

const sampleScanRule = `# alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"ET SCAN Potential SSH Scan"; flow:to_server; flags:S,12; threshold: type both, track by_src, count 5, seconds 120; reference:url,en.wikipedia.org/wiki/Brute_force_attack; classtype:attempted-recon; sid:2001219; rev:20; metadata:created_at 2010_07_30, signature_severity Informational;)`

func TestParseRule(t *testing.T) {
	r, ok := ParseRule(sampleHTTPRule)
	if !ok || !r.Enabled || r.SID != 2032220 || r.Rev != 1 || r.Proto != "http" || r.Dst != "[$HOME_NET,$HTTP_SERVERS]" {
		t.Fatalf("%+v", r)
	}
	if r.Msg != "ET EXPLOIT Example Appliance REST RCE Attempt (CVE-2021-22986)" || r.Classtype != "attempted-admin" {
		t.Fatalf("msg/class %+v", r)
	}
	if len(r.Matches) != 3 || r.Matches[0].Buffer != "http.method" || r.Matches[1].Buffer != "http.uri" || !r.Matches[1].Nocase {
		t.Fatalf("matches %+v", r.Matches)
	}
	if r.Matches[2].Value != `"command": "run"` || r.Matches[2].Buffer != "http.request_body" {
		t.Fatalf("hex decode %q", r.Matches[2].Value)
	}
	if len(r.Refs) != 2 || r.Refs[0].URL != "https://github.com/example/sigs/a.txt" || r.Refs[1].URL != "https://nvd.nist.gov/vuln/detail/CVE-2021-22986" {
		t.Fatalf("refs %+v", r.Refs)
	}
	if r.Meta["tag"][0] != "CISA_KEV" || r.Meta["signature_severity"][0] != "Major" || r.Meta["mitre_technique_id"][0] != "T1190" {
		t.Fatalf("meta %+v", r.Meta)
	}
	if strings.Join(r.Flow, ",") != "established,to_server" {
		t.Fatalf("flow %v", r.Flow)
	}
}

func TestParseRuleDisabledThreshold(t *testing.T) {
	r, ok := ParseRule(sampleScanRule)
	if !ok || r.Enabled || r.DstPorts != "22" || r.Flags != "S,12" || r.Threshold != "type both, track by_src, count 5, seconds 120" {
		t.Fatalf("%+v", r)
	}
	if strings.HasPrefix(r.Raw, "#") {
		t.Fatalf("raw keeps the comment mark: %q", r.Raw)
	}
}

func TestParseRuleEscapes(t *testing.T) {
	r, ok := ParseRule(`alert dns $HOME_NET any -> any any (msg:"ET DNS Query \"x\; y\""; dns.query; content:"|00 01|bad"; pcre:"/a\;b/"; sid:1; rev:2;)`)
	if !ok || r.Msg != `ET DNS Query "x; y"` || len(r.Matches) != 2 || r.Matches[0].Value != "|00 01|bad" || r.Matches[1].Buffer != "dns.query" {
		t.Fatalf("%+v", r)
	}
	if _, ok := ParseRule("# just a comment"); ok {
		t.Fatal("comment parsed as a rule")
	}
}

func TestFindRule(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.rules"), []byte(sampleScanRule+"\n"+`alert tcp any any -> any any (msg:"other"; sid:12001219; rev:1;)`+"\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.rules"), []byte(strings.TrimPrefix(sampleScanRule, "# ")+"\n"), 0644)
	r, ok := FindRule(2001219, dir)
	if !ok || !r.Enabled || r.File != "b.rules" {
		t.Fatalf("enabled copy must win: %+v", r)
	}
	if r, ok := FindRule(12001219, dir); !ok || r.Msg != "other" {
		t.Fatalf("%+v", r)
	}
	if _, ok := FindRule(42, dir); ok {
		t.Fatal("found a missing sid")
	}
}

func TestLoadClassifications(t *testing.T) {
	p := filepath.Join(t.TempDir(), "classification.config")
	os.WriteFile(p, []byte("# c\nconfig classification: my-class,My, own class,1\n"), 0644)
	c := LoadClassifications(p, "/nonexistent")
	if c["my-class"].Desc != "My, own class" || c["my-class"].Prio != 1 || c["attempted-recon"].Prio != 2 {
		t.Fatalf("%+v %+v", c["my-class"], c["attempted-recon"])
	}
}
