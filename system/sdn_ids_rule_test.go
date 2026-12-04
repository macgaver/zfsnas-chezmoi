package system

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const nvdSample = `{"vulnerabilities":[{"cve":{"id":"CVE-2021-22986","published":"2021-03-31T14:15:19.293","lastModified":"2025-01-01T00:00:00.000","vulnStatus":"Analyzed",
"cisaExploitAdd":"2021-11-03","cisaActionDue":"2021-11-17","cisaRequiredAction":"Apply updates per vendor instructions.","cisaVulnerabilityName":"Example iControl REST RCE",
"descriptions":[{"lang":"es","value":"no"},{"lang":"en","value":"Unauthenticated remote command execution."}],
"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"version":"3.1","baseScore":1.0,"baseSeverity":"LOW"}},{"type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","baseScore":9.8,"baseSeverity":"CRITICAL","attackVector":"NETWORK","attackComplexity":"LOW","privilegesRequired":"NONE","userInteraction":"NONE","scope":"UNCHANGED","confidentialityImpact":"HIGH","integrityImpact":"HIGH","availabilityImpact":"HIGH"},"exploitabilityScore":3.9,"impactScore":5.9}]},
"weaknesses":[{"description":[{"lang":"en","value":"CWE-918"},{"lang":"en","value":"NVD-CWE-noinfo"}]}],
"configurations":[{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:example:big_appliance:16.0.0:*:*:*:*:*:*:*"},{"criteria":"cpe:2.3:a:example:big_appliance:16.1.0:*:*:*:*:*:*:*"}]}]}],
"references":[{"url":"https://example.com/advisory","tags":["Vendor Advisory"]},{"url":"javascript:alert(1)"}]}}]}`

func TestParseNVD(t *testing.T) {
	c, err := parseNVD([]byte(nvdSample), "CVE-2021-22986")
	if err != nil {
		t.Fatal(err)
	}
	if c.Description != "Unauthenticated remote command execution." || c.CVSS == nil || c.CVSS.Score != 9.8 || c.CVSS.AttackVector != "NETWORK" {
		t.Fatalf("%+v %+v", c, c.CVSS)
	}
	if c.KEV == nil || c.KEV.Added != "2021-11-03" || strings.Join(c.CWE, ",") != "CWE-918" {
		t.Fatalf("kev/cwe %+v %v", c.KEV, c.CWE)
	}
	if strings.Join(c.Products, ",") != "example big appliance" || len(c.Refs) != 1 {
		t.Fatalf("products %v refs %v", c.Products, c.Refs)
	}
	if _, err := parseNVD([]byte(`{"vulnerabilities":[]}`), "CVE-2000-0001"); err == nil {
		t.Fatal("empty answer accepted")
	}
}

func TestNormalizeCVE(t *testing.T) {
	for in, want := range map[string]string{"2021-22986": "CVE-2021-22986", "CVE_2021_22986": "CVE-2021-22986", "cve-2019-0708": "CVE-2019-0708",
		"CVE-2021-1;rm": "", "../etc": "", "": ""} {
		if got := NormalizeCVE(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSDNCVEInfoCachesAndAddsEPSS(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if strings.HasPrefix(r.URL.Path, "/epss") {
			w.Write([]byte(`{"data":[{"cve":"CVE-2021-22986","epss":"0.97","percentile":"0.999","date":"2026-12-01"}]}`))
			return
		}
		w.Write([]byte(nvdSample))
	}))
	defer srv.Close()
	oldN, oldE := sdnNVDBase, sdnEPSSBase
	sdnNVDBase, sdnEPSSBase = srv.URL+"/nvd?cveId=", srv.URL+"/epss?cve="
	defer func() { sdnNVDBase, sdnEPSSBase = oldN, oldE; clear(sdnCVECache) }()
	clear(sdnCVECache)
	c, err := SDNCVEInfo("2021-22986")
	if err != nil || c.EPSS == nil || c.EPSS.Score != 0.97 {
		t.Fatalf("%+v %v", c, err)
	}
	SDNCVEInfo("CVE-2021-22986")
	if calls != 2 {
		t.Fatalf("second lookup not cached: %d calls", calls)
	}
	if _, err := SDNCVEInfo("nope"); err == nil {
		t.Fatal("bad id accepted")
	}
}
