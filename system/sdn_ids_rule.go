package system

// IDS signature explanation (alerts → click a SID): the rule as installed,
// and, for the CVEs it references, the NVD record and the EPSS score.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/ids"
	"zfsnas/internal/sdn"
)

// suricataBuiltinRuleDirs hold Suricata's own rules (decoder, stream and
// app-layer events), which alert too.
var suricataBuiltinRuleDirs = []string{"/etc/suricata/rules", "/usr/share/suricata/rules", "/var/lib/suricata/rules"}

type sdnRuleKey struct {
	sid   int
	mtime time.Time
}

var (
	sdnRuleMu    sync.Mutex
	sdnRuleCache = map[sdnRuleKey]ids.Rule{}
)

// SDNIDSRule finds a signature in the installed rules. The rule file is
// large (tens of MB), so results are cached until it changes.
func SDNIDSRule(c *sdn.Config, sid int) (ids.Rule, bool) {
	dir := sdnIDSPaths(c).RulesDir
	main := filepath.Join(dir, "suricata.rules")
	var mt time.Time
	if st, err := os.Stat(main); err == nil {
		mt = st.ModTime()
	}
	key := sdnRuleKey{sid: sid, mtime: mt}
	sdnRuleMu.Lock()
	if r, ok := sdnRuleCache[key]; ok {
		sdnRuleMu.Unlock()
		return r, true
	}
	sdnRuleMu.Unlock()
	r, ok := ids.FindRule(sid, append([]string{main}, suricataBuiltinRuleDirs...)...)
	if !ok {
		return r, false
	}
	classes := ids.LoadClassifications(filepath.Join(dir, "classification.config"), "/etc/suricata/classification.config")
	if cl, ok := classes[r.Classtype]; ok {
		r.ClassDesc, r.ClassPrio = cl.Desc, cl.Prio
	}
	sdnRuleMu.Lock()
	if len(sdnRuleCache) > 500 {
		clear(sdnRuleCache)
	}
	sdnRuleCache[key] = r
	sdnRuleMu.Unlock()
	return r, true
}

// ── CVE details (NVD + EPSS) ───────────────────────────────────────────

// SDNCVE is what the popup shows about one CVE.
type SDNCVE struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Published   string      `json:"published,omitempty"`
	Modified    string      `json:"modified,omitempty"`
	Status      string      `json:"status,omitempty"`
	CVSS        *SDNCVSS    `json:"cvss,omitempty"`
	CWE         []string    `json:"cwe,omitempty"`
	KEV         *SDNKEV     `json:"kev,omitempty"` // in CISA's Known Exploited Vulnerabilities catalog
	EPSS        *SDNEPSS    `json:"epss,omitempty"`
	Refs        []SDNCVERef `json:"refs,omitempty"`
	Products    []string    `json:"products,omitempty"` // vendor:product from the CPE list, first 12
	EPSSError   string      `json:"epss_error,omitempty"`
	Fetched     time.Time   `json:"fetched"`
}

type SDNCVSS struct {
	Version  string  `json:"version"`
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Vector   string  `json:"vector"`
	// v3/v4 base metrics, spelled out
	AttackVector     string  `json:"attack_vector,omitempty"`
	AttackComplexity string  `json:"attack_complexity,omitempty"`
	Privileges       string  `json:"privileges,omitempty"`
	UserInteraction  string  `json:"user_interaction,omitempty"`
	Scope            string  `json:"scope,omitempty"`
	Confidentiality  string  `json:"confidentiality,omitempty"`
	Integrity        string  `json:"integrity,omitempty"`
	Availability     string  `json:"availability,omitempty"`
	Exploitability   float64 `json:"exploitability,omitempty"`
	Impact           float64 `json:"impact,omitempty"`
}

type SDNKEV struct {
	Name   string `json:"name,omitempty"`
	Added  string `json:"added,omitempty"`
	Due    string `json:"due,omitempty"`
	Action string `json:"action,omitempty"`
}

type SDNEPSS struct {
	Score      float64 `json:"score"`      // probability of exploitation in the next 30 days
	Percentile float64 `json:"percentile"` // share of CVEs scored lower
	Date       string  `json:"date,omitempty"`
}

type SDNCVERef struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

var cveRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// NormalizeCVE turns "2021-22986", "cve_2021_22986", "CVE-2021-22986" into
// the canonical id ("" when it is not one).
func NormalizeCVE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")
	if !strings.HasPrefix(s, "CVE-") {
		s = "CVE-" + s
	}
	if !cveRe.MatchString(s) {
		return ""
	}
	return s
}

var (
	sdnNVDBase  = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
	sdnEPSSBase = "https://api.first.org/data/v1/epss?cve="
	sdnCVEMu    sync.Mutex
	sdnCVECache = map[string]sdnTimed[SDNCVE]{}
)

const sdnCVETTL = 7 * 24 * time.Hour

// SDNCVEInfo returns a CVE's NVD record and EPSS score, cached a week
// (failures for a minute: the NVD API is often slow, so retrying soon is fine). Only the CVE id leaves this server.
func SDNCVEInfo(id string) (SDNCVE, error) {
	id = NormalizeCVE(id)
	if id == "" {
		return SDNCVE{}, fmt.Errorf("not a CVE id")
	}
	now := time.Now()
	sdnCVEMu.Lock()
	if v, ok := sdnCVECache[id]; ok && (v.err == "" && now.Sub(v.at) < sdnCVETTL || v.err != "" && now.Sub(v.at) < time.Minute) {
		sdnCVEMu.Unlock()
		if v.err != "" {
			return SDNCVE{}, fmt.Errorf("%s", v.err)
		}
		return v.val, nil
	}
	sdnCVEMu.Unlock()
	c, err := sdnNVDFetch(id)
	if err == nil {
		if e, eerr := sdnEPSSFetch(id); eerr == nil {
			c.EPSS = e
		} else {
			c.EPSSError = eerr.Error()
		}
		c.Fetched = now
	}
	sdnCVEMu.Lock()
	sdnIntelPrune(sdnCVECache, sdnCVETTL, now)
	t := sdnTimed[SDNCVE]{at: now, val: c}
	if err != nil {
		t.err = err.Error()
	}
	sdnCVECache[id] = t
	sdnCVEMu.Unlock()
	return c, err
}

func sdnGetJSON(url string, limit int64) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", sdnIPIntelUA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return b, resp.StatusCode, err
}

type nvdMetric struct {
	Type     string `json:"type"`
	CvssData struct {
		Version               string  `json:"version"`
		VectorString          string  `json:"vectorString"`
		BaseScore             float64 `json:"baseScore"`
		BaseSeverity          string  `json:"baseSeverity"`
		AttackVector          string  `json:"attackVector"`
		AccessVector          string  `json:"accessVector"`
		AttackComplexity      string  `json:"attackComplexity"`
		AccessComplexity      string  `json:"accessComplexity"`
		PrivilegesRequired    string  `json:"privilegesRequired"`
		Authentication        string  `json:"authentication"`
		UserInteraction       string  `json:"userInteraction"`
		Scope                 string  `json:"scope"`
		ConfidentialityImpact string  `json:"confidentialityImpact"`
		IntegrityImpact       string  `json:"integrityImpact"`
		AvailabilityImpact    string  `json:"availabilityImpact"`
		VulnConfImpact        string  `json:"vulnConfidentialityImpact"`
		VulnIntegImpact       string  `json:"vulnIntegrityImpact"`
		VulnAvailImpact       string  `json:"vulnAvailabilityImpact"`
	} `json:"cvssData"`
	BaseSeverity        string  `json:"baseSeverity"` // v2 keeps it here
	ExploitabilityScore float64 `json:"exploitabilityScore"`
	ImpactScore         float64 `json:"impactScore"`
}

type nvdCVEInner struct {
	ID             string                         `json:"id"`
	Published      string                         `json:"published"`
	LastModified   string                         `json:"lastModified"`
	VulnStatus     string                         `json:"vulnStatus"`
	CisaExploitAdd string                         `json:"cisaExploitAdd"`
	CisaActionDue  string                         `json:"cisaActionDue"`
	CisaRequired   string                         `json:"cisaRequiredAction"`
	CisaVulnName   string                         `json:"cisaVulnerabilityName"`
	Descriptions   []struct{ Lang, Value string } `json:"descriptions"`
	Metrics        map[string][]nvdMetric         `json:"metrics"`
	Weaknesses     []struct {
		Description []struct{ Lang, Value string } `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CpeMatch []struct {
				Criteria string `json:"criteria"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

func sdnNVDFetch(id string) (SDNCVE, error) {
	b, code, err := sdnGetJSON(sdnNVDBase+id, 8<<20)
	if err != nil || code >= 500 { // the NVD API is often slow or briefly down: one more try
		time.Sleep(time.Second)
		b, code, err = sdnGetJSON(sdnNVDBase+id, 8<<20)
	}
	if err != nil {
		return SDNCVE{}, fmt.Errorf("NVD not reachable")
	}
	switch {
	case code == http.StatusForbidden || code == http.StatusTooManyRequests:
		return SDNCVE{}, fmt.Errorf("NVD is rate-limiting requests, try again in a minute")
	case code != http.StatusOK:
		return SDNCVE{}, fmt.Errorf("NVD answered HTTP %d", code)
	}
	return parseNVD(b, id)
}

func parseNVD(b []byte, id string) (SDNCVE, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE nvdCVEInner `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return SDNCVE{}, fmt.Errorf("unreadable NVD answer")
	}
	if len(doc.Vulnerabilities) == 0 {
		return SDNCVE{}, fmt.Errorf("%s is not in the NVD", id)
	}
	v := doc.Vulnerabilities[0].CVE
	c := SDNCVE{ID: v.ID, Published: v.Published, Modified: v.LastModified, Status: v.VulnStatus}
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			c.Description = d.Value
			break
		}
	}
	// newest CVSS version, the NVD's own (Primary) score first
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		ms := v.Metrics[k]
		if len(ms) == 0 {
			continue
		}
		sort.SliceStable(ms, func(i, j int) bool { return ms[i].Type == "Primary" && ms[j].Type != "Primary" })
		m := ms[0]
		d := m.CvssData
		s := &SDNCVSS{Version: d.Version, Score: d.BaseScore, Severity: firstNonEmpty(d.BaseSeverity, m.BaseSeverity), Vector: d.VectorString,
			AttackVector: firstNonEmpty(d.AttackVector, d.AccessVector), AttackComplexity: firstNonEmpty(d.AttackComplexity, d.AccessComplexity),
			Privileges: firstNonEmpty(d.PrivilegesRequired, d.Authentication), UserInteraction: d.UserInteraction, Scope: d.Scope,
			Confidentiality: firstNonEmpty(d.ConfidentialityImpact, d.VulnConfImpact), Integrity: firstNonEmpty(d.IntegrityImpact, d.VulnIntegImpact),
			Availability: firstNonEmpty(d.AvailabilityImpact, d.VulnAvailImpact), Exploitability: m.ExploitabilityScore, Impact: m.ImpactScore}
		c.CVSS = s
		break
	}
	seen := map[string]bool{}
	for _, w := range v.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !seen[d.Value] {
				seen[d.Value] = true
				c.CWE = append(c.CWE, d.Value)
			}
		}
	}
	if v.CisaExploitAdd != "" {
		c.KEV = &SDNKEV{Name: v.CisaVulnName, Added: v.CisaExploitAdd, Due: v.CisaActionDue, Action: v.CisaRequired}
	}
	prod := map[string]bool{}
	for _, cf := range v.Configurations {
		for _, n := range cf.Nodes {
			for _, m := range n.CpeMatch {
				// cpe:2.3:a:vendor:product:version:…
				p := strings.Split(m.Criteria, ":")
				if len(p) > 5 {
					name := strings.ReplaceAll(p[3]+" "+p[4], "_", " ")
					if !prod[name] && len(prod) < 12 {
						prod[name] = true
						c.Products = append(c.Products, name)
					}
				}
			}
		}
	}
	for i, r := range v.References {
		if i >= 15 {
			break
		}
		if strings.HasPrefix(r.URL, "https://") || strings.HasPrefix(r.URL, "http://") {
			c.Refs = append(c.Refs, SDNCVERef{URL: r.URL, Tags: r.Tags})
		}
	}
	return c, nil
}

func sdnEPSSFetch(id string) (*SDNEPSS, error) {
	b, code, err := sdnGetJSON(sdnEPSSBase+id, 1<<20)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("EPSS not reachable")
	}
	return parseEPSS(b)
}

func parseEPSS(b []byte) (*SDNEPSS, error) {
	var doc struct {
		Data []struct {
			EPSS       json.Number `json:"epss"`
			Percentile json.Number `json:"percentile"`
			Date       string      `json:"date"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Data) == 0 {
		return nil, fmt.Errorf("no EPSS score")
	}
	s, _ := doc.Data[0].EPSS.Float64()
	p, _ := doc.Data[0].Percentile.Float64()
	return &SDNEPSS{Score: s, Percentile: p, Date: doc.Data[0].Date}, nil
}
