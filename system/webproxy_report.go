package system

// Web Proxy access report queries (release phase 8): read the summaries,
// visits and request logs the ingester writes.

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

// ReportRange turns "24h" | "7d" | "30d" | "90d" into a time window.
func ReportRange(r string, now time.Time) (from time.Time, daily bool) {
	switch r {
	case "7d":
		return now.Add(-7 * 24 * time.Hour), true
	case "30d":
		return now.Add(-30 * 24 * time.Hour), true
	case "90d":
		return now.Add(-90 * 24 * time.Hour), true
	}
	return now.Add(-24 * time.Hour), false
}

func wpStatsDir(configDir string) string {
	c, err := webproxy.Load(configDir)
	if err != nil {
		return ""
	}
	return c.Settings.StatsDir
}

// days lists the UTC dates from..now.
func reportDays(from, now time.Time) []string {
	var out []string
	for d := from.UTC().Truncate(24 * time.Hour); !d.After(now.UTC()); d = d.Add(24 * time.Hour) {
		out = append(out, d.Format("2006-01-02"))
	}
	return out
}

func loadDay(statsDir, day string) *webaccess.DayRollup {
	if day == webaccess.DayOf(time.Now()) {
		if d := WebProxyTodayRollup(); d != nil && d.Date == day {
			return d
		}
	}
	b, err := os.ReadFile(filepath.Join(wpPaths(statsDir).Rollup, day+".json"))
	if err != nil {
		return nil
	}
	var d webaccess.DayRollup
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	return &d
}

// ReportPoint is one bar of the chart.
type ReportPoint struct {
	T       time.Time `json:"t"`
	Req     int64     `json:"req"`
	Blocked int64     `json:"blocked"`
	Errors  int64     `json:"errors"`
	Out     int64     `json:"out"`
}

// ReportTop is one row of a "top" table.
type ReportTop struct {
	Key     string `json:"key"`
	Req     int64  `json:"req"`
	Out     int64  `json:"out"`
	In      int64  `json:"in"`
	Blocked int64  `json:"blocked"`
	Errors  int64  `json:"errors"`
	Last    int64  `json:"last"`
}

// ReportSummary is the access report's headline.
type ReportSummary struct {
	Range      string                 `json:"range"`
	Req        int64                  `json:"req"`
	In         int64                  `json:"in"`
	Out        int64                  `json:"out"`
	Blocked    int64                  `json:"blocked"`
	Errors     int64                  `json:"errors"`
	Visitors   int                    `json:"visitors"` // distinct addresses in the range (top-1000/day bound)
	Countries  int                    `json:"countries"`
	Series     []ReportPoint          `json:"series"`
	Top        map[string][]ReportTop `json:"top"`
	OpenVisits int                    `json:"open_visits"`
}

// WebProxyReportSummary aggregates the summaries of a range for one web
// address ("" = all). hideLocal drops home-network visitors.
func WebProxyReportSummary(configDir, rng, host string, now time.Time) ReportSummary {
	from, daily := ReportRange(rng, now)
	out := ReportSummary{Range: rng, Top: map[string][]ReportTop{}}
	sd := wpStatsDir(configDir)
	if sd == "" {
		return out
	}
	key := host
	if key == "" {
		key = "*"
	}
	dims := map[string]map[string]*ReportTop{}
	series := map[int64]*ReportPoint{}
	for _, day := range reportDays(from, now) {
		d := loadDay(sd, day)
		if d == nil {
			continue
		}
		dayStart, _ := time.Parse("2006-01-02", day)
		for h, c := range d.Hours[key] {
			hour, _ := strconv.Atoi(h)
			t := dayStart.Add(time.Duration(hour) * time.Hour)
			if t.Add(time.Hour).Before(from) {
				continue
			}
			out.Req += c.Req
			out.In += c.In
			out.Out += c.Out
			out.Blocked += c.Blocked
			out.Errors += c.S4 + c.S5
			bucket := t
			if daily {
				bucket = dayStart
			}
			p := series[bucket.Unix()]
			if p == nil {
				p = &ReportPoint{T: bucket}
				series[bucket.Unix()] = p
			}
			p.Req += c.Req
			p.Blocked += c.Blocked
			p.Errors += c.S4 + c.S5
			p.Out += c.Out
		}
		for dim, vm := range d.Dims[key] {
			m := dims[dim]
			if m == nil {
				m = map[string]*ReportTop{}
				dims[dim] = m
			}
			for v, c := range vm {
				r := m[v]
				if r == nil {
					r = &ReportTop{Key: v}
					m[v] = r
				}
				r.Req += c.Req
				r.Out += c.Out
				r.In += c.In
				r.Blocked += c.Blocked
				r.Errors += c.S4 + c.S5
				if c.Last > r.Last {
					r.Last = c.Last
				}
			}
		}
	}
	// Every bucket of the range, empty ones included: a quiet hour is
	// information too, and the chart keeps a steady time axis.
	step := time.Hour
	start := from.UTC().Truncate(time.Hour)
	if daily {
		step = 24 * time.Hour
		start = from.UTC().Truncate(24 * time.Hour)
	}
	for t := start; !t.After(now.UTC()); t = t.Add(step) {
		if p := series[t.Unix()]; p != nil {
			out.Series = append(out.Series, *p)
		} else {
			out.Series = append(out.Series, ReportPoint{T: t})
		}
	}
	for dim, m := range dims {
		rows := make([]ReportTop, 0, len(m))
		for _, r := range m {
			rows = append(rows, *r)
		}
		sort.Slice(rows, func(i, j int) bool {
			return rows[i].Req > rows[j].Req || (rows[i].Req == rows[j].Req && rows[i].Key < rows[j].Key)
		})
		limit := 25
		if dim == "geo" {
			limit = 500
		}
		if len(rows) > limit {
			rows = rows[:limit]
		}
		out.Top[dim] = rows
		switch dim {
		case "ip":
			out.Visitors = len(m)
		case "country":
			out.Countries = len(m)
			if _, ok := m["LAN"]; ok {
				out.Countries--
			}
		}
	}
	for _, v := range WebProxyOpenVisits() {
		if host == "" || containsStrS(v.Hosts, host) {
			out.OpenVisits++
		}
	}
	return out
}

func containsStrS(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// VisitFilter narrows the visits list.
type VisitFilter struct {
	Range     string
	Host      string
	Q         string // matches address, place, network, device, user, label
	HideLocal bool
	Proto     string // "https": visits with HTTPS requests; "http": with plain-HTTP ones; "" all
	Offset    int
	Limit     int
}

func visitMatches(v *webaccess.Visit, f VisitFilter) bool {
	if f.Host != "" && !containsStrS(v.Hosts, f.Host) {
		return false
	}
	if f.HideLocal && v.Local {
		return false
	}
	// Visits recorded before plain-HTTP requests were counted have HTTP 0:
	// they count as HTTPS.
	if f.Proto == "https" && v.Req <= v.HTTP || f.Proto == "http" && v.HTTP == 0 {
		return false
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		hay := strings.ToLower(strings.Join([]string{v.IP, v.City, v.Country, v.CC, v.Org, v.Device, v.User, v.Label, strings.Join(v.Hosts, " ")}, " "))
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}

// VisitPage is a page of visits, newest first, plus the total matched.
type VisitPage struct {
	Visits []VisitRow `json:"visits"`
	Total  int        `json:"total"`
}

// VisitRow is a visit plus whether it is still going on.
type VisitRow struct {
	webaccess.Visit
	Open bool `json:"open,omitempty"`
}

// WebProxyReportVisits lists visits of a range (open ones first).
func WebProxyReportVisits(configDir string, f VisitFilter, now time.Time) VisitPage {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	from, _ := ReportRange(f.Range, now)
	var all []VisitRow
	for _, v := range WebProxyOpenVisits() {
		v := v
		if visitMatches(&v, f) {
			all = append(all, VisitRow{Visit: v, Open: true})
		}
	}
	sd := wpStatsDir(configDir)
	days := reportDays(from, now)
	for i := len(days) - 1; i >= 0 && sd != ""; i-- {
		f2, err := os.Open(filepath.Join(wpPaths(sd).Visits, days[i]+".jsonl"))
		if err != nil {
			continue
		}
		var dayRows []VisitRow
		sc := bufio.NewScanner(f2)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var v webaccess.Visit
			if json.Unmarshal(sc.Bytes(), &v) != nil || v.End.Before(from) || !visitMatches(&v, f) {
				continue
			}
			dayRows = append(dayRows, VisitRow{Visit: v})
		}
		f2.Close()
		sort.Slice(dayRows, func(a, b int) bool { return dayRows[a].End.After(dayRows[b].End) })
		all = append(all, dayRows...)
	}
	page := VisitPage{Total: len(all)}
	if f.Offset < len(all) {
		end := f.Offset + f.Limit
		if end > len(all) {
			end = len(all)
		}
		page.Visits = all[f.Offset:end]
	}
	if page.Visits == nil {
		page.Visits = []VisitRow{}
	}
	return page
}

// WebProxyReportRequests returns the requests of one address between two
// times (a visit's timeline), newest first, at most limit.
func WebProxyReportRequests(configDir, ip string, from, to time.Time, limit int) []webaccess.Event {
	sd := wpStatsDir(configDir)
	if sd == "" {
		return nil
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	var out []webaccess.Event
	for _, day := range reportDays(from, to) {
		f, err := os.Open(filepath.Join(wpPaths(sd).Logs, day+".jsonl.gz"))
		if err != nil {
			continue
		}
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			continue
		}
		sc := bufio.NewScanner(zr)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if !strings.Contains(string(line), `"ip":"`+ip+`"`) {
				continue
			}
			var e webaccess.Event
			if json.Unmarshal(line, &e) != nil || e.Time.Before(from) || e.Time.After(to) {
				continue
			}
			out = append(out, e)
		}
		zr.Close()
		f.Close()
	}
	// Plus what is still in memory (not flushed yet).
	recent, _, cancel := WebProxyLiveSubscribe()
	cancel()
	seen := map[string]bool{}
	for _, e := range out {
		seen[e.Time.Format(time.RFC3339Nano)+e.Path] = true
	}
	for _, e := range recent {
		if e.IP == ip && !e.Time.Before(from) && !e.Time.After(to) && !seen[e.Time.Format(time.RFC3339Nano)+e.Path] {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ── Known visitors ───────────────────────────────────────────────────────

// LoadWebProxyLabels / SaveWebProxyLabels: {"203.0.113.7": "Mom", "198.51.100.0/24": "Office"}.
func LoadWebProxyLabels(configDir string) map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(webproxy.Dir(configDir), "labels.json")); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func SaveWebProxyLabels(configDir string, m map[string]string) error {
	b, _ := json.MarshalIndent(m, "", " ")
	_ = os.MkdirAll(webproxy.Dir(configDir), 0700)
	return writeFileAtomic(filepath.Join(webproxy.Dir(configDir), "labels.json"), b, 0600)
}
