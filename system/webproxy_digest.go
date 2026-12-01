package system

// The weekly Web Proxy report e-mail: a readable page (white background,
// inline styles only, table layout for mail clients), not an alert.
//
//   1. Totals of the last 7 days.
//   2. Per web address: requests accepted / blocked, by country, and the
//      signed-in proxy users with their visits and requests.
//   3. Top places, networks, devices and apps (all addresses).
//   4. Blocked addresses and certificates.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"zfsnas/internal/sdn"
	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

type wpDigestRow struct {
	Label    string
	Req      int64
	Accepted int64
	Blocked  int64
	Pct      int // bar width, % of the largest row
	AccPct   int // accepted share of Pct
}

type wpDigestUser struct {
	Name   string
	Visits int
	Req    int64
	Last   string
}

type wpDigestHost struct {
	FQDN      string
	URL       string
	Who       string // access group name
	Login     bool
	Disabled  bool
	Req       int64
	Accepted  int64
	Blocked   int64
	Countries []wpDigestRow
	More      int // countries not listed
	Users     []wpDigestUser
}

type wpDigestCert struct {
	Names string
	Text  string
	Warn  bool
}

type wpDigestData struct {
	Hostname  string
	Period    string
	Req       int64
	Accepted  int64
	Blocked   int64
	Visitors  int
	Countries int
	Hosts     []wpDigestHost
	Places    []wpDigestRow
	Networks  []wpDigestRow
	Devices   []wpDigestRow
	Bans      int
	Certs     []wpDigestCert
}

// countryLabel: flag + name ("🇨🇦 Canada"), "🏠 Home network" for LAN.
func countryLabel(cc string) string {
	if cc == "LAN" {
		return "🏠 Home network"
	}
	name := sdn.CountryName(cc)
	if name == "" {
		name = cc
	}
	if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
		flag := string([]rune{rune(0x1F1E6 + int(cc[0]-'A')), rune(0x1F1E6 + int(cc[1]-'A'))})
		return flag + " " + name
	}
	return name
}

// topRows turns report rows into bar rows (n at most).
func topRows(rows []ReportTop, n int, label func(string) string) []wpDigestRow {
	if len(rows) > n {
		rows = rows[:n]
	}
	var max int64
	for _, r := range rows {
		if r.Req > max {
			max = r.Req
		}
	}
	out := make([]wpDigestRow, 0, len(rows))
	for _, r := range rows {
		d := wpDigestRow{Label: r.Key, Req: r.Req, Blocked: r.Blocked, Accepted: r.Req - r.Blocked}
		if label != nil {
			d.Label = label(r.Key)
		}
		if max > 0 {
			d.Pct = int(r.Req * 100 / max)
			if d.Pct < 2 && r.Req > 0 {
				d.Pct = 2
			}
		}
		if r.Req > 0 {
			d.AccPct = int(int64(d.Pct) * d.Accepted / r.Req)
		}
		out = append(out, d)
	}
	return out
}

// wpVisitsSince reads the closed visits of the range plus the open ones.
func wpVisitsSince(configDir string, from, now time.Time) []webaccess.Visit {
	out := WebProxyOpenVisits()
	sd := wpStatsDir(configDir)
	if sd == "" {
		return out
	}
	for _, day := range reportDays(from, now) {
		f, err := os.Open(filepath.Join(wpPaths(sd).Visits, day+".jsonl"))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var v webaccess.Visit
			if json.Unmarshal(sc.Bytes(), &v) == nil && !v.End.Before(from) {
				out = append(out, v)
			}
		}
		f.Close()
	}
	return out
}

func buildWebProxyDigest(configDir string, now time.Time) wpDigestData {
	from, _ := ReportRange("7d", now)
	hostname, _ := os.Hostname()
	all := WebProxyReportSummary(configDir, "7d", "", now)
	d := wpDigestData{
		Hostname:  hostname,
		Period:    from.Local().Format("Mon Jan 2") + " to " + now.Local().Format("Mon Jan 2, 2006"),
		Req:       all.Req,
		Blocked:   all.Blocked,
		Accepted:  all.Req - all.Blocked,
		Visitors:  all.Visitors,
		Countries: all.Countries,
	}
	city := func(k string) string {
		if k == "LAN" {
			return "🏠 Home network"
		}
		return k
	}
	d.Places = topRows(all.Top["city"], 8, city)
	d.Networks = topRows(all.Top["asn"], 8, nil)
	d.Devices = topRows(all.Top["device"], 8, nil)

	c, err := webproxy.Load(configDir)
	if err != nil {
		return d
	}
	// Visits per (address, user).
	type hu struct{ host, user string }
	visits := map[hu]int{}
	last := map[hu]time.Time{}
	for _, v := range wpVisitsSince(configDir, from, now) {
		if v.User == "" {
			continue
		}
		for _, h := range v.Hosts {
			k := hu{h, v.User}
			visits[k]++
			if v.End.After(last[k]) {
				last[k] = v.End
			}
		}
	}
	for _, h := range c.Hosts {
		s := WebProxyReportSummary(configDir, "7d", h.ID, now)
		if !h.Enabled && s.Req == 0 {
			continue
		}
		dh := wpDigestHost{FQDN: h.FQDN, Login: c.HostNeedsLogin(h), Disabled: !h.Enabled,
			Req: s.Req, Blocked: s.Blocked, Accepted: s.Req - s.Blocked}
		if g := c.Group(h.Group); g != nil {
			dh.Who = g.Name
		}
		dh.URL = "https://" + h.FQDN + "/"
		for _, dom := range c.Domains {
			if (h.FQDN == dom.Name || strings.HasSuffix(h.FQDN, "."+dom.Name)) && dom.PublicHTTPSPort != 0 && dom.PublicHTTPSPort != 443 {
				dh.URL = fmt.Sprintf("https://%s:%d/", h.FQDN, dom.PublicHTTPSPort)
			}
		}
		dh.Countries = topRows(s.Top["country"], 10, countryLabel)
		if n := len(s.Top["country"]); n > 10 {
			dh.More = n - 10
		}
		for _, u := range s.Top["user"] {
			k := hu{h.ID, u.Key}
			row := wpDigestUser{Name: u.Key, Visits: visits[k], Req: u.Req}
			if t := last[k]; !t.IsZero() {
				row.Last = t.Local().Format("Mon Jan 2 15:04")
			} else if u.Last > 0 {
				row.Last = time.Unix(u.Last, 0).Local().Format("Mon Jan 2 15:04")
			}
			dh.Users = append(dh.Users, row)
		}
		sort.SliceStable(dh.Users, func(i, j int) bool { return dh.Users[i].Req > dh.Users[j].Req })
		d.Hosts = append(d.Hosts, dh)
	}
	sort.SliceStable(d.Hosts, func(i, j int) bool { return d.Hosts[i].Req > d.Hosts[j].Req })

	for _, bn := range LoadWebProxyBans(configDir) {
		if bn.At.After(from) {
			d.Bans++
		}
	}
	for _, need := range WebProxyCertNeeds(c) {
		ct := wpDigestCert{Names: strings.Join(need.Names, ", ")}
		if leaf := WebProxyReadCert(configDir, need.Name); leaf != nil {
			days := int(leaf.NotAfter.Sub(now).Hours() / 24)
			ct.Text = fmt.Sprintf("valid until %s (%d days), renewed automatically", leaf.NotAfter.Local().Format("Jan 2, 2006"), days)
			ct.Warn = days < 14
		} else {
			ct.Text, ct.Warn = "not issued yet", true
		}
		d.Certs = append(d.Certs, ct)
	}
	return d
}

var wpDigestTmpl = template.Must(template.New("digest").Funcs(template.FuncMap{
	"n": func(v any) string {
		var x int64
		switch t := v.(type) {
		case int64:
			x = t
		case int:
			x = int64(t)
		}
		return thousands(x)
	},
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[fmt.Sprint(kv[i])] = kv[i+1]
		}
		return m
	},
}).Parse(wpDigestHTML))

// thousands formats 1234567 as "1,234,567".
func thousands(x int64) string {
	neg := x < 0
	if neg {
		x = -x
	}
	s := fmt.Sprint(x)
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

// WebProxyDigestHTML renders the weekly report e-mail.
func WebProxyDigestHTML(configDir string, now time.Time) (string, error) {
	var b bytes.Buffer
	if err := wpDigestTmpl.Execute(&b, buildWebProxyDigest(configDir, now)); err != nil {
		return "", err
	}
	return b.String(), nil
}

// Colours: text #1d1d1f, muted #6e6e73, lines #e5e5ea, accepted #34a853,
// blocked #e5484d, accent #0a66d6.
const wpDigestHTML = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>Web Proxy weekly report</title></head>
<body style="margin:0;padding:0;background:#f2f2f7;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f2f2f7;"><tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;background:#ffffff;border-radius:14px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1d1d1f;">
<tr><td style="padding:28px 28px 8px;">
  <div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#6e6e73;">{{.Hostname}} · Web Proxy</div>
  <div style="font-size:24px;font-weight:700;margin-top:4px;">Weekly report</div>
  <div style="font-size:14px;color:#6e6e73;margin-top:2px;">{{.Period}}</div>
</td></tr>

<tr><td style="padding:16px 28px 8px;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
    <td width="25%" style="padding:12px;background:#f5f5f7;border-radius:10px;"><div style="font-size:12px;color:#6e6e73;">Requests</div><div style="font-size:22px;font-weight:700;">{{n .Req}}</div></td>
    <td width="8"></td>
    <td width="25%" style="padding:12px;background:#eaf6ee;border-radius:10px;"><div style="font-size:12px;color:#1e7b3a;">Accepted</div><div style="font-size:22px;font-weight:700;color:#1e7b3a;">{{n .Accepted}}</div></td>
    <td width="8"></td>
    <td width="25%" style="padding:12px;background:#fdecec;border-radius:10px;"><div style="font-size:12px;color:#b4232a;">Blocked</div><div style="font-size:22px;font-weight:700;color:#b4232a;">{{n .Blocked}}</div></td>
    <td width="8"></td>
    <td width="25%" style="padding:12px;background:#f5f5f7;border-radius:10px;"><div style="font-size:12px;color:#6e6e73;">Visitors</div><div style="font-size:22px;font-weight:700;">{{n .Visitors}}</div><div style="font-size:11px;color:#6e6e73;">{{.Countries}} countr{{if eq .Countries 1}}y{{else}}ies{{end}}</div></td>
  </tr></table>
</td></tr>

<tr><td style="padding:20px 28px 0;"><div style="font-size:17px;font-weight:700;">Your web addresses</div></td></tr>
{{range .Hosts}}
<tr><td style="padding:12px 28px 4px;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #e5e5ea;border-radius:12px;">
  <tr><td style="padding:14px 16px 6px;">
    <a href="{{.URL}}" style="font-size:15px;font-weight:700;color:#0a66d6;text-decoration:none;">{{.FQDN}}</a>
    <div style="font-size:12px;color:#6e6e73;margin-top:2px;">{{if .Who}}{{.Who}}{{end}}{{if .Login}} · login required{{end}}{{if .Disabled}} · disabled{{end}}</div>
  </td></tr>
  <tr><td style="padding:4px 16px 10px;font-size:14px;">
    <b>{{n .Req}}</b> requests · <span style="color:#1e7b3a;"><b>{{n .Accepted}}</b> accepted</span> · <span style="color:#b4232a;"><b>{{n .Blocked}}</b> blocked</span>
  </td></tr>
  {{if .Countries}}
  <tr><td style="padding:0 16px 8px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:13px;">
      <tr style="color:#6e6e73;font-size:11px;text-transform:uppercase;letter-spacing:.05em;"><td style="padding:6px 0;border-bottom:1px solid #e5e5ea;">Country</td><td style="padding:6px 0;border-bottom:1px solid #e5e5ea;"></td><td align="right" style="padding:6px 0;border-bottom:1px solid #e5e5ea;">Accepted</td><td align="right" style="padding:6px 0 6px 10px;border-bottom:1px solid #e5e5ea;">Blocked</td></tr>
      {{range .Countries}}
      <tr>
        <td style="padding:7px 8px 7px 0;border-bottom:1px solid #f2f2f7;white-space:nowrap;">{{.Label}}</td>
        <td width="40%" style="padding:7px 8px;border-bottom:1px solid #f2f2f7;">
          <table role="presentation" width="{{.Pct}}%" cellpadding="0" cellspacing="0" style="height:8px;"><tr>
            {{if .AccPct}}<td width="{{.AccPct}}%" style="background:#34a853;height:8px;border-radius:4px 0 0 4px;font-size:0;line-height:0;">&nbsp;</td>{{end}}
            {{if .Blocked}}<td style="background:#e5484d;height:8px;font-size:0;line-height:0;">&nbsp;</td>{{end}}
          </tr></table>
        </td>
        <td align="right" style="padding:7px 0;border-bottom:1px solid #f2f2f7;color:#1e7b3a;">{{n .Accepted}}</td>
        <td align="right" style="padding:7px 0 7px 10px;border-bottom:1px solid #f2f2f7;color:{{if .Blocked}}#b4232a{{else}}#c7c7cc{{end}};">{{n .Blocked}}</td>
      </tr>
      {{end}}
    </table>
    {{if .More}}<div style="font-size:12px;color:#6e6e73;padding-top:6px;">and {{.More}} more countr{{if eq .More 1}}y{{else}}ies{{end}}</div>{{end}}
  </td></tr>
  {{else}}
  <tr><td style="padding:0 16px 12px;font-size:13px;color:#6e6e73;">No visits this week.</td></tr>
  {{end}}
  {{if .Users}}
  <tr><td style="padding:6px 16px 14px;">
    <div style="font-size:12px;font-weight:700;color:#1d1d1f;padding-bottom:4px;">Signed-in users</div>
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:13px;">
      <tr style="color:#6e6e73;font-size:11px;text-transform:uppercase;letter-spacing:.05em;"><td style="padding:6px 0;border-bottom:1px solid #e5e5ea;">User</td><td align="right" style="padding:6px 0;border-bottom:1px solid #e5e5ea;">Visits</td><td align="right" style="padding:6px 0 6px 10px;border-bottom:1px solid #e5e5ea;">Requests</td><td align="right" style="padding:6px 0 6px 10px;border-bottom:1px solid #e5e5ea;">Last seen</td></tr>
      {{range .Users}}
      <tr><td style="padding:7px 0;border-bottom:1px solid #f2f2f7;">👤 {{.Name}}</td><td align="right" style="padding:7px 0;border-bottom:1px solid #f2f2f7;">{{.Visits}}</td><td align="right" style="padding:7px 0 7px 10px;border-bottom:1px solid #f2f2f7;">{{n .Req}}</td><td align="right" style="padding:7px 0 7px 10px;border-bottom:1px solid #f2f2f7;color:#6e6e73;white-space:nowrap;">{{.Last}}</td></tr>
      {{end}}
    </table>
  </td></tr>
  {{end}}
  </table>
</td></tr>
{{else}}
<tr><td style="padding:12px 28px;font-size:14px;color:#6e6e73;">No web address yet.</td></tr>
{{end}}

{{define "top"}}
<tr><td style="padding:22px 28px 0;"><div style="font-size:17px;font-weight:700;">{{.T}}</div></td></tr>
<tr><td style="padding:8px 28px 0;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:13px;">
  {{range .R}}
  <tr>
    <td style="padding:6px 8px 6px 0;border-bottom:1px solid #f2f2f7;">{{.Label}}</td>
    <td width="35%" style="padding:6px 8px;border-bottom:1px solid #f2f2f7;"><table role="presentation" width="{{.Pct}}%" cellpadding="0" cellspacing="0"><tr><td style="background:#0a66d6;opacity:.75;height:8px;border-radius:4px;font-size:0;line-height:0;">&nbsp;</td></tr></table></td>
    <td align="right" style="padding:6px 0;border-bottom:1px solid #f2f2f7;white-space:nowrap;">{{n .Req}}</td>
  </tr>
  {{end}}
  </table>
</td></tr>
{{end}}
{{if .Places}}{{template "top" (dict "T" "Top places" "R" .Places)}}{{end}}
{{if .Networks}}{{template "top" (dict "T" "Top networks" "R" .Networks)}}{{end}}
{{if .Devices}}{{template "top" (dict "T" "Devices and apps" "R" .Devices)}}{{end}}

<tr><td style="padding:22px 28px 0;"><div style="font-size:17px;font-weight:700;">Security</div></td></tr>
<tr><td style="padding:8px 28px 0;font-size:13px;line-height:1.6;">
  <div>🛡 {{if .Bans}}<b>{{.Bans}}</b> address{{if ne .Bans 1}}es{{end}} blocked automatically this week (repeated failed logins or probing).{{else}}No address had to be blocked this week.{{end}}</div>
  {{range .Certs}}<div style="{{if .Warn}}color:#b4232a;{{end}}">🔒 {{.Names}}: {{.Text}}</div>{{end}}
</td></tr>

<tr><td style="padding:26px 28px 28px;">
  <div style="border-top:1px solid #e5e5ea;padding-top:14px;font-size:12px;color:#6e6e73;line-height:1.5;">
    Sent every Monday by ZNAS on {{.Hostname}}. Open <b>Web Proxy → Access report</b> for the details, or turn this e-mail off in the Web Proxy settings (gear icon on Web addresses).
  </div>
</td></tr>
</table>
</td></tr></table>
</body></html>`
