package handlers

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"zfsnas/internal/audit"
	"zfsnas/internal/webaccess"
	"zfsnas/system"
)

// HandleWebProxyReportSummary — GET /api/webproxy/report/summary?range=24h&host=
func HandleWebProxyReportSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	jsonOK(w, system.WebProxyReportSummary(wpConfig, q.Get("range"), q.Get("host"), time.Now()))
}

func wpVisitFilter(r *http.Request) system.VisitFilter {
	q := r.URL.Query()
	off, _ := strconv.Atoi(q.Get("offset"))
	lim, _ := strconv.Atoi(q.Get("limit"))
	return system.VisitFilter{Range: q.Get("range"), Host: q.Get("host"), Q: strings.TrimSpace(q.Get("q")),
		HideLocal: q.Get("hide_local") == "1", Proto: q.Get("proto"), Offset: off, Limit: lim}
}

// HandleWebProxyReportVisits — GET /api/webproxy/report/visits?range&host&q&hide_local&offset&limit
func HandleWebProxyReportVisits(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, system.WebProxyReportVisits(wpConfig, wpVisitFilter(r), time.Now()))
}

// HandleWebProxyReportRequests — GET /api/webproxy/report/requests?ip&from&to (RFC 3339)
func HandleWebProxyReportRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a, err := netip.ParseAddr(q.Get("ip"))
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid address")
		return
	}
	from, err1 := time.Parse(time.RFC3339Nano, q.Get("from"))
	to, err2 := time.Parse(time.RFC3339Nano, q.Get("to"))
	if err1 != nil || err2 != nil || to.Before(from) || to.Sub(from) > 31*24*time.Hour {
		jsonErr(w, http.StatusBadRequest, "invalid time window")
		return
	}
	ev := system.WebProxyReportRequests(wpConfig, a.String(), from.Add(-time.Second), to.Add(time.Second), 500)
	if ev == nil {
		ev = []webaccess.Event{}
	}
	jsonOK(w, ev)
}

// HandleWebProxyReportLive — GET /api/webproxy/report/live?since=<unix ms>&host&hide_local&proto
// The newest requests after since (polled every 2 s by the Live tab), with
// the report's filters: web address, home network hidden, protocol.
func HandleWebProxyReportLive(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	host, hideLocal, proto := q.Get("host"), q.Get("hide_local") == "1", q.Get("proto")
	recent, _, cancel := system.WebProxyLiveSubscribe()
	cancel()
	out := []webaccess.Event{}
	for _, e := range recent {
		if e.Time.UnixMilli() <= since || host != "" && e.Host != host || hideLocal && e.Local || !e.MatchProto(proto) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > 200 {
		out = out[len(out)-200:]
	}
	jsonOK(w, out)
}

// HandleWebProxyReportExport — GET /api/webproxy/report/export?range&host&q&hide_local → CSV of visits
func HandleWebProxyReportExport(w http.ResponseWriter, r *http.Request) {
	f := wpVisitFilter(r)
	f.Offset, f.Limit = 0, 500
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"web-access-%s.csv\"", time.Now().Format("2006-01-02")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"start", "end", "address", "label", "user", "web addresses", "requests", "bytes in", "bytes out", "errors", "failed logins", "blocked", "country", "city", "network", "network kind", "device"})
	safe := func(s string) string { // no spreadsheet formulas from visitor-controlled text
		if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
			return "'" + s
		}
		return s
	}
	for offset := 0; ; offset += 500 {
		f.Offset = offset
		page := system.WebProxyReportVisits(wpConfig, f, time.Now())
		for _, v := range page.Visits {
			_ = cw.Write([]string{v.Start.Format(time.RFC3339), v.End.Format(time.RFC3339), v.IP, safe(v.Label), safe(v.User), strings.Join(v.Hosts, " "),
				strconv.FormatInt(v.Req, 10), strconv.FormatInt(v.In, 10), strconv.FormatInt(v.Out, 10), strconv.FormatInt(v.Errors, 10),
				strconv.FormatInt(v.Failed, 10), strconv.FormatInt(v.Blocked, 10), v.Country, safe(v.City), safe(v.Org), v.Net, safe(v.Device)})
		}
		if offset+500 >= page.Total || offset > 200000 {
			break
		}
	}
	cw.Flush()
}

// HandleWebProxyBans — GET /api/webproxy/bans: the active blocks.
// ?ended=N also returns the blocks that ended in the last N days (at most
// 30), as {"active": [...], "ended": [...]}, newest first.
func HandleWebProxyBans(w http.ResponseWriter, r *http.Request) {
	out := []webaccess.Ban{}
	ended := []webaccess.Ban{}
	now := time.Now()
	days, _ := strconv.Atoi(r.URL.Query().Get("ended"))
	if days > 30 {
		days = 30
	}
	for _, b := range system.LoadWebProxyBans(wpConfig) {
		if now.Before(b.Until) {
			out = append(out, b)
		} else if days > 0 && now.Sub(b.Until) <= time.Duration(days)*24*time.Hour {
			ended = append(ended, b)
		}
	}
	if days <= 0 {
		jsonOK(w, out)
		return
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	sort.Slice(ended, func(i, j int) bool { return ended[i].Until.After(ended[j].Until) })
	jsonOK(w, map[string]any{"active": out, "ended": ended})
}

// HandleWebProxyBan — POST /api/webproxy/bans {ip, reason}
func HandleWebProxyBan(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	a, err := netip.ParseAddr(strings.TrimSpace(b.IP))
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "enter an IP address")
		return
	}
	for _, p := range system.WebProxyLANPrefixes() {
		if p.Contains(a) {
			jsonErr(w, http.StatusBadRequest, "that address is on your home network: blocking it could lock you out")
			return
		}
	}
	reason := strings.TrimSpace(b.Reason)
	if reason == "" {
		reason = "blocked by hand"
	}
	if len(reason) > 200 {
		reason = reason[:200]
	}
	if err := system.WebProxyBan(wpConfig, a.String(), reason, "", true); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_ban", Target: a.String(), Result: audit.ResultOK, Details: reason})
	jsonOK(w, map[string]bool{"ok": true})
}

// HandleWebProxyUnban — DELETE /api/webproxy/bans/{ip}
func HandleWebProxyUnban(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(mux.Vars(r)["ip"])
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid address")
		return
	}
	system.WebProxyUnban(wpConfig, a.String())
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_unban", Target: a.String(), Result: audit.ResultOK})
	jsonOK(w, map[string]bool{"ok": true})
}

// HandleWebProxyLabels — GET /api/webproxy/labels
func HandleWebProxyLabels(w http.ResponseWriter, r *http.Request) {
	jsonOK(w, system.LoadWebProxyLabels(wpConfig))
}

// HandleWebProxyPutLabel — PUT /api/webproxy/labels {key: ip or cidr, label: "" deletes}
func HandleWebProxyPutLabel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Key   string `json:"key"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	key := strings.TrimSpace(b.Key)
	if a, err := netip.ParseAddr(key); err == nil {
		key = a.String()
	} else if p, err := netip.ParsePrefix(key); err == nil {
		key = p.Masked().String()
	} else {
		jsonErr(w, http.StatusBadRequest, "enter an IP address or a network")
		return
	}
	label := strings.TrimSpace(b.Label)
	if len(label) > 64 {
		label = label[:64]
	}
	m := system.LoadWebProxyLabels(wpConfig)
	if label == "" {
		delete(m, key)
	} else {
		m[key] = label
	}
	if err := system.SaveWebProxyLabels(wpConfig, m); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, m)
}

func registerWebProxyReport(r *mux.Router, view, admin func(http.HandlerFunc) http.Handler) {
	r.Handle("/api/webproxy/report/summary", view(HandleWebProxyReportSummary)).Methods("GET")
	r.Handle("/api/webproxy/report/visits", view(HandleWebProxyReportVisits)).Methods("GET")
	r.Handle("/api/webproxy/report/requests", view(HandleWebProxyReportRequests)).Methods("GET")
	r.Handle("/api/webproxy/report/live", view(HandleWebProxyReportLive)).Methods("GET")
	r.Handle("/api/webproxy/report/export", view(HandleWebProxyReportExport)).Methods("GET")
	r.Handle("/api/webproxy/bans", view(HandleWebProxyBans)).Methods("GET")
	r.Handle("/api/webproxy/bans", admin(HandleWebProxyBan)).Methods("POST")
	r.Handle("/api/webproxy/bans/{ip}", admin(HandleWebProxyUnban)).Methods("DELETE")
	r.Handle("/api/webproxy/labels", view(HandleWebProxyLabels)).Methods("GET")
	r.Handle("/api/webproxy/labels", admin(HandleWebProxyPutLabel)).Methods("PUT")
}
