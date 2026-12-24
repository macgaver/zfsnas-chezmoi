package handlers

// Web Proxy API (PLANS/plan-web-proxy-acme.md §8). Reads: admin, read-only,
// standard users allowed to view the Firewall. Writes: admin only.
// Every change is saved to config/webproxy.json, then a background job makes
// it live (render → container → certificates) with progress the UI shows.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"

	"zfsnas/internal/acme"
	"zfsnas/internal/alerts"
	"zfsnas/internal/audit"
	"zfsnas/internal/config"
	"zfsnas/internal/sdn"
	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
	"zfsnas/system"
)

// ── Jobs ─────────────────────────────────────────────────────────────────

type wpJob struct {
	mu       sync.Mutex
	ID       string    `json:"id"`
	Label    string    `json:"label"`
	Log      []string  `json:"log"`
	Warnings []string  `json:"warnings,omitempty"`
	Done     bool      `json:"done"`
	Error    string    `json:"error,omitempty"`
	Started  time.Time `json:"started"`
}

var (
	wpJobs   sync.Map // id → *wpJob
	wpConfig string   // config dir, set by RegisterWebProxy
)

func newWPJobID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// startWPJob runs fn in the background. context.Background: a job must
// survive the browser going away (reload, relay switch).
func startWPJob(label string, fn func(ctx context.Context, log func(string)) ([]string, error)) *wpJob {
	j := &wpJob{ID: newWPJobID(), Label: label, Started: time.Now()}
	wpJobs.Store(j.ID, j)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		warns, err := fn(ctx, func(s string) {
			j.mu.Lock()
			j.Log = append(j.Log, s)
			j.mu.Unlock()
		})
		j.mu.Lock()
		j.Done, j.Warnings = true, warns
		if err != nil {
			j.Error = err.Error()
		}
		j.mu.Unlock()
		time.AfterFunc(time.Hour, func() { wpJobs.Delete(j.ID) })
	}()
	return j
}

// wpApplyJob: make the saved config live, then issue whatever certificate
// is now missing (a new address or domain), then render again.
func wpApplyJob(label string) *wpJob {
	return startWPJob(label, func(ctx context.Context, log func(string)) ([]string, error) {
		warns, err := system.WebProxySync(ctx, wpConfig, log)
		if err != nil {
			return warns, err
		}
		if tried := system.WebProxyRenewDue(ctx, wpConfig, log); len(tried) > 0 {
			// WebProxyIssue already re-synced after each success; collect the
			// final warnings and the first certificate error, if any.
			st := system.LoadCertStates(wpConfig)
			for _, n := range tried {
				if e := st[n].LastError; e != "" {
					return system.LoadWebProxyState(wpConfig).Warnings, fmt.Errorf("certificate for %s: %s", strings.Join(st[n].Names, ", "), e)
				}
			}
			return system.LoadWebProxyState(wpConfig).Warnings, nil
		}
		return warns, nil
	})
}

// HandleWebProxyJob — GET /api/webproxy/jobs/{id}
func HandleWebProxyJob(w http.ResponseWriter, r *http.Request) {
	v, ok := wpJobs.Load(mux.Vars(r)["id"])
	if !ok {
		jsonErr(w, http.StatusNotFound, "job not found")
		return
	}
	j := v.(*wpJob)
	j.mu.Lock()
	defer j.mu.Unlock()
	jsonOK(w, j)
}

// ── Load / save ──────────────────────────────────────────────────────────

// wpMutate loads, applies fn, validates and saves under one lock. fn returns
// an audit detail line.
func wpMutate(r *http.Request, action string, fn func(c *webproxy.Config) (string, error)) (*webproxy.Config, error) {
	mu := system.WebProxyConfigLock() // shared with the login page's 2FA writes
	mu.Lock()
	defer mu.Unlock()
	c, err := webproxy.Load(wpConfig)
	if err != nil {
		return nil, err
	}
	detail, err := fn(c)
	if err != nil {
		return nil, err
	}
	c.Normalize()
	if err := webproxy.Validate(c); err != nil {
		return nil, err
	}
	if err := webproxy.Save(wpConfig, c); err != nil {
		return nil, err
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_" + action,
		Target: "web proxy", Result: audit.ResultOK, Details: detail})
	return c, nil
}

// wpErr writes a validation error with field paths (the UI puts each message
// under its field), anything else as a plain error.
func wpErr(w http.ResponseWriter, err error) {
	if ve, ok := err.(webproxy.ValidationErrors); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": ve.Error(), "fields": ve})
		return
	}
	jsonErr(w, http.StatusBadRequest, err.Error())
}

// ── Status ───────────────────────────────────────────────────────────────

type wpCertView struct {
	Name      string    `json:"name"`
	Names     []string  `json:"names"`
	NotAfter  time.Time `json:"not_after,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Failures  int       `json:"failures,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	NextTry   time.Time `json:"next_try,omitempty"`
	Running   bool      `json:"running,omitempty"`
	// A ZNAS portal's certificate (this server's or an InterLink peer's).
	Portal        bool      `json:"portal,omitempty"`
	PortalServer  string    `json:"portal_server,omitempty"`
	PortalLocal   bool      `json:"portal_local,omitempty"`
	PortalFetched time.Time `json:"portal_fetched,omitempty"`
	// ZNAS portals served from this (wildcard) certificate.
	PortalUsers []wpPortalUser `json:"portal_users,omitempty"`
}

type wpPortalUser struct {
	FQDN    string    `json:"fqdn"`
	Server  string    `json:"server,omitempty"`
	Local   bool      `json:"local,omitempty"`
	Fetched time.Time `json:"fetched,omitempty"`
}

func wpCerts(c *webproxy.Config) []wpCertView {
	states := system.LoadCertStates(wpConfig)
	var out []wpCertView
	for _, n := range system.WebProxyCertNeeds(c) {
		v := wpCertView{Name: n.Name, Names: n.Names}
		if n.Portal {
			if pc := c.PortalCertFor(n.Names[0]); pc != nil {
				v.Portal, v.PortalServer, v.PortalLocal = true, pc.Server, pc.For == ""
				v.PortalFetched = pc.LastFetch
			}
		}
		for _, pc := range c.PortalCerts {
			if src, wild := system.WebProxyPortalCertSourceIn(c, pc.FQDN); wild && src == n.Name {
				v.PortalUsers = append(v.PortalUsers, wpPortalUser{FQDN: pc.FQDN, Server: pc.Server, Local: pc.For == "", Fetched: pc.LastFetch})
			}
		}
		if leaf := system.WebProxyReadCert(wpConfig, n.Name); leaf != nil {
			v.NotAfter, v.Issuer = leaf.NotAfter, leaf.Issuer.CommonName
		}
		if st, ok := states[n.Name]; ok {
			v.Failures, v.LastError, v.NextTry, v.Running = st.Failures, st.LastError, st.NextTry, st.Running
		}
		out = append(out, v)
	}
	return out
}

// wpPublic strips what the browser must never see (password hashes).
func wpPublic(c *webproxy.Config) *webproxy.Config {
	cp := *c
	cp.Users = make([]webproxy.User, len(c.Users))
	for i, u := range c.Users {
		u.Hash = ""
		cp.Users[i] = u
	}
	// Secret header values (an Authorization to the app…) never leave.
	cp.Hosts = make([]webproxy.Host, len(c.Hosts))
	for i, h := range c.Hosts {
		if len(h.Options.Headers) > 0 {
			hs := make([]webproxy.Header, len(h.Options.Headers))
			for j, x := range h.Options.Headers {
				if x.Secret {
					x.ValueSet, x.Value = x.Value != "", ""
				}
				hs[j] = x
			}
			h.Options.Headers = hs
		}
		cp.Hosts[i] = h
	}
	return &cp
}

// wpKeepSecretHeaders: a secret header sent back without its value keeps
// the stored one (matched by name).
func wpKeepSecretHeaders(old, h *webproxy.Host) {
	prev := map[string]string{}
	if old != nil {
		for _, x := range old.Options.Headers {
			if x.Secret {
				prev[strings.ToLower(x.Name)] = x.Value
			}
		}
	}
	for i := range h.Options.Headers {
		x := &h.Options.Headers[i]
		if x.Secret && x.Value == "" && x.ValueSet {
			x.Value = prev[strings.ToLower(x.Name)]
		}
		x.ValueSet = false
	}
}

// HandleWebProxyStatus — GET /api/webproxy/status
func HandleWebProxyStatus(w http.ResponseWriter, r *http.Request) {
	c, err := webproxy.Load(wpConfig)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := system.LoadWebProxyState(wpConfig)
	jsonOK(w, map[string]any{
		"config":       wpPublic(c),
		"container":    system.WebProxyStatusNow(),
		"state":        st,
		"certs":        wpCerts(c),
		"providers":    webproxy.DNSProviders,
		"lan":          system.WebProxyLANPrefixes(),
		"geo_dir":      system.GeoDirInUse(),
		"virt_enabled": system.IncusInstalled(),
		"op":           system.WebProxyOp(), // stopping | starting | restarting | ""
		"email_ready":  alerts.EmailReady(), // weekly summary e-mail can be sent
	})
}

// ── Settings ─────────────────────────────────────────────────────────────

type wpSettingsBody struct {
	Enabled       *bool   `json:"enabled"`
	StatsDir      *string `json:"stats_dir"`
	RetentionDays *int    `json:"retention_days"`
	KeepQuery     *bool   `json:"keep_query"`
	WeeklyDigest  *bool   `json:"weekly_digest"`
	AutoUpdate    *bool   `json:"auto_update"`
	ACMEEmail     *string `json:"acme_email"`
	ACMEStaging   *bool   `json:"acme_staging"`
	ACMEDirectory *string `json:"acme_directory"`
	ACMERootsPEM  *string `json:"acme_roots_pem"`
	// LocalDNS: the Firewall networks to publish the web addresses in.
	LocalDNS *[]webproxy.LocalDNSTarget `json:"local_dns"`
	// Listening: addresses, Firewall internet interfaces, ports.
	ListenIPs    *[]string `json:"listen_ips"`
	ListenIfaces *[]string `json:"listen_ifaces"`
	HTTPSPort    *int      `json:"https_port"`
	HTTPPort     *int      `json:"http_port"`
	NoHTTP       *bool     `json:"no_http"`
	// Automatic blocking.
	AutoBlock       *bool `json:"auto_block"`
	BlockLogins     *int  `json:"block_logins"`
	BlockErrors     *int  `json:"block_errors"`
	BlockMinutes    *int  `json:"block_minutes"`
	BlockMaxMinutes *int  `json:"block_max_minutes"`
	BlockDoubling   *bool `json:"block_doubling"`
}

// HandleWebProxyPutSettings — PUT /api/webproxy/settings
func HandleWebProxyPutSettings(w http.ResponseWriter, r *http.Request) {
	var b wpSettingsBody
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if b.LocalDNS != nil {
		for i := range *b.LocalDNS {
			t := &(*b.LocalDNS)[i]
			t.Interface, t.IP = strings.TrimSpace(t.Interface), strings.TrimSpace(t.IP)
		}
		if err := system.WebProxyCheckLocalDNS(*b.LocalDNS); err != nil {
			wpErr(w, webproxy.ValidationErrors{{Path: "settings.local_dns", Message: err.Error()}})
			return
		}
	}
	if b.ListenIPs != nil || b.ListenIfaces != nil || b.HTTPSPort != nil || b.HTTPPort != nil {
		cur, _ := webproxy.Load(wpConfig)
		if cur == nil {
			cur = &webproxy.Config{}
		}
		ips, ifs, hs, hp := cur.Settings.ListenIPs, cur.Settings.ListenIfaces, cur.Settings.ListenHTTPS(), cur.Settings.ListenHTTP()
		if b.ListenIPs != nil {
			ips = *b.ListenIPs
		}
		if b.ListenIfaces != nil {
			ifs = *b.ListenIfaces
		}
		if b.HTTPSPort != nil && *b.HTTPSPort > 0 {
			hs = *b.HTTPSPort
		}
		if b.HTTPPort != nil && *b.HTTPPort > 0 {
			hp = *b.HTTPPort
		}
		if err := system.WebProxyCheckListen(ips, ifs, hs, hp); err != nil {
			wpErr(w, webproxy.ValidationErrors{{Path: "settings.listen", Message: err.Error()}})
			return
		}
	}
	_, err := wpMutate(r, "settings", func(c *webproxy.Config) (string, error) {
		var parts []string
		if b.ListenIPs != nil {
			c.Settings.ListenIPs = *b.ListenIPs
			parts = append(parts, "listen_ips="+strings.Join(*b.ListenIPs, ","))
		}
		if b.ListenIfaces != nil {
			c.Settings.ListenIfaces = *b.ListenIfaces
			parts = append(parts, "listen_ifaces="+strings.Join(*b.ListenIfaces, ","))
		}
		if b.HTTPSPort != nil {
			c.Settings.HTTPSPort = *b.HTTPSPort
			if c.Settings.HTTPSPort == 443 {
				c.Settings.HTTPSPort = 0
			}
			parts = append(parts, fmt.Sprintf("https_port=%d", c.Settings.ListenHTTPS()))
		}
		if b.HTTPPort != nil {
			c.Settings.HTTPPort = *b.HTTPPort
			if c.Settings.HTTPPort == 80 {
				c.Settings.HTTPPort = 0
			}
			parts = append(parts, fmt.Sprintf("http_port=%d", c.Settings.ListenHTTP()))
		}
		if b.NoHTTP != nil {
			c.Settings.NoHTTP = *b.NoHTTP
			parts = append(parts, fmt.Sprintf("no_http=%t", c.Settings.NoHTTP))
		}
		if b.LocalDNS != nil {
			c.Settings.LocalDNS = *b.LocalDNS
			var l []string
			for _, t := range *b.LocalDNS {
				l = append(l, t.Interface+"="+t.IP)
			}
			parts = append(parts, "local_dns="+strings.Join(l, ","))
		}
		if b.Enabled != nil && *b.Enabled != c.Enabled {
			return "", fmt.Errorf("enable or disable the Web Proxy from Requisites → Optional Features")
		}
		if b.StatsDir != nil {
			d := strings.TrimSpace(*b.StatsDir)
			if d != "" && !strings.HasPrefix(d, "/") {
				return "", fmt.Errorf("the statistics folder must be an absolute path on a pool")
			}
			c.Settings.StatsDir = d
			parts = append(parts, "stats_dir="+d)
		}
		if b.RetentionDays != nil {
			c.Settings.RetentionDays = *b.RetentionDays
		}
		if b.KeepQuery != nil {
			c.Settings.KeepQuery = *b.KeepQuery
		}
		if b.AutoBlock != nil {
			c.Settings.AutoBlockOff = !*b.AutoBlock
			parts = append(parts, fmt.Sprintf("auto_block=%v", *b.AutoBlock))
		}
		if b.BlockLogins != nil {
			c.Settings.BlockLogins = *b.BlockLogins
			if c.Settings.BlockLogins == webaccess.BanFailedLogins {
				c.Settings.BlockLogins = 0
			}
		}
		if b.BlockErrors != nil {
			c.Settings.BlockErrors = *b.BlockErrors
			if c.Settings.BlockErrors == webaccess.BanErrors {
				c.Settings.BlockErrors = 0
			}
		}
		if b.BlockMinutes != nil {
			c.Settings.BlockMinutes = *b.BlockMinutes
			if c.Settings.BlockMinutes == int(webaccess.BanFirst/time.Minute) {
				c.Settings.BlockMinutes = 0
			}
		}
		if b.BlockMaxMinutes != nil {
			c.Settings.BlockMaxMinutes = *b.BlockMaxMinutes
			if c.Settings.BlockMaxMinutes == int(webaccess.BanMax/time.Minute) {
				c.Settings.BlockMaxMinutes = 0
			}
		}
		if b.BlockDoubling != nil {
			c.Settings.BlockNoDoubling = !*b.BlockDoubling
		}
		if b.BlockLogins != nil || b.BlockErrors != nil || b.BlockMinutes != nil || b.BlockMaxMinutes != nil || b.BlockDoubling != nil {
			s := c.Settings
			parts = append(parts, fmt.Sprintf("block_rules=logins:%d,errors:%d,minutes:%d,max:%d,doubling:%v",
				s.BlockLogins, s.BlockErrors, s.BlockMinutes, s.BlockMaxMinutes, !s.BlockNoDoubling))
		}
		if b.WeeklyDigest != nil {
			c.Settings.WeeklyDigest = *b.WeeklyDigest
			parts = append(parts, fmt.Sprintf("weekly_digest=%v", c.Settings.WeeklyDigest))
		}
		if b.AutoUpdate != nil {
			c.Settings.NoAutoUpdate = !*b.AutoUpdate
			parts = append(parts, fmt.Sprintf("auto_update=%v", *b.AutoUpdate))
		}
		if b.ACMEEmail != nil {
			c.ACME.Email = strings.TrimSpace(*b.ACMEEmail)
		}
		if b.ACMEStaging != nil {
			c.ACME.Staging = *b.ACMEStaging
		}
		if b.ACMEDirectory != nil {
			d := strings.TrimSpace(*b.ACMEDirectory)
			if d != "" && !strings.HasPrefix(d, "https://") {
				return "", fmt.Errorf("the certificate authority address must start with https://")
			}
			c.ACME.Directory = d
		}
		if b.ACMERootsPEM != nil {
			c.ACME.RootsPEM = strings.TrimSpace(*b.ACMERootsPEM)
		}
		return strings.Join(parts, " "), nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Applying Web Proxy settings")
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// ── Domains ──────────────────────────────────────────────────────────────

type wpDomainBody struct {
	webproxy.Domain
	Credentials map[string]string `json:"credentials,omitempty"` // write-only
}

var reSlug = regexp.MustCompile(`[^a-z0-9]+`)

func credRefFor(d webproxy.Domain) string {
	s := strings.Trim(reSlug.ReplaceAllString(d.DNSProvider+"-"+d.Name, "-"), "-")
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// HandleWebProxySaveDomain — POST /api/webproxy/domains (add or replace by name)
func HandleWebProxySaveDomain(w http.ResponseWriter, r *http.Request) {
	var b wpDomainBody
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	b.Name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.Name), "."))
	b.ChallengeAlias = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.ChallengeAlias), "."))
	if b.Challenge != webproxy.ChallengeDNS01 {
		b.ChallengeAlias = ""
	}
	if b.DNSProvider == "duckdns" {
		b.Wildcard = true // a DuckDNS name only works as a wildcard (single TXT value)
	}
	if b.Challenge == webproxy.ChallengeDNS01 {
		b.CredRef = credRefFor(b.Domain)
		if len(b.Credentials) > 0 {
			// Fields left empty while editing keep their saved value.
			merged := map[string]string{}
			if old, err := system.WebProxyLoadCred(wpConfig, b.CredRef); err == nil {
				merged = old
			}
			for k, v := range b.Credentials {
				merged[k] = v
			}
			if _, err := acme.NewDNSProvider(b.DNSProvider, merged); err != nil {
				wpErr(w, webproxy.ValidationErrors{{Path: "credentials", Message: err.Error()}})
				return
			}
			if err := system.WebProxySaveCred(wpConfig, b.CredRef, merged); err != nil {
				jsonErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		} else if _, err := system.WebProxyLoadCred(wpConfig, b.CredRef); err != nil {
			wpErr(w, webproxy.ValidationErrors{{Path: "credentials", Message: "enter the API token of your DNS provider"}})
			return
		}
	} else {
		b.CredRef = ""
	}
	_, err := wpMutate(r, "domain", func(c *webproxy.Config) (string, error) {
		for i := range c.Domains {
			if c.Domains[i].Name == b.Name {
				c.Domains[i] = b.Domain
				return "updated domain " + b.Name, nil
			}
		}
		c.Domains = append(c.Domains, b.Domain)
		return "added domain " + b.Name, nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Domain " + b.Name)
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyDeleteDomain — DELETE /api/webproxy/domains/{name}
func HandleWebProxyDeleteDomain(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	_, err := wpMutate(r, "domain", func(c *webproxy.Config) (string, error) {
		for _, h := range c.Hosts {
			if c.DomainFor(h.FQDN) != nil && c.DomainFor(h.FQDN).Name == name {
				return "", fmt.Errorf("%s is still used by %s: move or delete that address first", name, h.FQDN)
			}
		}
		out := c.Domains[:0]
		for _, d := range c.Domains {
			if d.Name != name {
				out = append(out, d)
			}
		}
		c.Domains = out
		return "deleted domain " + name, nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Removing domain " + name)
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyTestDomain — POST /api/webproxy/domains/test
// {domain, credentials?}: publish and remove a dummy TXT record, so a wrong
// token is caught before any certificate is requested.
func HandleWebProxyTestDomain(w http.ResponseWriter, r *http.Request) {
	var b wpDomainBody
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	b.Name = strings.ToLower(strings.TrimSpace(b.Name))
	creds, _ := system.WebProxyLoadCred(wpConfig, credRefFor(b.Domain))
	if creds == nil {
		creds = map[string]string{}
	}
	for k, v := range b.Credentials {
		creds[k] = v
	}
	if len(creds) == 0 {
		jsonErr(w, http.StatusBadRequest, "enter the credentials to test")
		return
	}
	p, err := acme.NewDNSProvider(b.DNSProvider, creds)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	rec := "_acme-challenge." + b.Name
	alias := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b.ChallengeAlias), "."))
	fq := rec
	if alias != "" {
		fq = alias
	}
	val := "znas-test-" + newWPJobID()
	if err := p.SetTXT(ctx, fq, val); err != nil {
		jsonErr(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = p.ClearTXT(ctx, fq, val)
	if alias != "" {
		if err := acme.CheckAlias(ctx, rec, alias, nil); err != nil {
			jsonErr(w, http.StatusBadGateway, "The token works for "+alias+", but "+err.Error()+".")
			return
		}
		jsonOK(w, map[string]any{"ok": true, "message": "The token works and " + rec + " is delegated to " + alias + "."})
		return
	}
	jsonOK(w, map[string]any{"ok": true, "message": "The token works: ZNAS created and removed a test record."})
}

// ── Hosts ────────────────────────────────────────────────────────────────

// HandleWebProxySaveHost — POST /api/webproxy/hosts (id empty = new)
func HandleWebProxySaveHost(w http.ResponseWriter, r *http.Request) {
	var h webproxy.Host
	if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	h.FQDN = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h.FQDN), "."))
	for i, a := range h.Aliases {
		h.Aliases[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a), "."))
	}
	isNew := h.ID == ""
	_, err := wpMutate(r, "host", func(c *webproxy.Config) (string, error) {
		if isNew {
			wpKeepSecretHeaders(nil, &h)
			h.ID = wpHostID(c, h.FQDN)
			if h.Group == "" {
				h.Group = webproxy.GroupHome
			}
			c.Hosts = append(c.Hosts, h)
			return fmt.Sprintf("added %s → %s %s:%d", h.FQDN, h.Target.Kind, h.Target.Ref+h.Target.Addr, h.Target.Port), nil
		}
		for i := range c.Hosts {
			if c.Hosts[i].ID == h.ID {
				wpKeepSecretHeaders(&c.Hosts[i], &h)
				if c.Hosts[i].Owner != "" {
					h.Owner, h.Target = c.Hosts[i].Owner, c.Hosts[i].Target // an app's route keeps its target
				}
				c.Hosts[i] = h
				return "updated " + h.FQDN, nil
			}
		}
		return "", fmt.Errorf("web address %q not found", h.ID)
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Web address " + h.FQDN)
	jsonOK(w, map[string]string{"job_id": j.ID, "id": h.ID})
}

// wpHostID derives a stable id from the first label ("photos"), made unique.
func wpHostID(c *webproxy.Config, fqdn string) string {
	base := strings.Trim(reSlug.ReplaceAllString(strings.SplitN(fqdn, ".", 2)[0], "-"), "-")
	if base == "" {
		base = "site"
	}
	if len(base) > 50 {
		base = base[:50]
	}
	id := base
	for n := 2; ; n++ {
		taken := false
		for _, h := range c.Hosts {
			if h.ID == id {
				taken = true
			}
		}
		if !taken {
			return id
		}
		id = fmt.Sprintf("%s-%d", base, n)
	}
}

// HandleWebProxyDeleteHost — DELETE /api/webproxy/hosts/{id}
func HandleWebProxyDeleteHost(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	var fqdn string
	_, err := wpMutate(r, "host", func(c *webproxy.Config) (string, error) {
		out := c.Hosts[:0]
		for _, h := range c.Hosts {
			if h.ID == id {
				if h.Owner != "" {
					return "", fmt.Errorf("%s belongs to an app: uninstall or edit the app instead", h.FQDN)
				}
				fqdn = h.FQDN
				continue
			}
			out = append(out, h)
		}
		if fqdn == "" {
			return "", fmt.Errorf("web address %q not found", id)
		}
		c.Hosts = out
		for i := range c.Users { // forget rights on it
			keep := c.Users[i].Hosts[:0]
			for _, x := range c.Users[i].Hosts {
				if x != id {
					keep = append(keep, x)
				}
			}
			c.Users[i].Hosts = keep
		}
		return "deleted " + fqdn, nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Removing " + fqdn)
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// ── Groups ───────────────────────────────────────────────────────────────

// HandleWebProxySaveGroup — POST /api/webproxy/groups (id empty = new)
func HandleWebProxySaveGroup(w http.ResponseWriter, r *http.Request) {
	var g webproxy.AccessGroup
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if g.ID == webproxy.GroupHome || g.ID == webproxy.GroupAll {
		jsonErr(w, http.StatusBadRequest, "the built-in groups cannot be changed")
		return
	}
	for i := range g.Entries {
		g.Entries[i].Value = strings.TrimSpace(g.Entries[i].Value)
	}
	for i := range g.Allow { // older clients: converted by Normalize
		g.Allow[i].Value = strings.TrimSpace(g.Allow[i].Value)
	}
	for i := range g.Deny {
		g.Deny[i].Value = strings.TrimSpace(g.Deny[i].Value)
	}
	_, err := wpMutate(r, "group", func(c *webproxy.Config) (string, error) {
		if g.ID == "" {
			base := strings.Trim(reSlug.ReplaceAllString(strings.ToLower(g.Name), "-"), "-")
			if base == "" {
				base = "group"
			}
			if len(base) > 40 {
				base = base[:40]
			}
			g.ID = base
			for n := 2; c.Group(g.ID) != nil; n++ {
				g.ID = fmt.Sprintf("%s-%d", base, n)
			}
			c.Groups = append(c.Groups, g)
			return "added group " + g.Name, nil
		}
		for i := range c.Groups {
			if c.Groups[i].ID == g.ID {
				c.Groups[i] = g
				return "updated group " + g.Name, nil
			}
		}
		return "", fmt.Errorf("group %q not found", g.ID)
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Access group " + g.Name)
	jsonOK(w, map[string]string{"job_id": j.ID, "id": g.ID})
}

// HandleWebProxyDeleteGroup — DELETE /api/webproxy/groups/{id}?move_to=home
func HandleWebProxyDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	moveTo := r.URL.Query().Get("move_to")
	if moveTo == "" {
		moveTo = webproxy.GroupHome
	}
	_, err := wpMutate(r, "group", func(c *webproxy.Config) (string, error) {
		if id == webproxy.GroupHome || id == webproxy.GroupAll {
			return "", fmt.Errorf("the built-in groups cannot be deleted")
		}
		if c.Group(moveTo) == nil || moveTo == id {
			return "", fmt.Errorf("choose another group for the addresses using this one")
		}
		moved := 0
		for i := range c.Hosts {
			if c.Hosts[i].Group == id {
				c.Hosts[i].Group = moveTo
				moved++
			}
		}
		out := c.Groups[:0]
		for _, g := range c.Groups {
			if g.ID != id {
				out = append(out, g)
			}
		}
		c.Groups = out
		return fmt.Sprintf("deleted group %s (%d addresses moved to %s)", id, moved, moveTo), nil
	})
	if err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Removing access group")
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyTestGroup — POST /api/webproxy/groups/test {group, ip}
// Explains which entry lets a visitor in or keeps them out.
func HandleWebProxyTestGroup(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Group webproxy.AccessGroup `json:"group"`
		IP    string               `json:"ip"`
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
	res := webproxy.TestGroup(b.Group, a, webproxy.GroupEnv{
		LAN:       system.WebProxyLANPrefixes(),
		CountryOf: system.WebProxyCountryOf,
		FWGroup:   system.WebProxyFWGroupCIDRs(wpConfig),
	})
	jsonOK(w, res)
}

// ── Targets ──────────────────────────────────────────────────────────────

type wpTarget struct {
	Kind   string `json:"kind"`
	Ref    string `json:"ref,omitempty"`
	Name   string `json:"name"`
	Group  string `json:"group"` // UI section: "Services", "VMs & containers", "This NAS"
	Scheme string `json:"scheme"`
	Addr   string `json:"addr,omitempty"`
	Port   int    `json:"port"`
}

// HandleWebProxyTargets — GET /api/webproxy/targets: everything ZNAS knows
// that serves web pages, for the "Goes to" picker.
func HandleWebProxyTargets(w http.ResponseWriter, r *http.Request) {
	var out []wpTarget
	if svcs, err := config.LoadServices(); err == nil {
		for _, s := range svcs {
			if s.Hidden || s.LastState == "gone" {
				continue
			}
			port := s.PortOverride
			if port == 0 {
				port = s.DetectedPort
			}
			if port == 0 {
				continue
			}
			scheme := s.SchemeOverride
			if scheme == "" {
				scheme = "http"
			}
			name := s.Name
			if name == "" {
				name = s.Container
			}
			if s.Instance != "" {
				name += " (" + s.Instance + ")"
			}
			out = append(out, wpTarget{Kind: webproxy.TargetService, Ref: s.ID, Name: name, Group: "Services", Scheme: scheme, Addr: s.IP, Port: port})
		}
	}
	for _, in := range system.WebProxyInstanceTargets() {
		out = append(out, wpTarget{Kind: webproxy.TargetInstance, Ref: in.Name, Name: in.Name, Group: "VMs & containers", Scheme: "http", Addr: in.IP, Port: 80})
	}
	out = append(out, wpTarget{Kind: webproxy.TargetPortal, Name: "ZNAS portal", Group: "This NAS", Scheme: "https", Port: system.WebProxyPortalPort})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	jsonOK(w, out)
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// HandleWebProxyTestTarget — POST /api/webproxy/targets/test {scheme, addr, port, skip_verify}
// Fetches the page once from the NAS: status, <title>, latency. An https
// certificate the proxy would refuse gives cert_untrusted (+ the status
// without the check).
func HandleWebProxyTestTarget(w http.ResponseWriter, r *http.Request) {
	var t webproxy.Target
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		jsonErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	a, err := netip.ParseAddr(strings.TrimSpace(t.Addr))
	if err != nil || !webproxy.ValidUpstreamAddr(a) {
		jsonErr(w, http.StatusBadRequest, "enter a valid target address")
		return
	}
	if t.Port < 1 || t.Port > 65535 || (t.Scheme != "http" && t.Scheme != "https") {
		jsonErr(w, http.StatusBadRequest, "enter a valid scheme and port")
		return
	}
	u := fmt.Sprintf("%s://%s/", t.Scheme, netip.AddrPortFrom(a, uint16(t.Port)))
	// Check the app's certificate the way nginx will (proxy_ssl_verify on,
	// public authorities, name = the target address) unless skip_verify.
	verify := t.Scheme == "https" && !t.SkipVerify
	start := time.Now()
	status, title, err := wpFetchTarget(u, !verify)
	if err != nil && verify {
		if why, ok := wpCertProblem(err); ok {
			out := map[string]any{"ok": false, "cert_untrusted": true, "error": why}
			if st, ti, err2 := wpFetchTarget(u, true); err2 == nil {
				out["status"], out["title"] = st, ti
			}
			jsonOK(w, out)
			return
		}
	}
	if err != nil {
		jsonOK(w, map[string]any{"ok": false, "error": "no answer: " + err.Error()})
		return
	}
	jsonOK(w, map[string]any{"ok": true, "status": status, "title": title, "ms": time.Since(start).Milliseconds()})
}

// wpFetchTarget fetches u once: status and page <title>.
func wpFetchTarget(u string, insecure bool) (int, string, error) {
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			DialContext:     (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // only when the admin chose not to verify, as nginx will
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	title := ""
	if m := reTitle.FindSubmatch(body); m != nil {
		title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
		if len(title) > 120 {
			title = title[:120]
		}
	}
	return resp.StatusCode, title, nil
}

// wpCertProblem explains a certificate verification failure in plain words.
func wpCertProblem(err error) (string, bool) {
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &ua):
		who := ""
		if ua.Cert != nil {
			who = ua.Cert.Issuer.CommonName
			if who == "" && len(ua.Cert.Issuer.Organization) > 0 {
				who = ua.Cert.Issuer.Organization[0]
			}
		}
		if who != "" {
			return "it is signed by “" + who + "”, not by a public authority", true
		}
		return "it is not signed by a public authority", true
	case errors.As(err, &he):
		names := ""
		if he.Certificate != nil {
			names = strings.Join(he.Certificate.DNSNames, ", ")
		}
		if names != "" {
			return "it is made for " + names + ", not for the address " + he.Host, true
		}
		return "it is not made for the address " + he.Host, true
	case errors.As(err, &ci):
		if ci.Reason == x509.Expired {
			return "it has expired or is not valid yet", true
		}
		return "it is not valid: " + ci.Error(), true
	}
	var ve *tls.CertificateVerificationError
	if errors.As(err, &ve) {
		return ve.Err.Error(), true
	}
	return "", false
}

// ── Certificates ─────────────────────────────────────────────────────────

// HandleWebProxyRenew — POST /api/webproxy/certs/{name}/renew
func HandleWebProxyRenew(w http.ResponseWriter, r *http.Request) {
	name := mux.Vars(r)["name"]
	c, err := webproxy.Load(wpConfig)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, n := range system.WebProxyCertNeeds(c) {
		if n.Name == name {
			need := n
			sess := MustSession(r)
			audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_cert", Target: "web proxy", Result: audit.ResultOK, Details: "renew " + name})
			j := startWPJob("Certificate "+strings.Join(n.Names, ", "), func(ctx context.Context, log func(string)) ([]string, error) {
				return nil, system.WebProxyIssue(ctx, wpConfig, need, log)
			})
			jsonOK(w, map[string]string{"job_id": j.ID})
			return
		}
	}
	jsonErr(w, http.StatusNotFound, "no such certificate")
}

// HandleWebProxyRebuild — POST /api/webproxy/rebuild: delete and re-create
// the container from the configuration (nothing in it needs keeping).
func HandleWebProxyRebuild(w http.ResponseWriter, r *http.Request) {
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_rebuild", Target: "web proxy", Result: audit.ResultOK})
	j := startWPJob("Rebuilding the proxy", func(ctx context.Context, log func(string)) ([]string, error) {
		system.WebProxyClearUserStopped(wpConfig)
		log("Removing the old proxy container…")
		if err := system.WebProxyDestroy(); err != nil {
			return nil, err
		}
		return system.WebProxySync(ctx, wpConfig, log)
	})
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyContainer — POST /api/webproxy/container/{action}
// action: stop | start | restart. A stop is kept (watchdog, configuration
// changes and host reboots leave the proxy stopped) until start or restart.
func HandleWebProxyContainer(w http.ResponseWriter, r *http.Request) {
	action := mux.Vars(r)["action"]
	var label string
	var fn func(ctx context.Context, log func(string)) ([]string, error)
	switch action {
	case "stop":
		label = "Stopping the proxy"
		fn = func(ctx context.Context, log func(string)) ([]string, error) {
			return nil, system.WebProxyStop(wpConfig, log)
		}
	case "start":
		label = "Starting the proxy"
		fn = func(ctx context.Context, log func(string)) ([]string, error) {
			return system.WebProxyStart(ctx, wpConfig, log)
		}
	case "restart":
		label = "Restarting the proxy"
		fn = func(ctx context.Context, log func(string)) ([]string, error) {
			return system.WebProxyRestart(ctx, wpConfig, log)
		}
	default:
		jsonErr(w, http.StatusBadRequest, "action must be stop, start or restart")
		return
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_" + action, Target: "web proxy", Result: audit.ResultOK})
	invalidateLiveAlerts()
	j := startWPJob(label, func(ctx context.Context, log func(string)) ([]string, error) {
		defer invalidateLiveAlerts()
		return fn(ctx, log)
	})
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyDigestSend — POST /api/webproxy/digest/send: e-mail the
// summary of the last 7 days now, to the e-mail alert recipients.
func HandleWebProxyDigestSend(w http.ResponseWriter, r *http.Request) {
	sess := MustSession(r)
	if err := system.WebProxySendDigest(wpConfig, time.Now()); err != nil {
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_digest_send", Target: "web proxy", Result: audit.ResultError, Details: err.Error()})
		jsonErr(w, http.StatusBadGateway, err.Error())
		return
	}
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_digest_send", Target: "web proxy", Result: audit.ResultOK})
	jsonOK(w, map[string]bool{"sent": true})
}

// HandleWebProxyUpdate — POST /api/webproxy/update: update nginx and the
// proxy container's packages now (the same as the nightly update).
func HandleWebProxyUpdate(w http.ResponseWriter, r *http.Request) {
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_update", Target: "web proxy", Result: audit.ResultOK})
	j := startWPJob("Updating the proxy", func(ctx context.Context, log func(string)) ([]string, error) {
		_, err := system.WebProxyUpdate(ctx, wpConfig, log)
		return nil, err
	})
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyRemovePortalCert — DELETE /api/webproxy/portal-certs/{fqdn}:
// stop issuing and renewing a ZNAS portal's certificate. Refused while this
// server's own portal uses it.
func HandleWebProxyRemovePortalCert(w http.ResponseWriter, r *http.Request) {
	fqdn := mux.Vars(r)["fqdn"]
	if wpAppCfg != nil && wpAppCfg.PortalACME != nil && wpAppCfg.PortalACME.FQDN == fqdn && wpAppCfg.PortalACME.Via == "" &&
		wpAppCfg.ActiveCertName == wpAppCfg.PortalACME.CertName {
		jsonErr(w, http.StatusConflict, "this portal uses that certificate: choose another one in Settings → Security first")
		return
	}
	if err := system.WebProxyRemovePortalCert(wpConfig, fqdn); err != nil {
		jsonErr(w, http.StatusNotFound, err.Error())
		return
	}
	sess := MustSession(r)
	audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: "webproxy_portal_cert_remove", Target: fqdn, Result: audit.ResultOK})
	jsonOK(w, map[string]bool{"ok": true})
}

// HandleWebProxyStatsLocation — POST /api/webproxy/stats-location {pool}
func HandleWebProxyStatsLocation(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Pool string `json:"pool"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Pool == "" {
		jsonErr(w, http.StatusBadRequest, "choose a pool")
		return
	}
	mp, err := system.WebProxySetStatsPool(b.Pool)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if old, err := webproxy.Load(wpConfig); err == nil {
		if err := system.WebProxyMoveStats(old.Settings.StatsDir, mp); err != nil {
			jsonErr(w, http.StatusInternalServerError, "moving the access logs: "+err.Error())
			return
		}
	}
	if _, err := wpMutate(r, "settings", func(c *webproxy.Config) (string, error) {
		c.Settings.StatsDir = mp
		return "statistics on " + mp, nil
	}); err != nil {
		wpErr(w, err)
		return
	}
	j := wpApplyJob("Statistics location")
	jsonOK(w, map[string]string{"job_id": j.ID, "stats_dir": mp})
}

// HandleWebProxyEnable — POST /api/webproxy/enable {pool}
// The Optional Features "Enable": keep the logs on <pool>/znas-webproxy,
// turn the feature on, create the proxy container.
func HandleWebProxyEnable(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Pool string `json:"pool"`
	}
	_ = json.NewDecoder(r.Body).Decode(&b)
	if !system.IncusInstalled() {
		jsonErr(w, http.StatusConflict, "the Web Proxy needs VMs & Containers: enable that feature first")
		return
	}
	statsDir := ""
	if b.Pool != "" {
		mp, err := system.WebProxySetStatsPool(b.Pool)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		statsDir = mp
		if old, err := webproxy.Load(wpConfig); err == nil {
			if err := system.WebProxyMoveStats(old.Settings.StatsDir, mp); err != nil {
				jsonErr(w, http.StatusInternalServerError, "moving the access logs: "+err.Error())
				return
			}
		}
	}
	if _, err := wpMutate(r, "enable", func(c *webproxy.Config) (string, error) {
		c.Enabled = true
		if statsDir != "" {
			c.Settings.StatsDir = statsDir
		}
		return "enabled the Web Proxy feature (logs on " + c.Settings.StatsDir + ")", nil
	}); err != nil {
		wpErr(w, err)
		return
	}
	system.WebProxyClearUserStopped(wpConfig)
	j := wpApplyJob("Enabling the Web Proxy")
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// HandleWebProxyDisable — POST /api/webproxy/disable
// Deletes the proxy container and hides the feature. Settings, certificates
// and logs are kept: enabling again creates a new container from them.
func HandleWebProxyDisable(w http.ResponseWriter, r *http.Request) {
	if _, err := wpMutate(r, "disable", func(c *webproxy.Config) (string, error) {
		c.Enabled = false
		return "disabled the Web Proxy feature", nil
	}); err != nil {
		wpErr(w, err)
		return
	}
	j := startWPJob("Disabling the Web Proxy", func(ctx context.Context, log func(string)) ([]string, error) {
		log("Deleting the proxy container…")
		_, err := system.WebProxySync(ctx, wpConfig, log)
		if err == nil {
			log("Web Proxy disabled and its container deleted. Settings and certificates are kept.")
		}
		return nil, err
	})
	jsonOK(w, map[string]string{"job_id": j.ID})
}

// wpFeatureOn reports whether the optional feature is enabled.
func wpFeatureOn() bool {
	c, err := webproxy.Load(wpConfig)
	return err == nil && c.Enabled
}

// wpFeatureOff reports whether the feature is known to be disabled (an
// unreadable configuration is not).
func wpFeatureOff() bool {
	c, err := webproxy.Load(wpConfig)
	return err == nil && !c.Enabled
}

// RegisterWebProxy wires the routes and starts the background work.
func RegisterWebProxy(r *mux.Router, configDir string, portalPort int) {
	wpConfig = configDir
	system.WebProxyPortalPort = portalPort
	// Everything but status/enable/disable/jobs exists only once the
	// optional feature is enabled (Requisites → Optional Features).
	gate := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !wpFeatureOn() {
				jsonErr(w, http.StatusConflict, "the Web Proxy is not enabled: Requisites → Optional Features")
				return
			}
			h(w, r)
		}
	}
	view := func(h http.HandlerFunc) http.Handler { return RequireAuth(RequireFirewallView(gate(h))) }
	admin := func(h http.HandlerFunc) http.Handler { return RequireAuth(RequireAdmin(gate(h))) }
	viewAlways := func(h http.HandlerFunc) http.Handler { return RequireAuth(RequireFirewallView(h)) }
	adminAlways := func(h http.HandlerFunc) http.Handler { return RequireAuth(RequireAdmin(h)) }
	r.Handle("/api/webproxy/enable", adminAlways(HandleWebProxyEnable)).Methods("POST")
	r.Handle("/api/webproxy/disable", adminAlways(HandleWebProxyDisable)).Methods("POST")
	r.Handle("/api/webproxy/status", viewAlways(HandleWebProxyStatus)).Methods("GET")
	r.Handle("/api/webproxy/targets", view(HandleWebProxyTargets)).Methods("GET")
	// Country list for access groups (built in; the Firewall is not needed).
	r.Handle("/api/webproxy/countries", view(func(w http.ResponseWriter, r *http.Request) { jsonOK(w, sdn.Countries) })).Methods("GET")
	r.Handle("/api/webproxy/fwgroups", view(func(w http.ResponseWriter, r *http.Request) {
		out := system.WebProxyFWGroups(wpConfig)
		if out == nil {
			out = []system.WebProxyFWGroup{}
		}
		jsonOK(w, out)
	})).Methods("GET")
	r.Handle("/api/webproxy/jobs/{id}", viewAlways(HandleWebProxyJob)).Methods("GET")
	r.Handle("/api/webproxy/settings", admin(HandleWebProxyPutSettings)).Methods("PUT")
	r.Handle("/api/webproxy/domains", admin(HandleWebProxySaveDomain)).Methods("POST")
	r.Handle("/api/webproxy/domains/test", admin(HandleWebProxyTestDomain)).Methods("POST")
	system.SetWebProxyConfigDir(configDir)
	r.Handle("/api/webproxy/listen", admin(func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, system.WebProxyListen(wpConfig))
	})).Methods("GET")
	r.Handle("/api/webproxy/local-dns", admin(func(w http.ResponseWriter, r *http.Request) {
		jsonOK(w, system.WebProxyLocalDNS(wpConfig))
	})).Methods("GET")
	r.Handle("/api/webproxy/domains/{name}", admin(HandleWebProxyDeleteDomain)).Methods("DELETE")
	r.Handle("/api/webproxy/hosts", admin(HandleWebProxySaveHost)).Methods("POST")
	r.Handle("/api/webproxy/hosts/{id}", admin(HandleWebProxyDeleteHost)).Methods("DELETE")
	r.Handle("/api/webproxy/groups", admin(HandleWebProxySaveGroup)).Methods("POST")
	r.Handle("/api/webproxy/groups/test", admin(HandleWebProxyTestGroup)).Methods("POST")
	r.Handle("/api/webproxy/groups/{id}", admin(HandleWebProxyDeleteGroup)).Methods("DELETE")
	r.Handle("/api/webproxy/targets/test", admin(HandleWebProxyTestTarget)).Methods("POST")
	r.Handle("/api/webproxy/certs/{name}/renew", admin(HandleWebProxyRenew)).Methods("POST")
	r.Handle("/api/webproxy/portal-certs/{fqdn}", admin(HandleWebProxyRemovePortalCert)).Methods("DELETE")
	r.Handle("/api/webproxy/rebuild", admin(HandleWebProxyRebuild)).Methods("POST")
	// Login page of "Login Screen" entries: called by nginx only (each
	// handler checks the container address and the shared key).
	r.HandleFunc("/wpauth/check", HandleWPAuthCheck).Methods("GET")
	r.HandleFunc("/wpauth/login", HandleWPAuthLogin).Methods("GET", "POST")
	r.HandleFunc("/wpauth/2fa", HandleWPAuth2FA).Methods("GET", "POST")
	r.HandleFunc("/wpauth/logout", HandleWPAuthLogout).Methods("GET")
	r.HandleFunc("/wpauth/qr.js", HandleWPAuthQR).Methods("GET")
	r.Handle("/api/webproxy/container/{action}", admin(HandleWebProxyContainer)).Methods("POST")
	r.Handle("/api/webproxy/update", admin(HandleWebProxyUpdate)).Methods("POST")
	r.Handle("/api/webproxy/digest/send", admin(HandleWebProxyDigestSend)).Methods("POST")
	r.Handle("/api/webproxy/stats-location", admin(HandleWebProxyStatsLocation)).Methods("POST")
	registerWebProxyUsers(r, admin)
	r.Handle("/api/webproxy/logins", view(HandleWebProxyLogins)).Methods("GET")
	registerWebProxyReport(r, view, admin)
	if c, err := webproxy.Load(configDir); err == nil && c.Enabled {
		system.SetWebProxyStatsDir(c.Settings.StatsDir) // location databases follow only an enabled feature
	}
	system.WebProxyAlert = func(key, subject, event, details string) {
		_ = alerts.Send(alerts.EventKey(key), subject, event, details)
	}
	system.WebProxyMail = alerts.SendHTMLEmail
	system.WebProxyDownAfter = webProxyDownAfter
	system.StartWebProxyRenewer(configDir)
	system.StartWebProxyWatchdog(configDir)
	system.StartWebProxyUpdater(configDir)
	system.StartWebProxyIngest(configDir)
}

// webProxyDownAfter reads the "target not answering" wait from the
// notification settings (the shortest among the targets that want it),
// cached for 30 s: the ingester asks on every failed request.
var (
	wpDownAfterMu   sync.Mutex
	wpDownAfterVal  time.Duration
	wpDownAfterRead time.Time
)

func webProxyDownAfter() time.Duration {
	wpDownAfterMu.Lock()
	defer wpDownAfterMu.Unlock()
	if !wpDownAfterRead.IsZero() && time.Since(wpDownAfterRead) < 30*time.Second {
		return wpDownAfterVal
	}
	wpDownAfterVal = 0
	if cfg, err := alerts.Load(); err == nil {
		if on, m := alerts.MinWPTargetDownMinutes(cfg); on {
			wpDownAfterVal = time.Duration(m) * time.Minute
		}
	}
	wpDownAfterRead = time.Now()
	return wpDownAfterVal
}
