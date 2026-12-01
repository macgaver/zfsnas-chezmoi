package handlers

// Settings → Security: Let's Encrypt certificates for the ZNAS portal,
// obtained through a Web Proxy — this server's, or an InterLink peer's when
// this server has none.
//
//   - GET  /api/certs/acme-options  names this portal can get ("<hostname>.<domain>")
//   - POST /api/certs/acme-use      request it, and switch only once received
//
// The certificate is renewed by the Web Proxy that issued it; this server
// takes each renewal (its own, or fetched from the peer) and switches without
// a restart. Before any switch, every InterLink peer is told the new
// certificate's fingerprint, so their pinned links keep working.
//
// Server-to-server endpoints (HMAC with the link's shared secret):
//   - POST /api/interlink/wp-portal/options   the domains a peer's Web Proxy offers
//   - POST /api/interlink/wp-portal/request   certify "<caller's hostname>.<domain>"
//   - POST /api/interlink/wp-portal/fetch     the issued pair (or its progress)
//   - POST /api/interlink/tls-announce        "my portal certificate is now <fp>"

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/audit"
	"zfsnas/internal/certgen"
	"zfsnas/internal/config"
	"zfsnas/internal/webproxy"
	"zfsnas/system"
)

// ── HMAC between servers ─────────────────────────────────────────────────

type wpPortalReq struct {
	FQDN        string `json:"fqdn,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Timestamp   int64  `json:"ts"`
	Nonce       string `json:"nonce"`
	HMAC        string `json:"hmac"`
}

func wpPortalHMAC(secret, action, subject string, ts int64, nonce string) string {
	key, _ := hex.DecodeString(secret)
	if len(key) == 0 {
		key = []byte(secret)
	}
	h := hmac.New(sha256.New, key)
	fmt.Fprintf(h, "wpportal|%s|%s|%d|%s", action, subject, ts, nonce)
	return hex.EncodeToString(h.Sum(nil))
}

// wpPortalPeer finds the link whose secret signed the request.
func wpPortalPeer(appCfg *config.AppConfig, r *http.Request, action string) (*wpPortalReq, *config.LinkedServer, error) {
	var req wpPortalReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		return nil, nil, errors.New("invalid request body")
	}
	age := time.Since(time.Unix(req.Timestamp, 0))
	if age > 60*time.Second || age < -30*time.Second {
		return nil, nil, errors.New("request timestamp out of range")
	}
	subject := req.FQDN
	if action == "announce" {
		subject = req.Fingerprint
	}
	if len(req.Nonce) < 8 || len(req.Nonce) > 128 {
		return nil, nil, errors.New("invalid nonce")
	}
	interlinkMu.Lock()
	defer interlinkMu.Unlock()
	for i := range appCfg.InterLink {
		ls := &appCfg.InterLink[i]
		if hmac.Equal([]byte(wpPortalHMAC(ls.SharedSecret, action, subject, req.Timestamp, req.Nonce)), []byte(req.HMAC)) {
			if !wpPortalNonceFresh(ls.ID+"|"+req.Nonce, time.Now()) {
				return nil, nil, errors.New("request already used")
			}
			return &req, ls, nil
		}
	}
	return nil, nil, errors.New("invalid HMAC")
}

var (
	wpPortalNonces   = map[string]time.Time{}
	wpPortalNoncesMu sync.Mutex
)

// wpPortalNonceFresh records a signed call's nonce: a captured call cannot
// be played again within its time window (kept 2 minutes, longer than
// the window).
func wpPortalNonceFresh(key string, now time.Time) bool {
	wpPortalNoncesMu.Lock()
	defer wpPortalNoncesMu.Unlock()
	for k, t := range wpPortalNonces {
		if now.Sub(t) > 2*time.Minute {
			delete(wpPortalNonces, k)
		}
	}
	if _, seen := wpPortalNonces[key]; seen {
		return false
	}
	wpPortalNonces[key] = now
	return true
}

// wpPortalCall makes a signed call to a peer (its pinned certificate).
func wpPortalCall(ctx context.Context, ls config.LinkedServer, action, subject string, out any) error {
	nonce := wpRand(12)
	ts := time.Now().Unix()
	body := wpPortalReq{Timestamp: ts, Nonce: nonce, HMAC: wpPortalHMAC(ls.SharedSecret, action, subject, ts, nonce)}
	if action == "announce" {
		body.Fingerprint = subject
	} else {
		body.FQDN = subject
	}
	b, _ := json.Marshal(body)
	path := "/api/interlink/wp-portal/" + action
	if action == "announce" {
		path = "/api/interlink/tls-announce"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(ls.URL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := system.InterlinkClientForRelay(ls.TLSFingerprint).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return errors.New("that server's ZNAS version does not offer this yet: update it")
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(rb, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

// ── Peer side (the server that has the Web Proxy) ───────────────────────

type wpPortalOptionsResp struct {
	Enabled  bool                      `json:"enabled"`
	Hostname string                    `json:"hostname"`
	Domains  []system.PortalCertOption `json:"domains"` // FQDN filled for the caller
}

// HandleWPPortalOptions — POST /api/interlink/wp-portal/options
func HandleWPPortalOptions(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, ls, err := wpPortalPeer(appCfg, r, "options")
		if err != nil {
			jsonErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		host, _ := os.Hostname()
		resp := wpPortalOptionsResp{Hostname: host, Domains: []system.PortalCertOption{}}
		if opts := system.WebProxyPortalOptions(wpConfig, ls.Hostname); opts != nil {
			resp.Enabled, resp.Domains = true, opts
		}
		jsonOK(w, resp)
	}
}

// wpPortalNameOK: a peer may only ask for "<its own hostname>.<our domain>".
func wpPortalNameOK(peerHostname, fqdn string) bool {
	for _, o := range system.WebProxyPortalOptions(wpConfig, peerHostname) {
		if o.FQDN == fqdn {
			return true
		}
	}
	return false
}

// HandleWPPortalRequest — POST /api/interlink/wp-portal/request
func HandleWPPortalRequest(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ls, err := wpPortalPeer(appCfg, r, "request")
		if err != nil {
			jsonErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		if !wpPortalNameOK(ls.Hostname, req.FQDN) {
			jsonErr(w, http.StatusForbidden, fmt.Sprintf("%s is not a name this server certifies for %s (names start with %q)", req.FQDN, ls.Hostname, system.PortalHostLabel(ls.Hostname)))
			return
		}
		if err := system.WebProxyAddPortalCert(wpConfig, req.FQDN, ls.ID, ls.Hostname); err != nil {
			jsonErr(w, http.StatusConflict, err.Error())
			return
		}
		audit.Log(audit.Entry{User: "interlink:" + ls.Hostname, Role: "peer", Action: "webproxy_portal_cert", Target: req.FQDN, Result: audit.ResultOK, Details: "certificate requested for the portal of " + ls.Hostname})
		wpPortalIssueAsync(req.FQDN)
		jsonOK(w, map[string]string{"status": "requested"})
	}
}

type wpPortalFetchResp struct {
	Status   string    `json:"status"` // ready | pending | error
	Error    string    `json:"error,omitempty"`
	CertPEM  string    `json:"cert_pem,omitempty"`
	KeyPEM   string    `json:"key_pem,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
}

// HandleWPPortalFetch — POST /api/interlink/wp-portal/fetch
func HandleWPPortalFetch(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ls, err := wpPortalPeer(appCfg, r, "fetch")
		if err != nil {
			jsonErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		c, err := webproxy.Load(wpConfig)
		if err != nil || !c.Enabled {
			jsonErr(w, http.StatusConflict, "the Web Proxy is not enabled on this server")
			return
		}
		pc := c.PortalCertFor(req.FQDN)
		if pc == nil || pc.For != ls.ID {
			jsonErr(w, http.StatusForbidden, "this server holds no certificate of "+req.FQDN+" for you")
			return
		}
		jsonOK(w, wpPortalFetchLocal(req.FQDN, true))
		system.WebProxyPortalCertTouch(wpConfig, req.FQDN)
	}
}

// wpPortalFetchLocal reads a portal certificate's state from this server's
// Web Proxy.
func wpPortalFetchLocal(fqdn string, withKey bool) wpPortalFetchResp {
	crt, key, leaf := system.WebProxyPortalCertPEM(wpConfig, fqdn)
	st := system.WebProxyPortalCertState(wpConfig, fqdn)
	switch {
	case leaf != nil && time.Now().Before(leaf.NotAfter):
		out := wpPortalFetchResp{Status: "ready", CertPEM: string(crt), NotAfter: leaf.NotAfter}
		if withKey {
			out.KeyPEM = string(key)
		}
		return out
	case st.LastError != "" && !st.Running:
		return wpPortalFetchResp{Status: "error", Error: st.LastError}
	default:
		return wpPortalFetchResp{Status: "pending"}
	}
}

var (
	wpPortalIssuing   = map[string]bool{}
	wpPortalIssuingMu sync.Mutex
)

// wpPortalIssueAsync issues a portal certificate now unless it is valid or
// already being issued.
func wpPortalIssueAsync(fqdn string) {
	if crt, _, leaf := system.WebProxyPortalCertPEM(wpConfig, fqdn); crt != nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
		return
	}
	wpPortalIssuingMu.Lock()
	if wpPortalIssuing[fqdn] {
		wpPortalIssuingMu.Unlock()
		return
	}
	wpPortalIssuing[fqdn] = true
	wpPortalIssuingMu.Unlock()
	go func() {
		defer func() { wpPortalIssuingMu.Lock(); delete(wpPortalIssuing, fqdn); wpPortalIssuingMu.Unlock() }()
		need, ok := system.WebProxyPortalCertNeed(wpConfig, fqdn)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		if err := system.WebProxyIssue(ctx, wpConfig, need, nil); err != nil {
			log.Printf("[portal-cert] %s: %v", fqdn, err)
		}
	}()
}

// ── Pins: accepting a peer's new certificate ─────────────────────────────

// syncPinGroups loads every link's accepted fingerprints.
func syncPinGroups(appCfg *config.AppConfig) {
	interlinkMu.Lock()
	groups := make([][]string, 0, len(appCfg.InterLink))
	for _, ls := range appCfg.InterLink {
		groups = append(groups, append([]string{ls.TLSFingerprint}, ls.TLSFingerprintAlt...))
	}
	interlinkMu.Unlock()
	system.SetPinGroups(groups)
}

// promoteSeenPin makes the certificate a peer was seen presenting its pin,
// when that certificate is one it announced (an alternate of this link).
// The previous pin stays an alternate. Returns whether it changed.
func promoteSeenPin(appCfg *config.AppConfig, linkID, live string) bool {
	if live == "" {
		return false
	}
	interlinkMu.Lock()
	var ls *config.LinkedServer
	for i := range appCfg.InterLink {
		if appCfg.InterLink[i].ID == linkID {
			ls = &appCfg.InterLink[i]
		}
	}
	if ls == nil || ls.TLSFingerprint == live || !slices.Contains(ls.TLSFingerprintAlt, live) {
		interlinkMu.Unlock()
		return false
	}
	alt := []string{ls.TLSFingerprint}
	for _, a := range ls.TLSFingerprintAlt {
		if a != live && a != ls.TLSFingerprint && len(alt) < 3 {
			alt = append(alt, a)
		}
	}
	ls.TLSFingerprint, ls.TLSFingerprintAlt = live, alt
	host := ls.Hostname
	err := config.SaveAppConfig(appCfg)
	interlinkMu.Unlock()
	if err != nil {
		log.Printf("[interlink] saving the new certificate pin of %s: %v", host, err)
		return false
	}
	syncPinGroups(appCfg)
	statusCacheMu.Lock()
	delete(statusCache, linkID)
	statusCacheMu.Unlock()
	audit.Log(audit.Entry{User: "system", Role: "system", Action: audit.ActionInterlinkLinked, Target: host, Result: audit.ResultOK, Details: "now pinned to the announced certificate it presents: " + live})
	return true
}

// promoteSeenPins checks every link's live certificate (hourly).
func promoteSeenPins(appCfg *config.AppConfig) {
	interlinkMu.Lock()
	type l struct{ id, url string }
	var todo []l
	for _, ls := range appCfg.InterLink {
		if len(ls.TLSFingerprintAlt) > 0 {
			todo = append(todo, l{ls.ID, ls.URL})
		}
	}
	interlinkMu.Unlock()
	for _, x := range todo {
		promoteSeenPin(appCfg, x.id, system.CaptureTLSFingerprint(x.url))
	}
}

// HandleTLSAnnounce — POST /api/interlink/tls-announce: a peer's portal now
// uses (or is about to use) another certificate. Its previous ones stay
// accepted.
func HandleTLSAnnounce(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ls, err := wpPortalPeer(appCfg, r, "announce")
		if err != nil {
			jsonErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		fp := strings.ToLower(req.Fingerprint)
		if len(fp) != 64 || strings.Trim(fp, "0123456789abcdef") != "" {
			jsonErr(w, http.StatusBadRequest, "invalid fingerprint")
			return
		}
		interlinkMu.Lock()
		// A fingerprint another link already uses is refused: a peer can
		// never make this server accept its certificate for someone else.
		for _, o := range appCfg.InterLink {
			if o.ID == ls.ID {
				continue
			}
			if o.TLSFingerprint == fp || slices.Contains(o.TLSFingerprintAlt, fp) {
				interlinkMu.Unlock()
				jsonErr(w, http.StatusConflict, "this certificate belongs to another linked server")
				return
			}
		}
		// Only added as an alternate: the pin itself moves to it once this
		// server has seen the peer present it (promoteSeenPin).
		changed := ls.TLSFingerprint != fp && !slices.Contains(ls.TLSFingerprintAlt, fp)
		if changed {
			alt := []string{fp}
			for _, a := range ls.TLSFingerprintAlt {
				if a != fp && a != ls.TLSFingerprint && len(alt) < 3 {
					alt = append(alt, a)
				}
			}
			ls.TLSFingerprintAlt = alt
		}
		host := ls.Hostname
		var saveErr error
		if changed {
			saveErr = config.SaveAppConfig(appCfg)
		}
		interlinkMu.Unlock()
		if saveErr != nil {
			jsonErr(w, http.StatusInternalServerError, "could not save")
			return
		}
		syncPinGroups(appCfg)
		if changed {
			statusCacheMu.Lock()
			delete(statusCache, ls.ID)
			statusCacheMu.Unlock()
			audit.Log(audit.Entry{User: "interlink:" + host, Role: "peer", Action: audit.ActionInterlinkLinked, Target: host, Result: audit.ResultOK, Details: "new TLS certificate announced: " + fp})
		}
		jsonOK(w, map[string]bool{"ok": true})
	}
}

// announceTLS tells every peer our portal's new certificate fingerprint.
// Returns the peers that could not be told (they can repair from InterLink).
func announceTLS(appCfg *config.AppConfig, fp string, logFn func(string)) []string {
	interlinkMu.Lock()
	links := append([]config.LinkedServer(nil), appCfg.InterLink...)
	interlinkMu.Unlock()
	var failed []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ls := range links {
		wg.Add(1)
		go func(ls config.LinkedServer) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := wpPortalCall(ctx, ls, "announce", fp, nil); err != nil {
				mu.Lock()
				failed = append(failed, ls.Hostname+" ("+err.Error()+")")
				mu.Unlock()
			} else if logFn != nil {
				logFn("Told " + ls.Hostname + " about the new certificate.")
			}
		}(ls)
	}
	wg.Wait()
	return failed
}

// ── This server's portal ─────────────────────────────────────────────────

type portalCertOptionView struct {
	system.PortalCertOption
	Via     string `json:"via"`      // "" = this server; else link ID
	ViaName string `json:"via_name"` // "this server" or the peer's host name
	InUse   bool   `json:"in_use"`
}

// HandlePortalACMEOptions — GET /api/certs/acme-options
func HandlePortalACMEOptions(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _ := os.Hostname()
		cur := appCfg.PortalACME
		inUse := func(fqdn, via string) bool {
			return cur != nil && cur.FQDN == fqdn && cur.Via == via && appCfg.ActiveCertName == cur.CertName
		}
		out := []portalCertOptionView{}
		for _, o := range system.WebProxyPortalOptions(wpConfig, host) {
			out = append(out, portalCertOptionView{PortalCertOption: o, ViaName: "this server", InUse: inUse(o.FQDN, "")})
		}
		// Peers with a Web Proxy (asked in parallel; slow or old ones skipped).
		interlinkMu.Lock()
		links := append([]config.LinkedServer(nil), appCfg.InterLink...)
		interlinkMu.Unlock()
		var mu sync.Mutex
		var wg sync.WaitGroup
		var unreachable []string
		for _, ls := range links {
			wg.Add(1)
			go func(ls config.LinkedServer) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
				defer cancel()
				var resp wpPortalOptionsResp
				if err := wpPortalCall(ctx, ls, "options", "", &resp); err != nil {
					mu.Lock()
					unreachable = append(unreachable, ls.Hostname)
					mu.Unlock()
					return
				}
				if !resp.Enabled {
					return
				}
				mu.Lock()
				for _, o := range resp.Domains {
					out = append(out, portalCertOptionView{PortalCertOption: o, Via: ls.ID, ViaName: ls.Hostname, InUse: inUse(o.FQDN, ls.ID)})
				}
				mu.Unlock()
			}(ls)
		}
		wg.Wait()
		jsonOK(w, map[string]any{"options": out, "current": cur, "hostname": host, "unreachable": unreachable, "port": appCfg.Port})
	}
}

// HandlePortalACMEUse — POST /api/certs/acme-use {fqdn, via}: request the
// certificate and switch the portal to it once received (a job).
func HandlePortalACMEUse(appCfg *config.AppConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			FQDN string `json:"fqdn"`
			Via  string `json:"via"`
		}
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.FQDN == "" {
			jsonErr(w, http.StatusBadRequest, "fqdn is required")
			return
		}
		host, _ := os.Hostname()
		var ls *config.LinkedServer
		if b.Via == "" {
			ok := false
			for _, o := range system.WebProxyPortalOptions(wpConfig, host) {
				ok = ok || o.FQDN == b.FQDN
			}
			if !ok {
				jsonErr(w, http.StatusBadRequest, "this server's Web Proxy does not offer "+b.FQDN)
				return
			}
		} else if ls = interlinkByID(appCfg, b.Via); ls == nil {
			jsonErr(w, http.StatusNotFound, "linked server not found")
			return
		}
		sess := MustSession(r)
		audit.Log(audit.Entry{User: sess.Username, Role: sess.Role, Action: audit.ActionUpdateSettings, Target: "cert:" + b.FQDN, Result: audit.ResultOK, Details: "Let's Encrypt certificate requested for the portal"})
		j := startWPJob("Certificate "+b.FQDN, func(ctx context.Context, logf func(string)) ([]string, error) {
			var crt, key []byte
			var err error
			if ls == nil {
				crt, key, err = portalCertLocal(ctx, b.FQDN, host, logf)
			} else {
				crt, key, err = portalCertRemote(ctx, *ls, b.FQDN, logf)
			}
			if err != nil {
				return nil, err
			}
			return installPortalCert(appCfg, b.FQDN, b.Via, crt, key, logf)
		})
		jsonOK(w, map[string]string{"job_id": j.ID})
	}
}

// portalCertLocal certifies the name with this server's Web Proxy.
func portalCertLocal(ctx context.Context, fqdn, host string, logf func(string)) ([]byte, []byte, error) {
	if err := system.WebProxyAddPortalCert(wpConfig, fqdn, "", host); err != nil {
		return nil, nil, err
	}
	if crt, key, leaf := system.WebProxyPortalCertPEM(wpConfig, fqdn); crt != nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
		logf("A valid certificate for " + fqdn + " is already here.")
		return crt, key, nil
	}
	need, ok := system.WebProxyPortalCertNeed(wpConfig, fqdn)
	if !ok {
		return nil, nil, errors.New("no certificate can be requested for " + fqdn)
	}
	logf("Requesting a certificate for " + fqdn + " from Let's Encrypt…")
	if err := system.WebProxyIssue(ctx, wpConfig, need, logf); err != nil {
		return nil, nil, fmt.Errorf("the certificate was not received (%v): the portal keeps its current certificate", err)
	}
	crt, key, leaf := system.WebProxyPortalCertPEM(wpConfig, fqdn)
	if leaf == nil {
		return nil, nil, errors.New("the certificate was not received: the portal keeps its current certificate")
	}
	return crt, key, nil
}

// portalCertRemote asks the peer's Web Proxy and waits for the certificate.
func portalCertRemote(ctx context.Context, ls config.LinkedServer, fqdn string, logf func(string)) ([]byte, []byte, error) {
	logf("Asking " + ls.Hostname + " to request a certificate for " + fqdn + "…")
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := wpPortalCall(cctx, ls, "request", fqdn, nil)
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("%s refused: %v", ls.Hostname, err)
	}
	logf("Waiting for Let's Encrypt (usually under 2 minutes)…")
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		var resp wpPortalFetchResp
		fctx, fcancel := context.WithTimeout(ctx, 20*time.Second)
		err := wpPortalCall(fctx, ls, "fetch", fqdn, &resp)
		fcancel()
		switch {
		case err != nil:
			logf("Could not reach " + ls.Hostname + " (" + err.Error() + "), retrying…")
		case resp.Status == "ready":
			logf("Certificate received from " + ls.Hostname + ".")
			return []byte(resp.CertPEM), []byte(resp.KeyPEM), nil
		case resp.Status == "error":
			return nil, nil, fmt.Errorf("the certificate was not received (%s): the portal keeps its current certificate", resp.Error)
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
	return nil, nil, errors.New("no certificate after 15 minutes: the portal keeps its current certificate")
}

func portalCertFileName(fqdn string) string {
	n := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(fqdn))
	n = "le-" + strings.Trim(n, "-")
	if len(n) > 39 {
		n = strings.TrimRight(n[:39], "-")
	}
	return n
}

func pemLeaf(certPEM []byte) (*x509.Certificate, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return nil, errors.New("no certificate in the answer")
	}
	return x509.ParseCertificate(b.Bytes)
}

var portalInstallMu sync.Mutex

// installPortalCert stores the pair, tells the peers its fingerprint, then
// switches the portal to it — no restart.
func installPortalCert(appCfg *config.AppConfig, fqdn, via string, crt, key []byte, logf func(string)) ([]string, error) {
	portalInstallMu.Lock()
	defer portalInstallMu.Unlock()
	leaf, err := pemLeaf(crt)
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(fqdn); err != nil {
		return nil, fmt.Errorf("the certificate does not cover %s", fqdn)
	}
	name := portalCertFileName(fqdn)
	certsDir := filepath.Join(appCfg.ConfigDir, "certs")
	if err := certgen.ImportCert(certsDir, name, crt, key); err != nil {
		return nil, fmt.Errorf("the certificate and its key do not match: %w", err)
	}
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	var warns []string
	if failed := announceTLS(appCfg, fp, logf); len(failed) > 0 {
		warns = append(warns, "Could not tell "+strings.Join(failed, ", ")+" about the new certificate: repair the link from InterLink if it shows a certificate warning.")
	}
	if certgen.Portal != nil {
		if err := certgen.Portal.Switch(filepath.Join(certsDir, name+".crt"), filepath.Join(certsDir, name+".key")); err != nil {
			return warns, fmt.Errorf("switching the portal certificate: %w", err)
		}
	}
	appCfg.ActiveCertName = name
	appCfg.PendingCertRestart = false
	now := time.Now()
	appCfg.PortalACME = &config.PortalACMECert{FQDN: fqdn, Via: via, CertName: name, Since: now, Checked: now}
	if err := config.SaveAppConfig(appCfg); err != nil {
		return warns, err
	}
	if logf != nil {
		logf(fmt.Sprintf("The portal now uses the certificate for %s (valid until %s). Open it at https://%s:%d", fqdn, leaf.NotAfter.Format("Jan 2, 2006"), fqdn, appCfg.Port))
	}
	return warns, nil
}

// ── Keeping it up to date ────────────────────────────────────────────────

var (
	portalACMEOnce sync.Once
	wpAppCfg       *config.AppConfig // the portal configuration (set at start)
)

// StartPortalACMESync loads the InterLink pins, then every hour takes a
// renewed portal certificate (this server's Web Proxy, or the peer's) and
// once a day re-announces the current fingerprint to peers that missed it.
func StartPortalACMESync(appCfg *config.AppConfig) {
	wpAppCfg = appCfg
	syncPinGroups(appCfg)
	portalACMEOnce.Do(func() {
		go func() {
			time.Sleep(2 * time.Minute)
			var lastAnnounce time.Time
			for {
				portalACMERefresh(appCfg)
				promoteSeenPins(appCfg)
				if time.Since(lastAnnounce) > 24*time.Hour && appCfg.PortalACME != nil {
					lastAnnounce = time.Now()
					if crt, _ := certgen.Portal.Files(); crt != "" {
						if b, err := os.ReadFile(crt); err == nil {
							if leaf, err := pemLeaf(b); err == nil {
								sum := sha256.Sum256(leaf.Raw)
								announceTLS(appCfg, hex.EncodeToString(sum[:]), nil)
							}
						}
					}
				}
				time.Sleep(time.Hour)
			}
		}()
	})
}

// portalCertReplaces: the offered certificate is newer than the installed
// one, or names other names (the issuer moved this portal to the domain's
// wildcard, or back to its own certificate).
func portalCertReplaces(got, have *x509.Certificate) bool {
	if got == nil || time.Now().After(got.NotAfter) {
		return false
	}
	if have == nil || got.NotAfter.After(have.NotAfter) {
		return true
	}
	a, b := append([]string(nil), got.DNSNames...), append([]string(nil), have.DNSNames...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") != strings.Join(b, ",")
}

// portalACMERefresh installs a newer certificate when one exists.
func portalACMERefresh(appCfg *config.AppConfig) {
	cur := appCfg.PortalACME
	if cur == nil || appCfg.ActiveCertName != cur.CertName || certgen.Portal == nil {
		return // not in use any more (another certificate was chosen)
	}
	installed, err := os.ReadFile(filepath.Join(appCfg.ConfigDir, "certs", cur.CertName+".crt"))
	var have *x509.Certificate
	if err == nil {
		have, _ = pemLeaf(installed)
	}
	var crt, key []byte
	if cur.Via == "" {
		var leaf *x509.Certificate
		crt, key, leaf = system.WebProxyPortalCertPEM(wpConfig, cur.FQDN)
		if leaf == nil || !portalCertReplaces(leaf, have) {
			cur.Checked = time.Now()
			return
		}
	} else {
		ls := interlinkByID(appCfg, cur.Via)
		if ls == nil {
			cur.Error = "the server that issues this certificate is no longer linked"
			return
		}
		var resp wpPortalFetchResp
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := wpPortalCall(ctx, *ls, "fetch", cur.FQDN, &resp)
		cancel()
		cur.Checked = time.Now()
		if err != nil || resp.Status != "ready" {
			if err != nil {
				cur.Error = err.Error()
			} else {
				cur.Error = resp.Error
			}
			return
		}
		got, _ := pemLeaf([]byte(resp.CertPEM))
		if got == nil || !portalCertReplaces(got, have) {
			cur.Error = ""
			return
		}
		crt, key = []byte(resp.CertPEM), []byte(resp.KeyPEM)
	}
	if _, err := installPortalCert(appCfg, cur.FQDN, cur.Via, crt, key, func(s string) { log.Printf("[portal-cert] %s", s) }); err != nil {
		log.Printf("[portal-cert] renewal of %s not installed: %v", cur.FQDN, err)
		if appCfg.PortalACME != nil {
			appCfg.PortalACME.Error = err.Error()
		}
	}
}
