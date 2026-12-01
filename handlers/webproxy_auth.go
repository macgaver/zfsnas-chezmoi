package handlers

// The Web Proxy login page ("Login Screen" entries of access groups).
//
// nginx in the proxy container forwards /__auth/* of an address to the
// portal's /wpauth/*, and asks /wpauth/check before every request of an
// address that has a login page. These endpoints answer only requests that
// come from the container's address with the shared key; anything else gets
// a plain 404. The pages carry no product name, logo or portal link: only
// the address being opened and the backdrop.

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zfsnas/internal/totp"
	"zfsnas/internal/webproxy"
	"zfsnas/system"
)

const (
	wpCookieSession = "__Host-pxs" // signed-in session
	wpCookiePending = "__Host-pxp" // waiting for the 2FA code
	wpCookieCSRF    = "__Host-pxc"
)

// wpAuthStatic gives the page the backdrop and the QR code script.
var wpAuthStatic fs.FS

// wpAuthReq is a request that passed the guard.
type wpAuthReq struct {
	c    *webproxy.Config
	host *webproxy.Host
	ip   string // the visitor (from nginx)
	ua   string
}

// wpAuthGuard accepts only requests from the proxy container with the key.
func wpAuthGuard(r *http.Request) (*wpAuthReq, bool) {
	c, err := webproxy.Load(wpConfig)
	if err != nil || !c.Enabled {
		return nil, false
	}
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	pa, err1 := netip.ParseAddr(peer)
	ca, err2 := netip.ParseAddr(system.WebProxyContainerAddr())
	if err1 != nil || err2 != nil || pa.Unmap() != ca.Unmap() {
		return nil, false
	}
	if !system.WebProxyAuthKeyOK(wpConfig, r.Header.Get("X-Wpauth-Key")) {
		return nil, false
	}
	h := c.HostByID(r.Header.Get("X-Wpauth-Host"))
	if h == nil || !h.Enabled || !c.HostLoginPage(*h) {
		return nil, false
	}
	ip := r.Header.Get("X-Real-IP")
	if a, err := netip.ParseAddr(ip); err == nil {
		ip = a.Unmap().String()
	} else {
		ip = ""
	}
	ua := r.Header.Get("User-Agent")
	if len(ua) > 300 {
		ua = ua[:300]
	}
	return &wpAuthReq{c: c, host: h, ip: ip, ua: ua}, true
}

// ── Throttle (home addresses are never banned: cap them here) ────────────

var (
	wpThrMu sync.Mutex
	wpThr   = map[string][]time.Time{}
)

const wpThrMax = 20 // failures per 10 minutes per address

func wpThrottled(ip string) bool {
	wpThrMu.Lock()
	defer wpThrMu.Unlock()
	keep := wpThr[ip][:0]
	for _, t := range wpThr[ip] {
		if time.Since(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	wpThr[ip] = keep
	if len(keep) == 0 {
		delete(wpThr, ip)
	}
	return len(keep) >= wpThrMax
}

func wpThrFail(ip string) {
	wpThrMu.Lock()
	wpThr[ip] = append(wpThr[ip], time.Now())
	if len(wpThr) > 10000 { // bounded under a spray
		wpThr = map[string][]time.Time{}
	}
	wpThrMu.Unlock()
}

// ── Handlers ─────────────────────────────────────────────────────────────

// HandleWPAuthCheck — GET /wpauth/check (nginx auth_request).
func HandleWPAuthCheck(w http.ResponseWriter, r *http.Request) {
	a, ok := wpAuthGuard(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("X-Wpauth-Need") != webproxy.ActionForm {
		w.WriteHeader(http.StatusNoContent) // this visitor's entry is not "Login Screen"
		return
	}
	if ck, err := r.Cookie(wpCookieSession); err == nil {
		if user, ok := system.WebProxyCheckSession(wpConfig, a.c, ck.Value, a.host.ID); ok {
			w.Header().Set("X-Wpauth-User", user)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	w.WriteHeader(http.StatusUnauthorized)
}

// HandleWPAuthLogin — GET/POST /wpauth/login
func HandleWPAuthLogin(w http.ResponseWriter, r *http.Request) {
	a, ok := wpAuthGuard(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		rd := wpRedirect(strings.TrimPrefix(r.URL.RawQuery, "rd="))
		if ck, err := r.Cookie(wpCookieSession); err == nil {
			if _, ok := system.WebProxyCheckSession(wpConfig, a.c, ck.Value, a.host.ID); ok {
				http.Redirect(w, r, rd, http.StatusFound)
				return
			}
		}
		wpAuthPage(w, r, a, http.StatusOK, wpPage{Step: "password", RD: rd})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil || !wpCSRFOK(r) {
		wpAuthPage(w, r, a, http.StatusBadRequest, wpPage{Step: "password", RD: "/", Error: "The page expired. Please try again."})
		return
	}
	rd := wpRedirect(r.PostForm.Get("rd"))
	name := strings.ToLower(strings.TrimSpace(r.PostForm.Get("username")))
	pass := r.PostForm.Get("password")
	ev := system.WPLoginEvent{Time: time.Now(), Host: a.host.ID, User: wpLogName(name), IP: a.ip, UA: a.ua}
	bad := wpPage{Step: "password", RD: rd, User: name, Error: "Wrong user name or password."}
	if wpThrottled(a.ip) {
		ev.Result = system.WPLoginThrottled
		system.WebProxyLoginEvent(wpConfig, ev)
		bad.Error = "Too many attempts. Wait a few minutes and try again."
		wpAuthPage(w, r, a, http.StatusTooManyRequests, bad)
		return
	}
	u := a.c.UserByName(name)
	switch {
	case u == nil:
		webproxy.CheckPassword(pass, wpDummyHash) // same time as a real check
		ev.Result = system.WPLoginUnknown
	case !webproxy.CheckPassword(pass, u.Hash):
		ev.Result = system.WPLoginPassword
	case !u.MayOpen(a.host.ID):
		ev.Result = system.WPLoginNoAccess // right password; not revealed to the visitor
	}
	if ev.Result != "" {
		wpThrFail(a.ip)
		system.WebProxyLoginEvent(wpConfig, ev)
		wpAuthPage(w, r, a, http.StatusUnauthorized, bad)
		return
	}
	if !u.Require2FA {
		ev.Result = system.WPLoginOK
		system.WebProxyLoginEvent(wpConfig, ev)
		wpStartSession(w, r, a, u.Username, false, rd)
		return
	}
	// Password accepted: the code comes next (or its set-up on first login).
	p := system.WPPending{User: u.Username, Host: a.host.ID, IP: a.ip}
	page := wpPage{Step: "code", RD: rd, User: u.Username}
	if system.WebProxyTOTPSecret(wpConfig, u) == "" {
		sec, err := system.WebProxyNewTOTPSecret()
		if err != nil {
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
		p.Secret = sec
		page.Step, page.Secret = "enroll", sec
		page.OTPURI = totp.OTPAuthURI(sec, u.Username, a.host.FQDN)
	}
	tok := system.WebProxyNewPending(p)
	http.SetCookie(w, wpCookie(wpCookiePending, tok, 300))
	ev.Result = system.WPLoginCodeAsked
	system.WebProxyLoginEvent(wpConfig, ev)
	wpAuthPage(w, r, a, http.StatusOK, page)
}

// HandleWPAuth2FA — POST /wpauth/2fa
func HandleWPAuth2FA(w http.ResponseWriter, r *http.Request) {
	a, ok := wpAuthGuard(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Redirect(w, r, webproxy.AuthPath+"login", http.StatusFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	_ = r.ParseForm()
	rd := wpRedirect(r.PostForm.Get("rd"))
	ck, err := r.Cookie(wpCookiePending)
	var p system.WPPending
	if err == nil {
		p, ok = system.WebProxyPending(ck.Value, a.host.ID)
	}
	if err != nil || !ok || !wpCSRFOK(r) {
		ev := system.WPLoginEvent{Time: time.Now(), Host: a.host.ID, IP: a.ip, UA: a.ua, Result: system.WPLoginCodeExpire}
		system.WebProxyLoginEvent(wpConfig, ev)
		wpAuthPage(w, r, a, http.StatusUnauthorized, wpPage{Step: "password", RD: rd, Error: "That took too long. Please sign in again."})
		return
	}
	u := a.c.UserByName(p.User)
	if u == nil || !u.MayOpen(a.host.ID) {
		system.WebProxyPendingDone(ck.Value)
		wpAuthPage(w, r, a, http.StatusUnauthorized, wpPage{Step: "password", RD: rd, Error: "Wrong user name or password."})
		return
	}
	secret := p.Secret
	if secret == "" {
		secret = system.WebProxyTOTPSecret(wpConfig, u)
	}
	code := strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return c
		}
		return -1
	}, r.PostForm.Get("code"))
	ev := system.WPLoginEvent{Time: time.Now(), Host: a.host.ID, User: u.Username, IP: a.ip, UA: a.ua}
	if secret == "" || !totp.Verify(secret, code) {
		ev.Result = system.WPLoginBad2FA
		wpThrFail(a.ip)
		system.WebProxyLoginEvent(wpConfig, ev)
		if !system.WebProxyPendingFail(ck.Value) {
			http.SetCookie(w, wpCookie(wpCookiePending, "", -1))
			wpAuthPage(w, r, a, http.StatusUnauthorized, wpPage{Step: "password", RD: rd, User: u.Username, Error: "Too many wrong codes. Please sign in again."})
			return
		}
		page := wpPage{Step: "code", RD: rd, User: u.Username, Error: "Wrong code. Check the time on your phone and try the newest code."}
		if p.Secret != "" {
			page.Step, page.Secret, page.OTPURI = "enroll", p.Secret, totp.OTPAuthURI(p.Secret, u.Username, a.host.FQDN)
		}
		wpAuthPage(w, r, a, http.StatusUnauthorized, page)
		return
	}
	system.WebProxyPendingDone(ck.Value)
	http.SetCookie(w, wpCookie(wpCookiePending, "", -1))
	if p.Secret != "" {
		if err := system.WebProxyEnrollTOTP(wpConfig, u.Username, p.Secret); err != nil {
			http.Error(w, "could not save the two-step setup, try again", http.StatusInternalServerError)
			return
		}
		ev.Result = system.WPLoginEnrolled
		system.WebProxyLoginEvent(wpConfig, ev)
	}
	ev.Result = system.WPLoginOK
	system.WebProxyLoginEvent(wpConfig, ev)
	wpStartSession(w, r, a, u.Username, true, rd)
}

// HandleWPAuthLogout — GET /wpauth/logout
func HandleWPAuthLogout(w http.ResponseWriter, r *http.Request) {
	a, ok := wpAuthGuard(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ck, err := r.Cookie(wpCookieSession); err == nil {
		if user, ok := system.WebProxyCheckSession(wpConfig, a.c, ck.Value, a.host.ID); ok {
			system.WebProxyLoginEvent(wpConfig, system.WPLoginEvent{Time: time.Now(), Host: a.host.ID, User: user, IP: a.ip, UA: a.ua, Result: system.WPLoginLoggedOut})
		}
		system.WebProxyEndSession(wpConfig, ck.Value)
	}
	http.SetCookie(w, wpCookie(wpCookieSession, "", -1))
	http.Redirect(w, r, webproxy.AuthPath+"login", http.StatusFound)
}

// HandleWPAuthQR — GET /wpauth/qr.js (the QR code script, same origin).
func HandleWPAuthQR(w http.ResponseWriter, r *http.Request) {
	if _, ok := wpAuthGuard(r); !ok || wpAuthStatic == nil {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(wpAuthStatic, "vendor/qrcode.min.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(b)
}

// ── Helpers ──────────────────────────────────────────────────────────────

// wpDummyHash: a real SHA-512-crypt hash, so an unknown user costs the same.
var wpDummyHash = func() string {
	h, _ := webproxy.HashPassword("not-a-real-password-" + wpRand(8))
	return h
}()

func wpRand(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// wpRedirect keeps only a local path (no other site, no scheme).
func wpRedirect(rd string) string {
	if rd == "" || rd[0] != '/' || strings.HasPrefix(rd, "//") || strings.HasPrefix(rd, "/\\") ||
		strings.ContainsAny(rd, "\r\n") || strings.HasPrefix(rd, webproxy.AuthPath) || len(rd) > 2048 {
		return "/"
	}
	return rd
}

// wpLogName keeps a typed user name loggable (printable, short).
func wpLogName(s string) string {
	s = strings.Map(func(c rune) rune {
		if c < 32 || c == 127 {
			return -1
		}
		return c
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func wpCookie(name, val string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: val, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

func wpStartSession(w http.ResponseWriter, r *http.Request, a *wpAuthReq, user string, mfa bool, rd string) {
	tok := system.WebProxyNewSession(wpConfig, user, a.host.ID, a.ip, mfa)
	http.SetCookie(w, wpCookie(wpCookieSession, tok, int(system.WPSessionLife/time.Second)))
	http.SetCookie(w, wpCookie(wpCookieCSRF, "", -1))
	http.Redirect(w, r, rd, http.StatusSeeOther)
}

// wpCSRFOK: double-submit (cookie set with the page, echoed by the form).
func wpCSRFOK(r *http.Request) bool {
	ck, err := r.Cookie(wpCookieCSRF)
	got := r.PostForm.Get("csrf")
	return err == nil && len(ck.Value) == 32 && subtle.ConstantTimeCompare([]byte(ck.Value), []byte(got)) == 1
}

// ── Page ─────────────────────────────────────────────────────────────────

type wpPage struct {
	Step   string // password | code | enroll
	RD     string
	User   string
	Error  string
	Secret string
	OTPURI string
	// filled by wpAuthPage
	Site     string
	CSRF     string
	Nonce    string
	Backdrop template.HTML
	SecretUI string
}

var (
	wpBackdropOnce sync.Once
	wpBackdrop     template.HTML
)

// wpLoadBackdrop takes the sign-in backdrop (circuit grid + glow) from the
// portal's own login page, so both stay identical. It is decoration only.
func wpLoadBackdrop() template.HTML {
	wpBackdropOnce.Do(func() {
		if wpAuthStatic == nil {
			return
		}
		b, err := fs.ReadFile(wpAuthStatic, "login.html")
		if err != nil {
			return
		}
		i := bytes.Index(b, []byte(`<svg class="login-bg-svg"`))
		j := bytes.Index(b, []byte(`</svg>`))
		if i < 0 || j < i {
			return
		}
		svg := string(b[i : j+len("</svg>")])
		if strings.Contains(strings.ToLower(svg), "znas") || strings.Contains(svg, "<script") {
			return // never carry a name or code over
		}
		wpBackdrop = template.HTML(svg)
	})
	return wpBackdrop
}

func wpAuthPage(w http.ResponseWriter, r *http.Request, a *wpAuthReq, status int, p wpPage) {
	nb := make([]byte, 16)
	_, _ = rand.Read(nb)
	p.Nonce = base64.StdEncoding.EncodeToString(nb)
	p.CSRF = wpRand(16)
	p.Site = a.host.FQDN
	p.Backdrop = wpLoadBackdrop()
	if p.Secret != "" {
		var parts []string
		for i := 0; i < len(p.Secret); i += 4 {
			end := i + 4
			if end > len(p.Secret) {
				end = len(p.Secret)
			}
			parts = append(parts, p.Secret[i:end])
		}
		p.SecretUI = strings.Join(parts, " ")
	}
	http.SetCookie(w, wpCookie(wpCookieCSRF, p.CSRF, 3600))
	h := w.Header()
	h.Del("Strict-Transport-Security") // not ours to set on the user's domain
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self' 'nonce-"+p.Nonce+"'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Robots-Tag", "noindex")
	w.WriteHeader(status)
	_ = wpAuthTmpl.Execute(w, p)
}

var wpAuthTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Sign in · {{.Site}}</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#e8f4f2;background:#00090f;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px 16px}
.bg{position:fixed;inset:0;z-index:0;overflow:hidden;background:
 radial-gradient(ellipse 72% 58% at 16% 18%,rgba(16,235,150,.22),transparent 60%),
 radial-gradient(ellipse 68% 58% at 84% 82%,rgba(0,210,255,.20),transparent 60%),
 radial-gradient(ellipse 120% 90% at 50% 50%,rgba(0,240,255,.05),transparent 72%),
 linear-gradient(135deg,#001a12 0%,#00090f 48%,#001526 100%)}
.bg svg{position:absolute;inset:0;width:100%;height:100%;display:block}
.bg::after{content:"";position:absolute;inset:0;background:radial-gradient(ellipse 46% 52% at 50% 50%,rgba(0,6,10,.55),transparent 70%);pointer-events:none}
@keyframes login-flow{to{stroke-dashoffset:-400}}
@keyframes login-pulse{0%,100%{opacity:.35}50%{opacity:1}}
@media (prefers-reduced-motion:reduce){.login-flow-line,.login-node{animation:none!important}}
.card{position:relative;z-index:1;width:100%;max-width:380px;background:rgba(8,20,26,.72);border:1px solid rgba(120,255,220,.16);border-radius:18px;padding:30px 28px 26px;box-shadow:0 20px 60px rgba(0,0,0,.45);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
h1{margin:0;font-size:22px;font-weight:650;letter-spacing:-.01em}
.site{margin:6px 0 22px;font-size:13.5px;color:#8fb3ad;word-break:break-all}
label{display:block;font-size:12.5px;color:#a9c9c3;margin:0 0 6px}
input[type=text],input[type=password]{width:100%;font-size:16px;padding:11px 13px;border-radius:10px;border:1px solid rgba(160,230,215,.22);background:rgba(0,10,14,.55);color:#f0fbf8;outline:none;margin-bottom:14px}
input:focus{border-color:#10eb96;box-shadow:0 0 0 3px rgba(16,235,150,.18)}
input.code{font-size:24px;letter-spacing:.35em;text-align:center;font-variant-numeric:tabular-nums}
button{width:100%;margin-top:6px;padding:12px;border:0;border-radius:10px;font-size:15px;font-weight:600;color:#00140d;background:linear-gradient(135deg,#10eb96,#00d2ff);cursor:pointer}
button:hover{filter:brightness(1.07)}
.err{background:rgba(255,69,58,.14);border:1px solid rgba(255,69,58,.35);color:#ffb3ad;border-radius:10px;padding:9px 12px;font-size:13px;margin-bottom:16px}
.hint{font-size:13px;color:#a9c9c3;line-height:1.5;margin:0 0 14px}
.who{font-size:13px;color:#a9c9c3;margin:-12px 0 18px}
.qr{background:#fff;border-radius:12px;padding:10px;width:184px;height:184px;margin:4px auto 12px;display:flex;align-items:center;justify-content:center}
.qr svg,.qr img{width:164px;height:164px}
.secret{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;text-align:center;color:#d8f3ee;background:rgba(0,10,14,.55);border-radius:8px;padding:8px;margin:0 0 16px;word-break:break-all;user-select:all}
.alt{display:block;text-align:center;margin-top:14px;font-size:12.5px;color:#8fb3ad}
.alt a{color:#8fe8d0}
</style></head>
<body>
<div class="bg" aria-hidden="true">{{.Backdrop}}</div>
<main class="card">
{{if eq .Step "password"}}
  <h1>Sign in</h1>
  <div class="site">{{.Site}}</div>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <form method="post" action="/__auth/login" autocomplete="on">
    <input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="rd" value="{{.RD}}">
    <label for="u">User name</label>
    <input type="text" id="u" name="username" value="{{.User}}" autocomplete="username" autocapitalize="none" spellcheck="false" required {{if not .User}}autofocus{{end}}>
    <label for="p">Password</label>
    <input type="password" id="p" name="password" autocomplete="current-password" required {{if .User}}autofocus{{end}}>
    <button type="submit">Sign in</button>
  </form>
{{else if eq .Step "code"}}
  <h1>Verification code</h1>
  <div class="site">{{.Site}}</div>
  <div class="who">Signed in as <b>{{.User}}</b></div>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <p class="hint">Enter the 6-digit code from your authenticator app.</p>
  <form method="post" action="/__auth/2fa" autocomplete="off">
    <input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="rd" value="{{.RD}}">
    <input class="code" type="text" name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="7" autocomplete="one-time-code" aria-label="Code" required autofocus>
    <button type="submit">Verify</button>
  </form>
  <span class="alt"><a href="/__auth/login?rd={{.RD}}">Use another account</a></span>
{{else}}
  <h1>Set up two-step verification</h1>
  <div class="site">{{.Site}}</div>
  <div class="who">Signed in as <b>{{.User}}</b></div>
  {{if .Error}}<div class="err" role="alert">{{.Error}}</div>{{end}}
  <p class="hint">This account needs a code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…). Scan the code, then enter the 6 digits it shows.</p>
  <div class="qr" id="qr" data-otp="{{.OTPURI}}"></div>
  <div class="secret" title="Or type this key in the app">{{.SecretUI}}</div>
  <form method="post" action="/__auth/2fa" autocomplete="off">
    <input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="rd" value="{{.RD}}">
    <input class="code" type="text" name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="7" autocomplete="one-time-code" aria-label="Code" required>
    <button type="submit">Verify and continue</button>
  </form>
  <script src="/__auth/qr.js"></script>
  <script nonce="{{.Nonce}}">(function(){var el=document.getElementById('qr');if(typeof qrcode==='undefined'||!el)return;var q=qrcode(0,'M');q.addData(el.getAttribute('data-otp'));q.make();el.innerHTML=q.createSvgTag({cellSize:4,margin:0});})();</script>
{{end}}
</main>
</body></html>`))
