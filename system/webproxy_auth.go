package system

// Web Proxy login page ("Login Screen" entries of access groups): the state
// behind it. The pages themselves are in handlers/webproxy_auth.go.
//
//   - A shared key (webproxy/auth.key) that nginx sends with every request it
//     forwards to the portal's /wpauth/ endpoints.
//   - Sessions: random tokens kept as SHA-256 hashes (webproxy/sessions.json,
//     runtime state: not in configuration backups), one per address.
//   - Pending logins: password accepted, 2FA code still to come (memory,
//     5 minutes).
//   - Sign-in events: every attempt and its result (stats dir, logins/
//     <day>.jsonl), so a right password with a wrong code stands out.
//   - TOTP secrets, encrypted with the Web Proxy key (webproxy/creds/).

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
	"zfsnas/internal/durable"

	"zfsnas/internal/totp"
	"zfsnas/internal/webaccess"
	"zfsnas/internal/webproxy"
)

const (
	WPSessionLife   = 7 * 24 * time.Hour // a sign-in lasts a week
	wpPendingLife   = 5 * time.Minute    // time to type the 2FA code
	wpPendingTries  = 5                  // wrong codes before starting over
	wpMaxSessions   = 5000
	wpLoginsKeepMem = 500
)

// ── Shared key ───────────────────────────────────────────────────────────

var (
	wpAuthKeyMu sync.Mutex
	wpAuthKey   string
)

// WebProxyAuthKey returns the key nginx sends to the portal (created once).
func WebProxyAuthKey(configDir string) (string, error) {
	wpAuthKeyMu.Lock()
	defer wpAuthKeyMu.Unlock()
	if wpAuthKey != "" {
		return wpAuthKey, nil
	}
	p := filepath.Join(webproxy.Dir(configDir), "auth.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 64 {
		wpAuthKey = string(b[:64])
		return wpAuthKey, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	k := hex.EncodeToString(buf)
	if err := os.MkdirAll(webproxy.Dir(configDir), 0700); err != nil {
		return "", err
	}
	if err := durable.WriteFile(p, []byte(k), 0600); err != nil {
		return "", err
	}
	wpAuthKey = k
	return k, nil
}

// WebProxyAuthKeyOK compares a received key in constant time.
func WebProxyAuthKeyOK(configDir, got string) bool {
	k, err := WebProxyAuthKey(configDir)
	return err == nil && len(got) == len(k) && subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1
}

// webProxyAuthPortal is the portal's address as the container sees it.
func webProxyAuthPortal(containerIP string) netip.AddrPort {
	ct, err := netip.ParseAddr(containerIP)
	if err != nil {
		return netip.AddrPort{}
	}
	gw, ok := webProxyHostAddrFor(ct)
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(gw, uint16(WebProxyPortalPort))
}

// ── Sessions ─────────────────────────────────────────────────────────────

// WPSession is one signed-in browser on one address.
type WPSession struct {
	User    string    `json:"user"`
	Host    string    `json:"host"`
	MFA     bool      `json:"mfa,omitempty"` // the 2FA code was given
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	IP      string    `json:"ip,omitempty"`
	Seen    time.Time `json:"seen,omitempty"`
}

var (
	wpSessMu    sync.Mutex
	wpSess      map[string]*WPSession // sha256(token) hex → session
	wpSessDir   string
	wpSessDirty bool
)

func wpSessPath(configDir string) string {
	return filepath.Join(webproxy.Dir(configDir), "sessions.json")
}

func wpSessLoad(configDir string) {
	if wpSess != nil && wpSessDir == configDir {
		return
	}
	wpSess, wpSessDir = map[string]*WPSession{}, configDir
	if b, err := os.ReadFile(wpSessPath(configDir)); err == nil {
		_ = json.Unmarshal(b, &wpSess)
	}
}

func wpSessSaveLocked() {
	now := time.Now()
	for k, s := range wpSess {
		if now.After(s.Expires) {
			delete(wpSess, k)
		}
	}
	b, _ := json.Marshal(wpSess)
	_ = os.MkdirAll(webproxy.Dir(wpSessDir), 0700)
	_ = writeFileAtomic(wpSessPath(wpSessDir), b, 0600)
	wpSessDirty = false
}

func wpTokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func wpNewToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WebProxyNewSession signs a user in on an address; returns the cookie value.
func WebProxyNewSession(configDir, user, host, ip string, mfa bool) string {
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	wpSessLoad(configDir)
	if len(wpSess) >= wpMaxSessions {
		// Drop the oldest (bounded file even under abuse).
		type kv struct {
			k string
			t time.Time
		}
		var all []kv
		for k, s := range wpSess {
			all = append(all, kv{k, s.Created})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, x := range all[:len(all)/10+1] {
			delete(wpSess, x.k)
		}
	}
	tok := wpNewToken()
	now := time.Now()
	wpSess[wpTokenHash(tok)] = &WPSession{User: user, Host: host, MFA: mfa, Created: now, Expires: now.Add(WPSessionLife), IP: ip, Seen: now}
	wpSessSaveLocked()
	return tok
}

// WebProxyCheckSession returns the user of a valid session for that address.
// A session ends early when the user is disabled or removed, loses the right
// to the address, changes password, or must now give a 2FA code.
func WebProxyCheckSession(configDir string, c *webproxy.Config, tok, host string) (string, bool) {
	if len(tok) != 64 {
		return "", false
	}
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	wpSessLoad(configDir)
	k := wpTokenHash(tok)
	s := wpSess[k]
	if s == nil || s.Host != host || time.Now().After(s.Expires) {
		return "", false
	}
	u := c.UserByName(s.User)
	if u == nil || !u.MayOpen(host) || u.PasswordChangedAt.After(s.Created) || (u.Require2FA && !s.MFA) {
		delete(wpSess, k)
		wpSessDirty = true
		return "", false
	}
	if time.Since(s.Seen) > time.Minute {
		s.Seen = time.Now()
		wpSessDirty = true
	}
	return s.User, true
}

// WebProxyEndSession signs a browser out.
func WebProxyEndSession(configDir, tok string) {
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	wpSessLoad(configDir)
	if _, ok := wpSess[wpTokenHash(tok)]; ok {
		delete(wpSess, wpTokenHash(tok))
		wpSessSaveLocked()
	}
}

// WebProxyEndUserSessions signs a user out everywhere (2FA reset, removal).
func WebProxyEndUserSessions(configDir, user string) int {
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	wpSessLoad(configDir)
	n := 0
	for k, s := range wpSess {
		if s.User == user {
			delete(wpSess, k)
			n++
		}
	}
	if n > 0 {
		wpSessSaveLocked()
	}
	return n
}

// WebProxySessionCount reports open sessions per user (for the admin page).
func WebProxySessionCount(configDir string) map[string]int {
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	wpSessLoad(configDir)
	out := map[string]int{}
	now := time.Now()
	for _, s := range wpSess {
		if now.Before(s.Expires) {
			out[s.User]++
		}
	}
	return out
}

// webProxySessionFlush writes "last seen" changes (called by the ingester's
// save tick and at shutdown).
func webProxySessionFlush() {
	wpSessMu.Lock()
	defer wpSessMu.Unlock()
	if wpSess != nil && wpSessDirty {
		wpSessSaveLocked()
	}
}

// ── Pending logins (password accepted, code to come) ─────────────────────

// WPPending is a login waiting for its 2FA code.
type WPPending struct {
	User    string
	Host    string
	IP      string
	Secret  string // set when the user is enrolling (first login with 2FA)
	Expires time.Time
	Tries   int
}

var (
	wpPendMu sync.Mutex
	wpPend   = map[string]*WPPending{}
)

// WebProxyNewPending starts the code step; returns the cookie value.
func WebProxyNewPending(p WPPending) string {
	wpPendMu.Lock()
	defer wpPendMu.Unlock()
	now := time.Now()
	for k, x := range wpPend {
		if now.After(x.Expires) {
			delete(wpPend, k)
		}
	}
	tok := wpNewToken()
	p.Expires = now.Add(wpPendingLife)
	wpPend[wpTokenHash(tok)] = &p
	return tok
}

// WebProxyPending returns the pending login of a cookie (a copy).
func WebProxyPending(tok, host string) (WPPending, bool) {
	wpPendMu.Lock()
	defer wpPendMu.Unlock()
	p := wpPend[wpTokenHash(tok)]
	if p == nil || p.Host != host || time.Now().After(p.Expires) {
		return WPPending{}, false
	}
	return *p, true
}

// WebProxyPendingFail counts a wrong code; false when the login must start over.
func WebProxyPendingFail(tok string) bool {
	wpPendMu.Lock()
	defer wpPendMu.Unlock()
	k := wpTokenHash(tok)
	p := wpPend[k]
	if p == nil {
		return false
	}
	p.Tries++
	if p.Tries >= wpPendingTries {
		delete(wpPend, k)
		return false
	}
	return true
}

// WebProxyPendingDone ends a pending login.
func WebProxyPendingDone(tok string) {
	wpPendMu.Lock()
	delete(wpPend, wpTokenHash(tok))
	wpPendMu.Unlock()
}

// ── TOTP secrets ─────────────────────────────────────────────────────────

// wpTOTPRef names the encrypted secret file of a user.
func wpTOTPRef(user string) string {
	h := sha256.Sum256([]byte("totp:" + user))
	return "totp-" + hex.EncodeToString(h[:8])
}

// WebProxyTOTPSecret returns a user's 2FA secret ("" = not set up).
func WebProxyTOTPSecret(configDir string, u *webproxy.User) string {
	if u.TOTPRef == "" {
		return ""
	}
	m, err := WebProxyLoadCred(configDir, u.TOTPRef)
	if err != nil {
		return ""
	}
	return m["secret"]
}

// WebProxyNewTOTPSecret makes a secret for enrolment (not saved yet).
func WebProxyNewTOTPSecret() (string, error) { return totp.GenerateSecret() }

// WebProxyEnrollTOTP saves a confirmed secret and marks the user set up.
func WebProxyEnrollTOTP(configDir, user, secret string) error {
	ref := wpTOTPRef(user)
	if err := WebProxySaveCred(configDir, ref, map[string]string{"secret": secret}); err != nil {
		return err
	}
	return wpMutateUser(configDir, user, func(u *webproxy.User) {
		u.TOTPRef, u.TOTPSince = ref, time.Now()
	})
}

// WebProxyResetTOTP forgets a user's 2FA (lost phone): the next login sets
// it up again. Signs the user out everywhere.
func WebProxyResetTOTP(configDir, user string) error {
	ref := wpTOTPRef(user)
	_ = os.Remove(wpCredPath(configDir, ref))
	if err := wpMutateUser(configDir, user, func(u *webproxy.User) {
		u.TOTPRef, u.TOTPSince = "", time.Time{}
	}); err != nil {
		return err
	}
	WebProxyEndUserSessions(configDir, user)
	return nil
}

// WebProxyDropTOTP removes the secret file of a deleted user.
func WebProxyDropTOTP(configDir, user string) {
	_ = os.Remove(wpCredPath(configDir, wpTOTPRef(user)))
}

// wpConfigMu serialises the few configuration writes made from here (the
// handlers have their own lock; both go through Load → change → Save).
var wpConfigMu sync.Mutex

// WebProxyConfigLock is shared with the handlers' configuration writes.
func WebProxyConfigLock() *sync.Mutex { return &wpConfigMu }

func wpMutateUser(configDir, user string, fn func(*webproxy.User)) error {
	wpConfigMu.Lock()
	defer wpConfigMu.Unlock()
	c, err := webproxy.Load(configDir)
	if err != nil {
		return err
	}
	u := c.UserByName(user)
	if u == nil {
		return fmt.Errorf("no proxy user %q", user)
	}
	fn(u)
	return webproxy.Save(configDir, c)
}

// ── Sign-in events ───────────────────────────────────────────────────────

// Sign-in results.
const (
	WPLoginOK         = "ok"           // signed in
	WPLoginPassword   = "bad_password" // wrong password (user exists)
	WPLoginUnknown    = "unknown_user"
	WPLoginNoAccess   = "no_access" // right password, not allowed on this address (or disabled)
	WPLoginCodeAsked  = "code_asked"
	WPLoginBad2FA     = "bad_2fa" // right password, wrong code
	WPLoginEnrolled   = "2fa_setup"
	WPLoginLoggedOut  = "logout"
	WPLoginThrottled  = "throttled"
	WPLoginCodeExpire = "code_expired"
)

// WPLoginEvent is one line of the sign-in log.
type WPLoginEvent struct {
	Time   time.Time `json:"t"`
	Host   string    `json:"h"`
	User   string    `json:"user,omitempty"`
	IP     string    `json:"ip"`
	Result string    `json:"r"`
	UA     string    `json:"ua,omitempty"`
	CC     string    `json:"cc,omitempty"`
	City   string    `json:"city,omitempty"`
	Org    string    `json:"org,omitempty"`
	Local  bool      `json:"local,omitempty"`
}

var (
	wpLoginMu  sync.Mutex
	wpLoginMem []WPLoginEvent // newest last; used when no stats directory
)

// WebProxyLoginEvent records a sign-in attempt (located like the access
// report), counts failures towards automatic blocking, and alerts on a right
// password followed by a wrong code.
func WebProxyLoginEvent(configDir string, e WPLoginEvent) {
	if a, err := netip.ParseAddr(e.IP); err == nil {
		wpIng.mu.Lock()
		if wpIng.en != nil {
			ev := webaccess.Event{IP: a.String()}
			wpIng.en.Enrich(&ev)
			e.CC, e.City, e.Org, e.Local = ev.CC, ev.City, ev.Org, ev.Local
		}
		wpIng.mu.Unlock()
	}
	wpLoginMu.Lock()
	wpLoginMem = append(wpLoginMem, e)
	if len(wpLoginMem) > wpLoginsKeepMem {
		wpLoginMem = wpLoginMem[len(wpLoginMem)-wpLoginsKeepMem:]
	}
	if sd := wpStatsDir(configDir); sd != "" {
		dir := filepath.Join(wpPaths(sd).Root, "logins")
		if os.MkdirAll(dir, 0750) == nil {
			if f, err := os.OpenFile(filepath.Join(dir, e.Time.UTC().Format("2006-01-02")+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640); err == nil {
				b, _ := json.Marshal(e)
				_, _ = f.Write(append(b, '\n'))
				f.Close()
			}
		}
	}
	wpLoginMu.Unlock()

	switch e.Result {
	case WPLoginPassword, WPLoginUnknown, WPLoginBad2FA, WPLoginNoAccess:
		// Same rule as Basic Auth: 10 failed logins in 10 minutes → blocked
		// (never home addresses; only on addresses open beyond home).
		user := e.User
		if user == "" {
			user = "?"
		}
		ev := &webaccess.Event{Time: e.Time, IP: e.IP, Host: e.Host, Status: 401, User: user, Local: e.Local, Decision: "login"}
		if c, err := webproxy.Load(configDir); err == nil && !c.Settings.AutoBlockOff {
			wpIng.mu.Lock()
			ban, why := false, ""
			if wpIng.bans != nil {
				ban, why = wpIng.bans.ObserveWith(ev, WebProxyBanRules(c.Settings))
			}
			wpIng.mu.Unlock()
			if ban {
				if h := c.HostByID(e.Host); h != nil && h.Group != webproxy.GroupHome {
					go WebProxyBan(configDir, e.IP, why, e.Host, false)
				}
			}
		}
	}
	if e.Result == WPLoginBad2FA {
		wpAlertBad2FA(configDir, e)
	}
}

var (
	wp2faAlertMu sync.Mutex
	wp2faAlerted = map[string]time.Time{}
)

// wpAlertBad2FA: the password was right, the code was not — the password may
// be known to someone else. At most one alert per user per hour.
func wpAlertBad2FA(configDir string, e WPLoginEvent) {
	wp2faAlertMu.Lock()
	if t, ok := wp2faAlerted[e.User]; ok && time.Since(t) < time.Hour {
		wp2faAlertMu.Unlock()
		return
	}
	wp2faAlerted[e.User] = time.Now()
	wp2faAlertMu.Unlock()
	where := e.IP
	if e.City != "" {
		where += " (" + e.City + ")"
	} else if e.CC != "" {
		where += " (" + e.CC + ")"
	}
	fqdn := e.Host
	if c, err := webproxy.Load(configDir); err == nil {
		if h := c.HostByID(e.Host); h != nil {
			fqdn = h.FQDN
		}
	}
	wpAlert("wp_2fa_failed", "Web Proxy: right password, wrong 2FA code for "+e.User, "Wrong 2FA code after a correct password",
		fmt.Sprintf("Someone signed in to %s as %s with the correct password but gave a wrong two-step code, from %s. If it was not %s, the password is probably known to someone else: change it.", fqdn, e.User, where, e.User))
}

// WebProxyLoginEvents returns recent sign-in events, newest first.
func WebProxyLoginEvents(configDir string, days, limit int, now time.Time) []WPLoginEvent {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var out []WPLoginEvent
	sd := wpStatsDir(configDir)
	if sd == "" {
		wpLoginMu.Lock()
		out = append(out, wpLoginMem...)
		wpLoginMu.Unlock()
	} else {
		dir := filepath.Join(wpPaths(sd).Root, "logins")
		for d := days; d >= 0; d-- {
			f, err := os.Open(filepath.Join(dir, now.UTC().AddDate(0, 0, -d).Format("2006-01-02")+".jsonl"))
			if err != nil {
				continue
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				var e WPLoginEvent
				if json.Unmarshal(sc.Bytes(), &e) == nil {
					out = append(out, e)
				}
			}
			f.Close()
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

var (
	wpCtAddrMu sync.Mutex
	wpCtAddr   string
	wpCtAddrAt time.Time
)

// WebProxyContainerAddr is the proxy container's address ("" unknown),
// cached 30 s (asking Incus costs a process): the login endpoints only
// answer requests coming from it.
func WebProxyContainerAddr() string {
	wpCtAddrMu.Lock()
	defer wpCtAddrMu.Unlock()
	if time.Since(wpCtAddrAt) > 30*time.Second || wpCtAddr == "" {
		wpCtAddr, wpCtAddrAt = webProxyInfo().IP, time.Now()
	}
	return wpCtAddr
}
