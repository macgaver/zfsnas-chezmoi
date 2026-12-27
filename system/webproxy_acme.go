package system

// Web Proxy certificates (release phase 3): which certificates the
// configuration needs, issuing and renewing them with internal/acme, and
// keeping the DNS-provider credentials and the ACME account key encrypted.
//
// Credentials never leave the host: DNS-01 is answered by the portal
// through the DNS provider's API, and HTTP-01 by pushing the token file into
// the container. Only the finished certificate and its key go into the
// container (inside an nginx generation).

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"zfsnas/internal/durable"

	"zfsnas/internal/acme"
	"zfsnas/internal/secret"
	"zfsnas/internal/webproxy"
)

// ── Secrets ──────────────────────────────────────────────────────────────

func wpSecretKey(configDir string) ([]byte, error) {
	if err := os.MkdirAll(webproxy.Dir(configDir), 0700); err != nil {
		return nil, err
	}
	return secret.LoadOrCreateKey(filepath.Join(webproxy.Dir(configDir), "secret.key"))
}

var (
	reCredRef   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reNotSlug   = regexp.MustCompile(`[^a-z0-9]+`)
	wpWriteLock sync.Mutex
)

func wpCredPath(configDir, ref string) string {
	return filepath.Join(webproxy.Dir(configDir), "creds", ref+".enc")
}

// WebProxySaveCred stores a DNS provider's credentials, encrypted.
func WebProxySaveCred(configDir, ref string, creds map[string]string) error {
	if !reCredRef.MatchString(ref) {
		return fmt.Errorf("invalid credential name %q", ref)
	}
	key, err := wpSecretKey(configDir)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(creds)
	enc, err := secret.Encrypt(key, string(b))
	if err != nil {
		return err
	}
	p := wpCredPath(configDir, ref)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return durable.WriteFile(p, []byte(enc), 0600)
}

// WebProxyLoadCred reads them back.
func WebProxyLoadCred(configDir, ref string) (map[string]string, error) {
	if !reCredRef.MatchString(ref) {
		return nil, fmt.Errorf("invalid credential name %q", ref)
	}
	b, err := os.ReadFile(wpCredPath(configDir, ref))
	if err != nil {
		return nil, fmt.Errorf("no saved credentials for the DNS provider")
	}
	key, err := wpSecretKey(configDir)
	if err != nil {
		return nil, err
	}
	plain, err := secret.Decrypt(key, string(b))
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	return m, json.Unmarshal([]byte(plain), &m)
}

// wpAccountKey loads (or creates) the ACME account key for one directory:
// an account belongs to one CA, so each CA gets its own key file.
func wpAccountKey(configDir, directory string) (crypto.Signer, error) {
	key, err := wpSecretKey(configDir)
	if err != nil {
		return nil, err
	}
	name := "acme-account-" + strings.Trim(reNotSlug.ReplaceAllString(strings.ToLower(directory), "-"), "-")
	if len(name) > 100 {
		name = name[:100]
	}
	p := filepath.Join(webproxy.Dir(configDir), name+".enc")
	if b, err := os.ReadFile(p); err == nil {
		plain, err := secret.Decrypt(key, string(b))
		if err != nil {
			return nil, fmt.Errorf("ACME account key: %w", err)
		}
		return acme.ParseKey([]byte(plain))
	}
	k, err := acme.NewAccountKey()
	if err != nil {
		return nil, err
	}
	pemb, err := acme.MarshalKey(k)
	if err != nil {
		return nil, err
	}
	enc, err := secret.Encrypt(key, string(pemb))
	if err != nil {
		return nil, err
	}
	return k, durable.WriteFile(p, []byte(enc), 0600)
}

// writeFileAtomic is for statistics rewritten all the time: never half
// written, but the last one can be lost in a power cut. Settings, keys and
// certificates go through durable.WriteFile.
func writeFileAtomic(p string, b []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ── What certificates are needed ─────────────────────────────────────────

// CertNeed is one certificate the configuration needs.
type CertNeed struct {
	Name   string   // file stem: "wild.<domain>" or the host name
	Names  []string // DNS names in the certificate
	Domain webproxy.Domain
	Portal bool // a ZNAS portal's certificate (not served by nginx)
}

// WebProxyCertNeeds lists them. A DNS-01 wildcard domain gets one
// "*.domain" certificate covering every address under it (plus the bare
// domain when an address uses it — never for DuckDNS, which holds a single
// TXT value). Other addresses get one certificate each.
func WebProxyCertNeeds(c *webproxy.Config) []CertNeed {
	var out []CertNeed
	byName := map[string]bool{}
	for _, d := range c.Domains {
		if d.Challenge != webproxy.ChallengeDNS01 || !d.Wildcard {
			continue
		}
		n := CertNeed{Name: "wild." + d.Name, Names: []string{"*." + d.Name}, Domain: d}
		for _, h := range c.Hosts {
			if h.Enabled && (h.FQDN == d.Name || contains(h.Aliases, d.Name)) && d.DNSProvider != "duckdns" {
				n.Names = append(n.Names, d.Name)
				break
			}
		}
		out = append(out, n)
		byName[n.Name] = true
	}
	for _, h := range c.Hosts {
		if !h.Enabled {
			continue
		}
		var missing []string
		for _, name := range append([]string{h.FQDN}, h.Aliases...) {
			d := c.DomainFor(name)
			if d == nil || domainCertCovers(d, name) {
				continue
			}
			missing = append(missing, name)
		}
		if len(missing) == 0 || byName[h.FQDN] {
			continue
		}
		byName[h.FQDN] = true
		out = append(out, CertNeed{Name: h.FQDN, Names: missing, Domain: *c.DomainFor(missing[0])})
	}
	// Portal certificates: the domain's wildcard when it has one (DNS
	// check), else one certificate per portal name.
	for _, pc := range c.PortalCerts {
		if d := c.DomainFor(pc.FQDN); d != nil && !wildcardCovers(d, pc.FQDN) {
			out = append(out, CertNeed{Name: webproxy.PortalCertName(pc.FQDN), Names: []string{pc.FQDN}, Domain: *d, Portal: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// domainCertCovers: the domain's wildcard certificate covers names one
// label below it, and the bare domain too except on DuckDNS (single TXT).
func domainCertCovers(d *webproxy.Domain, name string) bool {
	if name == d.Name {
		return d.Challenge == webproxy.ChallengeDNS01 && d.Wildcard && d.DNSProvider != "duckdns"
	}
	return wildcardCovers(d, name)
}

// wildcardCovers: a "*.d" certificate covers exactly one label below d.
func wildcardCovers(d *webproxy.Domain, name string) bool {
	if d.Challenge != webproxy.ChallengeDNS01 || !d.Wildcard {
		return false
	}
	rest, ok := strings.CutSuffix(name, "."+d.Name)
	return ok && rest != "" && !strings.Contains(rest, ".")
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// ── Renewal state ────────────────────────────────────────────────────────

// CertState is what the renewer remembers per certificate
// (config/webproxy/acme-state.json).
type CertState struct {
	Names       []string  `json:"names"`
	NotAfter    time.Time `json:"not_after,omitempty"`
	IssuedAt    time.Time `json:"issued_at,omitempty"`
	LastAttempt time.Time `json:"last_attempt,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	NextTry     time.Time `json:"next_try,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	StagedOK    bool      `json:"staged_ok,omitempty"` // a staging dry run passed for these names
	Running     bool      `json:"running,omitempty"`
}

func wpACMEStatePath(configDir string) string {
	return filepath.Join(webproxy.Dir(configDir), "acme-state.json")
}

// LoadCertStates reads the renewal state.
func LoadCertStates(configDir string) map[string]CertState {
	m := map[string]CertState{}
	if b, err := os.ReadFile(wpACMEStatePath(configDir)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func saveCertState(configDir, name string, st CertState) {
	wpWriteLock.Lock()
	defer wpWriteLock.Unlock()
	m := LoadCertStates(configDir)
	m[name] = st
	b, _ := json.MarshalIndent(m, "", "  ")
	_ = os.MkdirAll(webproxy.Dir(configDir), 0700)
	_ = durable.WriteFile(wpACMEStatePath(configDir), b, 0600)
}

// certRenewDue: renew once a third of the lifetime is left (30 days of a
// 90-day certificate, 2 days of a 6-day one), or when the names changed.
func certRenewDue(leaf *x509.Certificate, want []string, now time.Time) bool {
	if leaf == nil {
		return true
	}
	have := append([]string(nil), leaf.DNSNames...)
	w := append([]string(nil), want...)
	sort.Strings(have)
	sort.Strings(w)
	if strings.Join(have, ",") != strings.Join(w, ",") {
		return true
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return now.After(leaf.NotAfter.Add(-life / 3))
}

// certBackoff is how long to wait after the n-th consecutive failure:
// 1 h, 2 h, 4 h … at most a day. Keeps well under the CA's failure limits.
func certBackoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := time.Hour << (failures - 1)
	if d > 24*time.Hour || d <= 0 {
		d = 24 * time.Hour
	}
	return d
}

func readLeaf(p string) *x509.Certificate {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil
	}
	return leaf
}

// ── Solvers ──────────────────────────────────────────────────────────────

// wpHTTP01 answers http-01 by placing the token file where nginx serves
// /.well-known/acme-challenge/ (every name, configured or not).
type wpHTTP01 struct{}

var reToken = regexp.MustCompile(`^[A-Za-z0-9_-]{16,256}$`)

func (wpHTTP01) Type() string { return "http-01" }

func (wpHTTP01) Present(_ context.Context, _, token, value string) error {
	if !reToken.MatchString(token) {
		return fmt.Errorf("unexpected token from the certificate authority")
	}
	dir := webproxy.ACMEWebRoot + "/.well-known/acme-challenge"
	out, err := webProxyExec([]byte(value), `set -e; mkdir -p "$1"; cat > "$1/$2.tmp"; chmod 0644 "$1/$2.tmp"; mv -f "$1/$2.tmp" "$1/$2"`, dir, token)
	if err != nil {
		return fmt.Errorf("place the check file in the proxy: %s", wpTail(out, 3))
	}
	return nil
}

func (wpHTTP01) CleanUp(_ context.Context, _, token, _ string) error {
	if !reToken.MatchString(token) {
		return nil
	}
	_, err := webProxyExec(nil, `rm -f "$1/$2"`, webproxy.ACMEWebRoot+"/.well-known/acme-challenge", token)
	return err
}

func wpSolver(configDir string, d webproxy.Domain, logFn func(string)) (acme.Solver, error) {
	if d.Challenge == webproxy.ChallengeHTTP01 {
		return wpHTTP01{}, nil
	}
	creds, err := WebProxyLoadCred(configDir, d.CredRef)
	if err != nil {
		return nil, err
	}
	p, err := acme.NewDNSProvider(d.DNSProvider, creds)
	if err != nil {
		return nil, err
	}
	return &acme.DNSSolver{Provider: p, Log: logFn, Alias: d.ChallengeAlias}, nil
}

// ── Issue / renew ────────────────────────────────────────────────────────

var wpIssueMu sync.Mutex // one issuance at a time (CA politeness + simpler state)

// wpDirectory is the CA for this config.
func wpDirectory(c *webproxy.Config) string {
	switch {
	case c.ACME.Staging:
		return acme.LetsEncryptStaging
	case c.ACME.Directory != "":
		return c.ACME.Directory
	}
	return acme.LetsEncrypt
}

func wpACMEClient(configDir string, c *webproxy.Config, directory string, logFn func(string)) (*acme.Client, error) {
	key, err := wpAccountKey(configDir, directory)
	if err != nil {
		return nil, err
	}
	cl := &acme.Client{Directory: directory, Email: c.ACME.Email, Key: key, RootsPEM: []byte(c.ACME.RootsPEM), Log: logFn}
	if c.ACME.EABKeyID != "" {
		h, err := WebProxyLoadCred(configDir, c.ACME.EABHMACRef)
		if err != nil {
			return nil, fmt.Errorf("external account binding: %w", err)
		}
		cl.EABKeyID, cl.EABHMAC = c.ACME.EABKeyID, []byte(h["hmac"])
	}
	return cl, nil
}

// WebProxyIssue obtains one certificate now (ignoring back-off) and makes
// it live. A first issuance against Let's Encrypt production is preceded
// by a staging dry run, so a mistake costs no production rate limit.
func WebProxyIssue(ctx context.Context, configDir string, need CertNeed, logFn func(string)) error {
	wpIssueMu.Lock()
	defer wpIssueMu.Unlock()
	if logFn == nil {
		logFn = func(string) {}
	}
	c, err := webproxy.Load(configDir)
	if err != nil {
		return err
	}
	st := LoadCertStates(configDir)[need.Name]
	st.Names, st.LastAttempt, st.Running = need.Names, time.Now(), true
	saveCertState(configDir, need.Name, st)

	err = func() error {
		solver, err := wpSolver(configDir, need.Domain, logFn)
		if err != nil {
			return err
		}
		dir := wpDirectory(c)
		if dir == acme.LetsEncrypt && !st.StagedOK {
			logFn("Dry run with Let's Encrypt's test service first…")
			scl, err := wpACMEClient(configDir, c, acme.LetsEncryptStaging, logFn)
			if err != nil {
				return err
			}
			if _, err := scl.Issue(ctx, need.Names, solver); err != nil {
				return fmt.Errorf("dry run: %w", err)
			}
			st.StagedOK = true
		}
		cl, err := wpACMEClient(configDir, c, dir, logFn)
		if err != nil {
			return err
		}
		iss, err := cl.Issue(ctx, need.Names, solver)
		if err != nil {
			return err
		}
		cdir := WebProxyCertDir(configDir)
		if err := os.MkdirAll(cdir, 0700); err != nil {
			return err
		}
		if err := durable.WriteFile(filepath.Join(cdir, need.Name+".key"), iss.KeyPEM, 0600); err != nil {
			return err
		}
		if err := durable.WriteFile(filepath.Join(cdir, need.Name+".crt"), iss.CertPEM, 0600); err != nil {
			return err
		}
		st.NotAfter, st.IssuedAt = iss.NotAfter, time.Now()
		return nil
	}()
	st.Running = false
	if err != nil {
		st.Failures++
		st.LastError = err.Error()
		st.NextTry = time.Now().Add(certBackoff(st.Failures))
		saveCertState(configDir, need.Name, st)
		wpAlertCertFailure(need.Names, st.Failures, st.LastError)
		return err
	}
	st.Failures, st.LastError, st.NextTry = 0, "", time.Time{}
	saveCertState(configDir, need.Name, st)
	logFn("Making the certificate live…")
	_, err = WebProxySync(ctx, configDir, logFn)
	return err
}

// WebProxyRenewDue issues every certificate that is missing, expiring, or
// whose names changed — unless it is backing off after failures. Returns
// the names it tried.
func WebProxyRenewDue(ctx context.Context, configDir string, logFn func(string)) []string {
	c, err := webproxy.Load(configDir)
	if err != nil || !c.Enabled {
		return nil
	}
	now := time.Now()
	states := LoadCertStates(configDir)
	var tried []string
	for _, n := range WebProxyCertNeeds(c) {
		leaf := readLeaf(filepath.Join(WebProxyCertDir(configDir), n.Name+".crt"))
		if !certRenewDue(leaf, n.Names, now) && !wpARIDue(ctx, configDir, c, leaf, now) {
			continue
		}
		if st := states[n.Name]; now.Before(st.NextTry) {
			continue
		}
		tried = append(tried, n.Name)
		if err := WebProxyIssue(ctx, configDir, n, logFn); err != nil {
			log.Printf("[webproxy] certificate %s: %v", n.Name, err)
		}
	}
	wpDropReplacedPortalCerts(configDir, c, now)
	return tried
}

// wpDropReplacedPortalCerts deletes a portal's own certificate once the
// domain's wildcard serves it (and is valid), so it is not shown or used.
func wpDropReplacedPortalCerts(configDir string, c *webproxy.Config, now time.Time) {
	dir := WebProxyCertDir(configDir)
	for _, pc := range c.PortalCerts {
		src, wild := portalCertSource(c, pc.FQDN)
		if !wild {
			continue
		}
		if l := readLeaf(filepath.Join(dir, src+".crt")); l == nil || now.After(l.NotAfter) {
			continue
		}
		own := webproxy.PortalCertName(pc.FQDN)
		if _, err := os.Stat(filepath.Join(dir, own+".crt")); err == nil {
			_ = os.Remove(filepath.Join(dir, own+".crt"))
			_ = os.Remove(filepath.Join(dir, own+".key"))
			log.Printf("[webproxy] %s is now served by the wildcard %s", pc.FQDN, src)
		}
	}
}

var wpRenewOnce sync.Once

// StartWebProxyRenewer checks certificates every 6 hours (and shortly after
// start). Issuance itself is serialized by WebProxyIssue.
func StartWebProxyRenewer(configDir string) {
	wpRenewOnce.Do(func() {
		go func() {
			time.Sleep(2 * time.Minute)
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
				WebProxyRenewDue(ctx, configDir, nil)
				cancel()
				wpCertExpiryCheck(configDir, time.Now())
				wpDigestTick(configDir, time.Now())
				if c, err := webproxy.Load(configDir); err == nil && c.Enabled && webProxyNeedsCloudflare(c) {
					changed, err := webProxyUpdateCloudflare(time.Now())
					if err != nil {
						log.Printf("[webproxy] Cloudflare ranges: %v", err)
					}
					if changed {
						_, _ = WebProxySync(context.Background(), configDir, nil) // the new list goes into nginx
					}
				}
				// Renewals every 6 h; the digest window is checked hourly.
				for i := 0; i < 6; i++ {
					time.Sleep(time.Hour)
					wpDigestTick(configDir, time.Now())
				}
			}
		}()
	})
}

// wpARIDue asks the CA's renewal window (ARI, RFC 9773): due once it opens.
// Any error means "not due by ARI" — the lifetime rule still applies.
func wpARIDue(ctx context.Context, configDir string, c *webproxy.Config, leaf *x509.Certificate, now time.Time) bool {
	if leaf == nil {
		return false
	}
	cl, err := wpACMEClient(configDir, c, wpDirectory(c), nil)
	if err != nil {
		return false
	}
	actx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	w, ok, err := cl.RenewalInfo(actx, leaf)
	if err != nil || !ok {
		return false
	}
	if !now.Before(w.Start) {
		log.Printf("[webproxy] the certificate authority asks to renew %v now (renewal window %s – %s)", leaf.DNSNames, w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339))
		return true
	}
	return false
}
