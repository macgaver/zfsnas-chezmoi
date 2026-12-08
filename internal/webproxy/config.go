// Package webproxy holds the Web Proxy's configuration model, its
// validation, and the generator that turns it into nginx configuration for
// the znas-proxy container. Nothing here touches the system: the portal
// (system/webproxy_*.go) loads/saves the config and pushes what Render
// produces into the container.
//
// Security rule of this package: no free text from the user ever reaches an
// nginx file. Every value is parsed into a typed form (netip.Addr, a
// validated FQDN, an int) by Validate before Render runs, and Render only
// ever prints those typed forms.
package webproxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Config is config/webproxy.json. Only the portal writes it.
type Config struct {
	Enabled  bool          `json:"enabled"`
	Domains  []Domain      `json:"domains"`
	ACME     ACMEAccount   `json:"acme"`
	Hosts    []Host        `json:"hosts"`
	Groups   []AccessGroup `json:"groups"`
	Users    []User        `json:"users"`
	Settings Settings      `json:"settings"`
	// PortalCerts: certificates for ZNAS portals (this server's or an
	// InterLink peer's), issued and renewed like the addresses' ones.
	PortalCerts []PortalCert `json:"portal_certs,omitempty"`
}

// Domain is a DNS name the user owns (or a DuckDNS-style name) under which
// web addresses live, with how certificates are obtained for it.
type Domain struct {
	Name        string `json:"name"`                   // "home.example.com", "znas-test.duckdns.org"
	Challenge   string `json:"challenge"`              // ChallengeDNS01 | ChallengeHTTP01
	DNSProvider string `json:"dns_provider,omitempty"` // "cloudflare", "duckdns", "desec", "rfc2136"…
	CredRef     string `json:"cred_ref,omitempty"`     // name of the encrypted credential file
	Wildcard    bool   `json:"wildcard"`               // one *.name certificate (DNS-01 only)
	// ChallengeAlias: the DNS host has no API (No-IP, …), so the user made
	// "_acme-challenge.<name>" a CNAME to this name, written through
	// DNSProvider instead (e.g. a free DuckDNS or deSEC name).
	ChallengeAlias string `json:"challenge_alias,omitempty"`
	// Public ports seen from the internet when they differ from 80/443 (a
	// router forwarding 9443 → 443): used in links, the HTTP→HTTPS redirect
	// and X-Forwarded-Port. 0 = standard.
	PublicHTTPSPort int `json:"public_https_port,omitempty"`
	PublicHTTPPort  int `json:"public_http_port,omitempty"`
	// Behind Cloudflare's proxy (orange cloud): trust CF-Connecting-IP from
	// Cloudflare's ranges; CloudflareOnly refuses direct connections.
	BehindCloudflare bool `json:"behind_cloudflare,omitempty"`
	CloudflareOnly   bool `json:"cloudflare_only,omitempty"`
}

const (
	ChallengeDNS01  = "dns01"
	ChallengeHTTP01 = "http01"
)

// ACMEAccount is the certificate authority account.
type ACMEAccount struct {
	Directory     string `json:"directory"`                 // ACME directory URL ("" = Let's Encrypt)
	Email         string `json:"email,omitempty"`           // contact for expiry notices
	EABKeyID      string `json:"eab_kid,omitempty"`         // ZeroSSL & co
	EABHMACRef    string `json:"eab_hmac_ref,omitempty"`    // encrypted
	AccountKeyRef string `json:"account_key_ref,omitempty"` // encrypted
	AccountURL    string `json:"account_url,omitempty"`
	// RootsPEM trusts a private CA for the directory's HTTPS (a home
	// step-ca, or Pebble in tests). Empty = the system's roots.
	RootsPEM string `json:"roots_pem,omitempty"`
	// Staging issues every certificate from Let's Encrypt's staging CA
	// (untrusted certificates, no rate limits): for trying a setup out.
	Staging bool `json:"staging,omitempty"`
}

// Host is one web address: a name, where it goes, who may use it.
type Host struct {
	ID              string   `json:"id"`
	FQDN            string   `json:"fqdn"`
	Aliases         []string `json:"aliases,omitempty"`
	Owner           string   `json:"owner,omitempty"` // "" = user-made; "app:<instance>" = App Catalog
	Target          Target   `json:"target"`
	Group           string   `json:"group"`                      // AccessGroup.ID
	RequireLogin    bool     `json:"require_login,omitempty"`    // before access groups had "auth" entries: converted by Normalize
	BlockReputation bool     `json:"block_reputation,omitempty"` // refuse addresses on the reputation lists
	Options         Options  `json:"options"`
	Enabled         bool     `json:"enabled"`
	Notes           string   `json:"notes,omitempty"` // UI only, never rendered
}

// Target is where a Host's traffic goes. Kind/Ref name it the way the UI
// picked it (so a container keeps working after a new DHCP lease); the
// portal resolves Kind/Ref to Addr:Port before every apply. Kind "url" is a
// fixed address typed by the admin.
type Target struct {
	Kind       string `json:"kind"`                  // TargetApp | TargetService | TargetInstance | TargetPortal | TargetURL
	Ref        string `json:"ref,omitempty"`         // app instance, service id, instance name
	Scheme     string `json:"scheme"`                // "http" | "https"
	Addr       string `json:"addr,omitempty"`        // IP literal (resolved or typed)
	Port       int    `json:"port"`                  // 1..65535
	SkipVerify bool   `json:"skip_verify,omitempty"` // upstream https with a self-signed certificate
}

const (
	TargetApp      = "app"
	TargetService  = "service"
	TargetInstance = "instance"
	TargetPortal   = "portal"
	TargetURL      = "url"
)

// Options are the per-address tunables behind "Advanced". Zero values mean
// the defaults below.
type Options struct {
	MaxBodyMB        int  `json:"max_body_mb,omitempty"` // 0 = DefaultMaxBodyMB; -1 = unlimited
	TimeoutS         int  `json:"timeout_s,omitempty"`   // 0 = DefaultTimeoutS
	HSTS             bool `json:"hsts,omitempty"`
	DisableWebsocket bool `json:"disable_websocket,omitempty"`
	// Compatibility: DisableChunked sends request bodies with a length
	// (no chunked transfer encoding) for older app servers; ForceHTTP11
	// turns HTTP/2 off for this address.
	DisableChunked bool `json:"disable_chunked,omitempty"`
	ForceHTTP11    bool `json:"force_http11,omitempty"`
	// Headers sent to the app (replace the proxy's own of the same name).
	Headers []Header `json:"headers,omitempty"`
}

const (
	DefaultMaxBodyMB = 10 * 1024 // 10 GB: photo/video uploads
	DefaultTimeoutS  = 300
	MaxTimeoutS      = 86400
)

// AccessGroup decides who may reach a Host. Its entries are read top to
// bottom and the first one matching the visitor decides: let in (allow),
// ask for a proxy login (auth), or refuse (deny). A visitor no entry
// matches is refused.
type AccessGroup struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	BuiltIn bool    `json:"built_in,omitempty"`
	Entries []Entry `json:"entries"`

	// Before ordered entries (read once, converted by Normalize): any
	// allow let in, any deny refused, deny won.
	Allow []Match `json:"allow,omitempty"`
	Deny  []Match `json:"deny,omitempty"`
}

// Entry is one line of an access group: who, and what happens to them.
type Entry struct {
	Match
	Action string `json:"action"` // ActionAllow | ActionAuth | ActionForm | ActionDeny
}

// Entry actions.
const (
	ActionAllow = "allow" // let in
	ActionAuth  = "auth"  // ask for a proxy user: the browser's Basic Auth prompt
	ActionForm  = "form"  // ask for a proxy user on a login page (session cookie, optional 2FA)
	ActionDeny  = "deny"  // refuse (403)
)

// MaxGroupEntries bounds a group (each entry is one nginx geo block).
const MaxGroupEntries = 64

// HasAuth reports whether some visitors are asked to sign in (either way).
func (g *AccessGroup) HasAuth() bool { return g.HasBasic() || g.HasForm() }

// HasBasic reports whether some visitors get the Basic Auth prompt.
func (g *AccessGroup) HasBasic() bool { return g.has(ActionAuth) }

// HasForm reports whether some visitors get the login page.
func (g *AccessGroup) HasForm() bool { return g.has(ActionForm) }

func (g *AccessGroup) has(action string) bool {
	for _, e := range g.Entries {
		if e.Action == action {
			return true
		}
	}
	return false
}

// HostNeedsLogin reports whether some visitors of h are asked to sign in.
func (c *Config) HostNeedsLogin(h Host) bool {
	g := c.Group(h.Group)
	return g != nil && g.HasAuth()
}

// HostLoginPage reports whether some visitors of h get the login page.
func (c *Config) HostLoginPage(h Host) bool {
	g := c.Group(h.Group)
	return g != nil && g.HasForm()
}

// HostByID returns the web address with that id.
func (c *Config) HostByID(id string) *Host {
	for i := range c.Hosts {
		if c.Hosts[i].ID == id {
			return &c.Hosts[i]
		}
	}
	return nil
}

// UserByName returns the proxy user with that name.
func (c *Config) UserByName(name string) *User {
	for i := range c.Users {
		if c.Users[i].Username == name {
			return &c.Users[i]
		}
	}
	return nil
}

// MayOpen reports whether the user is enabled and allowed on that address.
func (u *User) MayOpen(hostID string) bool {
	if !u.Enabled {
		return false
	}
	for _, h := range u.Hosts {
		if h == hostID {
			return true
		}
	}
	return false
}

// Match is one entry of an access group.
type Match struct {
	Kind  string `json:"kind"`            // MatchIP | MatchSubnet | MatchCountry | MatchLAN | MatchFWGroup
	Value string `json:"value,omitempty"` // "203.0.113.7", "198.51.100.0/24", "CA", "", firewall group id
	Label string `json:"label,omitempty"` // "Mom's house" — UI only, never rendered
}

const (
	MatchIP      = "ip"
	MatchSubnet  = "subnet"
	MatchCountry = "country"
	MatchLAN     = "lan"
	MatchFWGroup = "fwgroup"
)

// Built-in access groups.
const (
	GroupHome = "home" // Home network only — the default of every new address
	GroupAll  = "all"  // Internet (All)
)

// BuiltInGroups are always present and cannot be deleted or emptied.
func BuiltInGroups() []AccessGroup {
	return []AccessGroup{
		{ID: GroupHome, Name: "Home network only", BuiltIn: true, Entries: []Entry{{Match: Match{Kind: MatchLAN}, Action: ActionAllow}}},
		{ID: GroupAll, Name: "Internet (All)", BuiltIn: true, Entries: []Entry{
			{Match: Match{Kind: MatchSubnet, Value: "0.0.0.0/0"}, Action: ActionAllow},
			{Match: Match{Kind: MatchSubnet, Value: "::/0"}, Action: ActionAllow}}},
	}
}

// PortalCert is a certificate for a ZNAS portal: "<hostname>.<domain>".
type PortalCert struct {
	FQDN      string    `json:"fqdn"`
	For       string    `json:"for,omitempty"`    // "" = this server; else the InterLink link ID of the peer
	Server    string    `json:"server,omitempty"` // the portal's host name (display)
	Requested time.Time `json:"requested"`
	LastFetch time.Time `json:"last_fetch,omitempty"` // a peer last took it
}

// PortalCertName is the certificate file stem of a portal certificate.
func PortalCertName(fqdn string) string { return "portal." + fqdn }

// PortalCertFor returns the portal certificate entry of a name.
func (c *Config) PortalCertFor(fqdn string) *PortalCert {
	for i := range c.PortalCerts {
		if c.PortalCerts[i].FQDN == fqdn {
			return &c.PortalCerts[i]
		}
	}
	return nil
}

// User is a Web Proxy login (Basic Auth). Independent of portal users.
type User struct {
	Username          string    `json:"username"`
	Hash              string    `json:"hash"` // crypt(3) string written to htpasswd; never returned by the API
	Label             string    `json:"label,omitempty"`
	Enabled           bool      `json:"enabled"`
	Hosts             []string  `json:"hosts"` // Host IDs this user may open
	CreatedAt         time.Time `json:"created_at"`
	PasswordChangedAt time.Time `json:"password_changed_at"`

	// Two-step verification on the login page (not possible with Basic
	// Auth). The secret lives encrypted in webproxy/creds/<TOTPRef>.enc;
	// it is set at the user's first login after Require2FA is turned on.
	Require2FA bool      `json:"require_2fa,omitempty"`
	TOTPRef    string    `json:"totp_ref,omitempty"`
	TOTPSince  time.Time `json:"totp_since,omitempty"`
}

// Settings are proxy-wide.
type Settings struct {
	StatsDir      string `json:"stats_dir,omitempty"`      // pool dataset dir for logs + geo databases
	RetentionDays int    `json:"retention_days,omitempty"` // raw logs; 0 = DefaultRetentionDays
	KeepQuery     bool   `json:"keep_query,omitempty"`     // log query strings (off = privacy default)
	WeeklyDigest  bool   `json:"weekly_digest,omitempty"`  // Monday summary through the alert targets
	NoAutoUpdate  bool   `json:"no_auto_update,omitempty"` // off = nightly package update of the proxy container (default on)
	CPU           int    `json:"cpu,omitempty"`            // container limits; 0 = defaults
	MemoryMB      int    `json:"memory_mb,omitempty"`
	// LocalDNS: Firewall networks whose DNS server answers the web
	// addresses with this server's address there (none = off).
	LocalDNS []LocalDNSTarget `json:"local_dns,omitempty"`
	// Where visitors reach the proxy (Web Proxy settings → Listening).
	// ListenIPs: addresses of this server; ListenIfaces: Firewall internet
	// interfaces (dynamic addresses, PPPoE). Both empty = automatic (the
	// server's main address). Ports 0 = 443 / 80.
	ListenIPs    []string `json:"listen_ips,omitempty"`
	ListenIfaces []string `json:"listen_ifaces,omitempty"`
	HTTPSPort    int      `json:"https_port,omitempty"`
	HTTPPort     int      `json:"http_port,omitempty"`
	// NoHTTP: do not publish port 80 (no Incus port, no Firewall forward).
	// Allowed only while no domain proves ownership on port 80 (HTTP-01).
	NoHTTP bool `json:"no_http,omitempty"`

	// Automatic blocking of addresses that probe or guess passwords on web
	// addresses open beyond home (Web Proxy settings → Automatic blocking).
	// Zero values are the defaults: on, 10 failed logins or 50 refused or
	// missing pages within 10 minutes, blocked 1 hour doubling on each
	// repeat up to 7 days.
	AutoBlockOff    bool `json:"auto_block_off,omitempty"`
	BlockLogins     int  `json:"block_logins,omitempty"`
	BlockErrors     int  `json:"block_errors,omitempty"`
	BlockMinutes    int  `json:"block_minutes,omitempty"` // first block; BlockUntilLifted = until lifted by hand
	BlockMaxMinutes int  `json:"block_max_minutes,omitempty"`
	BlockNoDoubling bool `json:"block_no_doubling,omitempty"`
}

// BlockUntilLifted as BlockMinutes: an automatic block lasts until lifted by hand.
const BlockUntilLifted = -1

// ListenHTTPS is the port visitors use for HTTPS on this server.
func (s Settings) ListenHTTPS() int {
	if s.HTTPSPort > 0 {
		return s.HTTPSPort
	}
	return 443
}

// ListenHTTP is the port for plain HTTP (redirects, HTTP certificate check).
func (s Settings) ListenHTTP() int {
	if s.HTTPPort > 0 {
		return s.HTTPPort
	}
	return 80
}

// HTTP01Domains lists the domains whose certificates are checked on port 80.
func (c *Config) HTTP01Domains() []string {
	var out []string
	for _, d := range c.Domains {
		if d.Challenge == ChallengeHTTP01 {
			out = append(out, d.Name)
		}
	}
	return out
}

// HTTPOpen reports whether port 80 is published: unless the admin turned it
// off, and always while a domain needs it for its certificate.
func (c *Config) HTTPOpen() bool {
	return !c.Settings.NoHTTP || len(c.HTTP01Domains()) > 0
}

// LocalDNSTarget is one Firewall network (interface id) and the address of
// this server the web addresses resolve to there.
type LocalDNSTarget struct {
	Interface string `json:"interface"`
	IP        string `json:"ip"`
}

const DefaultRetentionDays = 90

// Normalize fills defaults and makes sure the built-in groups exist with
// their fixed definitions (an edited or missing built-in is restored).
func (c *Config) Normalize() {
	if c.Domains == nil {
		c.Domains = []Domain{}
	}
	if c.Hosts == nil {
		c.Hosts = []Host{}
	}
	if c.Users == nil {
		c.Users = []User{}
	}
	builtin := BuiltInGroups()
	keep := make([]AccessGroup, 0, len(c.Groups)+len(builtin))
	keep = append(keep, builtin...)
	for _, g := range c.Groups {
		if g.ID == GroupHome || g.ID == GroupAll {
			continue
		}
		g.BuiltIn = false
		keep = append(keep, g)
	}
	c.Groups = keep
	for i := range c.Groups {
		convertAllowDeny(&c.Groups[i])
	}
	for i := range c.Hosts {
		if c.Hosts[i].Group == "" {
			c.Hosts[i].Group = GroupHome
		}
	}
	c.convertRequireLogin()
	if c.Settings.RetentionDays == 0 {
		c.Settings.RetentionDays = DefaultRetentionDays
	}
}

// convertAllowDeny turns a group of the "deny wins" form into ordered
// entries with the same meaning: every deny first, then every allow.
func convertAllowDeny(g *AccessGroup) {
	if len(g.Entries) == 0 {
		for _, m := range g.Deny {
			g.Entries = append(g.Entries, Entry{Match: m, Action: ActionDeny})
		}
		for _, m := range g.Allow {
			g.Entries = append(g.Entries, Entry{Match: m, Action: ActionAllow})
		}
	}
	if g.Entries == nil {
		g.Entries = []Entry{}
	}
	g.Allow, g.Deny = nil, nil
}

// convertRequireLogin moves the old per-address "Require login" into the
// access groups: an address that had it gets "<its group> + login", a copy
// of its group whose allow entries ask for a login instead.
func (c *Config) convertRequireLogin() {
	for i := range c.Hosts {
		h := &c.Hosts[i]
		if !h.RequireLogin {
			continue
		}
		h.RequireLogin = false
		src := c.Group(h.Group)
		if src == nil || src.HasAuth() {
			continue
		}
		id := h.Group + "-login"
		if len(id) > 63 {
			id = strings.TrimRight(h.Group[:57], "-") + "-login"
		}
		if c.Group(id) == nil {
			ng := AccessGroup{ID: id, Name: src.Name + " + login", Entries: []Entry{}}
			for _, e := range src.Entries {
				if e.Action == ActionAllow {
					e.Action = ActionAuth
				}
				ng.Entries = append(ng.Entries, e)
			}
			c.Groups = append(c.Groups, ng)
		}
		h.Group = id
	}
}

// Group returns the access group with that id.
func (c *Config) Group(id string) *AccessGroup {
	for i := range c.Groups {
		if c.Groups[i].ID == id {
			return &c.Groups[i]
		}
	}
	return nil
}

// DomainFor returns the configured domain a name falls under (the longest
// match), or nil.
func (c *Config) DomainFor(fqdn string) *Domain {
	var best *Domain
	for i := range c.Domains {
		d := &c.Domains[i]
		if fqdn == d.Name || hasDotSuffix(fqdn, d.Name) {
			if best == nil || len(d.Name) > len(best.Name) {
				best = d
			}
		}
	}
	return best
}

func hasDotSuffix(name, zone string) bool {
	return len(name) > len(zone)+1 && name[len(name)-len(zone)-1] == '.' && name[len(name)-len(zone):] == zone
}

// UsersFor returns the enabled users allowed on a host, sorted by name.
func (c *Config) UsersFor(hostID string) []User {
	var out []User
	for _, u := range c.Users {
		if !u.Enabled {
			continue
		}
		for _, h := range u.Hosts {
			if h == hostID {
				out = append(out, u)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// Load reads config/webproxy.json; a missing file is an empty config.
func Load(configDir string) (*Config, error) {
	c := &Config{}
	b, err := os.ReadFile(Path(configDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, c); err != nil {
			return nil, err
		}
	}
	c.Normalize()
	return c, nil
}

// Save writes atomically, 0600 (it carries password hashes).
func Save(configDir string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	p := Path(configDir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Path is the config file location.
func Path(configDir string) string { return filepath.Join(configDir, "webproxy.json") }

// Dir holds the Web Proxy's secrets and certificates (config/webproxy/).
func Dir(configDir string) string { return filepath.Join(configDir, "webproxy") }
