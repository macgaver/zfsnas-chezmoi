package webproxy

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// FieldError is one problem, with the JSON-ish path of the offending field so
// the UI can put the message under it.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e FieldError) Error() string { return e.Path + ": " + e.Message }

// ValidationErrors is everything wrong with a config.
type ValidationErrors []FieldError

func (v ValidationErrors) Error() string {
	parts := make([]string, len(v))
	for i, e := range v {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "; ")
}

var (
	reID       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reLabel    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reLinkID   = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	reTOTPRef  = regexp.MustCompile(`^totp-[a-f0-9]{16}$`)
	reUsername = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)
	reCountry  = regexp.MustCompile(`^[A-Z]{2}$`)
	// crypt(3) strings nginx's auth_basic understands: SHA-512/256-crypt.
	reHash = regexp.MustCompile(`^\$(5|6)\$(rounds=[0-9]{4,9}\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43,86}$`)
	// Firewall alias / auto group ids ("auto:firehol-level1", "lan_servers").
	reFWGroup = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// reservedTLD are names that never exist on the internet (RFC 2606/6761):
// certificate authorities refuse contact addresses under them.
var reservedTLD = map[string]bool{"invalid": true, "test": true, "example": true, "localhost": true, "local": true, "lan": true, "home": true, "internal": true}

// DNSProviders are the DNS-01 providers this release implements.
var DNSProviders = map[string]string{
	"cloudflare":   "Cloudflare",
	"duckdns":      "DuckDNS",
	"desec":        "deSEC",
	"gandi":        "Gandi LiveDNS",
	"ovh":          "OVH",
	"porkbun":      "Porkbun",
	"digitalocean": "DigitalOcean",
	"hetzner":      "Hetzner",
	"route53":      "Amazon Route 53",
	"dynu":         "Dynu",
	"linode":       "Linode (Akamai)",
	"vultr":        "Vultr",
	"rfc2136":      "My own DNS server (RFC 2136)",
	// Only providers implemented in internal/acme are listed (a test keeps
	// it so), so the UI never offers one that fails at the first certificate.
}

// ValidFQDN reports whether s is a lowercase, dotted DNS name made of valid
// labels (no wildcard, no trailing dot, not an IP address).
func ValidFQDN(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasSuffix(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if !reLabel.MatchString(l) {
			return false
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for _, r := range tld {
		if r < '0' || r > '9' {
			allDigits = false
		}
	}
	return !allDigits
}

// ValidUpstreamAddr reports whether a is an address the proxy may forward
// to: a unicast address that is not loopback (inside the container that is
// the container itself), link-local or cloud metadata, nor unspecified.
func ValidUpstreamAddr(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() &&
		!a.IsMulticast() && !a.IsUnspecified() && !a.IsInterfaceLocalMulticast()
}

// Validate checks the whole config. Call after Normalize.
func Validate(c *Config) error {
	var errs ValidationErrors
	add := func(path, format string, a ...any) {
		errs = append(errs, FieldError{Path: path, Message: fmt.Sprintf(format, a...)})
	}

	localIfs := map[string]bool{}
	for i, t := range c.Settings.LocalDNS {
		p := fmt.Sprintf("settings.local_dns[%d]", i)
		if a, err := netip.ParseAddr(t.IP); err != nil || !a.Is4() {
			add(p+".ip", "%q is not an IPv4 address", t.IP)
		}
		if t.Interface == "" || localIfs[t.Interface] {
			add(p+".interface", "each network once")
		}
		localIfs[t.Interface] = true
	}

	st := c.Settings
	if st.HTTPSPort < 0 || st.HTTPSPort > 65535 {
		add("settings.https_port", "port must be between 1 and 65535")
	}
	if st.HTTPPort < 0 || st.HTTPPort > 65535 {
		add("settings.http_port", "port must be between 1 and 65535")
	}
	if st.ListenHTTPS() == st.ListenHTTP() {
		add("settings.http_port", "HTTP and HTTPS need different ports")
	}
	if st.NoHTTP {
		if ds := c.HTTP01Domains(); len(ds) > 0 {
			add("settings.no_http", "port 80 is turned off in the Web Proxy settings, but %s proves ownership on port 80: switch it to the DNS method, or turn port 80 back on", strings.Join(ds, ", "))
		}
	}
	seenIP := map[string]bool{}
	for i, ip := range st.ListenIPs {
		if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() {
			add(fmt.Sprintf("settings.listen_ips[%d]", i), "%q is not an IPv4 address", ip)
		} else if seenIP[ip] {
			add(fmt.Sprintf("settings.listen_ips[%d]", i), "%s is listed twice", ip)
		}
		seenIP[ip] = true
	}

	domains := map[string]bool{}
	for i, d := range c.Domains {
		p := fmt.Sprintf("domains[%d]", i)
		if !ValidFQDN(d.Name) {
			add(p+".name", "%q is not a valid domain name", d.Name)
		} else if domains[d.Name] {
			add(p+".name", "%s is listed twice", d.Name)
		}
		domains[d.Name] = true
		switch d.Challenge {
		case ChallengeDNS01:
			if _, ok := DNSProviders[d.DNSProvider]; !ok {
				add(p+".dns_provider", "unknown DNS provider %q", d.DNSProvider)
			}
			if a := d.ChallengeAlias; a != "" {
				bare := strings.TrimPrefix(a, "_acme-challenge.")
				switch {
				case !ValidFQDN(bare):
					add(p+".challenge_alias", "%q is not a valid DNS name", a)
				case bare == d.Name || strings.HasSuffix(bare, "."+d.Name):
					add(p+".challenge_alias", "the delegation name must be outside %s, in a zone the DNS provider manages", d.Name)
				case d.DNSProvider == "duckdns" && !strings.HasSuffix(bare, ".duckdns.org"):
					add(p+".challenge_alias", "with DuckDNS, delegate to one of your duckdns.org names")
				}
			}
		case ChallengeHTTP01:
			if d.Wildcard {
				add(p+".wildcard", "a wildcard certificate needs the DNS method")
			}
		default:
			add(p+".challenge", "choose the DNS or the HTTP method")
		}
		for _, port := range []struct {
			name string
			v    int
		}{{"public_https_port", d.PublicHTTPSPort}, {"public_http_port", d.PublicHTTPPort}} {
			if port.v < 0 || port.v > 65535 {
				add(p+"."+port.name, "port must be between 1 and 65535")
			}
		}
		if d.CloudflareOnly && !d.BehindCloudflare {
			add(p+".cloudflare_only", "only possible when the domain is behind Cloudflare's proxy")
		}
		if d.CredRef != "" && !reID.MatchString(d.CredRef) {
			add(p+".cred_ref", "invalid credential reference")
		}
	}

	groups := map[string]bool{}
	for i, g := range c.Groups {
		p := fmt.Sprintf("groups[%d]", i)
		if !reID.MatchString(g.ID) {
			add(p+".id", "invalid id %q", g.ID)
		} else if groups[g.ID] {
			add(p+".id", "id %q is used twice", g.ID)
		}
		groups[g.ID] = true
		if n := strings.TrimSpace(g.Name); n == "" || len(n) > 64 {
			add(p+".name", "give the group a name (up to 64 characters)")
		}
		letsIn := false
		for j, e := range g.Entries {
			ep := fmt.Sprintf("%s.entries[%d]", p, j)
			switch e.Action {
			case ActionAllow, ActionAuth, ActionForm:
				letsIn = true
			case ActionDeny:
			default:
				add(ep+".action", "choose Allow, Basic Auth, Login Screen or Deny")
			}
			validateMatch(ep, e.Match, add)
		}
		if g.HasBasic() && g.HasForm() {
			add(p+".entries", "a group uses either Basic Auth or Login Screen, not both")
		}
		if !letsIn {
			add(p+".entries", "a group must let someone in: add at least one Allow, Basic Auth or Login Screen entry")
		}
		if len(g.Entries) > MaxGroupEntries {
			add(p+".entries", "at most %d entries per group", MaxGroupEntries)
		}
	}

	hostIDs := map[string]bool{}
	names := map[string]string{} // fqdn/alias → owning host id
	for i, h := range c.Hosts {
		p := fmt.Sprintf("hosts[%d]", i)
		if !reID.MatchString(h.ID) {
			add(p+".id", "invalid id %q", h.ID)
		} else if hostIDs[h.ID] {
			add(p+".id", "id %q is used twice", h.ID)
		}
		hostIDs[h.ID] = true
		for k, n := range append([]string{h.FQDN}, h.Aliases...) {
			fp := p + ".fqdn"
			if k > 0 {
				fp = fmt.Sprintf("%s.aliases[%d]", p, k-1)
			}
			if !ValidFQDN(n) {
				add(fp, "%q is not a valid address", n)
				continue
			}
			if other, dup := names[n]; dup {
				add(fp, "%s is already used by another web address (%s)", n, other)
			}
			names[n] = h.ID
			if c.DomainFor(n) == nil {
				add(fp, "%s is not under any of your domains: add the domain first", n)
			}
		}
		if !groups[h.Group] {
			add(p+".group", "unknown access group %q", h.Group)
		}
		validateTarget(p+".target", h.Target, add)
		if h.Options.MaxBodyMB < -1 || h.Options.MaxBodyMB > 1024*1024 {
			add(p+".options.max_body_mb", "upload limit must be between 1 MB and 1 TB, or unlimited")
		}
		if h.Options.TimeoutS < 0 || h.Options.TimeoutS > MaxTimeoutS {
			add(p+".options.timeout_s", "timeout must be between 1 second and 24 hours")
		}
		validateHeaders(p+".options.headers", h.Options.Headers, add)
		if h.Owner != "" && !strings.HasPrefix(h.Owner, "app:") {
			add(p+".owner", "invalid owner %q", h.Owner)
		}
	}

	users := map[string]bool{}
	for i, u := range c.Users {
		p := fmt.Sprintf("users[%d]", i)
		if !reUsername.MatchString(u.Username) {
			add(p+".username", "user names are 2–32 lowercase letters, digits, dots, dashes or underscores")
		} else if users[u.Username] {
			add(p+".username", "%s exists already", u.Username)
		}
		users[u.Username] = true
		if !reHash.MatchString(u.Hash) {
			add(p+".hash", "password is not set")
		}
		if u.TOTPRef != "" && !reTOTPRef.MatchString(u.TOTPRef) {
			add(p+".totp_ref", "invalid 2FA reference")
		}
		for j, h := range u.Hosts {
			if !hostIDs[h] {
				add(fmt.Sprintf("%s.hosts[%d]", p, j), "unknown web address %q", h)
			}
		}
	}

	seenPortal := map[string]bool{}
	for i, pc := range c.PortalCerts {
		p := fmt.Sprintf("portal_certs[%d]", i)
		if !ValidFQDN(pc.FQDN) || c.DomainFor(pc.FQDN) == nil {
			add(p+".fqdn", "%q is not a name under one of your domains", pc.FQDN)
		} else if seenPortal[pc.FQDN] {
			add(p+".fqdn", "%s is listed twice", pc.FQDN)
		} else if hostIDs := names[pc.FQDN]; hostIDs != "" {
			add(p+".fqdn", "%s is already a web address", pc.FQDN)
		}
		seenPortal[pc.FQDN] = true
		if pc.For != "" && !reLinkID.MatchString(pc.For) {
			add(p+".for", "invalid server reference")
		}
	}

	if e := c.ACME.Email; e != "" {
		at := strings.LastIndexByte(e, '@')
		dom := strings.ToLower(e[at+1:])
		tld := dom[strings.LastIndexByte(dom, '.')+1:]
		if at < 1 || !ValidFQDN(dom) || reservedTLD[tld] {
			add("acme_email", "enter a real e-mail address (or leave it empty): the certificate authority refuses %q", e)
		}
	}
	if c.Settings.RetentionDays < 7 || c.Settings.RetentionDays > 730 {
		add("settings.retention_days", "keep logs between 7 and 730 days")
	}
	if s := c.Settings; s.BlockLogins != 0 && (s.BlockLogins < 3 || s.BlockLogins > 1000) {
		add("settings.block_logins", "failed logins before blocking: 3 to 1000")
	}
	if s := c.Settings; s.BlockErrors != 0 && (s.BlockErrors < 10 || s.BlockErrors > 10000) {
		add("settings.block_errors", "refused or missing pages before blocking: 10 to 10000")
	}
	if m := c.Settings.BlockMinutes; m != 0 && m != BlockUntilLifted && (m < 5 || m > 366*24*60) {
		add("settings.block_minutes", "block for 5 minutes to 1 year, or until lifted by hand")
	}
	if m := c.Settings.BlockMaxMinutes; m != 0 && (m < 5 || m > 366*24*60) {
		add("settings.block_max_minutes", "longest block: 5 minutes to 1 year")
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

func validateMatch(p string, m Match, add func(string, string, ...any)) {
	switch m.Kind {
	case MatchIP:
		a, err := netip.ParseAddr(m.Value)
		if err != nil || a.Zone() != "" {
			add(p+".value", "%q is not an IP address", m.Value)
		}
	case MatchSubnet:
		pf, err := netip.ParsePrefix(m.Value)
		if err != nil {
			add(p+".value", "%q is not a subnet (example: 198.51.100.0/24)", m.Value)
		} else if pf.Masked() != pf {
			add(p+".value", "%s has host bits set: did you mean %s?", m.Value, pf.Masked())
		}
	case MatchCountry:
		if !reCountry.MatchString(m.Value) {
			add(p+".value", "%q is not a two-letter country code", m.Value)
		}
	case MatchLAN:
		if m.Value != "" {
			add(p+".value", "home networks take no value")
		}
	case MatchFWGroup:
		if !reFWGroup.MatchString(m.Value) {
			add(p+".value", "invalid firewall group %q", m.Value)
		}
	default:
		add(p+".kind", "unknown entry type %q", m.Kind)
	}
}

func validateTarget(p string, t Target, add func(string, string, ...any)) {
	switch t.Kind {
	case TargetApp, TargetService, TargetInstance, TargetPortal, TargetURL:
	default:
		add(p+".kind", "unknown target type %q", t.Kind)
	}
	if t.Scheme != "http" && t.Scheme != "https" {
		add(p+".scheme", "scheme must be http or https")
	}
	if t.Port < 1 || t.Port > 65535 {
		add(p+".port", "port must be between 1 and 65535")
	}
	if t.Kind == TargetURL && t.Addr == "" {
		add(p+".addr", "enter the IP address of the target")
	}
	if t.Addr != "" {
		a, err := netip.ParseAddr(t.Addr)
		if err != nil {
			add(p+".addr", "%q is not an IP address", t.Addr)
		} else if !ValidUpstreamAddr(a) {
			add(p+".addr", "%s cannot be a target (loopback, link-local and metadata addresses are refused)", t.Addr)
		}
	}
	if t.Kind != TargetURL && t.Kind != TargetPortal && t.Ref == "" {
		add(p+".ref", "choose what this address goes to")
	}
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }
