package system

// Certificates for ZNAS portals from the Web Proxy's ACME (Settings →
// Security → "Use for ZNAS"): "<hostname>.<domain>" for this server or for an
// InterLink peer that asks. A domain with a wildcard certificate (DNS check)
// serves them from it; otherwise (HTTP check) each name gets its own. They
// are renewed with the addresses' ones; the
// portal side (install, switch without restart, InterLink pins) lives in
// handlers/portal_acme.go.

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zfsnas/internal/webproxy"
)

// PortalHostLabel turns a host name into the first label of its portal
// name: "ZNAS40.lan" → "znas40".
func PortalHostLabel(hostname string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	h = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, h)
	h = strings.Trim(h, "-")
	if len(h) > 63 {
		h = strings.Trim(h[:63], "-")
	}
	if h == "" {
		h = "znas"
	}
	return h
}

// PortalCertOption is a name the Web Proxy can certify for a portal.
type PortalCertOption struct {
	FQDN      string `json:"fqdn"`
	Domain    string `json:"domain"`
	Challenge string `json:"challenge"` // dns01 | http01
	Provider  string `json:"provider,omitempty"`
	Wildcard  bool   `json:"wildcard,omitempty"` // served from the domain's *.domain certificate
}

// WebProxyPortalOptions lists "<label>.<domain>" for every configured domain
// (nothing when the Web Proxy is off).
func WebProxyPortalOptions(configDir, hostname string) []PortalCertOption {
	c, err := webproxy.Load(configDir)
	if err != nil || !c.Enabled {
		return nil
	}
	label := PortalHostLabel(hostname)
	var out []PortalCertOption
	for i, d := range c.Domains {
		fq := label + "." + d.Name
		if !webproxy.ValidFQDN(fq) {
			continue
		}
		out = append(out, PortalCertOption{FQDN: fq, Domain: d.Name, Challenge: d.Challenge, Provider: d.DNSProvider, Wildcard: wildcardCovers(&c.Domains[i], fq)})
	}
	return out
}

// WebProxyAddPortalCert records a portal name to certify and renew. forID is
// "" for this server, else the peer's link ID; server is its host name.
func WebProxyAddPortalCert(configDir, fqdn, forID, server string) error {
	wpConfigMu.Lock()
	defer wpConfigMu.Unlock()
	c, err := webproxy.Load(configDir)
	if err != nil {
		return err
	}
	if !c.Enabled {
		return errors.New("the Web Proxy is not enabled on this server")
	}
	if pc := c.PortalCertFor(fqdn); pc != nil {
		if pc.For != forID {
			return fmt.Errorf("%s is already certified for another server", fqdn)
		}
		return nil
	}
	c.PortalCerts = append(c.PortalCerts, webproxy.PortalCert{FQDN: fqdn, For: forID, Server: server, Requested: time.Now()})
	if err := webproxy.Validate(c); err != nil {
		return err
	}
	return webproxy.Save(configDir, c)
}

// WebProxyRemovePortalCert stops renewing a portal certificate.
func WebProxyRemovePortalCert(configDir, fqdn string) error {
	wpConfigMu.Lock()
	defer wpConfigMu.Unlock()
	c, err := webproxy.Load(configDir)
	if err != nil {
		return err
	}
	out := c.PortalCerts[:0]
	found := false
	for _, pc := range c.PortalCerts {
		if pc.FQDN == fqdn {
			found = true
			continue
		}
		out = append(out, pc)
	}
	if !found {
		return fmt.Errorf("no portal certificate for %s", fqdn)
	}
	c.PortalCerts = out
	if err := webproxy.Save(configDir, c); err != nil {
		return err
	}
	name := webproxy.PortalCertName(fqdn)
	_ = os.Remove(filepath.Join(WebProxyCertDir(configDir), name+".crt"))
	_ = os.Remove(filepath.Join(WebProxyCertDir(configDir), name+".key"))
	return nil
}

// WebProxyPortalCertTouch records that the peer took its certificate.
func WebProxyPortalCertTouch(configDir, fqdn string) {
	wpConfigMu.Lock()
	defer wpConfigMu.Unlock()
	if c, err := webproxy.Load(configDir); err == nil {
		if pc := c.PortalCertFor(fqdn); pc != nil {
			pc.LastFetch = time.Now()
			_ = webproxy.Save(configDir, c)
		}
	}
}

// portalCertSource is the certificate a portal name is served from: the
// domain's wildcard when the domain is checked by DNS with a wildcard
// (wild=true), else the name's own certificate.
func portalCertSource(c *webproxy.Config, fqdn string) (name string, wild bool) {
	if c != nil {
		if d := c.DomainFor(fqdn); d != nil && wildcardCovers(d, fqdn) {
			return "wild." + d.Name, true
		}
	}
	return webproxy.PortalCertName(fqdn), false
}

// WebProxyPortalCertSource is portalCertSource from the saved configuration.
func WebProxyPortalCertSource(configDir, fqdn string) (name string, wild bool) {
	c, _ := webproxy.Load(configDir)
	return portalCertSource(c, fqdn)
}

// WebProxyPortalCertNeed returns the certificate need that serves a portal
// name (the domain's wildcard, or its own).
func WebProxyPortalCertNeed(configDir, fqdn string) (CertNeed, bool) {
	c, err := webproxy.Load(configDir)
	if err != nil {
		return CertNeed{}, false
	}
	name, _ := portalCertSource(c, fqdn)
	for _, n := range WebProxyCertNeeds(c) {
		if n.Name == name {
			return n, true
		}
	}
	return CertNeed{}, false
}

// WebProxyPortalCertPEM returns the issued pair serving a portal name (nil
// when not issued yet).
func WebProxyPortalCertPEM(configDir, fqdn string) (certPEM, keyPEM []byte, leaf *x509.Certificate) {
	name, _ := WebProxyPortalCertSource(configDir, fqdn)
	dir := WebProxyCertDir(configDir)
	c, err1 := os.ReadFile(filepath.Join(dir, name+".crt"))
	k, err2 := os.ReadFile(filepath.Join(dir, name+".key"))
	if err1 != nil || err2 != nil {
		return nil, nil, nil
	}
	if b, _ := pem.Decode(c); b != nil {
		leaf, _ = x509.ParseCertificate(b.Bytes)
	}
	if leaf == nil {
		return nil, nil, nil
	}
	return c, k, leaf
}

// WebProxyPortalCertState is the renewal state of a portal name (running,
// last error).
func WebProxyPortalCertState(configDir, fqdn string) CertState {
	name, _ := WebProxyPortalCertSource(configDir, fqdn)
	return LoadCertStates(configDir)[name]
}

// WebProxyPortalCertSourceIn is portalCertSource for a loaded configuration.
func WebProxyPortalCertSourceIn(c *webproxy.Config, fqdn string) (name string, wild bool) {
	return portalCertSource(c, fqdn)
}
