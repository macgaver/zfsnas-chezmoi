package acme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// NewDNSProvider builds a provider from its name and credentials (decrypted
// by the caller). Keys per provider:
//
//	duckdns:    token
//	cloudflare: token (API token with Zone.DNS:Edit)
//	desec:      token
func NewDNSProvider(name string, creds map[string]string) (DNSProvider, error) {
	tok := strings.TrimSpace(creds["token"])
	switch name {
	case "duckdns":
		if tok == "" {
			return nil, errors.New("DuckDNS needs its token")
		}
		return &DuckDNS{Token: tok}, nil
	case "cloudflare":
		if tok == "" {
			return nil, errors.New("Cloudflare needs an API token with Zone → DNS → Edit")
		}
		return &Cloudflare{Token: tok}, nil
	case "desec":
		if tok == "" {
			return nil, errors.New("deSEC needs an API token")
		}
		return &DeSEC{Token: tok}, nil
	case "gandi":
		if tok == "" {
			return nil, errors.New("Gandi needs a Personal Access Token with permission on the domain's DNS")
		}
		return &Gandi{Token: tok}, nil
	case "ovh":
		o := &OVH{Endpoint: strings.TrimSpace(creds["endpoint"]), AppKey: strings.TrimSpace(creds["application_key"]),
			AppSecret: strings.TrimSpace(creds["application_secret"]), ConsumerKey: strings.TrimSpace(creds["consumer_key"])}
		if o.AppKey == "" || o.AppSecret == "" || o.ConsumerKey == "" {
			return nil, errors.New("OVH needs an application key, application secret and consumer key")
		}
		return o, nil
	case "porkbun":
		pb := &Porkbun{APIKey: strings.TrimSpace(creds["api_key"]), SecretKey: strings.TrimSpace(creds["secret_key"])}
		if pb.APIKey == "" || pb.SecretKey == "" {
			return nil, errors.New("Porkbun needs the API key and the secret key")
		}
		return pb, nil
	case "digitalocean":
		if tok == "" {
			return nil, errors.New("DigitalOcean needs a personal access token with write access")
		}
		return &DigitalOcean{Token: tok}, nil
	case "hetzner":
		if tok == "" {
			return nil, errors.New("Hetzner needs an API token (Read & Write) of the project holding the zone")
		}
		return &Hetzner{Token: tok}, nil
	case "route53":
		r := &Route53{AccessKey: strings.TrimSpace(creds["access_key"]), SecretKey: strings.TrimSpace(creds["secret_key"])}
		if r.AccessKey == "" || r.SecretKey == "" {
			return nil, errors.New("Route 53 needs an access key ID and its secret access key")
		}
		return r, nil
	case "dynu":
		k := strings.TrimSpace(creds["api_key"])
		if k == "" {
			return nil, errors.New("Dynu needs its API key")
		}
		return &Dynu{APIKey: k}, nil
	case "linode":
		if tok == "" {
			return nil, errors.New("Linode needs a personal access token with Domains: Read/Write")
		}
		return &Linode{Token: tok}, nil
	case "vultr":
		if tok == "" {
			return nil, errors.New("Vultr needs its API key")
		}
		return &Vultr{Token: tok}, nil
	case "rfc2136":
		r := &RFC2136{Server: strings.TrimSpace(creds["server"]), Zone: strings.TrimSpace(creds["zone"]),
			KeyName: strings.TrimSpace(creds["key_name"]), Secret: strings.TrimSpace(creds["key_secret"]), Algorithm: strings.TrimSpace(creds["algorithm"])}
		if r.Server == "" || r.Zone == "" || r.KeyName == "" || r.Secret == "" {
			return nil, errors.New("RFC 2136 needs the DNS server, the zone, and a TSIG key name and secret")
		}
		if _, _, err := r.alg(); err != nil {
			return nil, err
		}
		return r, nil
	}
	return nil, fmt.Errorf("the %s DNS provider is not available in this version", name)
}

// ── DuckDNS ──────────────────────────────────────────────────────────────

// DuckDNS keeps ONE TXT value per account: a certificate covering both
// "x.duckdns.org" and "*.x.duckdns.org" cannot be validated in one go.
// The Web Proxy therefore only ever requests the wildcard for DuckDNS names.
type DuckDNS struct {
	Token   string
	BaseURL string // tests
}

// duckSub is the DuckDNS sub-domain owning a name: for
// "_acme-challenge.znas-test.duckdns.org" → "znas-test".
func duckSub(fqdn string) (string, error) {
	rest, ok := strings.CutSuffix(strings.TrimSuffix(fqdn, "."), ".duckdns.org")
	if !ok || rest == "" {
		return "", fmt.Errorf("%s is not a duckdns.org name", fqdn)
	}
	return rest[strings.LastIndex(rest, ".")+1:], nil
}

func (d *DuckDNS) call(ctx context.Context, q url.Values) error {
	base := d.BaseURL
	if base == "" {
		base = "https://www.duckdns.org"
	}
	q.Set("token", d.Token)
	q.Set("verbose", "true")
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/update?"+q.Encode(), nil)
	resp, err := apiClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !strings.HasPrefix(string(b), "OK") {
		return errors.New("DuckDNS refused the update (wrong token or sub-domain?)")
	}
	return nil
}

func (d *DuckDNS) SetTXT(ctx context.Context, fqdn, value string) error {
	sub, err := duckSub(fqdn)
	if err != nil {
		return err
	}
	return d.call(ctx, url.Values{"domains": {sub}, "txt": {value}})
}

func (d *DuckDNS) ClearTXT(ctx context.Context, fqdn, _ string) error {
	sub, err := duckSub(fqdn)
	if err != nil {
		return err
	}
	return d.call(ctx, url.Values{"domains": {sub}, "txt": {"removed"}, "clear": {"true"}})
}

// ── Cloudflare ───────────────────────────────────────────────────────────

type Cloudflare struct {
	Token   string
	BaseURL string // tests
}

func (c *Cloudflare) base() string {
	if c.BaseURL != "" {
		return c.BaseURL
	}
	return "https://api.cloudflare.com/client/v4"
}

func (c *Cloudflare) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.Token}
}

type cfList struct {
	Success bool `json:"success"`
	Result  []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Content string `json:"content"`
	} `json:"result"`
}

// zoneID finds the zone holding fqdn by trying each parent name.
func (c *Cloudflare) zoneID(ctx context.Context, fqdn string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	for i := 1; i < len(labels)-1; i++ {
		var r cfList
		if _, err := doJSON(ctx, "GET", c.base()+"/zones?name="+url.QueryEscape(strings.Join(labels[i:], ".")), c.hdr(), nil, &r); err != nil {
			return "", fmt.Errorf("Cloudflare: %w", err)
		}
		if len(r.Result) > 0 {
			return r.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("Cloudflare: no zone of this account holds %s (does the token cover it?)", fqdn)
}

func (c *Cloudflare) SetTXT(ctx context.Context, fqdn, value string) error {
	zid, err := c.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	_, err = doJSON(ctx, "POST", c.base()+"/zones/"+zid+"/dns_records", c.hdr(),
		map[string]any{"type": "TXT", "name": fqdn, "content": `"` + value + `"`, "ttl": 60}, nil)
	if err != nil {
		return fmt.Errorf("Cloudflare: %w", err)
	}
	return nil
}

func (c *Cloudflare) ClearTXT(ctx context.Context, fqdn, value string) error {
	zid, err := c.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	var r cfList
	if _, err := doJSON(ctx, "GET", c.base()+"/zones/"+zid+"/dns_records?type=TXT&name="+url.QueryEscape(fqdn), c.hdr(), nil, &r); err != nil {
		return err
	}
	for _, rec := range r.Result {
		// Only our value: a parallel order may have its own record here.
		if strings.Trim(rec.Content, `"`) != value {
			continue
		}
		if _, err := doJSON(ctx, "DELETE", c.base()+"/zones/"+zid+"/dns_records/"+url.PathEscape(rec.ID), c.hdr(), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

// ── deSEC ────────────────────────────────────────────────────────────────

type DeSEC struct {
	Token   string
	BaseURL string // tests
}

func (d *DeSEC) base() string {
	if d.BaseURL != "" {
		return d.BaseURL
	}
	return "https://desec.io/api/v1"
}

func (d *DeSEC) hdr() map[string]string {
	return map[string]string{"Authorization": "Token " + d.Token}
}

// zone returns the deSEC domain holding fqdn and the sub-name inside it.
func (d *DeSEC) zone(ctx context.Context, fqdn string) (zone, sub string, err error) {
	var r []struct {
		Name string `json:"name"`
	}
	if _, err := doJSON(ctx, "GET", d.base()+"/domains/?owns_qname="+url.QueryEscape(fqdn), d.hdr(), nil, &r); err != nil {
		return "", "", fmt.Errorf("deSEC: %w", err)
	}
	if len(r) == 0 {
		return "", "", fmt.Errorf("deSEC: no domain of this account holds %s", fqdn)
	}
	zone = r[0].Name
	sub = strings.TrimSuffix(strings.TrimSuffix(fqdn, "."+zone), zone)
	return zone, sub, nil
}

type desecRRset struct {
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
}

func (d *DeSEC) records(ctx context.Context, zone, sub string) ([]string, error) {
	var rr desecRRset
	code, err := doJSON(ctx, "GET", d.base()+"/domains/"+url.PathEscape(zone)+"/rrsets/"+url.PathEscape(sub)+"/TXT/", d.hdr(), nil, &rr)
	if code == 404 {
		return nil, nil
	}
	return rr.Records, err
}

func (d *DeSEC) put(ctx context.Context, zone, sub string, recs []string) error {
	// PUT on the collection with a list creates, replaces, or (empty
	// records) deletes the RRset in one call.
	body := []desecRRset{{Subname: sub, Type: "TXT", TTL: 3600, Records: recs}}
	if recs == nil {
		body[0].Records = []string{}
	}
	_, err := doJSON(ctx, "PUT", d.base()+"/domains/"+url.PathEscape(zone)+"/rrsets/", d.hdr(), body, nil)
	if err != nil {
		return fmt.Errorf("deSEC: %w", err)
	}
	return nil
}

// SetTXT adds the value next to any present (a wildcard and its base name
// share _acme-challenge.<name>: both values must be there at once).
func (d *DeSEC) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := d.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	recs, err := d.records(ctx, zone, sub)
	if err != nil {
		return err
	}
	q := `"` + value + `"`
	for _, r := range recs {
		if r == q {
			return nil
		}
	}
	return d.put(ctx, zone, sub, append(recs, q))
}

func (d *DeSEC) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := d.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	recs, err := d.records(ctx, zone, sub)
	if err != nil {
		return err
	}
	keep := []string{}
	for _, r := range recs {
		if r != `"`+value+`"` {
			keep = append(keep, r)
		}
	}
	return d.put(ctx, zone, sub, keep)
}
