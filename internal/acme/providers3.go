package acme

// More DNS providers: Porkbun, DigitalOcean, Hetzner, Amazon Route 53,
// Dynu, Linode (Akamai) and Vultr. Each finds the zone that holds the
// record by trying the record's parent names, longest first.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// zoneCandidates: "_acme-challenge.a.example.com" → [(a.example.com,
// "_acme-challenge"), (example.com, "_acme-challenge.a")].
func zoneCandidates(fqdn string) [][2]string {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(fqdn), "."), ".")
	var out [][2]string
	for i := 1; i < len(labels)-1; i++ {
		out = append(out, [2]string{strings.Join(labels[i:], "."), strings.Join(labels[:i], ".")})
	}
	return out
}

func unquote(s string) string { return strings.Trim(s, `"`) }

// ── Porkbun ──────────────────────────────────────────────────────────────

// Porkbun: API key + secret key; "API Access" must be turned on for the
// domain in Porkbun's domain management.
type Porkbun struct {
	APIKey, SecretKey string
	BaseURL           string // tests
}

func (p *Porkbun) base() string {
	if p.BaseURL != "" {
		return p.BaseURL
	}
	return "https://api.porkbun.com/api/json/v3"
}

type porkbunResp struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Records []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
	} `json:"records"`
}

func (p *Porkbun) call(ctx context.Context, path string, extra map[string]any) (*porkbunResp, error) {
	body := map[string]any{"apikey": p.APIKey, "secretapikey": p.SecretKey}
	for k, v := range extra {
		body[k] = v
	}
	var r porkbunResp
	code, err := doJSON(ctx, "POST", p.base()+path, nil, body, &r)
	if err != nil {
		if r.Message != "" {
			return &r, fmt.Errorf("Porkbun: %s", r.Message)
		}
		if code == 0 {
			return nil, fmt.Errorf("Porkbun: %w", err)
		}
		return &r, fmt.Errorf("Porkbun: %w", err)
	}
	if !strings.EqualFold(r.Status, "SUCCESS") {
		return &r, fmt.Errorf("Porkbun: %s", r.Message)
	}
	return &r, nil
}

func (p *Porkbun) zone(ctx context.Context, fqdn string) (string, string, error) {
	var last error
	for _, c := range zoneCandidates(fqdn) {
		if _, err := p.call(ctx, "/dns/retrieveByNameType/"+url.PathEscape(c[0])+"/TXT/"+url.PathEscape(c[1]), nil); err == nil {
			return c[0], c[1], nil
		} else {
			last = err
			if strings.Contains(strings.ToLower(err.Error()), "invalid api key") {
				return "", "", err
			}
		}
	}
	if last != nil {
		return "", "", fmt.Errorf("%v (is API Access turned on for the domain at Porkbun?)", last)
	}
	return "", "", fmt.Errorf("Porkbun: no domain of this account holds %s", fqdn)
}

func (p *Porkbun) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := p.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, "/dns/create/"+url.PathEscape(zone), map[string]any{"name": sub, "type": "TXT", "content": value, "ttl": "600"})
	return err
}

func (p *Porkbun) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := p.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	r, err := p.call(ctx, "/dns/retrieveByNameType/"+url.PathEscape(zone)+"/TXT/"+url.PathEscape(sub), nil)
	if err != nil {
		return err
	}
	for _, rec := range r.Records {
		if unquote(rec.Content) == value {
			if _, err := p.call(ctx, "/dns/delete/"+url.PathEscape(zone)+"/"+url.PathEscape(rec.ID), nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// ── DigitalOcean ─────────────────────────────────────────────────────────

// DigitalOcean: a personal access token with write scope on domains.
type DigitalOcean struct {
	Token   string
	BaseURL string // tests
}

func (d *DigitalOcean) base() string {
	if d.BaseURL != "" {
		return d.BaseURL
	}
	return "https://api.digitalocean.com/v2"
}

func (d *DigitalOcean) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + d.Token}
}

func (d *DigitalOcean) zone(ctx context.Context, fqdn string) (string, string, error) {
	for _, c := range zoneCandidates(fqdn) {
		code, err := doJSON(ctx, "GET", d.base()+"/domains/"+url.PathEscape(c[0]), d.hdr(), nil, nil)
		if err == nil {
			return c[0], c[1], nil
		}
		if code == 401 || code == 403 {
			return "", "", fmt.Errorf("DigitalOcean refused the token (HTTP %d)", code)
		}
	}
	return "", "", fmt.Errorf("DigitalOcean: no domain of this account holds %s", fqdn)
}

type doRecord struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
}

func (d *DigitalOcean) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := d.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	if _, err := doJSON(ctx, "POST", d.base()+"/domains/"+url.PathEscape(zone)+"/records", d.hdr(),
		map[string]any{"type": "TXT", "name": sub, "data": value, "ttl": 30}, nil); err != nil {
		return fmt.Errorf("DigitalOcean: %w", err)
	}
	return nil
}

func (d *DigitalOcean) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, _, err := d.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var r struct {
		Records []doRecord `json:"domain_records"`
	}
	u := d.base() + "/domains/" + url.PathEscape(zone) + "/records?per_page=200&type=TXT&name=" + url.QueryEscape(strings.TrimSuffix(fqdn, "."))
	if _, err := doJSON(ctx, "GET", u, d.hdr(), nil, &r); err != nil {
		return fmt.Errorf("DigitalOcean: %w", err)
	}
	for _, rec := range r.Records {
		if rec.Type == "TXT" && unquote(rec.Data) == value {
			if _, err := doJSON(ctx, "DELETE", d.base()+"/domains/"+url.PathEscape(zone)+"/records/"+strconv.FormatInt(rec.ID, 10), d.hdr(), nil, nil); err != nil {
				return fmt.Errorf("DigitalOcean: %w", err)
			}
		}
	}
	return nil
}

// ── Hetzner (Hetzner Console DNS, Cloud API) ─────────────────────────────

// Hetzner: an API token of the Cloud project that holds the DNS zone
// (Read & Write).
type Hetzner struct {
	Token   string
	BaseURL string // tests
}

func (h *Hetzner) base() string {
	if h.BaseURL != "" {
		return h.BaseURL
	}
	return "https://api.hetzner.cloud/v1"
}

func (h *Hetzner) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + h.Token}
}

func (h *Hetzner) zone(ctx context.Context, fqdn string) (string, string, error) {
	for _, c := range zoneCandidates(fqdn) {
		var r struct {
			Zones []struct {
				Name string `json:"name"`
			} `json:"zones"`
		}
		code, err := doJSON(ctx, "GET", h.base()+"/zones?name="+url.QueryEscape(c[0]), h.hdr(), nil, &r)
		if code == 401 || code == 403 {
			return "", "", fmt.Errorf("Hetzner refused the token (HTTP %d)", code)
		}
		if err == nil && len(r.Zones) > 0 {
			return c[0], c[1], nil
		}
	}
	return "", "", fmt.Errorf("Hetzner: no DNS zone of this project holds %s", fqdn)
}

func (h *Hetzner) action(ctx context.Context, fqdn, value, act string) error {
	zone, sub, err := h.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	u := h.base() + "/zones/" + url.PathEscape(zone) + "/rrsets/" + url.PathEscape(sub) + "/TXT/actions/" + act
	body := map[string]any{"records": []map[string]string{{"value": `"` + value + `"`}}}
	if act == "add_records" {
		body["ttl"] = 60
	}
	code, err := doJSON(ctx, "POST", u, h.hdr(), body, nil)
	if err != nil && !(act == "remove_records" && code == 404) {
		return fmt.Errorf("Hetzner: %w", err)
	}
	return nil
}

func (h *Hetzner) SetTXT(ctx context.Context, fqdn, value string) error {
	return h.action(ctx, fqdn, value, "add_records")
}

func (h *Hetzner) ClearTXT(ctx context.Context, fqdn, value string) error {
	return h.action(ctx, fqdn, value, "remove_records")
}

// ── Dynu ─────────────────────────────────────────────────────────────────

// Dynu: the API key of the account (Control Panel → API Credentials).
type Dynu struct {
	APIKey  string
	BaseURL string // tests
}

func (d *Dynu) base() string {
	if d.BaseURL != "" {
		return d.BaseURL
	}
	return "https://api.dynu.com/v2"
}

func (d *Dynu) hdr() map[string]string { return map[string]string{"API-Key": d.APIKey} }

func (d *Dynu) root(ctx context.Context, fqdn string) (id int64, node string, err error) {
	var r struct {
		ID         int64  `json:"id"`
		DomainName string `json:"domainName"`
		Node       string `json:"node"`
	}
	code, err := doJSON(ctx, "GET", d.base()+"/dns/getroot/"+url.PathEscape(strings.TrimSuffix(fqdn, ".")), d.hdr(), nil, &r)
	if code == 401 || code == 403 {
		return 0, "", fmt.Errorf("Dynu refused the API key (HTTP %d)", code)
	}
	if err != nil || r.ID == 0 {
		return 0, "", fmt.Errorf("Dynu: no domain of this account holds %s", fqdn)
	}
	return r.ID, r.Node, nil
}

func (d *Dynu) SetTXT(ctx context.Context, fqdn, value string) error {
	id, node, err := d.root(ctx, fqdn)
	if err != nil {
		return err
	}
	if _, err := doJSON(ctx, "POST", fmt.Sprintf("%s/dns/%d/record", d.base(), id), d.hdr(),
		map[string]any{"nodeName": node, "recordType": "TXT", "textData": value, "ttl": 120, "state": true}, nil); err != nil {
		return fmt.Errorf("Dynu: %w", err)
	}
	return nil
}

func (d *Dynu) ClearTXT(ctx context.Context, fqdn, value string) error {
	id, node, err := d.root(ctx, fqdn)
	if err != nil {
		return err
	}
	var r struct {
		Records []struct {
			ID         int64  `json:"id"`
			NodeName   string `json:"nodeName"`
			RecordType string `json:"recordType"`
			TextData   string `json:"textData"`
		} `json:"dnsRecords"`
	}
	if _, err := doJSON(ctx, "GET", fmt.Sprintf("%s/dns/%d/record", d.base(), id), d.hdr(), nil, &r); err != nil {
		return fmt.Errorf("Dynu: %w", err)
	}
	for _, rec := range r.Records {
		if rec.RecordType == "TXT" && rec.NodeName == node && unquote(rec.TextData) == value {
			if _, err := doJSON(ctx, "DELETE", fmt.Sprintf("%s/dns/%d/record/%d", d.base(), id, rec.ID), d.hdr(), nil, nil); err != nil {
				return fmt.Errorf("Dynu: %w", err)
			}
		}
	}
	return nil
}

// ── Linode (Akamai) ──────────────────────────────────────────────────────

// Linode: a personal access token with Domains: Read/Write.
type Linode struct {
	Token   string
	BaseURL string // tests
}

func (l *Linode) base() string {
	if l.BaseURL != "" {
		return l.BaseURL
	}
	return "https://api.linode.com/v4"
}

func (l *Linode) hdr(filter string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + l.Token}
	if filter != "" {
		h["X-Filter"] = filter
	}
	return h
}

func (l *Linode) zone(ctx context.Context, fqdn string) (int64, string, error) {
	for _, c := range zoneCandidates(fqdn) {
		var r struct {
			Data []struct {
				ID     int64  `json:"id"`
				Domain string `json:"domain"`
			} `json:"data"`
		}
		f, _ := jsonMarshal(map[string]string{"domain": c[0]})
		code, err := doJSON(ctx, "GET", l.base()+"/domains", l.hdr(string(f)), nil, &r)
		if code == 401 || code == 403 {
			return 0, "", fmt.Errorf("Linode refused the token (HTTP %d)", code)
		}
		if err != nil {
			return 0, "", fmt.Errorf("Linode: %w", err)
		}
		for _, d := range r.Data {
			if strings.EqualFold(d.Domain, c[0]) {
				return d.ID, c[1], nil
			}
		}
	}
	return 0, "", fmt.Errorf("Linode: no domain of this account holds %s", fqdn)
}

func (l *Linode) SetTXT(ctx context.Context, fqdn, value string) error {
	id, sub, err := l.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	if _, err := doJSON(ctx, "POST", fmt.Sprintf("%s/domains/%d/records", l.base(), id), l.hdr(""),
		map[string]any{"type": "TXT", "name": sub, "target": value, "ttl_sec": 300}, nil); err != nil {
		return fmt.Errorf("Linode: %w", err)
	}
	return nil
}

func (l *Linode) ClearTXT(ctx context.Context, fqdn, value string) error {
	id, sub, err := l.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var r struct {
		Data []struct {
			ID     int64  `json:"id"`
			Type   string `json:"type"`
			Name   string `json:"name"`
			Target string `json:"target"`
		} `json:"data"`
	}
	if _, err := doJSON(ctx, "GET", fmt.Sprintf("%s/domains/%d/records?page_size=500", l.base(), id), l.hdr(""), nil, &r); err != nil {
		return fmt.Errorf("Linode: %w", err)
	}
	for _, rec := range r.Data {
		if rec.Type == "TXT" && strings.EqualFold(rec.Name, sub) && unquote(rec.Target) == value {
			if _, err := doJSON(ctx, "DELETE", fmt.Sprintf("%s/domains/%d/records/%d", l.base(), id, rec.ID), l.hdr(""), nil, nil); err != nil {
				return fmt.Errorf("Linode: %w", err)
			}
		}
	}
	return nil
}

// ── Vultr ────────────────────────────────────────────────────────────────

// Vultr: the account's API key (Account → API), with the NAS's public
// address allowed in its access control.
type Vultr struct {
	Token   string
	BaseURL string // tests
}

func (v *Vultr) base() string {
	if v.BaseURL != "" {
		return v.BaseURL
	}
	return "https://api.vultr.com/v2"
}

func (v *Vultr) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + v.Token}
}

func (v *Vultr) zone(ctx context.Context, fqdn string) (string, string, error) {
	for _, c := range zoneCandidates(fqdn) {
		code, err := doJSON(ctx, "GET", v.base()+"/domains/"+url.PathEscape(c[0]), v.hdr(), nil, nil)
		if err == nil {
			return c[0], c[1], nil
		}
		if code == 401 || code == 403 {
			return "", "", fmt.Errorf("Vultr refused the API key (HTTP %d): check its access control allows this NAS", code)
		}
	}
	return "", "", fmt.Errorf("Vultr: no domain of this account holds %s", fqdn)
}

func (v *Vultr) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := v.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	if _, err := doJSON(ctx, "POST", v.base()+"/domains/"+url.PathEscape(zone)+"/records", v.hdr(),
		map[string]any{"type": "TXT", "name": sub, "data": `"` + value + `"`, "ttl": 120}, nil); err != nil {
		return fmt.Errorf("Vultr: %w", err)
	}
	return nil
}

func (v *Vultr) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := v.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var r struct {
		Records []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
			Name string `json:"name"`
			Data string `json:"data"`
		} `json:"records"`
	}
	if _, err := doJSON(ctx, "GET", v.base()+"/domains/"+url.PathEscape(zone)+"/records?per_page=500", v.hdr(), nil, &r); err != nil {
		return fmt.Errorf("Vultr: %w", err)
	}
	for _, rec := range r.Records {
		if rec.Type == "TXT" && strings.EqualFold(rec.Name, sub) && unquote(rec.Data) == value {
			if _, err := doJSON(ctx, "DELETE", v.base()+"/domains/"+url.PathEscape(zone)+"/records/"+url.PathEscape(rec.ID), v.hdr(), nil, nil); err != nil {
				return fmt.Errorf("Vultr: %w", err)
			}
		}
	}
	return nil
}

// ── Amazon Route 53 ──────────────────────────────────────────────────────

// Route53: an IAM access key allowed route53:ListHostedZonesByName,
// ListResourceRecordSets and ChangeResourceRecordSets.
type Route53 struct {
	AccessKey, SecretKey string
	BaseURL              string // tests
	now                  func() time.Time
}

func (r *Route53) base() string {
	if r.BaseURL != "" {
		return r.BaseURL
	}
	return "https://route53.amazonaws.com"
}

// call signs with AWS Signature Version 4 (global service: us-east-1).
func (r *Route53) call(ctx context.Context, method, path, query string, body []byte, out any) (int, error) {
	u := r.base() + path
	if query != "" {
		u += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	t := now().UTC()
	amzDate, day := t.Format("20060102T150405Z"), t.Format("20060102")
	sum := sha256.Sum256(body)
	payload := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payload)
	if body != nil {
		req.Header.Set("Content-Type", "application/xml")
	}
	host := req.URL.Host
	signed := "host;x-amz-content-sha256;x-amz-date"
	canonHeaders := "host:" + host + "\nx-amz-content-sha256:" + payload + "\nx-amz-date:" + amzDate + "\n"
	canonQuery := ""
	if query != "" {
		q, _ := url.ParseQuery(query)
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			for _, v := range q[k] {
				parts = append(parts, awsEscape(k)+"="+awsEscape(v))
			}
		}
		canonQuery = strings.Join(parts, "&")
	}
	canon := method + "\n" + req.URL.EscapedPath() + "\n" + canonQuery + "\n" + canonHeaders + "\n" + signed + "\n" + payload
	scope := day + "/us-east-1/route53/aws4_request"
	ch := sha256.Sum256([]byte(canon))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(ch[:])
	k := hmacSHA256([]byte("AWS4"+r.SecretKey), day)
	k = hmacSHA256(k, "us-east-1")
	k = hmacSHA256(k, "route53")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+r.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
	resp, err := apiClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("Route 53: %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Message string `xml:"Error>Message"`
		}
		_ = xml.Unmarshal(b, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(b))
			if len(e.Message) > 300 {
				e.Message = e.Message[:300]
			}
		}
		return resp.StatusCode, fmt.Errorf("Route 53: HTTP %d: %s", resp.StatusCode, e.Message)
	}
	if out != nil {
		if err := xml.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("Route 53: unexpected answer: %w", err)
		}
	}
	return resp.StatusCode, nil
}

func hmacSHA256(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

// awsEscape is SigV4 URI encoding (RFC 3986 unreserved kept).
func awsEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func (r *Route53) zoneID(ctx context.Context, fqdn string) (string, error) {
	for _, c := range zoneCandidates(fqdn) {
		var out struct {
			Zones []struct {
				ID     string `xml:"Id"`
				Name   string `xml:"Name"`
				Config struct {
					Private bool `xml:"PrivateZone"`
				} `xml:"Config"`
			} `xml:"HostedZones>HostedZone"`
		}
		code, err := r.call(ctx, "GET", "/2013-04-01/hostedzonesbyname", "dnsname="+url.QueryEscape(c[0])+"&maxitems=5", nil, &out)
		if code == 401 || code == 403 {
			return "", err
		}
		if err != nil {
			return "", err
		}
		for _, z := range out.Zones {
			if strings.EqualFold(strings.TrimSuffix(z.Name, "."), c[0]) && !z.Config.Private {
				return strings.TrimPrefix(z.ID, "/hostedzone/"), nil
			}
		}
	}
	return "", fmt.Errorf("Route 53: no public hosted zone of this account holds %s", fqdn)
}

func (r *Route53) values(ctx context.Context, id, fqdn string) ([]string, int, error) {
	var out struct {
		Sets []struct {
			Name    string   `xml:"Name"`
			Type    string   `xml:"Type"`
			TTL     int      `xml:"TTL"`
			Records []string `xml:"ResourceRecords>ResourceRecord>Value"`
		} `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	name := strings.TrimSuffix(fqdn, ".") + "."
	if _, err := r.call(ctx, "GET", "/2013-04-01/hostedzone/"+id+"/rrset", "name="+url.QueryEscape(name)+"&type=TXT&maxitems=1", nil, &out); err != nil {
		return nil, 0, err
	}
	for _, s := range out.Sets {
		if s.Type == "TXT" && strings.EqualFold(s.Name, name) {
			return s.Records, s.TTL, nil
		}
	}
	return nil, 60, nil
}

func (r *Route53) change(ctx context.Context, id, fqdn, action string, ttl int, vals []string) error {
	type rr struct {
		Value string `xml:"Value"`
	}
	type set struct {
		Name    string `xml:"Name"`
		Type    string `xml:"Type"`
		TTL     int    `xml:"TTL"`
		Records []rr   `xml:"ResourceRecords>ResourceRecord"`
	}
	type change struct {
		Action string `xml:"Action"`
		Set    set    `xml:"ResourceRecordSet"`
	}
	type req struct {
		XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
		Changes []change `xml:"ChangeBatch>Changes>Change"`
	}
	if ttl <= 0 {
		ttl = 60
	}
	s := set{Name: strings.TrimSuffix(fqdn, ".") + ".", Type: "TXT", TTL: ttl}
	for _, v := range vals {
		s.Records = append(s.Records, rr{Value: v})
	}
	b, err := xml.Marshal(req{Changes: []change{{Action: action, Set: s}}})
	if err != nil {
		return err
	}
	_, err = r.call(ctx, "POST", "/2013-04-01/hostedzone/"+id+"/rrset", "", append([]byte(xml.Header), b...), nil)
	return err
}

func (r *Route53) SetTXT(ctx context.Context, fqdn, value string) error {
	id, err := r.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	vals, ttl, err := r.values(ctx, id, fqdn)
	if err != nil {
		return err
	}
	q := `"` + value + `"`
	for _, v := range vals {
		if v == q {
			return nil
		}
	}
	return r.change(ctx, id, fqdn, "UPSERT", ttl, append(vals, q))
}

func (r *Route53) ClearTXT(ctx context.Context, fqdn, value string) error {
	id, err := r.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	vals, ttl, err := r.values(ctx, id, fqdn)
	if err != nil {
		return err
	}
	var keep []string
	for _, v := range vals {
		if unquote(v) != value {
			keep = append(keep, v)
		}
	}
	switch {
	case len(keep) == len(vals):
		return nil
	case len(keep) == 0:
		return r.change(ctx, id, fqdn, "DELETE", ttl, vals)
	default:
		return r.change(ctx, id, fqdn, "UPSERT", ttl, keep)
	}
}
