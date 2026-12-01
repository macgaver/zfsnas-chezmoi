package acme

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ── Gandi LiveDNS ────────────────────────────────────────────────────────

// Gandi uses a Personal Access Token with the "Manage domain name
// technical configurations" permission.
type Gandi struct {
	Token   string
	BaseURL string // tests
}

func (g *Gandi) base() string {
	if g.BaseURL != "" {
		return g.BaseURL
	}
	return "https://api.gandi.net/v5/livedns"
}

func (g *Gandi) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + g.Token}
}

func (g *Gandi) zone(ctx context.Context, fqdn string) (zone, sub string, err error) {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	for i := 1; i < len(labels)-1; i++ {
		z := strings.Join(labels[i:], ".")
		code, err := doJSON(ctx, "GET", g.base()+"/domains/"+url.PathEscape(z), g.hdr(), nil, nil)
		if err == nil && code == 200 {
			return z, strings.Join(labels[:i], "."), nil
		}
		if code == 401 || code == 403 {
			return "", "", fmt.Errorf("Gandi refused the token (HTTP %d)", code)
		}
	}
	return "", "", fmt.Errorf("Gandi: no domain of this account holds %s", fqdn)
}

func (g *Gandi) values(ctx context.Context, zone, sub string) []string {
	var r struct {
		Values []string `json:"rrset_values"`
	}
	if code, err := doJSON(ctx, "GET", g.base()+"/domains/"+url.PathEscape(zone)+"/records/"+url.PathEscape(sub)+"/TXT", g.hdr(), nil, &r); err != nil || code != 200 {
		return nil
	}
	return r.Values
}

func (g *Gandi) put(ctx context.Context, zone, sub string, vals []string) error {
	u := g.base() + "/domains/" + url.PathEscape(zone) + "/records/" + url.PathEscape(sub) + "/TXT"
	var err error
	if len(vals) == 0 {
		_, err = doJSON(ctx, "DELETE", u, g.hdr(), nil, nil)
	} else {
		_, err = doJSON(ctx, "PUT", u, g.hdr(), map[string]any{"rrset_values": vals, "rrset_ttl": 300}, nil)
	}
	if err != nil {
		return fmt.Errorf("Gandi: %w", err)
	}
	return nil
}

func (g *Gandi) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := g.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	vals := g.values(ctx, zone, sub)
	for _, v := range vals {
		if strings.Trim(v, `"`) == value {
			return nil
		}
	}
	return g.put(ctx, zone, sub, append(vals, `"`+value+`"`))
}

func (g *Gandi) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := g.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var keep []string
	for _, v := range g.values(ctx, zone, sub) {
		if strings.Trim(v, `"`) != value {
			keep = append(keep, v)
		}
	}
	return g.put(ctx, zone, sub, keep)
}

// ── OVH ──────────────────────────────────────────────────────────────────

// OVH API credentials: application key/secret + consumer key with rights on
// /domain/zone/*. Endpoint: "ovh-eu" (default), "ovh-ca", "ovh-us".
type OVH struct {
	Endpoint, AppKey, AppSecret, ConsumerKey string
	BaseURL                                  string // tests
	now                                      func() time.Time
}

var ovhEndpoints = map[string]string{"ovh-eu": "https://eu.api.ovh.com/1.0", "ovh-ca": "https://ca.api.ovh.com/1.0", "ovh-us": "https://api.us.ovhcloud.com/1.0"}

func (o *OVH) base() string {
	if o.BaseURL != "" {
		return o.BaseURL
	}
	if u, ok := ovhEndpoints[o.Endpoint]; ok {
		return u
	}
	return ovhEndpoints["ovh-eu"]
}

// call signs a request the OVH way: "$1$" + sha1(AS+CK+METHOD+URL+BODY+TS joined by "+").
func (o *OVH) call(ctx context.Context, method, path string, body any, out any) (int, error) {
	u := o.base() + path
	var payload string
	if body != nil {
		b, err := jsonMarshal(body)
		if err != nil {
			return 0, err
		}
		payload = string(b)
	}
	now := time.Now
	if o.now != nil {
		now = o.now
	}
	ts := strconv.FormatInt(now().Unix(), 10)
	sum := sha1.Sum([]byte(strings.Join([]string{o.AppSecret, o.ConsumerKey, method, u, payload, ts}, "+")))
	h := map[string]string{"X-Ovh-Application": o.AppKey, "X-Ovh-Consumer": o.ConsumerKey,
		"X-Ovh-Timestamp": ts, "X-Ovh-Signature": "$1$" + hex.EncodeToString(sum[:])}
	return doJSON(ctx, method, u, h, body, out)
}

func (o *OVH) zone(ctx context.Context, fqdn string) (zone, sub string, err error) {
	var zones []string
	if _, err := o.call(ctx, "GET", "/domain/zone", nil, &zones); err != nil {
		return "", "", fmt.Errorf("OVH: %w", err)
	}
	name := strings.TrimSuffix(fqdn, ".")
	for _, z := range zones {
		if strings.HasSuffix(name, "."+z) && len(z) > len(zone) {
			zone = z
		}
	}
	if zone == "" {
		return "", "", fmt.Errorf("OVH: no zone of this account holds %s", fqdn)
	}
	return zone, strings.TrimSuffix(name, "."+zone), nil
}

func (o *OVH) SetTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := o.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	if _, err := o.call(ctx, "POST", "/domain/zone/"+url.PathEscape(zone)+"/record",
		map[string]any{"fieldType": "TXT", "subDomain": sub, "target": value, "ttl": 60}, nil); err != nil {
		return fmt.Errorf("OVH: %w", err)
	}
	_, err = o.call(ctx, "POST", "/domain/zone/"+url.PathEscape(zone)+"/refresh", nil, nil)
	return err
}

func (o *OVH) ClearTXT(ctx context.Context, fqdn, value string) error {
	zone, sub, err := o.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	var ids []int64
	if _, err := o.call(ctx, "GET", "/domain/zone/"+url.PathEscape(zone)+"/record?fieldType=TXT&subDomain="+url.QueryEscape(sub), nil, &ids); err != nil {
		return err
	}
	for _, id := range ids {
		var rec struct {
			Target string `json:"target"`
		}
		p := "/domain/zone/" + url.PathEscape(zone) + "/record/" + strconv.FormatInt(id, 10)
		if _, err := o.call(ctx, "GET", p, nil, &rec); err == nil && strings.Trim(rec.Target, `"`) == value {
			_, _ = o.call(ctx, "DELETE", p, nil, nil)
		}
	}
	_, err = o.call(ctx, "POST", "/domain/zone/"+url.PathEscape(zone)+"/refresh", nil, nil)
	return err
}

// ── RFC 2136 (DNS UPDATE + TSIG) ─────────────────────────────────────────

// RFC2136 updates a self-hosted DNS server (BIND, PowerDNS, Technitium,
// Knot…) with a TSIG-signed DNS UPDATE.
type RFC2136 struct {
	Server    string // host:port (port 53 by default)
	Zone      string // the zone to update, e.g. "home.example.com"
	KeyName   string // TSIG key name
	Secret    string // base64
	Algorithm string // hmac-sha256 (default) | hmac-sha512 | hmac-sha1
	now       func() time.Time
}

func dnsName(n string) ([]byte, error) {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	var b []byte
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("invalid name %q", n)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0), nil
}

func (r *RFC2136) alg() (name string, h func() hash.Hash, err error) {
	switch strings.ToLower(strings.TrimSuffix(r.Algorithm, ".")) {
	case "", "hmac-sha256":
		return "hmac-sha256", sha256.New, nil
	case "hmac-sha512":
		return "hmac-sha512", sha512.New, nil
	case "hmac-sha1":
		return "hmac-sha1", sha1.New, nil
	}
	return "", nil, fmt.Errorf("unsupported TSIG algorithm %q", r.Algorithm)
}

// buildUpdate makes the signed UPDATE message adding (del=false) or
// deleting (del=true) one TXT value.
func (r *RFC2136) buildUpdate(fqdn, value string, del bool, id uint16) ([]byte, error) {
	zone, err := dnsName(r.Zone)
	if err != nil {
		return nil, err
	}
	owner, err := dnsName(fqdn)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(strings.TrimSuffix(strings.ToLower(fqdn), "."), strings.TrimSuffix(strings.ToLower(r.Zone), ".")) {
		return nil, fmt.Errorf("%s is not in zone %s", fqdn, r.Zone)
	}
	if len(value) > 255 {
		return nil, errors.New("TXT value too long")
	}
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[2:], 5<<11) // opcode UPDATE
	binary.BigEndian.PutUint16(msg[4:], 1)     // ZOCOUNT
	binary.BigEndian.PutUint16(msg[8:], 1)     // UPCOUNT
	msg = append(msg, zone...)
	msg = binary.BigEndian.AppendUint16(msg, 6) // SOA
	msg = binary.BigEndian.AppendUint16(msg, 1) // IN
	rdata := append([]byte{byte(len(value))}, value...)
	msg = append(msg, owner...)
	msg = binary.BigEndian.AppendUint16(msg, 16) // TXT
	if del {
		msg = binary.BigEndian.AppendUint16(msg, 254) // class NONE: delete this RR
		msg = binary.BigEndian.AppendUint32(msg, 0)
	} else {
		msg = binary.BigEndian.AppendUint16(msg, 1) // IN
		msg = binary.BigEndian.AppendUint32(msg, 60)
	}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rdata)))
	msg = append(msg, rdata...)
	return r.sign(msg, id)
}

// sign appends a TSIG record (RFC 8945).
func (r *RFC2136) sign(msg []byte, id uint16) ([]byte, error) {
	algName, hf, err := r.alg()
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Secret))
	if err != nil {
		return nil, errors.New("the TSIG secret is not valid base64")
	}
	keyName, err := dnsName(r.KeyName)
	if err != nil {
		return nil, err
	}
	algWire, _ := dnsName(algName)
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	t := uint64(now().Unix())
	timeBytes := []byte{byte(t >> 40), byte(t >> 32), byte(t >> 24), byte(t >> 16), byte(t >> 8), byte(t)}
	// TSIG variables covered by the MAC.
	var vars []byte
	vars = append(vars, keyName...)
	vars = binary.BigEndian.AppendUint16(vars, 255) // class ANY
	vars = binary.BigEndian.AppendUint32(vars, 0)   // TTL
	vars = append(vars, algWire...)
	vars = append(vars, timeBytes...)
	vars = binary.BigEndian.AppendUint16(vars, 300) // fudge
	vars = binary.BigEndian.AppendUint16(vars, 0)   // error
	vars = binary.BigEndian.AppendUint16(vars, 0)   // other len
	mac := hmac.New(hf, key)
	mac.Write(msg)
	mac.Write(vars)
	sum := mac.Sum(nil)

	var rd []byte
	rd = append(rd, algWire...)
	rd = append(rd, timeBytes...)
	rd = binary.BigEndian.AppendUint16(rd, 300)
	rd = binary.BigEndian.AppendUint16(rd, uint16(len(sum)))
	rd = append(rd, sum...)
	rd = binary.BigEndian.AppendUint16(rd, id)
	rd = binary.BigEndian.AppendUint16(rd, 0)
	rd = binary.BigEndian.AppendUint16(rd, 0)

	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1) // ARCOUNT
	out = append(out, keyName...)
	out = binary.BigEndian.AppendUint16(out, 250) // TSIG
	out = binary.BigEndian.AppendUint16(out, 255) // ANY
	out = binary.BigEndian.AppendUint32(out, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
	return append(out, rd...), nil
}

var rcodeText = map[int]string{1: "format error", 2: "server failure", 3: "name does not exist", 4: "not implemented",
	5: "refused (is this key allowed to update the zone?)", 9: "not authoritative for the zone (TSIG key rejected?)", 10: "name not in zone"}

func (r *RFC2136) send(ctx context.Context, fqdn, value string, del bool) error {
	var idb [2]byte
	_, _ = io.ReadFull(rand.Reader, idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg, err := r.buildUpdate(fqdn, value, del, id)
	if err != nil {
		return err
	}
	server := r.Server
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return fmt.Errorf("RFC 2136: %w", err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("RFC 2136: %w", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("RFC 2136: no answer from %s: %w", server, err)
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:]) != id {
		return errors.New("RFC 2136: unexpected answer")
	}
	if rc := int(binary.BigEndian.Uint16(buf[2:]) & 0xF); rc != 0 {
		t := rcodeText[rc]
		if t == "" {
			t = "code " + strconv.Itoa(rc)
		}
		return fmt.Errorf("RFC 2136: the server answered %s", t)
	}
	return nil
}

func (r *RFC2136) SetTXT(ctx context.Context, fqdn, value string) error {
	return r.send(ctx, fqdn, value, false)
}
func (r *RFC2136) ClearTXT(ctx context.Context, fqdn, value string) error {
	return r.send(ctx, fqdn, value, true)
}
