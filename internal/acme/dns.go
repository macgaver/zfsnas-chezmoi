package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DNSProvider publishes TXT records through a DNS host's API.
type DNSProvider interface {
	// SetTXT adds value at fqdn ("_acme-challenge.photos.example.com").
	SetTXT(ctx context.Context, fqdn, value string) error
	// ClearTXT removes that value (best effort).
	ClearTXT(ctx context.Context, fqdn, value string) error
}

// DNSSolver is a dns-01 Solver on top of a DNSProvider. After publishing it
// waits until the record is visible, so the CA does not look too early.
type DNSSolver struct {
	Provider DNSProvider
	// Visible reports whether value is published at fqdn. Default: the
	// zone's own name servers, then public DNS-over-HTTPS.
	Visible func(ctx context.Context, fqdn, value string) (bool, error)
	Timeout time.Duration // default 3 minutes
	Log     func(string)
	// Alias delegates the check: "_acme-challenge.<name>" is a CNAME (made
	// once by the user at a DNS host without an API, e.g. No-IP) to this
	// name, whose zone the Provider can write. The CA follows the CNAME.
	Alias string
	// LookupCNAME is the resolver used to check the CNAME (tests).
	LookupCNAME func(ctx context.Context, host string) (string, error)
}

// CheckAlias verifies that rec ("_acme-challenge.example.com") is a CNAME
// to alias, with an error telling exactly which record to create.
func CheckAlias(ctx context.Context, rec, alias string, lookup func(context.Context, string) (string, error)) error {
	if lookup == nil {
		lookup = PublicCNAME
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	norm := func(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
	got, err := lookup(ctx, rec)
	if err == nil && norm(got) == norm(alias) {
		return nil
	}
	want := fmt.Sprintf("create the DNS record %s  CNAME  %s at your DNS host", rec, norm(alias))
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && !de.IsNotFound {
			return nil // cannot tell from here (DNS blocked): let the CA check
		}
		return errors.New("the delegation record is missing: " + want)
	}
	if norm(got) == norm(rec) {
		return errors.New("the delegation record is missing: " + want)
	}
	return fmt.Errorf("%s points to %s, not to %s: %s", rec, norm(got), norm(alias), want)
}

func (s *DNSSolver) target(domain string) (rec, at string) {
	rec = "_acme-challenge." + strings.TrimPrefix(domain, "*.")
	if s.Alias != "" {
		return rec, s.Alias
	}
	return rec, rec
}

func (s *DNSSolver) Type() string { return "dns-01" }

func (s *DNSSolver) Present(ctx context.Context, domain, _, value string) error {
	rec, fqdn := s.target(domain)
	if s.Alias != "" {
		if err := CheckAlias(ctx, rec, s.Alias, s.LookupCNAME); err != nil {
			return err
		}
		if s.Log != nil {
			s.Log(rec + " is delegated to " + s.Alias + ".")
		}
	}
	if err := s.Provider.SetTXT(ctx, fqdn, value); err != nil {
		return err
	}
	visible := s.Visible
	if visible == nil {
		visible = TXTVisible
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 3 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	if s.Log != nil {
		s.Log("Waiting for the DNS record to be visible…")
	}
	var lastErr error
	for time.Now().Before(deadline) {
		ok, err := visible(ctx, fqdn, value)
		if ok {
			// Secondary name servers may lag the one that answered.
			return sleepCtx(ctx, 10*time.Second)
		}
		lastErr = err
		if err := sleepCtx(ctx, 5*time.Second); err != nil {
			return err
		}
	}
	if lastErr != nil {
		// Could not check (no DNS access from here): let the CA try anyway.
		return nil
	}
	return fmt.Errorf("the DNS record %s did not appear within %s", fqdn, timeout)
}

func (s *DNSSolver) CleanUp(ctx context.Context, domain, _, value string) error {
	_, fqdn := s.target(domain)
	return s.Provider.ClearTXT(ctx, fqdn, value)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// TXTVisible asks the zone's authoritative name servers directly (no cache
// in between); when port 53 is blocked it falls back to public DNS over
// HTTPS (Cloudflare). An error means "could not tell".
func TXTVisible(ctx context.Context, fqdn, value string) (bool, error) {
	if ok, err := txtFromAuthoritative(ctx, fqdn, value); err == nil {
		return ok, nil
	}
	return txtFromDoH(ctx, fqdn, value)
}

func txtFromAuthoritative(ctx context.Context, fqdn, value string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var nss []*net.NS
	for name := fqdn; strings.Count(name, ".") >= 1; name = name[strings.Index(name, ".")+1:] {
		if r, err := net.DefaultResolver.LookupNS(ctx, name); err == nil && len(r) > 0 {
			nss = r
			break
		}
	}
	if len(nss) == 0 {
		return false, errors.New("no name servers found")
	}
	var lastErr error
	for _, ns := range nss {
		host := strings.TrimSuffix(ns.Host, ".")
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(host, "53"))
		}}
		txts, err := r.LookupTXT(ctx, fqdn)
		if err != nil {
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				return false, nil
			}
			lastErr = err
			continue
		}
		for _, t := range txts {
			if t == value {
				return true, nil
			}
		}
		return false, nil
	}
	return false, lastErr
}

var dohURL = "https://cloudflare-dns.com/dns-query"

// PublicCNAME is the CNAME of host as the internet sees it (what the CA
// follows), through public DNS over HTTPS. The server's own resolver is no
// use here: a local DNS that also serves the domain (split horizon, e.g.
// the Firewall's DNS with the same local domain) answers from its own
// records. Without DoH it falls back to the system resolver. Like
// net.LookupCNAME it returns host itself when there is no CNAME, and a
// not-found DNSError when the name does not exist.
var PublicCNAME = func(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", dohURL+"?name="+url.QueryEscape(host)+"&type=CNAME", nil)
	req.Header.Set("Accept", "application/dns-json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return net.DefaultResolver.LookupCNAME(ctx, host)
	}
	defer resp.Body.Close()
	var r struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r) != nil {
		return net.DefaultResolver.LookupCNAME(ctx, host)
	}
	for _, a := range r.Answer {
		if a.Type == 5 {
			return a.Data, nil
		}
	}
	switch r.Status {
	case 0:
		return host + ".", nil // exists, no CNAME
	case 3:
		return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	default:
		return "", &net.DNSError{Err: fmt.Sprintf("DNS status %d", r.Status), Name: host}
	}
}

func txtFromDoH(ctx context.Context, fqdn, value string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", dohURL+"?name="+url.QueryEscape(fqdn)+"&type=TXT", nil)
	req.Header.Set("Accept", "application/dns-json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var r struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return false, err
	}
	for _, a := range r.Answer {
		if a.Type == 16 && strings.Trim(a.Data, `"`) == value {
			return true, nil
		}
	}
	return false, nil
}

// ── HTTP helper shared by the providers ──────────────────────────────────

var apiClient = &http.Client{Timeout: 30 * time.Second}

func doJSON(ctx context.Context, method, u string, headers map[string]string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil && resp.StatusCode < 300 {
			return resp.StatusCode, fmt.Errorf("unexpected answer: %w", err)
		}
	}
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(b))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return resp.StatusCode, nil
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
