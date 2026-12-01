package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ARI: ACME Renewal Information (RFC 9773). The CA suggests, per
// certificate, a window to renew in — and moves it earlier when it must
// revoke certificates (mass-revocation incidents). x/crypto/acme does not
// implement it; this is the small read-only part a client needs.

// RenewalWindow is the CA's suggestion.
type RenewalWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// ARICertID is base64url(AKI keyIdentifier) "." base64url(serial).
func ARICertID(leaf *x509.Certificate) (string, error) {
	if len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil {
		return "", errors.New("certificate has no authority key identifier")
	}
	serial := leaf.SerialNumber.Bytes()
	if len(serial) > 0 && serial[0]&0x80 != 0 { // DER INTEGER: keep it positive
		serial = append([]byte{0}, serial...)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(leaf.AuthorityKeyId) + "." + enc.EncodeToString(serial), nil
}

func (cl *Client) httpClient() *http.Client {
	if cl.httpClientOverride != nil {
		return cl.httpClientOverride
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	if len(cl.RootsPEM) > 0 {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(cl.RootsPEM)
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	return hc
}

// RenewalInfo asks the CA for a certificate's renewal window. It returns
// ok=false when the CA does not offer ARI (the caller then uses its own
// rule).
func (cl *Client) RenewalInfo(ctx context.Context, leaf *x509.Certificate) (w RenewalWindow, ok bool, err error) {
	dir := cl.Directory
	if dir == "" {
		dir = LetsEncrypt
	}
	hc := cl.httpClient()
	get := func(u string, out any) error {
		req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	var d struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := get(dir, &d); err != nil {
		return w, false, err
	}
	if d.RenewalInfo == "" {
		return w, false, nil
	}
	id, err := ARICertID(leaf)
	if err != nil {
		return w, false, err
	}
	var r struct {
		SuggestedWindow RenewalWindow `json:"suggestedWindow"`
	}
	if err := get(d.RenewalInfo+"/"+id, &r); err != nil {
		return w, false, err
	}
	if r.SuggestedWindow.Start.IsZero() || r.SuggestedWindow.End.Before(r.SuggestedWindow.Start) {
		return w, false, errors.New("invalid renewal window")
	}
	return r.SuggestedWindow, true, nil
}
