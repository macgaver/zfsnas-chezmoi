// Package acme obtains certificates from an ACME certificate authority
// (Let's Encrypt, ZeroSSL, a home step-ca…) with golang.org/x/crypto/acme.
// It knows nothing about the Web Proxy: the caller says which names to put
// in a certificate and how to prove control of them (a Solver).
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// Well-known directories.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ZeroSSL            = "https://acme.zerossl.com/v2/DV90"
)

// Solver proves control of names for one challenge type.
type Solver interface {
	// Type is "dns-01" or "http-01".
	Type() string
	// Present publishes the proof. For dns-01, value is the TXT record value
	// for "_acme-challenge.<domain>"; for http-01, token/value are the file
	// name and content under /.well-known/acme-challenge/.
	Present(ctx context.Context, domain, token, value string) error
	// CleanUp removes it (best effort).
	CleanUp(ctx context.Context, domain, token, value string) error
}

// Client is an ACME account at one CA.
type Client struct {
	Directory string
	Email     string
	EABKeyID  string
	EABHMAC   []byte
	Key       crypto.Signer // account key
	// RootsPEM, when set, are the only CAs trusted for the directory's HTTPS
	// (a private CA such as step-ca or Pebble). Empty = system roots.
	RootsPEM []byte
	Log      func(string)

	c                  *xacme.Client
	httpClientOverride *http.Client // tests
}

// NewAccountKey makes an account key (ECDSA P-256).
func NewAccountKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalKey / ParseKey convert keys to and from PEM.
func MarshalKey(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func ParseKey(p []byte) (crypto.Signer, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, errors.New("no PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("not a signing key")
	}
	return s, nil
}

func (cl *Client) log(format string, a ...any) {
	if cl.Log != nil {
		cl.Log(fmt.Sprintf(format, a...))
	}
}

func (cl *Client) client() (*xacme.Client, error) {
	if cl.c != nil {
		return cl.c, nil
	}
	if cl.Key == nil {
		return nil, errors.New("no account key")
	}
	dir := cl.Directory
	if dir == "" {
		dir = LetsEncrypt
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	if len(cl.RootsPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cl.RootsPEM) {
			return nil, errors.New("the custom CA certificate is not valid PEM")
		}
		hc.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	cl.c = &xacme.Client{Key: cl.Key, DirectoryURL: dir, HTTPClient: hc, UserAgent: "znas-webproxy"}
	return cl.c, nil
}

// Register creates the account, or finds the existing one for this key.
// Returns the account URL.
func (cl *Client) Register(ctx context.Context) (string, error) {
	c, err := cl.client()
	if err != nil {
		return "", err
	}
	acct := &xacme.Account{}
	if cl.Email != "" {
		acct.Contact = []string{"mailto:" + cl.Email}
	}
	if cl.EABKeyID != "" {
		acct.ExternalAccountBinding = &xacme.ExternalAccountBinding{KID: cl.EABKeyID, Key: cl.EABHMAC}
	}
	a, err := c.Register(ctx, acct, xacme.AcceptTOS)
	if errors.Is(err, xacme.ErrAccountAlreadyExists) {
		a, err = c.GetReg(ctx, "")
	}
	if err != nil {
		return "", explain(err)
	}
	return a.URI, nil
}

// Issued is a fresh certificate.
type Issued struct {
	CertPEM  []byte // leaf + chain
	KeyPEM   []byte
	NotAfter time.Time
}

// Issue orders a certificate for names, proving each with solver.
func (cl *Client) Issue(ctx context.Context, names []string, solver Solver) (*Issued, error) {
	c, err := cl.client()
	if err != nil {
		return nil, err
	}
	if _, err := cl.Register(ctx); err != nil {
		return nil, err
	}
	cl.log("Ordering a certificate for %s…", strings.Join(names, ", "))
	order, err := c.AuthorizeOrder(ctx, xacme.DomainIDs(names...))
	if err != nil {
		return nil, explain(err)
	}
	// Keep the order's URL: responses to later polls carry no Location
	// header, so x/crypto's copies of the order lose it.
	orderURL, finalizeURL := order.URI, order.FinalizeURL
	for _, zurl := range order.AuthzURLs {
		if err := cl.authorize(ctx, c, zurl, solver); err != nil {
			return nil, err
		}
	}
	cl.log("Waiting for the certificate authority…")
	order, err = c.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, explain(err)
	}
	if order.FinalizeURL != "" {
		finalizeURL = order.FinalizeURL
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
	}, key)
	if err != nil {
		return nil, err
	}
	der, _, err := c.CreateOrderCert(ctx, finalizeURL, csr, true)
	if err != nil {
		// A CA may answer the finalize call with status "processing" and no
		// Location header; x/crypto then polls an empty URL. Poll the order
		// we know and download the certificate ourselves.
		o, werr := c.WaitOrder(ctx, orderURL)
		if werr != nil || o.CertURL == "" {
			return nil, explain(err)
		}
		if der, err = c.FetchCert(ctx, o.CertURL, true); err != nil {
			return nil, explain(err)
		}
	}
	var certPEM []byte
	for _, d := range der {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, err
	}
	keyPEM, err := MarshalKey(key)
	if err != nil {
		return nil, err
	}
	cl.log("Certificate issued, valid until %s.", leaf.NotAfter.Format("2006-01-02"))
	return &Issued{CertPEM: certPEM, KeyPEM: keyPEM, NotAfter: leaf.NotAfter}, nil
}

func (cl *Client) authorize(ctx context.Context, c *xacme.Client, zurl string, solver Solver) error {
	z, err := c.GetAuthorization(ctx, zurl)
	if err != nil {
		return explain(err)
	}
	if z.Status == xacme.StatusValid {
		return nil // validated recently: the CA reuses it
	}
	var chal *xacme.Challenge
	for _, ch := range z.Challenges {
		if ch.Type == solver.Type() {
			chal = ch
			break
		}
	}
	domain := z.Identifier.Value // wildcard orders give the base name here
	if chal == nil {
		return fmt.Errorf("the certificate authority does not offer the %s check for %s", solver.Type(), domain)
	}
	var value string
	switch solver.Type() {
	case "dns-01":
		value, err = c.DNS01ChallengeRecord(chal.Token)
	case "http-01":
		value, err = c.HTTP01ChallengeResponse(chal.Token)
	default:
		err = fmt.Errorf("unknown challenge type %s", solver.Type())
	}
	if err != nil {
		return err
	}
	cl.log("Proving control of %s (%s)…", domain, solver.Type())
	if err := solver.Present(ctx, domain, chal.Token, value); err != nil {
		return fmt.Errorf("publish the proof for %s: %w", domain, err)
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = solver.CleanUp(cctx, domain, chal.Token, value)
	}()
	if _, err := c.Accept(ctx, chal); err != nil {
		return explain(err)
	}
	if _, err := c.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("%s: %w", domain, explain(err))
	}
	return nil
}

// explain turns ACME protocol errors into sentences a person can act on.
func explain(err error) error {
	var ae *xacme.Error
	if errors.As(err, &ae) {
		switch {
		case strings.HasSuffix(ae.ProblemType, ":rateLimited"):
			return fmt.Errorf("the certificate authority's rate limit was reached; ZNAS will retry later (%s)", ae.Detail)
		case strings.HasSuffix(ae.ProblemType, ":dns"):
			return fmt.Errorf("the certificate authority could not read the DNS record: %s", ae.Detail)
		case strings.HasSuffix(ae.ProblemType, ":connection"):
			return fmt.Errorf("the certificate authority could not connect to this address (is port 80 forwarded to the NAS?): %s", ae.Detail)
		case strings.HasSuffix(ae.ProblemType, ":unauthorized"):
			return fmt.Errorf("the check failed: %s", ae.Detail)
		case strings.HasSuffix(ae.ProblemType, ":rejectedIdentifier"):
			return fmt.Errorf("the certificate authority refuses this name: %s", ae.Detail)
		case strings.HasSuffix(ae.ProblemType, ":externalAccountRequired"):
			return fmt.Errorf("this certificate authority needs an External Account Binding (key id + HMAC key from your account page)")
		}
		if ae.Detail != "" {
			return errors.New(ae.Detail)
		}
	}
	var oe *xacme.OrderError
	if errors.As(err, &oe) {
		return fmt.Errorf("the order failed (%s)", oe.Status)
	}
	var ze *xacme.AuthorizationError
	if errors.As(err, &ze) {
		var parts []string
		for _, e := range ze.Errors {
			parts = append(parts, explain(e).Error())
		}
		if len(parts) > 0 {
			return errors.New(strings.Join(parts, "; "))
		}
	}
	return err
}
