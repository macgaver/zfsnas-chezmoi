package acme

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The CNAME is read from public DNS (DoH), not the local resolver, which
// may serve the same domain from its own records (split horizon).
func TestPublicCNAME(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("name") {
		case "_acme-challenge.chezmoi.ca":
			io.WriteString(w, `{"Status":0,"Answer":[{"name":"_acme-challenge.chezmoi.ca","type":5,"data":"cm-acme.duckdns.org."}]}`)
		case "www.chezmoi.ca":
			io.WriteString(w, `{"Status":0,"Answer":[{"name":"www.chezmoi.ca","type":1,"data":"1.2.3.4"}]}`)
		default:
			io.WriteString(w, `{"Status":3}`)
		}
	}))
	defer srv.Close()
	old := dohURL
	dohURL = srv.URL
	defer func() { dohURL = old }()
	ctx := context.Background()
	if got, err := PublicCNAME(ctx, "_acme-challenge.chezmoi.ca"); err != nil || got != "cm-acme.duckdns.org." {
		t.Fatalf("cname: %q %v", got, err)
	}
	if got, err := PublicCNAME(ctx, "www.chezmoi.ca"); err != nil || got != "www.chezmoi.ca." {
		t.Fatalf("no cname: %q %v", got, err)
	}
	_, err := PublicCNAME(ctx, "_acme-challenge.missing.ca")
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("missing: %v", err)
	}
	// CheckAlias uses it by default.
	if err := CheckAlias(ctx, "_acme-challenge.chezmoi.ca", "cm-acme.duckdns.org", nil); err != nil {
		t.Fatalf("CheckAlias through public DNS: %v", err)
	}
}
