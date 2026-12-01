package certgen

import (
	"crypto/tls"
	"errors"
	"os"
	"sync"
	"time"
)

// Reloader serves the portal's certificate and swaps it without a restart:
// Switch changes the files used, and a renewed pair written over the same
// files is picked up within a minute (checked on handshakes, at most every
// 30 s).
type Reloader struct {
	mu        sync.RWMutex
	cert      *tls.Certificate
	crt, key  string
	modTime   time.Time
	lastCheck time.Time
}

// Portal is the running portal's reloader (set at start-up).
var Portal *Reloader

// NewReloader loads a pair.
func NewReloader(crt, key string) (*Reloader, error) {
	r := &Reloader{}
	if err := r.Switch(crt, key); err != nil {
		return nil, err
	}
	return r, nil
}

// Switch starts serving another pair (validated first: a bad pair keeps the
// current one).
func (r *Reloader) Switch(crt, key string) error {
	c, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		return err
	}
	mt := pairModTime(crt, key)
	r.mu.Lock()
	r.cert, r.crt, r.key, r.modTime, r.lastCheck = &c, crt, key, mt, time.Now()
	r.mu.Unlock()
	return nil
}

// Files returns the pair being served.
func (r *Reloader) Files() (string, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.crt, r.key
}

// GetCertificate is the tls.Config hook.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	stale := time.Since(r.lastCheck) > 30*time.Second
	c := r.cert
	r.mu.RUnlock()
	if stale {
		r.refresh()
		r.mu.RLock()
		c = r.cert
		r.mu.RUnlock()
	}
	if c == nil {
		return nil, errors.New("no certificate")
	}
	return c, nil
}

func (r *Reloader) refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastCheck = time.Now()
	mt := pairModTime(r.crt, r.key)
	if mt.IsZero() || !mt.After(r.modTime) {
		return
	}
	if c, err := tls.LoadX509KeyPair(r.crt, r.key); err == nil {
		r.cert, r.modTime = &c, mt
	}
}

func pairModTime(crt, key string) time.Time {
	a, err1 := os.Stat(crt)
	b, err2 := os.Stat(key)
	if err1 != nil || err2 != nil {
		return time.Time{}
	}
	if b.ModTime().After(a.ModTime()) {
		return b.ModTime()
	}
	return a.ModTime()
}
