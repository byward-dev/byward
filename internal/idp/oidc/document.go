package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/logging"
)

// document is one issuer's discovery document and the key set at its jwks_uri (ADR-0011, second amendment
// of 2026-12-30, #1337). It is read at first use. It is read again once it is idp.JWKSReloadAge old, at
// its next use, and before a load of the keys: at most once per idp.MinJWKSRefresh for both. A read that
// fails, or brings a document the first read would refuse, leaves the old one in use, for any time.
type document struct {
	issuer string
	// read reads and checks the document with f: Provider.fetchMetadata.
	read  func(ctx context.Context, f *idp.Fetcher, issuer string) (*metadata, error)
	fetch *idp.Fetcher
	now   func() time.Time
	keys  *idp.KeySet

	mu      sync.Mutex
	meta    *metadata     // never changed once stored: a caller uses the one it got to its end
	loaded  time.Time     // when meta was read
	tried   time.Time     // when the last read after the first ended, failed or not; at first loaded
	running chan struct{} // closed when the read in flight ends; nil when none runs
	log     *slog.Logger  // nil: nothing is logged
}

func (p *Provider) newDocument(issuer string) *document {
	d := &document{issuer: issuer, read: p.fetchMetadata, fetch: p.fetch, now: p.cfg.Now}
	d.keys = idp.NewLocatedKeySet(p.fetch, d.jwksURI, p.cfg.Now)
	return d
}

func (d *document) logTo(log *slog.Logger) {
	d.keys.LogFailedReloads(log)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.log = log
}

// current is the document, read first if it never was. One that is due is read again; the caller
// waits for that as KeySet's callers do for a reload (awaitReload): not after a failure, unless none
// was tried for as long. When it fails, or ctx ends first, the caller gets the old document.
func (d *document) current(ctx context.Context) (*metadata, error) {
	d.mu.Lock()
	old, now := d.meta, d.now()
	if old == nil {
		d.mu.Unlock()
		return d.first(ctx)
	}
	due := d.loaded.Add(idp.JWKSReloadAge)
	if now.Before(due) {
		d.mu.Unlock()
		return old, nil
	}
	wait := d.tried.Before(due) || now.Sub(d.tried) >= idp.JWKSReloadAge
	running := d.startReread(ctx, now)
	d.mu.Unlock()
	if running == nil || !wait {
		return old, nil
	}
	select {
	case <-running:
	case <-ctx.Done():
		return old, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.meta, nil
}

// first reads the document for a caller that has none. It holds no lock while it does, so a slow IdP
// never queues logins behind one another's retries; concurrent first calls may each read it, and the
// first stored result wins.
func (d *document) first(ctx context.Context) (*metadata, error) {
	m, err := d.read(ctx, d.fetch, d.issuer)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.meta == nil {
		d.meta, d.loaded = m, d.now()
		d.tried = d.loaded
	}
	return d.meta, nil
}

// jwksURI is where a load of the keys finds them: the document is read again first, unless it was
// tried within idp.MinJWKSRefresh, so keys that moved are found by the load that needs them. Callers ask
// for the keys only after current gave a document; without one it is read first, and "" when that
// fails, which no load finds keys at.
func (d *document) jwksURI(ctx context.Context) string {
	d.mu.Lock()
	if d.meta == nil {
		d.mu.Unlock()
		m, err := d.first(ctx)
		if err != nil {
			return ""
		}
		return m.JWKSURI
	}
	running := d.startReread(ctx, d.now())
	d.mu.Unlock()
	if running != nil {
		<-running // idp.DefaultTimeout at most
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.meta.JWKSURI
}

// startReread starts reading the document again and returns what is closed when that ends: the read in
// flight when one is, nil when the last one is too recent, as KeySet.Key does for a load of the keys.
// Caller holds d.mu, and there is a document.
func (d *document) startReread(ctx context.Context, now time.Time) chan struct{} {
	if d.running == nil && now.Sub(d.tried) >= idp.MinJWKSRefresh {
		d.running = make(chan struct{})
		// Detached from cancellation so a departing caller cannot abort the shared read.
		go d.reread(context.WithoutCancel(ctx), d.running)
	}
	return d.running
}

// reread reads the document once more, with a single try, since the keys' three may follow, and
// stores it; it closes done when finished.
func (d *document) reread(ctx context.Context, done chan struct{}) {
	m, err := d.safeRead(ctx)
	d.mu.Lock()
	old, age, log := d.meta, d.now().Sub(d.loaded).Round(time.Second), d.log
	d.tried = d.now()
	if err == nil {
		d.meta, d.loaded = m, d.tried
		if m.JWKSURI != old.JWKSURI {
			d.keys.MovedTo(m.JWKSURI)
		}
	}
	d.running = nil
	close(done)
	d.mu.Unlock()
	// Logged without the lock, as KeySet.refetch does.
	switch {
	case log == nil:
	case err != nil:
		log.WarnContext(ctx, "reading the IdP's discovery document again failed",
			"reason", fmt.Sprintf("the document of %s read %s ago stays in use, unless a later try succeeds", logging.URL(d.issuer), age), "error", err.Error())
	default:
		if c := changes(old, m); len(c) > 0 {
			log.InfoContext(ctx, "the IdP's discovery document changed", "reason", "the document of "+logging.URL(d.issuer)+": "+strings.Join(c, "; "))
		}
	}
}

// safeRead is one try of read; as in KeySet.safeLoad, a panic becomes an error instead of ending the
// process.
func (d *document) safeRead(ctx context.Context) (m *metadata, err error) {
	defer func() {
		if r := recover(); r != nil {
			m, err = nil, fmt.Errorf("oidc discovery: reading it panicked: %v", r)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, idp.DefaultTimeout)
	defer cancel()
	return d.read(ctx, &idp.Fetcher{Client: d.fetch.Client}, d.issuer)
}

// changes says for the log what the next document changes of what byward goes by while it runs.
func changes(old, next *metadata) []string {
	var c []string
	was := old.endpoints()
	for i, e := range next.endpoints() {
		switch shown := logging.URL(e.url); {
		case e.url == was[i].url:
		case shown == logging.URL(was[i].url): // its query, for one, which logs don't show
			c = append(c, e.name+" changed in a part not shown here: "+shown)
		default:
			c = append(c, e.name+" is now "+shown)
		}
	}
	switch {
	case bool(old.IssParameterSupported && !next.IssParameterSupported):
		c = append(c, "authorization_response_iss_parameter_supported is no longer true, so a callback without iss is accepted")
	case bool(!old.IssParameterSupported && next.IssParameterSupported):
		c = append(c, "authorization_response_iss_parameter_supported is now true, so a callback without iss is refused")
	}
	return c
}
