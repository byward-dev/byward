package registration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/idp"
	"github.com/byward-dev/byward/internal/ratelimit"
	"golang.org/x/net/publicsuffix"
)

const (
	// MaxFetchesInFlight are the fetches of one FetchLimits that run at once, and
	// MaxFetchesInFlightPerSite those from one site (fetchSite), so that one slow host, or the
	// subdomains wildcard DNS gives it for free, cannot hold every slot (#1173).
	MaxFetchesInFlight        = 16
	MaxFetchesInFlightPerSite = 2
	// MaxFetchesPerSite are the fetches a minute from one site, all at once or spread (ratelimit), so
	// that byward sends no third party a request for each one it gets (#1308). Each replica counts its own.
	MaxFetchesPerSite = 60
	// MaxHeldRefetchesPerSite are the same for documents and key sets that are held and fetched again. They
	// are counted apart, so that made-up URLs on a site do not keep those byward holds from being refreshed.
	MaxHeldRefetchesPerSite = 600
	// maxFetchSites bounds the sites counted: past it, new ones share one budget (ratelimit.New).
	maxFetchSites = 10_000
	// newFetches and heldRefetches name the two budgets in FetchLimits.perMinute.
	newFetches, heldRefetches = "new", "held"
)

var (
	errFetchesBusy    = errors.New("too many fetches in flight")
	errFetchesLimited = errors.New("fetches from this site are rate-limited")
)

// FetchLimits bounds the fetches of client-supplied URLs of one kind, documents or key sets: those in
// flight, in all and per site, and those a minute per site.
type FetchLimits struct {
	perMinute *ratelimit.Limiter

	mu      sync.Mutex
	running map[string]int // fetches in flight per site
}

// NewFetchLimits returns limits with nothing in flight.
func NewFetchLimits(now func() time.Time) *FetchLimits {
	return &FetchLimits{running: map[string]int{},
		perMinute: ratelimit.New(map[string]int{newFetches: MaxFetchesPerSite, heldRefetches: MaxHeldRefetchesPerSite}, maxFetchSites, now, nil)}
}

// start takes a slot for a fetch from site, which the caller gives back with done, and one of the
// site's fetches this minute from budget, newFetches or heldRefetches. A busy answer uses up no budget.
func (l *FetchLimits) start(site, budget string) (done func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	total := 0
	for _, n := range l.running {
		total += n
	}
	if total >= MaxFetchesInFlight || l.running[site] >= MaxFetchesInFlightPerSite {
		return nil, errFetchesBusy
	}
	// The site is a valid key: ratelimit.Key leaves a name as it is, and fetchSite has applied it
	// to an address. Without a shared Counter there is no error.
	if ok, _, _ := l.perMinute.Allow(context.Background(), budget, site); !ok {
		return nil, errFetchesLimited
	}
	l.running[site]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.running[site]--; l.running[site] == 0 {
			delete(l.running, site)
		}
	}, nil
}

// Client is c with every request held to l: one over a limit is not sent and fails with
// idp.ErrNotSent. A slot is held until the response's body is closed. It is for the clients'
// jwks_uri fetches, whose key sets (idp.KeySet) send their own requests.
func (l *FetchLimits) Client(c *http.Client) *http.Client {
	limited := *c
	next := c.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	limited.Transport = limitedTransport{limits: l, next: next}
	return &limited
}

type limitedTransport struct {
	limits *FetchLimits
	next   http.RoundTripper
}

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// A jwks_uri's host may be Unicode, which the transport maps to ASCII: every spelling is one site.
	budget := newFetches
	if idp.Reloading(r.Context()) {
		budget = heldRefetches
	}
	done, err := t.limits.start(fetchSite(host.BrowserName(r.URL.Hostname())), budget)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", idp.ErrNotSent, err)
	}
	handed := false
	defer func() { // a panic below gives the slot back too: the key set recovers it
		if !handed {
			done()
		}
	}()
	res, err := t.next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	res.Body = &slotBody{ReadCloser: res.Body, done: sync.OnceFunc(done)}
	handed = true
	return res, nil
}

// slotBody gives its fetch's slot back when it is closed, once however often that is.
type slotBody struct {
	io.ReadCloser
	done func()
}

func (b *slotBody) Close() error {
	defer b.done()
	return b.ReadCloser.Close()
}

// fetchSite is the key of a host's per-site fetch limits: its registrable domain, so a.slow.example
// and b.slow.example share them while x.co.uk and y.co.uk do not. It follows the broker's consent
// page (site, consentpage.go). An IP address is keyed by the address dialled, not by its spelling, as
// a per-address rate limit is (ratelimit.Key): [::ffff:1.1.1.1] is dialled as 1.1.1.1, and an IPv6
// sender holds its whole /64. A public suffix or a single label, which EffectiveTLDPlusOne refuses,
// is its own key.
func fetchSite(name string) string {
	if _, err := netip.ParseAddr(name); err == nil {
		return ratelimit.Key(name)
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return s
	}
	return name
}
