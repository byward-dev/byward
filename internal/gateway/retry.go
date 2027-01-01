package gateway

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/resource"
)

// retries are the background retries of left-out upstreams' lists (ADR-0036 §5: byward retries in
// the background with backoff). An upstream has at most one retry loop per kind of list at a time,
// which lists it for the caller that last found it out, so a down upstream is asked once per backoff
// step however many callers find it out. When it answers, that caller's list is cached as answered, and every other
// caller's failed list is fetched anew at its next use instead of waiting out CacheFor; so is a list
// that failed only because the upstream was busy (admission full, §15), which a down one's backoff
// starts from.
type retries struct {
	mu        sync.Mutex
	pending   map[retryKey]*retrying
	recovered map[retryKey]time.Time // when the upstream last answered a list of the kind
	down      map[retryKey]bool      // left out since it last answered a list of the kind
	loops     sync.WaitGroup         // the running retry loops and recovery notices, which Close waits for: each may still publish to the store
	shut      bool                   // Close began: neither starts
}

// retryKey is one upstream's list of one kind: a list that fails for one kind says nothing of another.
type retryKey struct {
	upstream string
	kind     *Kind
}

// retrying is one upstream's retry loop: the caller it lists for, and when a caller last found the
// upstream out.
type retrying struct {
	req   request
	asked time.Time
}

func newRetries() *retries {
	return &retries{pending: map[retryKey]*retrying{}, recovered: map[retryKey]time.Time{}, down: map[retryKey]bool{}}
}

// leftOut records that req's caller found u out of a list of k, at now, and starts that list's retry
// loop unless it runs.
func (g *Gateway) leftOut(req request, k *Kind, u Upstream, now time.Time) {
	key := retryKey{u.Name, k}
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	g.retries.down[key] = true
	if p, ok := g.retries.pending[key]; ok {
		p.req, p.asked = req, now // the newest caller, whose identity is the freshest
		return
	}
	if g.retries.shut {
		return
	}
	p := &retrying{req: req, asked: now}
	g.retries.pending[key] = p
	g.retries.loops.Go(func() {
		if contain(g.c.Lifetime, g.c.Log, u.Name, func() { g.retry(k, u, p) }) != nil {
			g.drop(key, p) // else no other loop would start
		}
	})
}

// stopRetries stops new retry loops and recovery notices and waits for those running, which end
// with the gateway's lifetime, so none writes to the store once it closes.
func (g *Gateway) stopRetries() {
	g.retries.mu.Lock()
	g.retries.shut = true
	g.retries.mu.Unlock()
	g.retries.loops.Wait()
}

// answered records that u answered a list of k at now: that list's retry loop, if any, ends, and the
// lists of k left out before now are stale. It reports whether u had been left out since it last
// answered one, so its recovery is announced once, by whichever list saw it first.
func (g *Gateway) answered(k *Kind, u string, now time.Time) (recovered bool) {
	key := retryKey{u, k}
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	delete(g.retries.pending, key)
	g.retries.recovered[key] = now
	recovered = g.retries.down[key]
	delete(g.retries.down, key)
	return recovered
}

// stale reports whether a list of k from u asked for at at, and answered if ok, failed before u last
// answered one, so it is fetched anew.
func (g *Gateway) stale(k *Kind, u string, ok bool, at time.Time) bool {
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	return !ok && at.Before(g.retries.recovered[retryKey{u, k}])
}

// retry is u's retry loop for lists of k: it lists u after RetryFirst, then after twice as long each time, up to
// RetryMax, until u answers, the gateway's lifetime ends, no caller has found u out for CacheFor,
// or the caller it lists for has a token byward now refuses, for its age or as revoked. p is the loop's own entry:
// once u answers and a caller then finds it out again, a new loop owns u, and this one ends. It
// never audits or counts an omission: no client was served the list.
func (g *Gateway) retry(k *Kind, u Upstream, p *retrying) {
	key := retryKey{u.Name, k}
	wait := newBackoff(g.c.RetryFirst, g.c.RetryMax)
	for {
		if !pause(g.c.Lifetime, wait.failed()) {
			g.drop(key, p)
			return
		}
		req, ok := g.retryFor(key, p)
		if !ok {
			return
		}
		err := g.retryOnce(req, k, u)
		if err == nil {
			return
		}
		reason := OmittedUnavailable // as omitted (catalogue.go) maps it; this is the 2nd copy
		if le, ok := errors.AsType[*listError](err); ok {
			reason = le.reason
		}
		g.c.Log.Info("a background retry of a left-out upstream's list failed", "upstream", u.Name, "method", k.list, "reason", reason, "error", err.Error())
	}
}

// retryOnce lists u's k once for req's caller. If no other list saw u answer first, it caches the list and
// announces that u answers again. Its error is why u did not answer.
func (g *Gateway) retryOnce(req request, k *Kind, u Upstream) error {
	key := listKey{req.caller, u.Name, k}
	l := g.lists.begin(key)
	defer g.lists.end(l)
	items, err := g.listDetached(req, k, u)
	if err != nil {
		return err
	}
	l.at, l.items, l.ok = g.c.Now(), items, true
	// req.caller's list is stored only by the list that saw u answer first (#1096). When a
	// client's list did, its notice runs on its own and may read the failed lists after this
	// answer: req.caller's must still be among them for it to be told, and is fetched anew.
	first := g.answered(k, u.Name, l.at)
	if first {
		g.lists.put(key, l)
	}
	g.listed(k, u.Name, items)
	g.c.Log.Info("a left-out upstream answered a list again", "upstream", u.Name, "method", k.list)
	if first {
		g.recovered(req.caller, u.Name, k)
	}
	return nil
}

// recovered announces that upstream answered a list of k again (§5: byward sends list_changed when
// the upstream recovers) to every caller whose list of it failed on this replica, and to retried, the
// caller whose retry it answered and cached ("" for none), whose new list stays. Each caller is told
// of its own list only (§10, invariant 13); a caller whose list failed on another replica is told by
// that replica, when it sees the upstream answer. Every caller's streams here are told before the first
// write to the store, which may be slow (#1430).
func (g *Gateway) recovered(retried, upstream string, k *Kind) {
	if g.c.noticeStarts != nil {
		g.c.noticeStarts(retried)
	}
	told := g.lists.failed(upstream, k)
	for _, c := range told {
		g.changed(c, upstream, k)
	}
	if retried != "" && !slices.Contains(told, retried) { // told already if a later fetch of its list failed (put)
		g.toStreams(retried, upstream, k)
		told = append(told, retried)
	}
	for _, c := range told {
		g.toStore(c, upstream, k)
	}
}

// retryFor is the request the next retry of loop p lists for, or false when p ends: its upstream
// answered meanwhile, no caller has found it out for CacheFor, or byward now refuses that
// caller's token, for its age or as revoked, so it no longer acts for it.
func (g *Gateway) retryFor(key retryKey, p *retrying) (request, bool) {
	g.retries.mu.Lock()
	defer g.retries.mu.Unlock()
	if g.retries.pending[key] != p { // the upstream answered meanwhile, and maybe another loop owns the key now
		return request{}, false
	}
	now := g.c.Now()
	id, authed := resource.IdentityFrom(p.req.r.Context())
	if now.Sub(p.asked) >= g.c.CacheFor || authed && resource.Ended(id, now, g.c.Revoked) {
		delete(g.retries.pending, key)
		return request{}, false
	}
	return p.req, true
}

// drop removes retry loop p, ending at the lifetime's end or in a panic, unless another loop owns its key by now.
func (g *Gateway) drop(key retryKey, p *retrying) {
	g.retries.mu.Lock()
	if g.retries.pending[key] == p {
		delete(g.retries.pending, key)
	}
	g.retries.mu.Unlock()
}

// listDetached is list for req's caller after req has ended: its context keeps the caller's
// identity but not req's cancellation, ends with the gateway's lifetime, and drops what Detach
// says belongs to req alone, such as its audit record.
func (g *Gateway) listDetached(req request, k *Kind, u Upstream) ([]item, error) {
	base := context.WithoutCancel(req.r.Context())
	if g.c.Detach != nil {
		base = g.c.Detach(base)
	}
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	defer context.AfterFunc(g.c.Lifetime, cancel)()
	req.r = req.r.WithContext(ctx)
	return g.list(req, k, u)
}
