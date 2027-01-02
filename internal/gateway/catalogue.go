package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// entry is one tool, prompt or resource of the caller's visible catalogue (§20).
type entry struct {
	name     string          // prefixed, as the client sees it
	upstream string          // its upstream's name
	original string          // the upstream's own name or URI
	def      json.RawMessage // the definition under the prefixed name or URI
	live     bool            // its upstream answered the list it came from
	busy     bool            // not live, as byward's own cap refused that list (OmittedBusy)
	rule     string          // the tool permission that allows it, "" when its upstream has none (§4)
}

// catalogue is what one caller may see (§20). Hiding happens only where it is built; lists and
// calls only read it.
type catalogue struct {
	listed  []*entry          // of the upstreams that answered, in the upstreams' order
	byName  map[string]*entry // listed, and a left-out upstream's last good list, for calls (§5 as amended)
	partial bool              // an upstream was left out
	// refused are the names a tool permission hides from the caller (§4), for the audit only: a
	// call to one answers exactly as a missing name does (§11), and is audited as refused (§15).
	refused map[string]*entry
}

// lookup finds name by exact lookup, never by splitting it (§6).
func (c *catalogue) lookup(name string) (*entry, bool) {
	e, ok := c.byName[name]
	return e, ok
}

// toolName is the spec's tool name: 1 to 128 of [A-Za-z0-9_.-] (§6). A prompt's prefixed name
// follows it too.
var toolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// maxGroupName is the draft group-name rule's length (§23): a prefixed tool name longer than it warns,
// as some clients take no longer tool names.
const maxGroupName = 64

// Kind is what a list holds: tools, prompts or resources, each merged and routed alike (§6).
type Kind struct {
	Noun  string // "tool", "prompt" or "resource"
	list  string // the method that lists them
	call  string // the method that reaches one of them
	field string // the list result's array
	sep   string // between the upstream's name and the item's own (§6)
}

// List is the method that lists k, as the audit names it.
func (k *Kind) List() string { return k.list }

// key is the field that names one item of k, in its list and in a call: its name, or a resource's
// URI, as the call's Mcp-Name mirrors it.
func (k *Kind) key() string {
	field, _ := mcpheader.MirroredName(k.call)
	return field
}

// The three kinds. Every list in gateway mode is one of them.
var (
	Tools     = &Kind{Noun: "tool", list: "tools/list", call: "tools/call", field: "tools", sep: "_"}
	Prompts   = &Kind{Noun: "prompt", list: "prompts/list", call: "prompts/get", field: "prompts", sep: "_"}
	Resources = &Kind{Noun: "resource", list: "resources/list", call: "resources/read", field: "resources", sep: "+"}
)

// kinds are the three kinds a gateway resource lists and routes.
var kinds = []*Kind{Tools, Prompts, Resources}

// shown reports whether an item of k named original by its upstream is shown as prefixed: a tool's
// or prompt's prefixed name is the spec's tool name (§6); a resource's own URI is an absolute URI,
// which the spec has servers validate. Anything else is hidden.
func (k *Kind) shown(original, prefixed string) bool {
	if k == Resources {
		u, err := url.Parse(original)
		return err == nil && u.Scheme != ""
	}
	return toolName.MatchString(prefixed)
}

// catalogue builds req's caller's visible catalogue of k: each upstream's list, fetched anew when
// fresh is set, the cached one is old, or it failed before its upstream answered again (retries),
// merged under prefixed names. An upstream that cannot list is left out, its last good list still
// resolves calls, and it is retried in the background.
func (g *Gateway) catalogue(req request, k *Kind, fresh bool) *catalogue {
	lists := make([]*upstreamList, len(g.c.Upstreams))
	fetched := false
	var wg sync.WaitGroup
	for i, u := range g.c.Upstreams {
		if !g.serves(req.r, u.Name) { // not the caller's: an empty list it answered, never fetched nor cached
			lists[i] = &upstreamList{at: g.c.Now(), ok: true}
			continue
		}
		key := listKey{req.caller, u.Name, k}
		cached := g.lists.get(key)
		// A failed list is cached too, with its last good tools: else every call, to any upstream,
		// would wait for a down one's list again (§5: one dead server breaks no one else's).
		if at := cached.askedFor(grantOf(req)); !fresh && cached != nil && g.c.Now().Sub(at) < g.c.CacheFor && !g.stale(k, u.Name, cached.ok, at) {
			lists[i] = cached
			continue
		}
		fetched = true
		wg.Go(func() {
			ctx := req.r.Context()
			err := contain(ctx, g.c.Log, u.Name, func() { lists[i] = g.fetch(req, k, u, key, cached, fresh) })
			if err == nil {
				return
			}
			lists[i] = &upstreamList{at: g.c.Now(), items: lastGood(cached)} // left out, as one that cannot list
			_ = contain(ctx, g.c.Log, u.Name, func() { g.omitted(req, k, u.Name, failed(OmittedError, err)) })
		})
	}
	wg.Wait()
	if fetched && g.c.FannedOut != nil {
		g.c.FannedOut(req.r)
	}
	cat := &catalogue{byName: map[string]*entry{}, refused: map[string]*entry{}}
	for i, l := range lists {
		up := g.c.Upstreams[i].Name
		cat.partial = cat.partial || !l.ok
		for _, t := range l.items {
			prefixed := up + k.sep + t.name
			if !k.shown(t.name, prefixed) {
				if g.c.Hidden != nil && firstTime(g.hidden[up], k.Noun+"\x00"+t.name) {
					g.c.Hidden(k, up, t.name)
				}
				continue
			}
			e := &entry{name: prefixed, upstream: up, original: t.name, def: t.renamed(k.key(), prefixed), live: l.ok, busy: l.busy}
			if _, dup := cat.byName[prefixed]; dup { // an upstream that lists a name twice: the first stays
				continue
			}
			if g.c.Permit != nil { // decided at every merge, from this request's token (§12); the cache stays whole
				rule, ok := g.c.Permit(req.r, k, up, t.name)
				if !ok {
					cat.refused[prefixed] = e
					continue
				}
				e.rule = rule
			}
			// After the permission: a name every caller is refused never warns, which reveals nothing (§23 as amended).
			if k == Tools && len(prefixed) > maxGroupName && g.c.LongName != nil && firstTime(g.long[up], t.name) {
				g.c.LongName(up, t.name)
			}
			cat.byName[prefixed] = e
			if l.ok {
				cat.listed = append(cat.listed, e)
			}
		}
	}
	return cat
}

// fetch lists k from u for req's caller, caches the list under key, and is it: a failed one holds
// cached's items. shown is whether it is for a list the client is shown, not for a call.
func (g *Gateway) fetch(req request, k *Kind, u Upstream, key listKey, cached *upstreamList, shown bool) *upstreamList {
	l := g.lists.begin(key)
	defer g.lists.end(l)
	items, err := g.list(req, k, u)
	l.at, l.items, l.ok = g.c.Now(), items, err == nil
	if err != nil {
		l.items = lastGood(cached)
		l.busy = g.omitted(req, k, u.Name, err) == OmittedBusy
		if u.SignInTokens {
			l.failedFor = map[string]time.Time{grantOf(req): l.at}
			if cached != nil {
				for grant, at := range cached.failedFor {
					if grant != grantOf(req) && l.at.Sub(at) < g.c.CacheFor {
						l.failedFor[grant] = at
					}
				}
			}
		}
		if req.r.Context().Err() == nil { // a list its client gave up on says nothing of the upstream
			g.lists.put(key, l)
			g.leftOut(req, k, u, l.at)
		}
		return l
	}
	missed := g.lists.put(key, l)
	g.listed(k, u.Name, items)
	if g.answered(k, u.Name, l.at) { // the callers whose list left it out are told, while this request is served
		caller := ""
		if missed && !shown { // its client still has the list without u
			caller = req.caller
		}
		g.retries.mu.Lock()
		if !g.retries.shut { // Close waits for it, as for a retry loop (leftOut); once shut, the other replicas fetch anew within CacheFor
			g.retries.loops.Go(func() {
				_ = contain(g.c.Lifetime, g.c.Log, u.Name, func() { g.recovered(caller, u.Name, k) })
			})
		}
		g.retries.mu.Unlock()
	}
	return l
}

// grantOf is the grant of req's sign-in, "" for a request with none.
func grantOf(req request) string {
	id, _ := resource.IdentityFrom(req.r.Context())
	return id.GrantID
}

// lastGood is the items of the last good list cached holds, for calls only; none when cached is nil.
func lastGood(cached *upstreamList) []item {
	if cached == nil {
		return nil
	}
	return cached.items
}

// omitted logs that upstream is left out of req's list of k for err, tells Omitted, if set, and is the
// Omitted* reason.
func (g *Gateway) omitted(req request, k *Kind, upstream string, err error) string {
	reason := OmittedUnavailable
	if le, ok := errors.AsType[*listError](err); ok {
		reason = le.reason
	}
	g.c.Log.WarnContext(req.r.Context(), "an upstream is left out of a list", "upstream", upstream, "method", k.list, "reason", reason, "error", err.Error())
	if g.c.Omitted != nil {
		g.c.Omitted(req.r, k, upstream, reason)
	}
	return reason
}

// item is one tool, prompt or resource of an upstream's list, as the upstream gave it; name is its
// name, or a resource's URI.
type item struct {
	name string
	def  map[string]json.RawMessage
}

// listed tells Listed, if set, the names of a list of k that upstream answered.
func (g *Gateway) listed(k *Kind, upstream string, items []item) {
	if g.c.Listed == nil {
		return
	}
	names := make([]string, len(items))
	for i, t := range items {
		names[i] = t.name
	}
	g.c.Listed(k, upstream, names)
}

// renamed is t's definition with its key field (its name, or a resource's URI) set to name, every
// other field as the upstream gave it.
func (t item) renamed(key, name string) json.RawMessage {
	def := maps.Clone(t.def)
	def[key], _ = json.Marshal(name)
	return answer.Encode(def)
}

// maxListPages bounds the pages of one upstream's list.
const maxListPages = 100

// Why an upstream is left out of a list: a closed set, for the audit's reason and the metric's label
// (§5). Each error's own text goes to the log only.
const (
	OmittedTimeout     = "timeout"     // its list took longer than ListTimeout
	OmittedUnavailable = "unavailable" // unreachable, an HTTP error (but errorStatus's), a refusal of Version, or no JSON-RPC answer
	OmittedError       = "error"       // it answered with a JSON-RPC error, or byward's own work on the list panicked (contain), but for its handler or an exchange's reader: OmittedUnavailable
	OmittedInvalid     = "invalid"     // its result is not a list of the kind asked for
	OmittedOverBound   = "over_bound"  // its list is over a byte, item or page bound
	OmittedBusy        = "busy"        // byward's own admission or stdio process cap refused it, before the upstream (answer.Busy)
)

// listError is why an upstream's list failed, with its reason.
type listError struct {
	reason string
	err    error
}

func (e *listError) Error() string { return e.err.Error() }
func (e *listError) Unwrap() error { return e.err }

func failed(reason string, err error) error { return &listError{reason: reason, err: err} }

// list reads u's whole list of k for req's caller (readList). A panic in it fails the list with
// OmittedError, so it is retried as one the upstream failed.
func (g *Gateway) list(req request, k *Kind, u Upstream) (items []item, err error) {
	if p := contain(req.r.Context(), g.c.Log, u.Name, func() { items, err = g.readList(req, k, u) }); p != nil {
		return nil, failed(OmittedError, p)
	}
	return items, err
}

// readList reads u's whole list of k for req's caller, page by page, within ListTimeout and the bounds
// (#917 G7).
func (g *Gateway) readList(req request, k *Kind, u Upstream) ([]item, error) {
	ctx, cancel := context.WithTimeoutCause(req.r.Context(), g.c.ListTimeout, fmt.Errorf("its %s timed out", k.list))
	defer cancel()
	ctx, busy := answer.WatchBusy(ctx)
	sub := req
	sub.r = req.r.WithContext(ctx)
	c := conn{u: u, log: g.c.Log}
	var items []item
	params := map[string]json.RawMessage{}
	if meta, ok := req.params["_meta"]; ok { // the caller's protocol version, info and capabilities
		params["_meta"] = meta
	}
	for range maxListPages {
		res, err := c.send(sub, k.list, params, "", g.c.MaxListBytes)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				return nil, failed(OmittedTimeout, context.Cause(ctx))
			case errors.Is(err, errOverLimit):
				return nil, failed(OmittedOverBound, err)
			case busy():
				return nil, failed(OmittedBusy, err)
			}
			return nil, failed(OmittedUnavailable, err)
		}
		if res.Error != nil {
			if errorCode(res.Error) == mcpmessage.CodeMethodNotFound {
				return items, nil // an upstream without this kind (each is an optional capability): an empty list, not a failure
			}
			return nil, failed(OmittedError, fmt.Errorf("it answered %s with an error", k.list))
		}
		var page struct {
			NextCursor string `json:"nextCursor"`
		}
		var fields map[string]json.RawMessage
		var defs []json.RawMessage
		if json.Unmarshal(res.Result, &page) != nil || json.Unmarshal(res.Result, &fields) != nil || !unmarshalIfSet(fields[k.field], &defs) {
			return nil, failed(OmittedInvalid, fmt.Errorf("its %s result is not a list of %ss", k.list, k.Noun))
		}
		for _, raw := range defs {
			var d map[string]json.RawMessage
			if json.Unmarshal(raw, &d) != nil {
				return nil, failed(OmittedInvalid, fmt.Errorf("its %s result is not a list of %ss", k.list, k.Noun))
			}
			var name string
			if json.Unmarshal(d[k.key()], &name) != nil || name == "" {
				continue
			}
			if !mcpmessage.Unambiguous(raw, mcpmessage.Path{k.key()}) { // a client could read another name than the one byward prefixes and permits (§4)
				continue
			}
			items = append(items, item{name: name, def: d})
		}
		if len(items) > g.c.MaxListItems {
			return nil, failed(OmittedOverBound, fmt.Errorf("its %s is over the item bound", k.list))
		}
		if page.NextCursor == "" {
			return items, nil
		}
		params["cursor"], _ = json.Marshal(page.NextCursor)
	}
	return nil, failed(OmittedOverBound, fmt.Errorf("its %s is over %d pages", k.list, maxListPages))
}

// errorCode is a JSON-RPC error object's code, 0 when it has none.
func errorCode(e json.RawMessage) int {
	var v struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(e, &v)
	return v.Code
}

// listsVersions reports whether an mcpmessage.CodeUnsupportedVersion error names the versions its server
// speaks, as MCP 2026-07-28 requires of a refused version. One that names none may be a tool's own error,
// passed on by a server in between, so it doesn't show that the call wasn't run (#1373).
// stdio.answersModern reads the same list, for a server's era.
func listsVersions(e json.RawMessage) bool {
	var v struct {
		Data struct {
			Supported []string `json:"supported"`
		} `json:"data"`
	}
	return json.Unmarshal(e, &v) == nil && len(v.Data.Supported) > 0
}

// unmarshalIfSet reads raw into v, and reports whether it could; a field that is absent (nil) is
// read as empty, as a struct field is.
func unmarshalIfSet(raw json.RawMessage, v any) bool {
	return raw == nil || json.Unmarshal(raw, v) == nil
}

// listKey keys an upstream's list of a kind by the caller and the upstream (§20); the resource is
// the gateway's own. A list is never shared between callers: cacheScope "public" is a later slice.
// Every key is written positionally, so none leaves its kind out (TestEveryListKeyNamesItsKind).
type listKey struct {
	caller, upstream string
	kind             *Kind
}

// upstreamList is one caller's last list of one upstream.
type upstreamList struct {
	at    time.Time
	items []item
	ok    bool      // the upstream answered it; else items are its last good list, for calls only
	busy  bool      // not ok, as byward's own cap refused it (OmittedBusy)
	kept  time.Time // when the cache was given it, for listAge; expire keeps it, though it zeroes at
	// failedFor is when it last failed for each of the caller's sign-ins, by grant, when the upstream gets
	// each its own token (Upstream.SignInTokens); nil for any other list. It never changes once the cache
	// has the list.
	failedFor map[string]time.Time
	// changed, guarded by listCache.mu, is whether a change to the list came while it was fetched: it may
	// be the list from before (begin).
	changed bool
	// began is the number of the fetch that made it, and good that of the fetch its items came from, in the
	// order they began. came is when the last answer put for its key came, in the same count (listCache.count).
	began, good, came uint64
}

// old is l as the cache keeps it once it must be fetched anew at its next use. Its items stay, so a call
// still resolves through a left-out upstream's last good list (§5 as amended) until a list is fetched.
func (l *upstreamList) old() *upstreamList {
	return &upstreamList{items: l.items, ok: l.ok, kept: l.kept, began: l.began, good: l.good, came: l.came} // at zero: older than any CacheFor
}

// askedFor is when l was last asked for, as far as the sign-in of grant is concerned: a list that failed
// for the tokens of the caller's other sign-ins says nothing of this one (#1310), so it is then the zero
// time, older than any CacheFor, as for no list. Each sign-in has its own time, so two whose lists fail
// don't ask again each time they take turns.
func (l *upstreamList) askedFor(grant string) time.Time {
	switch {
	case l == nil:
		return time.Time{}
	case l.failedFor != nil:
		return l.failedFor[grant]
	}
	return l.at
}

// maxCachedLists bounds the cache; past it, the oldest list is dropped. listAge is how long a list its
// upstream answered is kept from its last put, below the cap too (#1169): a caller who stops listing
// frees its lists. A failed list is kept until the cap, as failed reads it to tell its caller, idle
// on a stream perhaps, that the upstream answers again (recovered).
const (
	maxCachedLists = 10000
	listAge        = time.Hour
)

// listCache is the callers' last lists, replica-local (ReplicaLocal).
type listCache struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[listKey]*upstreamList
	// fetching are the lists being fetched now, so a change reaches them too (expire): at most one
	// per upstream for each running request, and one for each retry loop.
	fetching map[*upstreamList]listKey
	count    uint64 // of fetches begun and answers come, which orders them
}

func newListCache(now func() time.Time) *listCache {
	return &listCache{now: now, m: map[listKey]*upstreamList{}, fetching: map[*upstreamList]listKey{}}
}

func (c *listCache) get(k listKey) *upstreamList {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}

// begin is the list a fetch for k that starts now fills in, and gives to put if it is to be cached. Until end,
// a change to the list marks it: the upstream may have answered before the change, so put then keeps
// it as old (#1413).
func (c *listCache) begin(k listKey) *upstreamList {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.count++
	l := &upstreamList{began: c.count}
	c.fetching[l] = k
	return l
}

// end ends the fetch of l, whether put was given it or not.
func (c *listCache) end(l *upstreamList) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.fetching, l)
}

// put caches l under k. Fetches for k may overlap, and then neither the order they began in nor the one they
// end in says which answer is newer (#1413). So:
//   - an answer with other names than one that came while it was fetched is cached as old, and so is any other
//     fetch for k still running: a change came that nobody told byward of;
//   - the last good list is that of the answer whose fetch began last;
//   - a failure is cached as old over an answer whose fetch began later, and not at all over such a failure.
//
// It reports whether l took the place of a failure.
func (c *listCache) put(k listKey, l *upstreamList) (missed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	e, old := *l, l.changed // l itself stays as its own request uses it
	e.kept = now
	if l.ok {
		c.count++
		e.good, e.came = l.began, c.count
	}
	if cached := c.m[k]; cached != nil {
		missed = !cached.ok
		switch {
		case l.ok && cached.came > l.began && !sameNames(l.items, cached.items):
			old = true
			c.mark(func(key listKey) bool { return key == k })
		case l.ok:
		case !cached.ok && cached.began > l.began:
			return false
		case cached.good > l.began:
			old = true
		}
		if cached.good > e.good {
			e.items, e.good = cached.items, cached.good
		}
		e.came = max(e.came, cached.came)
	}
	if old {
		e = *e.old()
	}
	c.m[k] = &e
	var oldest listKey
	for key, v := range c.m {
		if v.ok && now.Sub(v.kept) > listAge { // a failed list stays: failed names its caller for the recovery notice (§5)
			delete(c.m, key)
		} else if oldest == (listKey{}) || v.kept.Before(c.m[oldest].kept) {
			oldest = key
		}
	}
	if len(c.m) > maxCachedLists {
		delete(c.m, oldest)
	}
	return missed
}

// sameNames reports whether a and b hold the same names, in any order. Calls use nothing else of a cached list:
// whatever shows a definition fetches the list anew. What makes calls read one, as #1367 may, compares it here too.
func sameNames(a, b []item) bool {
	names := func(items []item) map[string]bool {
		set := make(map[string]bool, len(items))
		for _, t := range items {
			set[t.name] = true
		}
		return set
	}
	return maps.Equal(names(a), names(b))
}

// expire makes caller's cached list of k from upstream, or every caller's when caller is "", be fetched
// anew at its next use, and one that is being fetched too, once it is cached (begin).
func (c *listCache) expire(caller, upstream string, k *Kind) {
	c.mu.Lock()
	defer c.mu.Unlock()
	concerned := func(key listKey) bool {
		return key.upstream == upstream && key.kind == k && (caller == "" || key.caller == caller)
	}
	for key, l := range c.m {
		if concerned(key) {
			c.m[key] = l.old()
		}
	}
	c.mark(concerned)
}

// mark has each list that is being fetched and is concerned cached as old. The caller holds c.mu.
func (c *listCache) mark(concerned func(listKey) bool) {
	for l, key := range c.fetching {
		if concerned(key) {
			l.changed = true
		}
	}
}

// failed is the callers whose cached list of k from upstream failed: their upstream left it out.
func (c *listCache) failed(upstream string, k *Kind) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var callers []string
	for key, l := range c.m {
		if key.upstream == upstream && key.kind == k && !l.ok {
			callers = append(callers, key.caller)
		}
	}
	return callers
}

// maxWarnedNames bounds the names a replica warns about once each, hidden or too long: an upstream
// that varies its names cannot grow the set, nor the warnings and audit records each new name
// brings (#1169). Each upstream of each gateway resource has its own, so none uses up another's
// (#1307); doctor's list (maxHiddenNames, internal/server/hidden.go) is one per replica, so its count of the names it dropped is a floor.
const maxWarnedNames = 1000

// newWarnedNames is, for each of c's upstreams by its name, a set of names each warned about once, for
// ever: a logging.Limiter with burst 1, as the broker's newAudWarnings (assertionaud.go). Past
// maxWarnedNames, new names share its overflow entry, so one more is warned about, and then none.
func newWarnedNames(c Config) map[string]*logging.Limiter {
	sets := map[string]*logging.Limiter{}
	for _, u := range c.Upstreams {
		sets[u.Name] = logging.NewLimiter(1, time.Duration(math.MaxInt64), maxWarnedNames, c.Now)
	}
	return sets
}

// firstTime reports whether name is warned about now: its first time in names, under the cap.
func firstTime(names *logging.Limiter, name string) bool {
	ok, _ := names.Allow(name)
	return ok
}
