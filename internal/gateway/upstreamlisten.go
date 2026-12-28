package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// upstreamListen is a caller's subscriptions/listen to one 2026-07-28 upstream (ADR-0036 §10 as
// amended): it is held while the caller has a client stream open on this replica, a 2026-07-28 listen
// or a 2025-11-25 GET stream, and hears the upstream's list changes for the caller's lists.
type upstreamListen struct {
	ids    []*resource.Identity // one per client stream of the caller's on this replica that holds it; no credential
	authed bool                 // the caller has an identity: without authentication, none
	stop   context.CancelFunc
}

// upstreamListenParams are the params of an upstream listen: every list change byward tells clients
// of (listenKeys), with the probe's _meta, byward's own, never a client's (#1168): what one client's
// stream asked for is not what the next one asks.
var upstreamListenParams = func() map[string]json.RawMessage {
	every := map[string]bool{}
	for _, l := range listenKeys {
		every[l.key] = true
	}
	return map[string]json.RawMessage{"notifications": answer.Encode(every), "_meta": probeMeta}
}()

// errListenEnded is an upstream listen that ended without an error of its own.
var errListenEnded = errors.New("its listen ended")

// holdListens holds req's caller's upstream listens while one of its client streams is open: one to
// each 2026-07-28 HTTP upstream that serves the caller, started by its first stream and stopped by
// the last one's release. A caller holds one listen per upstream however many streams it opens.
func (g *Gateway) holdListens(req request) (release func()) {
	var releases []func()
	for _, u := range g.c.Upstreams {
		if !g.serves(req.r, u.Name) {
			continue
		}
		releases = append(releases, u.st.holdListen(req))
	}
	return func() {
		for _, r := range releases {
			r()
		}
	}
}

// holdListen holds req's caller's listen to the upstream, starting it unless it runs, and returns
// its release. A stdio upstream gets none, as it gets no GET listener (listener.go): its list changes
// reach clients when their lists expire. Nor does any once Close began. A listen started within
// eraFor of the upstream refusing one waits out eraFor before it asks (listenUpstream).
func (st *upstreamState) holdListen(req request) (release func()) {
	id, authed := resource.IdentityFrom(req.r.Context())
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.shut || st.heard == nil || st.c.u.stdio() {
		return func() {}
	}
	l := st.listens[req.caller]
	if l == nil {
		// The caller's identity, past the stream that started it, as listDetached's (retry.go); this
		// is the 2nd copy.
		base := context.WithoutCancel(req.r.Context())
		if st.detach != nil {
			base = st.detach(base)
		}
		ctx, cancel := context.WithCancel(own(base))
		stop := context.AfterFunc(st.lifetime, cancel)
		l = &upstreamListen{authed: authed, stop: func() { stop(); cancel() }}
		st.listens[req.caller] = l
		sub := req // past the stream's handler: none of its writers, only what a listen sends
		sub.r, sub.client, sub.relay = req.r.WithContext(ctx), nil, nil
		st.listeners.Go(func() {
			defer st.unhold(req.caller, l)
			st.listenUpstream(ctx, sub, l)
		})
	}
	held := &id
	l.ids = append(l.ids, held)
	released := false
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		if released {
			return
		}
		released = true
		if l.ids = slices.DeleteFunc(l.ids, func(i *resource.Identity) bool { return i == held }); len(l.ids) == 0 {
			st.endListen(req.caller, l)
		}
	}
}

// unhold forgets l once it ends of itself.
func (st *upstreamState) unhold(caller string, l *upstreamListen) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.endListen(caller, l)
}

// endListen stops l, the caller's listen, and forgets it unless another took its place. st.mu is held.
func (st *upstreamState) endListen(caller string, l *upstreamListen) {
	l.stop()
	if st.listens[caller] == l {
		delete(st.listens, caller)
	}
}

// listenUpstream runs l, req's caller's listen to the upstream, until ctx ends (its last stream's
// release, Close, or shutdown). An upstream that refused a listen, this caller's or another's, is
// not asked within eraFor of it, and asked again after; one held for 2025-11-25 (its sessions' GET
// listeners hear it, listener.go) is asked again once that verdict is stale, as a router's brief 404
// gives one: a stream that stays open is not cut off for good. Each
// listen carries a token of the caller's streams that byward acts for (acting), and ends at the
// keepAlive after that token does. While byward acts for none, none is opened, and acting is asked
// again after the backoff: those streams end of themselves, and a deny list that could not be read
// for a moment does not leave the others without a listen. A listen that ends or fails is opened
// again after a backoff from RetryFirst, doubling up to RetryMax while listens fail in a row
// (backoff); one that held for RetryMax was no failure in a row.
func (st *upstreamState) listenUpstream(ctx context.Context, req request, l *upstreamListen) {
	wait := newBackoff(st.retryFirst, st.retryMax)
	saidLegacy := false
	for {
		id, authed, ok := st.acting(l)
		if !ok {
			if !pause(ctx, wait.failed()) {
				return
			}
			continue
		}
		st.mu.Lock()
		left := st.eraFor - st.now().Sub(st.noListenAt)
		refusing := !st.noListenAt.IsZero() && left > 0
		st.mu.Unlock()
		if refusing {
			if !pause(ctx, left) {
				return
			}
			continue
		}
		as := req // as the identity acting picked, for the era probe as for the listen; never the first stream's
		if authed {
			as.r = req.r.WithContext(resource.WithIdentity(ctx, id))
		}
		legacy, err := st.isLegacy(st.c, as)
		if err == nil && legacy {
			if !saidLegacy {
				st.c.log.Info("a gateway upstream answers as 2025-11-25; its listen is asked again once that verdict is stale", "upstream", st.c.u.Name)
				saidLegacy = true
			}
			st.mu.Lock()
			left := st.eraFor - st.now().Sub(st.verdictAt)
			st.mu.Unlock()
			if !pause(ctx, max(left, st.retryFirst)) {
				return
			}
			continue
		}
		saidLegacy = false
		began := time.Now()
		refused := false
		if err == nil {
			refused, err = st.listenOnce(as, id, authed)
		}
		switch {
		case ctx.Err() != nil:
			return
		case refused:
			st.mu.Lock()
			st.noListenAt = st.now()
			st.mu.Unlock()
			st.c.log.Info("a gateway upstream refused subscriptions/listen; its list changes reach clients when their lists expire until it is asked again", "upstream", st.c.u.Name)
			continue // the check above waits out eraFor
		}
		if time.Since(began) >= st.retryMax {
			wait.reset()
		}
		st.c.log.Info("a gateway upstream's listen ended", "upstream", st.c.u.Name, "error", fmt.Sprint(err))
		if !pause(ctx, wait.failed()) {
			return
		}
	}
}

// acting is the newest identity among l's streams' that byward still acts for (ended), and ok when
// there is one: two clients of one user hold one listen, and one's revoked grant does not end the
// other's. Without authentication, there is none, and byward acts. Revoked is asked outside st.mu,
// where a stream may join l.
func (st *upstreamState) acting(l *upstreamListen) (id resource.Identity, authed, ok bool) {
	st.mu.Lock()
	ids := make([]resource.Identity, 0, len(l.ids))
	for _, i := range l.ids {
		ids = append(ids, *i)
	}
	authed = l.authed
	st.mu.Unlock()
	if !authed {
		return id, false, true
	}
	now := st.now()
	for _, i := range ids {
		if (!ok || i.ExpiresAt.After(id.ExpiresAt)) && !ended(i, now, st.revoked) {
			id, ok = i, true
		}
	}
	return id, true, ok
}

// listenOnce holds one subscriptions/listen to the upstream for req's caller, whose request carries
// id when authed (from acting), and hands heard the kind of each list change the upstream sends on
// it, until it ends, req's context ends, or byward no longer acts for id (ended). refused is the
// upstream refusing listens: HTTP 404 or 405, or a JSON-RPC "Method not found".
func (st *upstreamState) listenOnce(req request, id resource.Identity, authed bool) (refused bool, err error) {
	sub, err := st.c.request(req, "subscriptions/listen", upstreamListenParams, "")
	if err != nil {
		return false, err
	}
	lctx, cancel := context.WithCancel(sub.Context()) // ctx's, through subContext
	defer cancel()
	sw, done := st.c.streamed(sub.WithContext(lctx), maxListenBytes)
	watch := make(chan struct{})
	go func() { // the deny list is asked every keepAlive while the listen is open, as a client's stream asks it
		t := time.NewTicker(st.keepAlive)
		defer t.Stop()
		for {
			select {
			case <-watch:
				return
			case <-t.C:
				if authed && ended(id, st.now(), st.revoked) { // the next listen carries another stream's, if any
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		close(watch)
		sw.abandon()
		cancel()
		<-done
	}()
	<-sw.ready
	switch sw.status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return true, nil
	default:
		return false, fmt.Errorf("it answered HTTP %d", sw.status)
	}
	ct, _, _ := mime.ParseMediaType(sw.header.Get("Content-Type"))
	if ct == "application/json" {
		res, err := readAnswer(ct, sw, subID, nil)
		switch {
		case err != nil:
			return false, err
		case res.Error == nil: // completed at once, as a server that holds no listen does
			return false, errListenEnded
		}
		return errorCode(res.Error) == mcpmessage.CodeMethodNotFound, fmt.Errorf("it answered the listen with %s", res.Error)
	}
	if ct != "text/event-stream" {
		return false, fmt.Errorf("it answered the listen with %q, not an event stream", ct)
	}
	err = eachEvent(sw, func(msg []byte) bool {
		e, err := mcpmessage.ParseEnvelope(msg)
		if err != nil {
			return true
		}
		switch e.Kind() {
		case mcpmessage.KindResponse: // the listen's own answer: its completion, or an error
			if errorCode(e.Error) == mcpmessage.CodeMethodNotFound {
				refused = true
			}
			return false
		case mcpmessage.KindNotification: // as hear reads one (listener.go); this is the 2nd copy
			noun, ok := strings.CutPrefix(e.Method, "notifications/")
			noun, ok2 := strings.CutSuffix(noun, "/list_changed")
			if k := kindNamed(noun); ok && ok2 && k != nil {
				st.heard(req.caller, k)
			}
		}
		return true // the acknowledgement, other notifications and any request: a listen carries none byward answers
	})
	if refused {
		return true, nil
	}
	if err == nil {
		err = errListenEnded
	}
	return false, err
}
