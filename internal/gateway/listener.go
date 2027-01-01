package gateway

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/mcpmessage"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// maxListenBytes bounds what one GET of a listener reads; past it, the listener opens another.
const maxListenBytes = 1 << 20

// listen starts s's GET listener, for caller, unless one runs, the upstream offers no GET stream, is
// stdio, or Close began (ADR-0036 §3 as amended: the core holds one GET listener per legacy upstream session,
// to hear its list_changed, §10). end and forget stop it; it stops by itself once s is idle or the
// upstream ended s. Once its caller's token is refused it only waits for s to be idle (awaitIdle); it goes on
// once that token is not refused after all, or once the session has a newer identity (usedBy). A stdio upstream (no URL) gets none: its GET would lease the process as a stream,
// which the process caps could not evict while the session lasts (§14), so its list changes reach
// clients when their lists expire.
//
// key is s's key among st's sessions: caller for a session of this replica's own, adoptKey for one
// adopted from a 2025-11-25 client's session. Each replica that adopts it tries to listen in it; the
// upstream lets one GET be open per session, and the others ask again until it ends (§3 as amended,
// P5-2, 2026-12-17).
func (st *upstreamState) listen(s *legacySession, key, caller string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.shut || s.listener != nil && !s.listener.waits || s.noStream || st.heard == nil || st.c.u.stdio() {
		return
	}
	if s.listener != nil {
		s.listener.stop() // it only waits for s to be idle (awaitIdle), as the new one will
	}
	ctx, cancel := context.WithCancel(own(st.lifetime))
	l := &listener{stop: cancel}
	s.listener = l
	st.listeners.Go(func() {
		defer st.unlisten(s, l)
		// After a panic, s's next request starts another.
		_ = contain(ctx, st.c.log, st.c.u.Name, func() { st.listening(ctx, s, key, caller) })
	})
}

// listener is a running GET listener of a session. waits is set, under st.mu, while it asks for no GET and only waits
// for the session to be idle (awaitIdle).
type listener struct {
	stop  context.CancelFunc
	waits bool
}

// unlisten stops l, s's listener, or whichever runs when l is nil.
func (st *upstreamState) unlisten(s *legacySession, l *listener) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if s.listener != nil && (l == nil || l == s.listener) {
		s.listener.stop()
		s.listener = nil
	}
}

// listening runs s's GET listener until ctx or s ends; once its caller's token is refused it only waits for s to be
// idle, for a request with another, or for that one to stand after all (awaitIdle). Each GET runs until
// listenable's next check, then another at once; a GET that fails or ends before it, another after a
// backoff from RetryFirst, doubling up to RetryMax while GETs fail in a row (backoff). A GET that
// held for RetryMax was no failure in a row; one another replica holds is asked again after
// RetryMax, but one refused just after this listener's own GET ended at a check, after RetryFirst.
func (st *upstreamState) listening(ctx context.Context, s *legacySession, key, caller string) {
	wait := newBackoff(st.retryFirst, st.retryMax)
	own := false // the last GET was this listener's own, held until the check: the upstream may not have freed it yet
	for {
		id, until, ok := st.listenable(s, key)
		if !ok {
			if id == nil || !st.awaitIdle(ctx, s, key, id) {
				return
			}
			continue
		}
		gctx, cancel := context.WithDeadline(ctx, until)
		if id != nil {
			go func() {
				if contain(gctx, st.c.log, st.c.u.Name, func() { st.endWith(gctx, cancel, *id) }) != nil {
					cancel() // a GET nothing checks any more does not go on
				}
			}()
		}
		began := time.Now()
		status, err := st.hear(gctx, s, id, func(k *Kind) { st.heard(caller, k) })
		checked := gctx.Err() != nil // the GET ran until the next check
		cancel()
		if time.Since(began) >= st.retryMax {
			wait.reset()
		}
		var next time.Duration
		ownBefore := own
		own = false
		switch {
		case ctx.Err() != nil:
			return
		case status == http.StatusMethodNotAllowed, status == http.StatusNotFound:
			// The upstream's own (hear). 405: 2025-11-25, a server that offers no GET stream. 404: one
			// with no GET route, or one that ended s, whose next request's 404 opens another session
			// (call), with a listener of its own. Either way s is not asked again.
			st.mu.Lock()
			s.noStream = true
			st.mu.Unlock()
			return
		case status == http.StatusConflict && ownBefore:
			// Most likely this listener's own GET, ended at the check just now: an upstream frees a GET
			// once it sees the request end, which may be after the next GET arrives. Asked again after
			// RetryFirst, and not counted; a 409 then is another replica's.
			next = st.retryFirst
		case status == http.StatusConflict:
			// Another replica holds s's GET: a server lets one GET stream be open per session (the
			// go-sdk answers a second with 409, mcp/streamable.go). This one asks again each RetryMax,
			// and so takes over once that GET ends (ADR-0036 §3 as amended, 2026-12-17).
			st.c.log.Debug("a gateway upstream session's GET is held by another replica", "upstream", st.c.u.Name)
			if st.contended != nil {
				st.contended(st.c.u.Name)
			}
			next = st.retryMax
		case checked:
			wait.reset()
			own = true
			continue
		default:
			st.c.log.Info("a gateway upstream session's GET listener failed", "upstream", st.c.u.Name, "status", status, "error", fmt.Sprint(err))
			next = wait.failed()
		}
		if !pause(ctx, next) {
			return
		}
	}
}

// endWith cancels ctx, a GET's or a listen's, once byward no longer acts for id, asked every keepAlive and when its
// token gets too old (resource.TokenEnd). It returns once ctx ends (#1321). The relay's endWithToken does this for
// a direct resource's stream; this is the 2nd copy.
func (st *upstreamState) endWith(ctx context.Context, cancel context.CancelFunc, id resource.Identity) {
	tok := (&resource.TokenEnd{Revoked: st.revoked, Now: st.now, Every: st.keepAlive}).Stream(resource.WithIdentity(ctx, id), false)
	defer tok.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tok.Due():
			if tok.Ended() { // the next GET or listen carries a newer identity, if any
				cancel()
				return
			}
		}
	}
}

// listenable reports whether s's listener goes on, with the identity its next GET carries and when
// it checks again: not once s is no longer st's session under key or was idle past idleFor, which ends s
// (idleAt), nor once its identity (usedBy) has ended (resource.Ended), which it then returns. A GET's own
// identity is checked while it is open (endWith).
func (st *upstreamState) listenable(s *legacySession, key string) (*resource.Identity, time.Time, bool) {
	id, next, ok := st.idleAt(s, key, nil)
	if !ok {
		return nil, time.Time{}, false
	}
	now := st.now()
	if id != nil && resource.Ended(*id, now, st.revoked) {
		return id, time.Time{}, false
	}
	return id, time.Now().Add(next.Sub(now)), true
}

// awaitIdle waits, for a listener whose caller's identity gone has ended, until s is idle, and ends it: a quiet
// upstream gets no other request that would notice (expire). It reports whether the listener goes on instead,
// since s has a newer identity (usedBy), or gone has not ended after all, asked again each RetryMax: a deny list that
// could not be read for a moment says so of every token. A later request starts another listener in its place (listen).
func (st *upstreamState) awaitIdle(ctx context.Context, s *legacySession, key string, gone *resource.Identity) bool {
	for {
		id, next, ok := st.idleAt(s, key, gone)
		if !ok {
			return false
		}
		if id != gone || !resource.Ended(*gone, st.now(), st.revoked) {
			st.mu.Lock()
			if ctx.Err() == nil && s.listener != nil { // else listen put another in its place
				s.listener.waits = false
			}
			st.mu.Unlock()
			return true
		}
		if !pause(ctx, min(next.Sub(st.now()), st.retryMax)) {
			return false
		}
	}
}

// idleAt is when s, st's session under key, is next to be checked for being idle, and its newest identity; not ok
// when s is no longer held, or was idle and is ended now, as expire ends an idle session (legacyup.go; this is the
// 2nd copy). While gone is still the newest identity, s's listener is marked as only waiting.
func (st *upstreamState) idleAt(s *legacySession, key string, gone *resource.Identity) (id *resource.Identity, next time.Time, ok bool) {
	st.mu.Lock()
	now := st.now()
	if st.sessions[key] != s {
		st.mu.Unlock()
		return nil, time.Time{}, false
	}
	next = s.used.Add(st.idleFor)
	if s.inUse == 0 && !now.Before(next) {
		delete(st.sessions, key)
		st.mu.Unlock()
		st.closeLater([]*legacySession{s})
		return nil, time.Time{}, false
	}
	id = s.identity
	if gone != nil && id == gone && s.listener != nil {
		s.listener.waits = true
	}
	st.mu.Unlock()
	if !next.After(now) { // in use past its idle time: checked again one idle time on
		next = now.Add(st.idleFor)
	}
	return id, next, true
}

var errGETEnded = errors.New("its GET stream ended")

// hear holds one GET in s, with id's identity, and hands heard the kind of each list_changed the
// upstream sends on it, until the GET ends. It returns the GET's status, 0 for none: an answer byward
// wrote itself, such as the 405 the relay makes of an upstream's 401 or 403 or of a refused token
// exchange, says nothing of the upstream's GET stream, and is errProxyAnswered (#1238). A request the
// upstream sends on it is answered in s (refuse): a ping with its result, anything else refused, an
// elicitation too, since no call waits on this stream to route it to. The answer travels on the
// GET's stream slot (withinCall), one at a time, so it needs no in-flight slot parked calls may hold.
func (st *upstreamState) hear(ctx context.Context, s *legacySession, id *resource.Identity, heard func(*Kind)) (int, error) {
	if id != nil {
		ctx = resource.WithIdentity(ctx, *id)
	}
	sub, err := legacyRequest(ctx, s, http.MethodGet, nil)
	if err != nil {
		return 0, err
	}
	sub.Header.Set("Accept", "text/event-stream")
	wctx, proxyAnswered := answer.WatchProxyAnswer(sub.Context())
	gctx, cancel := context.WithCancel(wctx)
	sw, done := st.c.streamed(sub.WithContext(gctx), maxListenBytes)
	defer func() {
		sw.abandon()
		cancel()
		<-done
	}()
	<-sw.ready
	if proxyAnswered() {
		return 0, errProxyAnswered
	}
	if sw.status != http.StatusOK {
		return sw.status, nil
	}
	if ct, _, _ := mime.ParseMediaType(sw.header.Get("Content-Type")); ct != "text/event-stream" {
		return sw.status, errNoEventStream
	}
	err = eachEvent(sw, func(msg []byte) bool {
		e, err := mcpmessage.ParseEnvelope(msg)
		if err == nil && e.Kind() == mcpmessage.KindRequest { // answered, so the upstream does not wait for its timeout (#1089)
			st.refuse(st.c, withinCall(gctx), s, sub, msg, AskNoCall)
			return true
		}
		if err != nil || e.Kind() != mcpmessage.KindNotification {
			return true
		}
		noun, ok := strings.CutPrefix(e.Method, "notifications/")
		noun, ok2 := strings.CutSuffix(noun, "/list_changed")
		if k := kindNamed(noun); ok && ok2 && k != nil {
			heard(k)
		}
		return true
	})
	if err == nil {
		err = errGETEnded
	}
	return sw.status, err
}
