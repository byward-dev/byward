// Package relay is the HTTP upstream: a byte-transparent reverse proxy built on
// `httputil.ReverseProxy.Rewrite`, never `Director` (ADR-0003, ADR-0018 §6–7).
package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/envproxy"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/mcpheader"
	"github.com/byward-dev/byward/internal/mcpstream"
	"github.com/byward-dev/byward/internal/resource"
	"github.com/byward-dev/byward/internal/shutdown"
	"github.com/byward-dev/byward/internal/upstream/answer"
)

// stripped are removed from every inbound request before anything of ours is set (invariant 16):
// credentials (`DPoP` is a proof bound to the client's token, which never reaches the upstream),
// forwarding headers (any `X-Forwarded-*`, and those in forwarding), and the browser headers the
// proxy has already checked. `Origin` and `Sec-Fetch-*` would make SDK servers with their own cross-origin
// protection reject requests the proxy allowed (TS `createMcpExpressApp`, Go
// `http.CrossOriginProtection`). Names are compared with `_` read as `-`, because some upstream
// frameworks treat the two alike (the oauth2-proxy CVE-2025-64484 bypass).
var stripped = map[string]bool{"Authorization": true, "Dpop": true, "Forwarded": true, "Origin": true}

// forwarding are the headers, beside `Forwarded` and `X-Forwarded-*`, that some proxies set and some
// frameworks believe for the client's address, the request's URL or host, or its method (#1176). A
// client can forge each, and the relay cannot tell its value from an ingress's, so none passes.
var forwarding = map[string]bool{"X-Real-Ip": true, "True-Client-Ip": true, "X-Client-Ip": true, "Client-Ip": true,
	"Cf-Connecting-Ip": true, "Cf-Connecting-Ipv6": true, "Fastly-Client-Ip": true, "X-Cluster-Client-Ip": true,
	"X-Forwarded": true, "Forwarded-For": true, "X-Appengine-User-Ip": true, "Cf-Pseudo-Ipv4": true, "Fly-Client-Ip": true, "Do-Connecting-Ip": true,
	"X-Original-Url": true, "X-Rewrite-Url": true, "X-Original-Host": true, "X-Host": true,
	"X-Http-Method-Override": true, "X-Http-Method": true, "X-Method-Override": true}

var errUpstreamRefused = errors.New("upstream refused the proxy and the request id is unknown")

// errUpstreamUpgrade: the upstream switched protocols. MCP never does, and the raw connection it
// would leave would bypass the session binding and every later check, so the client gets 502.
var errUpstreamUpgrade = errors.New("upstream switched protocols")

// errUpstreamRedirect: the upstream answered with a redirect. Passed on, it would send the MCP
// client to an address that is not the proxy, often the upstream's own; it almost always means
// BYWARD_UPSTREAM_URL is not the upstream's MCP endpoint (http where it wants https, a missing
// trailing slash), so the client gets 502 and the log names where the upstream pointed.
var errUpstreamRedirect = errors.New("upstream redirected the request")

// Option configures the relay.
type Option func(*options)

type options struct {
	inject           []func(context.Context, http.Header)
	strip            map[string]bool // more headers removed from every inbound request
	cookies          []string        // the beginnings of the proxy's own cookie names, compared as ownCookie does
	headerTimeout    time.Duration
	proxy            func(*http.Request) (*url.URL, error) // Proxy; tests give their own
	refusalObservers []func(status int)
	tokenEnd         *resource.TokenEnd // nil: no stream ends with its token
	tls              *tls.Config        // nil: Go's defaults, the system roots and no client certificate
}

// WithInject adds a function that sets headers on every upstream request, after the inbound
// request's credentials and forwarding headers are gone (invariant 16), in the order given: the
// tracing propagator and the identity assertion. Without one, an inbound `traceparent` passes
// unchanged.
func WithInject(inject func(context.Context, http.Header)) Option {
	return func(o *options) { o.inject = append(o.inject, inject) }
}

// WithStripped removes more headers from every inbound request, compared as the built-in ones are
// (case-insensitive, `_` read as `-`): the header the identity assertion travels in, so a client
// can never supply one (ADR-0016 §4).
func WithStripped(names ...string) Option {
	return func(o *options) {
		for _, n := range names {
			o.strip[config.CanonicalHeader(n)] = true
		}
	}
}

// WithoutCookies names the proxy's own cookies, by the beginnings of their names without the __Host-
// prefix (the broker's CookieNames): each is removed from every inbound Cookie header, and an
// upstream's Set-Cookie of one is dropped, so the upstream neither sees nor sets the proxy's state
// on its origin (invariant 16). Every other cookie passes both ways.
func WithoutCookies(names ...string) Option {
	return func(o *options) {
		for _, n := range names {
			o.cookies = append(o.cookies, cookieKey(n))
		}
	}
}

// WithRefusalObserver calls observe with the status of every upstream refusal (401 or 403,
// ADR-0025), once per refused request, however the refusal is answered. observe runs on the
// request's goroutine, from concurrent requests: it must be safe for concurrent use and not block.
func WithRefusalObserver(observe func(status int)) Option {
	return func(o *options) { o.refusalObservers = append(o.refusalObservers, observe) }
}

// WithResponseHeaderTimeout bounds how long the upstream may take to send its response headers
// (ADR-0018 §7); a request that waits longer is answered with a timeout error. Zero means no
// limit. A streamed body is not limited once its headers have arrived.
func WithResponseHeaderTimeout(d time.Duration) Option {
	return func(o *options) { o.headerTimeout = d }
}

// WithTLS is the TLS the relay uses with an https upstream (#189): the client certificate it
// presents, and the roots it trusts the upstream with, which replace the system roots. The relay
// clones c: its transport adds h2 to the clone's NextProtos, so c may be shared.
func WithTLS(c *tls.Config) Option {
	return func(o *options) { o.tls = c.Clone() }
}

// dialer dials the upstream for every relay. A net.Dialer is safe for concurrent use.
var dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}

// transport is the relay's connection to the upstream, before envproxy.Redact wraps it.
func transport(o options) *http.Transport {
	return &http.Transport{
		Proxy:                 o.proxy,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: o.headerTimeout,
		TLSClientConfig:       o.tls,
	}
}

// New returns a handler relaying each request to target, the upstream's MCP endpoint URL: the
// request path is replaced by target's path; the query is kept, but for a token in it and what
// requestLineSafe encodes.
func New(log *slog.Logger, target *url.URL, opts ...Option) http.Handler {
	o := options{strip: map[string]bool{}, proxy: envproxy.Proxy}
	for _, f := range opts {
		f(&o)
	}
	t := *target
	refusalObservers := o.refusalObservers
	rp := &httputil.ReverseProxy{
		Rewrite: rewrite(t, o),
		// Through a proxy whose setting Go misread, any transport error or failed read or close of a
		// response body that could quote the address Go dialled, part of the proxy's credentials
		// (invariant 2), says only envproxy.Cause. So neither ErrorHandler's log line nor
		// ReverseProxy's own (proxyErrorLog) can quote it.
		Transport:     envproxy.Redact(transport(o)),
		FlushInterval: -1, // MCP responses may stream; never hold bytes back
		// The proxy owns CORS, HSTS and the auth challenge on the MCP endpoint. An upstream's CORS headers
		// would duplicate Access-Control-Allow-Origin (browsers reject that), and its
		// WWW-Authenticate would send clients to an authorization server that is not ours. An
		// upstream 401 or 403 is a refusal of the proxy, answered per ADR-0025 (refusal.go).
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errUpstreamUpgrade // answered 502, with none of the upstream's headers
			}
			if isRedirect(res.StatusCode) {
				ctx := res.Request.Context()
				log.ErrorContext(ctx, "upstream redirected the request", "status", res.StatusCode,
					"reason", redirectHint(res))
				return errUpstreamRedirect
			}
			endWithToken(res, o.tokenEnd)
			dropTrailers(res)
			dropOwnSetCookies(res.Header, o.cookies)
			for k := range res.Header {
				if strings.HasPrefix(k, "Access-Control-") || steersFrontProxy(k) {
					delete(res.Header, k)
				}
			}
			neutralType(res.Header)
			res.Header.Del("WWW-Authenticate")
			// The request ID a client quotes to the operator is the one in byward's log (#1321).
			res.Header.Del("X-Request-Id")
			// Strict-Transport-Security is the proxy's, from its public URL (#225): an upstream's
			// would come first, or alone after an informational response, and browsers keep only the
			// first (RFC 6797 §8.1).
			res.Header.Del("Strict-Transport-Security")
			// Clear-Site-Data from byward's origin would clear byward's own cookies, which an upstream
			// may neither set nor clear (#1111, #1175), and the rest of the origin's storage with them.
			res.Header.Del("Clear-Site-Data")
			// Caching is the proxy's too: every MCP endpoint answer is Cache-Control: no-store, set
			// before the relay runs (#811). ReverseProxy adds the upstream's headers beside the
			// proxy's, so an upstream's own would arrive with it, and a cache that reads Expires or
			// Surrogate-Control could store the answer. steersFrontProxy has the caches' own fields.
			for _, h := range upstreamCacheHeaders {
				res.Header.Del(h)
			}
			for _, h := range upstreamOriginHeaders {
				res.Header.Del(h)
			}
			if res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden {
				return nil
			}
			ctx := res.Request.Context()
			status := res.StatusCode
			c, _ := ctx.Value(captureKey{}).(*capture)
			answer.MarkProxyAnswer(ctx, answer.FailedRefused) // whatever translate makes of it: the status the upstream gave is gone
			answer.MarkNotRun(ctx)
			o := translate(res, c)
			hint := "upstream denied the proxy's identity; check the roles or groups it requires"
			if status == http.StatusUnauthorized {
				hint = "upstream rejected the proxy's credential; check the upstream credential"
			}
			log.ErrorContext(ctx, "upstream refused the request", "status", status, "reason", hint+"; "+string(o))
			for _, observe := range refusalObservers {
				observe(status)
			}
			if o == outcomeUnanswerable {
				return errUpstreamRefused
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// A chunked body over the limit only fails while it is being relayed.
			if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			if errors.Is(err, errUpstreamRefused) {
				http.Error(w, "upstream refused the proxy", http.StatusBadGateway)
				return
			}
			if errors.Is(err, errUpstreamRedirect) {
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
				return
			}
			if isHeaderTimeout(r.Context(), err) {
				out := answerTimeout(r.Context(), w, r.Method)
				log.ErrorContext(r.Context(), "upstream did not answer in time", "reason", "no response headers within "+o.headerTimeout.String()+"; "+string(out))
				return
			}
			if neverSent(r.Context()) {
				answer.MarkNotRun(r.Context())
			}
			// A request whose context ended before the upstream answered is not an upstream error, so
			// it is not logged as one, whatever error the transport saw (#527): 503 if the proxy is
			// shutting down, else 499 for a client that went away (shutdown.AnswerIfEnded). A case that
			// must answer or log even then goes above this check.
			if shutdown.AnswerIfEnded(w, r) {
				return
			}
			// A request trailer the server refused while the relay read the client's body fails here;
			// its line is not logged.
			log.WarnContext(r.Context(), "upstream error", "error", logging.BodyError(err))
			// Never echo upstream internals (invariant 15).
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := &capture{}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = readCloser{io.TeeReader(r.Body, c), r.Body}
		}
		ctx, cancel := cancellable(traceSent(context.WithValue(r.Context(), captureKey{}, c)))
		defer cancel(nil)
		keepBodyFlowing(w, r, log)
		// ReverseProxy's own error lines get no request, so each request has its own copy whose
		// ErrorLog logs with the request's context, request ID included (#387): a body that breaks
		// off mid-copy then aborts the response, and no request line is written to tie it to.
		p := *rp
		p.ErrorLog = stdlog.New(proxyErrorLog{log: log, ctx: ctx}, "", 0)
		p.ServeHTTP(&informational{ResponseWriter: w, ours: w.Header().Clone()}, r.WithContext(ctx))
	})
}

// rewrite is the relay's ReverseProxy Rewrite: it points the outbound request at target, removes
// the inbound credentials and forwarding headers, and sets the proxy's own headers (o.inject).
func rewrite(target url.URL, o options) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.Out.URL.Scheme, pr.Out.URL.Host = target.Scheme, target.Host
		pr.Out.URL.Path, pr.Out.URL.RawPath = target.Path, target.RawPath
		pr.Out.Host = ""
		strip(pr.Out.Header, o.strip)
		stripOwnCookies(pr.Out.Header, o.cookies)
		// An MCP client's request trailers never reach the upstream: they are a second set of
		// headers, sent after the body, that the strip above never sees. ReverseProxy drops the
		// client's Trailer header, but Clone keeps the announced names, which the Transport would
		// announce and send on; their values would follow whenever the body was read before this
		// point. No MCP transport uses request trailers.
		pr.Out.Trailer = nil
		// Never ask the upstream to switch protocols: MCP never does, and the raw connection would
		// bypass the session binding. ReverseProxy puts a client's upgrade back after dropping the
		// hop-by-hop headers, so Connection holds only the upgrade by now.
		pr.Out.Header.Del("Upgrade")
		pr.Out.Header.Del("Connection")
		// The event ID byward primed the client's last stream with is not the upstream's.
		if id := pr.Out.Header.Get(mcpstream.LastEventID); id != "" {
			if up := mcpstream.UpstreamEventID(id); up != "" {
				pr.Out.Header.Set(mcpstream.LastEventID, up)
			} else {
				pr.Out.Header.Del(mcpstream.LastEventID)
			}
		}
		// A token in the query never reaches the upstream, with or without authentication.
		pr.Out.URL.RawQuery = requestLineSafe(withoutAccessToken(pr.Out.URL.RawQuery))
		// Ours, after the strip: trace context (the body, `params._meta`, is never touched) and the
		// identity assertion.
		for _, inject := range o.inject {
			inject(pr.In.Context(), pr.Out.Header)
		}
	}
}

// keepBodyFlowing makes the request body keep flowing to the upstream after the response starts
// (full duplex). By default an HTTP/1 server, once the handler writes its response, reads the rest
// of a request body not read to its end, up to 256 KiB, and then closes it (golang/go#15527): a
// body of unknown length (chunked), or one with less than 256 KiB left. Until that read ends the
// response waits, so an MCP client that sends the rest of its body only once the stream starts
// never gets it; once the body is closed, the transport's next read of it fails, and it closes the
// connection to the upstream, cutting the response the relay is relaying (#527). HTTP/2 is always
// full duplex, and accepts the call. A net/http server accepts it on either protocol, so a refusal
// there means a writer in front of the relay hides the server's (no Unwrap): a bug, logged so it
// cannot pass unseen. A handler called without a server (a test's recorder) has no server to keep
// the body open.
func keepBodyFlowing(w http.ResponseWriter, r *http.Request, log *slog.Logger) {
	if err := http.NewResponseController(w).EnableFullDuplex(); err != nil && r.Context().Value(http.ServerContextKey) != nil {
		log.ErrorContext(r.Context(), "relay cannot keep the request body flowing once the response starts", "error", err)
	}
}

// informationalHeaders are the only headers an upstream's informational (1xx) response may carry to
// the MCP client: Link for 103 Early Hints, and Mcp-Session-Id, which the session binding then seals.
var informationalHeaders = map[string]bool{"Link": true, "Mcp-Session-Id": true}

// informational is the ResponseWriter the relay hands ReverseProxy. ReverseProxy forwards an
// upstream's 1xx from a client-trace hook, past ModifyResponse: it copies the upstream's headers into
// this writer, writes the code, then clears the whole header map. So this is the one place to:
//   - keep only informationalHeaders on a 1xx;
//   - drop an interim 101, which an HTTP/2 upstream can send through that hook, never through
//     ModifyResponse's refusal; written, it would end the response before the final one;
//   - on the final response, put back the headers the proxy set before the relay ran (CORS,
//     X-Request-Id) that the clear took, never over one the final response has, but Vary beside the
//     upstream's, as without a 1xx; a body written with no status first (the header-timeout answer) is
//     a final 200 too.
type informational struct {
	http.ResponseWriter
	ours    http.Header // the proxy's own headers, as they were before the relay ran
	interim bool        // a 1xx came, so ReverseProxy cleared the proxy's headers
	final   bool        // the final status is written
}

func (w *informational) Write(p []byte) (int, error) {
	if !w.final {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *informational) WriteHeader(code int) {
	h := w.Header()
	w.interim = w.interim || code < 200
	switch {
	case code == http.StatusSwitchingProtocols:
		clear(h)
		return
	case code >= 100 && code < 200:
		for k := range h {
			if !informationalHeaders[k] {
				delete(h, k)
			}
		}
	default:
		w.final = true
		for k, v := range w.ours {
			if _, ok := h[k]; !ok {
				h[k] = v
			} else if k == "Vary" && w.interim {
				h[k] = slices.Concat(v, h[k])
			}
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the writer below, for flushing streamed responses.
func (w *informational) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// dropTrailers keeps the upstream's response trailers from the MCP client: they are a second set of
// headers, sent after the body, that the header cleaning in ModifyResponse and the session binding
// never see, so an upstream's Mcp-Session-Id sent as a trailer would reach the client unsealed
// (invariant 13). Nil before the body announces none; the body reader fills them in at the end of
// the body, and ReverseProxy forwards what it finds after closing it, so they are dropped again on
// close.
func dropTrailers(res *http.Response) {
	res.Trailer = nil
	res.Body = trailerless{res.Body, res}
}

// trailerless is a response body that drops the response's trailers once it is closed.
type trailerless struct {
	io.ReadCloser
	res *http.Response
}

func (b trailerless) Close() error {
	err := b.ReadCloser.Close()
	b.res.Trailer = nil
	return err
}

// isRedirect reports whether an upstream status is a redirect: every 3xx except 304, which answers
// a conditional request and points nowhere.
func isRedirect(status int) bool {
	return status >= 300 && status < 400 && status != http.StatusNotModified
}

// redirectHint names where the upstream pointed, resolved against the request's URL, as logs may
// show it (logging.URL). A Location without a host names no endpoint to set.
func redirectHint(res *http.Response) string {
	loc, err := res.Location()
	if err != nil || loc.Host == "" {
		return noUsableLocation
	}
	shown := logging.URL(loc.String())
	if shown == logging.InvalidURL {
		return noUsableLocation
	}
	return "the upstream points to " + shown + "; if that is its MCP endpoint, set BYWARD_UPSTREAM_URL to it"
}

const noUsableLocation = "the upstream sent no usable Location; check BYWARD_UPSTREAM_URL"

// proxyErrorLog takes ReverseProxy's own error lines (a failed read during a body copy) into the
// structured log, with the context of the request they are about, and without what the transport's error
// quotes of the answer (logging.BodyError, #1304). A line about the upstream's body
// through a misread proxy quotes no address: the transport has already redacted the error to
// envproxy.Cause, or left it one of the bare errors that quote nothing (envproxy's redactedBody).
// Once the request's context is done, no line is logged: the read failed because the request ended.
type proxyErrorLog struct {
	log *slog.Logger
	ctx context.Context
}

func (l proxyErrorLog) Write(p []byte) (int, error) {
	// After the client went away, a failed read of the upstream's body is that, not an upstream
	// error, whatever error it gave: usually the bare context.Canceled ReverseProxy stays quiet on,
	// but sometimes the closed connection's own error (#527).
	if l.ctx.Err() != nil {
		return len(p), nil
	}
	l.log.WarnContext(l.ctx, "upstream error", "error", logging.BodyError(errors.New(strings.TrimSpace(string(p)))))
	return len(p), nil
}

// withoutAccessToken drops every parameter an upstream may read as access_token
// (resource.NamesAccessToken) and keeps every other byte of the query in its original order:
// url.Values.Encode would sort and re-escape it (ADR-0003, byte-transparent). ReverseProxy has already dropped
// the parameters that don't decode.
func withoutAccessToken(raw string) string {
	parts := strings.Split(raw, "&")
	kept := parts[:0]
	for _, p := range parts {
		key, _, _ := strings.Cut(p, "=")
		if k, err := url.QueryUnescape(key); err == nil && resource.NamesAccessToken(k) {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, "&")
}

// requestLineSafe is the query raw with each byte percent-encoded that would break an HTTP/1.1 request line or
// end its query: a space, a "#", and any byte that is not printable ASCII. An HTTP/2 client can send a space, a
// "#" or a non-ASCII byte in :path, which Go's server accepts, and the transport writes the query as it is
// (#1321). Every other byte stays, here; ReverseProxy encodes a query anew that holds a ";", a bad escape or over
// 10,000 parameters. internal/server's percentEncode encodes more, for a header's value.
func requestLineSafe(raw string) string {
	var b strings.Builder
	for i := range len(raw) {
		if c := raw[i]; c <= ' ' || c >= 0x7f || c == '#' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// strip removes from h every header the relay never passes on (builtIn), each of extra, and every
// spelling with a "_" of a header the proxy, the transport or MCP relies on (underscoreSpelling).
func strip(h http.Header, extra map[string]bool) {
	for k := range h {
		if n := config.CanonicalHeader(k); builtIn(n) || extra[n] || underscoreSpelling(k, n) {
			delete(h, k)
		}
	}
}

// underscoreSpelling reports whether k, a request header's name as sent, n folded, spells a header
// the proxy, the transport or MCP relies on (config.ReliedOn) with a "_": Go keeps Mcp_Session_Id
// apart from Mcp-Session-Id, so session binding never reads it, but an upstream that folds "_" into
// "-" (Python's wsgiref, Rack) reads the two as one (#1175). A "_" after the Mcp-Param- prefix is the
// parameter's own name (Mcp-Param-user_id, for "x-mcp-header": "user_id"): a token character an
// intermediary passes on (2026-07-28 streamable-http), so only one within the prefix counts. The
// first such prefix check, on a preflight's names, is in origin.paramHeaders.
func underscoreSpelling(k, n string) bool {
	if !strings.Contains(k, "_") || !config.ReliedOn(n) {
		return false
	}
	p := mcpheader.MCPParamPrefix
	return len(k) <= len(p) || !strings.EqualFold(k[:len(p)], p)
}

// stripOwnCookies removes each cookie ownCookie names from h's Cookie headers, keeping every other
// pair as the client sent it; a header left empty is removed.
func stripOwnCookies(h http.Header, own []string) {
	if len(own) == 0 {
		return
	}
	var kept []string
	for _, line := range h.Values("Cookie") {
		var pairs []string
		for p := range strings.SplitSeq(line, ";") {
			if p = strings.TrimSpace(p); p != "" && !ownCookie(p, own) {
				pairs = append(pairs, p)
			}
		}
		if len(pairs) > 0 {
			kept = append(kept, strings.Join(pairs, "; "))
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h["Cookie"] = kept
	}
}

// dropOwnSetCookies drops each of the upstream's Set-Cookie headers whose cookie ownCookie names.
func dropOwnSetCookies(h http.Header, own []string) {
	if len(own) == 0 {
		return
	}
	var kept []string
	for _, v := range h.Values("Set-Cookie") {
		if !ownCookie(v, own) {
			kept = append(kept, v)
		}
	}
	h.Del("Set-Cookie")
	if len(kept) > 0 {
		h["Set-Cookie"] = kept
	}
}

// ownCookie reports whether the cookie pair or Set-Cookie value v names one of the proxy's own: its
// name, with or without the __Host- prefix, begins with one of own. Names are compared as cookieKey
// reads them, as the strip list compares headers, since an upstream framework may read a cookie
// name in any case or with `-` for `_`.
func ownCookie(v string, own []string) bool {
	// A cookie with no name is one a browser sends back as its value alone (RFC 6265bis §5.6 step 3,
	// §5.8.3 step 6), so its value names it. A Set-Cookie with no `=` is all name: its attributes after
	// `;` never change a match of its start.
	name, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(v), "="), "=")
	key := cookieKey(strings.TrimSpace(name))
	key = strings.TrimPrefix(key, cookieKey("__Host-"))
	for _, o := range own {
		if strings.HasPrefix(key, o) {
			return true
		}
	}
	return false
}

// cookieKey is a cookie name as ownCookie compares it: lower case, with `_` read as `-`. It is the
// rule of config.CanonicalHeader, which is not reused: textproto leaves a key holding a byte that is
// not a token's unfolded, and a cookie name may hold one.
func cookieKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

// builtIn reports whether the relay always removes the header named n, in canonical form.
func builtIn(n string) bool {
	return stripped[n] || forwarding[n] || hopByHop[n] || strings.HasPrefix(n, "X-Forwarded-") || strings.HasPrefix(n, "Sec-Fetch-")
}

// upstreamCacheHeaders are the response headers that tell a cache whether, or for how long, to store
// an answer; the relay drops each of an upstream's (#811). Pragma is a request field (RFC 9111
// §5.4), dropped all the same.
var upstreamCacheHeaders = []string{"Cache-Control", "Expires", "Pragma", "Surrogate-Control"}

// steersFrontProxy reports whether a reverse proxy, a CDN or a cache in front of byward takes the
// response header named k, in canonical form, as an instruction, such as to store or purge an answer, to
// serve another URL or file in its place, to send the client's request elsewhere, to slow the answer
// down, or to take byward out of service (#1305). The relay drops an upstream's, since that proxy would
// take it for byward's. ADR-0018, amendment 2026-12-30, has the source of each. X-Accel-Buffering passes: a streaming server turns nginx's
// buffering off with it.
func steersFrontProxy(k string) bool {
	switch {
	case k == "X-Accel-Buffering":
		return false
	case strings.HasSuffix(k, "-Cache-Control"): // by convention a targeted field: CDN-Cache-Control, or one cache's own (RFC 9213 §2.2, §2.4)
		return true
	}
	return frontProxyHeaders[k] || slices.ContainsFunc(frontProxyPrefixes, func(p string) bool { return strings.HasPrefix(k, p) })
}

// frontProxyPrefixes start the headers of nginx, lighttpd, LiteSpeed, H2O and Perlbal, Fly Proxy, GRIP
// proxies (Pushpin), and of Google's load balancer.
var frontProxyPrefixes = []string{"X-Accel-", "X-Lighttpd-", "X-Litespeed-", "X-Reproxy-", "Fly-Replay", "Grip-", "Endpoint-Load-Metrics"}

// frontProxyHeaders are the other headers steersFrontProxy names. Refresh is a browser's: it leaves the
// answer for another URL, as the redirects the relay refuses do.
var frontProxyHeaders = map[string]bool{"X-Sendfile": true, "X-Sendfile2": true, "Edge-Control": true, "Cf-Edge-Cache": true,
	"Surrogate-Key": true, "Cache-Tag": true, "Edge-Cache-Tag": true, "Netlify-Cache-Tag": true, "Vercel-Cache-Tag": true, "Cdn-Tag": true, "Xkey": true,
	"Cache-Groups": true, "Cache-Group-Invalidation": true,
	"Netlify-Cache-Id": true, "Netlify-Vary": true,
	"X-Envoy-Immediate-Health-Check-Fail": true, "X-Envoy-Ratelimited": true, "X-Envoy-Upstream-Canary": true, "X-Envoy-Decorator-Operation": true,
	"Refresh": true}

// instructionTypes are the media types that make a front proxy read an answer's body as such
// instructions: Fly Proxy's replay, and a GRIP proxy's hold.
var instructionTypes = []string{"application/vnd.fly.replay+json", "application/grip-instruct"}

// neutralType removes each Content-Type of h that is one of instructionTypes, as dropOwnSetCookies
// removes a cookie. No MCP answer has one. When none is left it is application/octet-stream: without a
// type, net/http guesses one or not by whether the body or ReverseProxy's flush comes first. The type is
// not read with mime.ParseMediaType, which gives none for a value that repeats a parameter: a value goes
// when any part of it between commas starts with such a type, quoted or not, whatever follows.
func neutralType(h http.Header) {
	instructs := func(part string) bool {
		part = strings.TrimLeft(part, " \t\"")
		return slices.ContainsFunc(instructionTypes, func(t string) bool { return strings.HasPrefix(part, t) })
	}
	sent := h["Content-Type"]
	kept := make([]string, 0, len(sent))
	for _, v := range sent {
		if !slices.ContainsFunc(strings.Split(strings.ToLower(v), ","), instructs) {
			kept = append(kept, v)
		}
	}
	if len(kept) < len(sent) {
		if len(kept) == 0 {
			kept = []string{"application/octet-stream"}
		}
		h["Content-Type"] = kept
	}
}

// upstreamOriginHeaders carry reporting, browser policy, client hints or alternative routing for an origin.
var upstreamOriginHeaders = []string{
	"NEL", "Report-To", "Reporting-Endpoints", "Origin-Agent-Cluster", "Permissions-Policy", "Accept-CH", "Critical-CH", "Alt-Svc",
}

// hopByHop are the hop-by-hop headers (RFC 9110 §7.6.1). ReverseProxy removes them by their exact
// name only, so strip removes them in every spelling (Proxy_Authorization too). Te is not among
// them: ReverseProxy keeps "Te: trailers".
var hopByHop = map[string]bool{"Connection": true, "Proxy-Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Trailer": true, "Upgrade": true}

// Strips reports whether the relay removes the header name from every inbound request, compared
// as it compares them: by the built-in list, hop-by-hop headers included, or as one of extra (the
// names given WithStripped).
func Strips(name string, extra ...string) bool {
	n := config.CanonicalHeader(name)
	for _, e := range extra {
		if config.CanonicalHeader(e) == n {
			return true
		}
	}
	return builtIn(n)
}
