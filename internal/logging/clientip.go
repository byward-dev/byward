package logging

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

type clientIPKey struct{}

// ClientAddress resolves each request's client address once (ADR-0018 §6): when the TCP peer is a
// trusted proxy, the rightmost `X-Forwarded-For` entry that is not a trusted proxy; otherwise the
// peer. Request logs, audit records and rate limits all read it through RemoteIP, so they agree.
// With no trusted proxies (the default) forwarded headers are ignored. A zoned address, as a peer or
// a hop, is never a trusted proxy: a prefix cannot name an interface.
func ClientAddress(trusted []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, clientIP(trusted, r))))
	})
}

// WarnOfUntrustedForwarder logs one warning, for the life of the handler, when a request with a
// forwarding header comes from a TCP peer that is not a trusted proxy (#1303): behind a reverse proxy
// that is not trusted, every user has the proxy's address. Any client can send such a header, so it is
// logged once and only the peer's address is logged, never the header. setting is the trusted proxies'
// setting as the operator gave it. Trusting a proxy that passes the client's own X-Forwarded-For on
// would let each client choose its address, so the message asks for that header first.
func WarnOfUntrustedForwarder(log *slog.Logger, setting string, trusted []netip.Prefix, next http.Handler) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forwarded(r.Header) && !fromTrusted(trusted, r) {
			once.Do(func() {
				log.WarnContext(r.Context(), "a request with a forwarding header came from an address that is not a trusted proxy; if it is your reverse proxy's, all users share its address, "+
					"and so one rate limit: have the proxy append the client's address to X-Forwarded-For or, if it is the only proxy, replace that header, and then list the proxy in this setting; a client that connects directly can cause this warning too, so never list an address you do not know; logged once per start",
					"setting", setting, "remote_ip", peer(r))
			})
		}
		next.ServeHTTP(w, r)
	})
}

// forwarded reports whether h has a header that reverse proxies name the client in. ClientAddress
// reads only the first; the others still show a proxy.
func forwarded(h http.Header) bool {
	for _, name := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip"} {
		if len(h[name]) > 0 {
			return true
		}
	}
	return false
}

// RemoteIP is the client address resolved by ClientAddress, or the TCP peer when the request did
// not pass through it.
func RemoteIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	return peer(r)
}

func peer(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func clientIP(trusted []netip.Prefix, r *http.Request) string {
	p := peer(r)
	if !fromTrusted(trusted, r) {
		return p
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	client := p
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := parseHop(strings.TrimSpace(hops[i]))
		if err != nil {
			// A broken chain is not trusted past this point: the last trusted hop is the client.
			return client
		}
		client = a.Unmap().WithZone("").String() // logged without the zone; matched with it
		if !isTrusted(trusted, a) {
			return client
		}
	}
	return client
}

// fromTrusted reports whether r's TCP peer is a trusted proxy.
func fromTrusted(trusted []netip.Prefix, r *http.Request) bool {
	a, err := netip.ParseAddr(peer(r))
	return err == nil && isTrusted(trusted, a)
}

// parseHop reads one X-Forwarded-For entry: an address, or one with a port as some proxies append
// (Azure Application Gateway sends "203.0.113.5:43210"), or a bracketed IPv6 address.
func parseHop(s string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a, nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return netip.ParseAddr(s[1 : len(s)-1])
	}
	return netip.Addr{}, errors.New("not an address")
}

// isTrusted reports whether a is a trusted proxy. A zoned address never is: it names a host only
// together with an interface, which a prefix cannot say. netip's Contains refuses a zoned address
// too, but Unmap drops the zone of a mapped one (::ffff:10.0.0.1%eth0 would match 10.0.0.0/8), so
// the zone is checked first. Config refuses zones and link-local entries in BYWARD_TRUSTED_PROXIES.
func isTrusted(trusted []netip.Prefix, a netip.Addr) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
