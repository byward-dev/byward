package server

import "net/http"

// noStore marks every answer of the MCP endpoint Cache-Control: no-store (#811, ASVS 5.0.0 14.3.2):
// an answer may carry data only the signed-in user may see, so neither a shared cache nor the
// browser may keep it. It is set before anything below runs, so byward's own refusals (for example
// 401, 403, 405, 413, 503, and the relay's 502 and 504) carry it as well as the upstream's answers.
// The relay drops an HTTP upstream's cache headers rather than add them beside this one (relay.go),
// and the stdio adapter sets none of its own. The Host check's 421 sets it itself, since that check
// runs before routing (origin.Hosts).
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
