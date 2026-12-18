package broker

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// refusalFiles hold the /authorize and /consent handlers and the callback that shares their file;
// every 4xx answer written in them is a refusal site (#832).
var refusalFiles = []string{"authorize.go", "consent.go"}

// unrecordedRefusals are the refusal sites that write no authorization_refused record, by design,
// and why: another event records them (#812's triage). Each key is a gap as refusalGaps names it, and
// the count is how many sites have it.
var unrecordedRefusals = map[string]struct {
	n   int
	why string
}{
	"authorize: redirectError temporarily_unavailable": {1, "over the per-address budget: rate_limited records it"},
	"consent: redirectError access_denied":             {1, "the user's Deny: consent_denied records it"},
	"callback: page 400":                               {1, "a sign-in that is bad or expired: the login event's failure records it"},
	"callback: redirectError access_denied":            {3, "declined at the IdP, refused by the access gate, or ended by a revocation (#1117): login failure and access_denied record them"},
	"callback: page 403":                               {1, "refused by the access gate: access_denied records it"},
	"askAfterMismatch: loadClient's refusal dropped":   {1, "a remembered consent whose client fails its check again: consent_remembered records it"},
}

// Every 4xx answer /authorize or /consent writes, a page or an OAuth error redirect, records
// authorization_refused, or is one the triage left to another event (unrecordedRefusals) (#812, #832).
// 429 is rate_limited's and 5xx an outage's, so neither is a refusal site; 405 is written by
// methodNotAllowed, never by page.
func TestEveryRefusalAtAuthorizeAndConsentIsAudited(t *testing.T) {
	fset := token.NewFileSet()
	var files []*ast.File
	for _, path := range gosource.Package(t, ".") {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	got := map[string]int{}
	for _, f := range files {
		for _, g := range refusalGaps(fset, f, slices.Contains(refusalFiles, filepath.Base(fset.File(f.Pos()).Name()))) {
			got[g.what]++
			if want, ok := unrecordedRefusals[g.what]; !ok {
				t.Errorf("%s: %s writes no authorization_refused record: call b.refuseAuthorization first, or add it to unrecordedRefusals with the event that records it", g.at, g.what)
			} else if want.why == "" {
				t.Errorf("unrecordedRefusals[%q] gives no reason", g.what)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(unrecordedRefusals)) {
		if want := unrecordedRefusals[k].n; got[k] != want {
			t.Errorf("unrecordedRefusals[%q]: %d sites, the source has %d", k, want, got[k])
		}
	}
}

// refusalGap is a refusal site with no authorization_refused record: what names it by its function,
// how it answers and with what status or OAuth error code.
type refusalGap struct{ what, at string }

// refusalGaps are f's refusal sites that record nothing. With sites, every 4xx b.page and every
// b.redirectError is a site; it is recorded when a b.refuseAuthorization call comes before it in its
// block or an enclosing one, or, in loadClient only, when its block returns the refusal to the caller
// as an audit.Event with a Reason. In every file, a b.loadClient call is a site unless the function
// passes the refusal it returns to b.refuseAuthorization.
func refusalGaps(fset *token.FileSet, f *ast.File, sites bool) []refusalGap {
	var out []refusalGap
	gap := func(fn string, n ast.Node, what string) {
		out = append(out, refusalGap{what: fn + ": " + what, at: fset.Position(n.Pos()).String()})
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fn := fd.Name.Name
		if sites {
			var walk func(list []ast.Stmt, recorded bool)
			walk = func(list []ast.Stmt, recorded bool) {
				returned := fn == "loadClient" && returnsRefusal(list) // only loadClient's callers are checked to record it
				for _, s := range list {
					if isCallTo(s, "refuseAuthorization") {
						recorded = true
					}
					if what, ok := refusalAnswer(s); ok && !recorded && !returned {
						gap(fn, s, what)
					}
					ast.Inspect(s, func(n ast.Node) bool { // nested statement lists: blocks, closures' bodies, cases
						switch n := n.(type) {
						case *ast.BlockStmt:
							walk(n.List, recorded)
						case *ast.CaseClause:
							walk(n.Body, recorded)
						case *ast.CommClause:
							walk(n.Body, recorded)
						default:
							return true
						}
						return false
					})
				}
			}
			walk(fd.Body.List, false)
		}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 2 || !isMethodCall(as.Rhs[0], "loadClient") {
				return true
			}
			id, _ := as.Lhs[1].(*ast.Ident)
			if id == nil || id.Name == "_" || !passesToRefuse(fd.Body, id.Name) {
				gap(fn, as, "loadClient's refusal dropped")
			}
			return true
		})
	}
	return out
}

// refusalAnswer reports whether s writes a refusal and names it: b.page with a 4xx status but 429
// ("page 403"), or b.redirectError ("redirectError invalid_request", or "redirectError ?" for a code
// that is not a literal). A status that is not a named net/http constant is named as written, so the
// gap says what to fix.
func refusalAnswer(s ast.Stmt) (string, bool) {
	es, ok := s.(*ast.ExprStmt)
	if !ok {
		return "", false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return "", false
	}
	switch {
	case isMethodCall(call, "page") && len(call.Args) > 2:
		status, ok := httpStatus(call.Args[2])
		if !ok {
			return "page with status " + exprString(call.Args[2]), true
		}
		return "page " + strconv.Itoa(status), status >= 400 && status < 500 && status != 429
	case isMethodCall(call, "redirectError") && len(call.Args) > 4:
		code := "?"
		if lit, ok := call.Args[4].(*ast.BasicLit); ok {
			code, _ = strconv.Unquote(lit.Value)
		}
		return "redirectError " + code, true
	}
	return "", false
}

// httpStatus is the code of a net/http status constant such as http.StatusBadRequest.
func httpStatus(e ast.Expr) (int, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return 0, false
	}
	if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "http" {
		return 0, false
	}
	code, ok := statusCodes[sel.Sel.Name]
	return code, ok
}

// statusCodes are the net/http status constants the broker's pages use. A page with another one is
// reported until it is added here.
var statusCodes = map[string]int{
	"StatusBadRequest": 400, "StatusForbidden": 403, "StatusNotFound": 404, "StatusConflict": 409,
	"StatusTooManyRequests": 429, "StatusInternalServerError": 500, "StatusBadGateway": 502,
	"StatusServiceUnavailable": 503,
}

// exprString is e as written, for a gap's message.
func exprString(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.SelectorExpr:
		return exprString(e.X) + "." + e.Sel.Name
	case *ast.Ident:
		return e.Name
	case *ast.BasicLit:
		return e.Value
	}
	return fmt.Sprintf("%T", e)
}

// returnsRefusal reports whether list returns an audit.Event literal with a Reason or a clientRefusal
// call: the refusal loadClient hands its caller, who records it only when its Reason is set.
func returnsRefusal(list []ast.Stmt) bool {
	for _, s := range list {
		ret, ok := s.(*ast.ReturnStmt)
		if !ok {
			continue
		}
		for _, r := range ret.Results {
			if cl, ok := r.(*ast.CompositeLit); ok && exprString(cl.Type) == "audit.Event" && slices.ContainsFunc(cl.Elts, isReasonField) {
				return true
			}
			if c, ok := r.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "clientRefusal" {
					return true
				}
			}
		}
	}
	return false
}

// isReasonField reports whether e is a Reason: … element of a struct literal.
func isReasonField(e ast.Expr) bool {
	kv, ok := e.(*ast.KeyValueExpr)
	if !ok {
		return false
	}
	k, ok := kv.Key.(*ast.Ident)
	return ok && k.Name == "Reason"
}

// passesToRefuse reports whether body calls b.refuseAuthorization with name as its event.
func passesToRefuse(body *ast.BlockStmt, name string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isMethodCall(c, "refuseAuthorization") && len(c.Args) == 2 {
			if id, ok := c.Args[1].(*ast.Ident); ok && id.Name == name {
				found = true
			}
		}
		return !found
	})
	return found
}

// isCallTo reports whether s is a call statement of the method name.
func isCallTo(s ast.Stmt, name string) bool {
	es, ok := s.(*ast.ExprStmt)
	return ok && isMethodCall(es.X, name)
}

// isMethodCall reports whether e calls a method or field function named name, as b.name(…).
func isMethodCall(e ast.Expr, name string) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := c.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == name
}

// The scan finds a refusal written without a record, in each form a change could bring, and passes
// the forms the handlers use (#832).
func TestTheRefusalScanFindsAnAnswerWithoutARecord(t *testing.T) {
	const pkg = "package broker\n"
	for _, tc := range []struct {
		name, src string
		outside   bool     // a file outside refusalFiles: only loadClient calls are checked
		want      []string // the gaps found, by what
	}{
		{"a 4xx page without a record", `func (b *Broker) authorize(w, r any) { b.page(w, r, http.StatusBadRequest, "t", "h") }`, false, []string{"authorize: page 400"}},
		{"a 4xx page after its record", `func (b *Broker) authorize(w, r any) { b.refuseAuthorization(r, e); b.page(w, r, http.StatusBadRequest, "t", "h") }`, false, nil},
		{"a record after the page", `func (b *Broker) authorize(w, r any) { b.page(w, r, http.StatusForbidden, "t", "h"); b.refuseAuthorization(r, e) }`, false, []string{"authorize: page 403"}},
		{"a record in another branch", `func (b *Broker) authorize(w, r any) { if x { b.refuseAuthorization(r, e) }; if y { b.page(w, r, http.StatusConflict, "t", "h") } }`, false, []string{"authorize: page 409"}},
		{"a record in an enclosing block", `func (b *Broker) authorize(w, r any) { b.refuseAuthorization(r, e); if y { b.page(w, r, http.StatusConflict, "t", "h") } }`, false, nil},
		{"a redirect without a record", `func (b *Broker) authorize(w, r any) { b.redirectError(w, r, u, s, "invalid_scope", "d") }`, false, []string{"authorize: redirectError invalid_scope"}},
		{"a redirect in a closure without a record", `func (b *Broker) authorize(w, r any) { fail := func(code string) { b.redirectError(w, r, u, s, code, "d") }; fail("x") }`, false, []string{"authorize: redirectError ?"}},
		{"a redirect in a closure with its record", `func (b *Broker) authorize(w, r any) { fail := func(code string) { b.refuseAuthorization(r, e); b.redirectError(w, r, u, s, code, "d") }; fail("x") }`, false, nil},
		{"a page in a closure with its record", `func (b *Broker) readAnswer(w, r any) { unreadable := func() { b.refuseAuthorization(r, e); b.page(w, r, http.StatusBadRequest, "t", "h") }; unreadable() }`, false, nil},
		{"a page with a status by another name", `func (b *Broker) consent(w, r any) { b.page(w, r, status, "t", "h") }`, false, []string{"consent: page with status status"}},
		{"a page with an unlisted status", `func (b *Broker) consent(w, r any) { b.page(w, r, http.StatusGone, "t", "h") }`, false, []string{"consent: page with status http.StatusGone"}},
		{"429 is rate_limited's", `func (b *Broker) authorize(w, r any) { b.page(w, r, http.StatusTooManyRequests, "t", "h") }`, false, nil},
		{"5xx is an outage", `func (b *Broker) authorize(w, r any) { b.page(w, r, http.StatusServiceUnavailable, "t", "h") }`, false, nil},
		{"a page that returns its refusal", `func (b *Broker) loadClient(w, r any) (c, audit.Event, bool) { if x { b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, audit.Event{Reason: "r"}, false }; return nil, audit.Event{}, true }`, false, nil},
		{"a page that returns clientRefusal", `func (b *Broker) loadClient(w, r any) (c, audit.Event, bool) { if x { b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, clientRefusal(id, err), false }; return }`, false, nil},
		{"a page that returns no refusal", `func (b *Broker) loadClient(w, r any) (_ c, refused audit.Event, ok bool) { if x { b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, refused, false }; return }`, false, []string{"loadClient: page 400"}},
		{"loadClient's refusal recorded", `func (b *Broker) consent(w, r any) { c, refused, ok := b.loadClient(w, r, id, u); if !ok { b.refuseAuthorization(r, refused) } }`, false, nil},
		{"loadClient's refusal dropped", `func (b *Broker) consent(w, r any) { c, _, ok := b.loadClient(w, r, id, u) }`, false, []string{"consent: loadClient's refusal dropped"}},
		{"a page that returns an empty refusal", `func (b *Broker) loadClient(w, r any) (c, audit.Event, bool) { if x { b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, audit.Event{}, false }; return }`, false, []string{"loadClient: page 400"}},
		{"a page that returns a refusal with no reason", `func (b *Broker) loadClient(w, r any) (c, audit.Event, bool) { if x { b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, audit.Event{ClientID: id}, false }; return }`, false, []string{"loadClient: page 400"}},
		{"a page that returns its refusal from another helper", `func (b *Broker) checkScopes(w, r any) (audit.Event, bool) { b.page(w, r, http.StatusBadRequest, "t", "h"); return audit.Event{Reason: "r"}, false }`, false, []string{"checkScopes: page 400"}},
		{"a page in a switch case without a record", `func (b *Broker) authorize(w, r any) { switch { case x: b.page(w, r, http.StatusBadRequest, "t", "h") } }`, false, []string{"authorize: page 400"}},
		{"a page in a switch case after its record", `func (b *Broker) authorize(w, r any) { switch { case x: b.refuseAuthorization(r, e); b.page(w, r, http.StatusBadRequest, "t", "h") } }`, false, nil},
		{"a switch case that returns clientRefusal", `func (b *Broker) loadClient(w, r any) (c, audit.Event, bool) { switch { case x: b.page(w, r, http.StatusBadRequest, "t", "h"); return nil, clientRefusal(id, err), false }; return }`, false, nil},
		{"a page in a select case without a record", `func (b *Broker) consent(w, r any) { select { case <-c: b.page(w, r, http.StatusForbidden, "t", "h") } }`, false, []string{"consent: page 403"}},
		{"a closure defined after the record", `func (b *Broker) authorize(w, r any) { b.refuseAuthorization(r, e); f := func() { b.page(w, r, http.StatusBadRequest, "t", "h") }; f() }`, false, nil},
		{"a closure defined before the record", `func (b *Broker) authorize(w, r any) { f := func() { b.page(w, r, http.StatusBadRequest, "t", "h") }; b.refuseAuthorization(r, e); f() }`, false, []string{"authorize: page 400"}},
		{"loadClient's refusal dropped in an if", `func (b *Broker) consent(w, r any) { if c, _, ok := b.loadClient(w, r, id, u); !ok { return } }`, false, []string{"consent: loadClient's refusal dropped"}},
		{"only loadClient calls outside the refusal files", `func (b *Broker) askAfterMismatch(w, r any) { b.page(w, r, http.StatusBadRequest, "t", "h"); c, _, ok := b.loadClient(w, r, id, u) }`, true, []string{"askAfterMismatch: loadClient's refusal dropped"}},
		{"loadClient's refusal never recorded", `func (b *Broker) consent(w, r any) { c, refused, ok := b.loadClient(w, r, id, u); _ = refused }`, false, []string{"consent: loadClient's refusal dropped"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x.go", pkg+tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, g := range refusalGaps(fset, f, !tc.outside) {
				got = append(got, g.what)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("gaps %q, want %q", got, tc.want)
			}
		})
	}
}
