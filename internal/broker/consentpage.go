package broker

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/byward-dev/byward/internal/audit"

	"github.com/byward-dev/byward/internal/host"
	"github.com/byward-dev/byward/internal/invisible"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/registration"
	"golang.org/x/net/publicsuffix"
)

// consentView is what the consent page shows (ADR-0010 §4).
type consentView struct {
	Client      string
	OwnName     bool // Client is only what the client calls itself, and the page says so (ownName)
	Trust       string
	ReturnsTo   string // the redirect host, or "an app on this computer"
	Loopback    bool
	PublishedBy string // the CIMD host, for clients identified by a metadata document
	OtherSite   bool   // the redirect host is not part of PublishedBy's registrable domain
	Upstream    string
	IdP         string
	Operator    string
	ScopeText   string
	Raw         []string // the raw scope strings, behind a disclosure
	Lifetime    string
	Remembered  string // how long the answer will be remembered, when it will be (ADR-0010 §3)
	Flow        string
	Notice      string
	RequestID   string
	Stylesheet  string
	ContinueURL string
}

func (b *Broker) renderConsent(w http.ResponseWriter, r *http.Request, client registration.Client, l login, sealed, notice string) {
	res, ok := b.loginResource(l)
	if !ok {
		b.refuseAuthorization(r, audit.Event{Reason: "invalid_target", ClientID: l.ClientID})
		b.page(w, r, http.StatusBadRequest, staleResourceTitle, staleResourceHint)
		return
	}
	name, own := ownName(client)
	v := consentView{Client: name, OwnName: own, Trust: trustLabel(client.Trust()), Upstream: upstreamName(res),
		IdP: displayName(b.cfg.IdPLabel, "your identity provider"), Operator: b.cfg.OperatorName, ScopeText: scopeText(res), Lifetime: upTo(b.shownLifetime(l.Refresh)),
		Flow: sealed, Notice: notice, RequestID: logging.RequestID(r.Context()), Stylesheet: StylesheetPath, ContinueURL: "/consent"}
	if b.remembers(client) {
		v.Remembered = fmt.Sprintf("%d days", int(ConsentLifetime/(24*time.Hour)))
	}
	v.ReturnsTo, v.Loopback = returnsTo(l.RedirectURI)
	if p, ok := client.(metadataPublisher); ok {
		v.PublishedBy = showHost(p.MetadataHost())
		v.OtherSite = !v.Loopback && otherSite(p.MetadataHost(), l.RedirectURI)
	}
	v.Raw = requestedScopes(l.Scopes, b.cfg.IdPScopes)
	pageHeaders(w)
	w.WriteHeader(http.StatusOK)
	_ = consentTemplate.Execute(w, v)
}

// shownLifetime is how long the consent page says the access may last: the grant's lifetime for a
// client that registered the refresh_token grant, which gets refresh tokens whether or not it asks
// for offline_access, otherwise one access token's (ADR-0006 §4-5 as amended for #287, ADR-0010 §4).
// A remembered consent records it (#727).
func (b *Broker) shownLifetime(allowsRefresh bool) time.Duration {
	if allowsRefresh {
		return b.cfg.GrantLifetime
	}
	return b.cfg.AccessLifetime
}

// The page for a login or consent flow whose resource this server does not serve.
const (
	staleResourceTitle = "This sign-in is for a server the proxy no longer serves."
	staleResourceHint  = "Start again from your app."
)

// upstreamName is the operator's name for res's upstream, or when it is unset or cleans down to
// nothing (only invisible characters) the public host, with the resource's path unless it is the
// default resource, so two resources on one host are told apart (ADR-0035).
func upstreamName(res *Resource) string {
	fallback := res.URL.Host
	if !res.Default {
		fallback += res.URL.EscapedPath()
	}
	return displayName(res.UpstreamName, fallback)
}

func scopeText(res *Resource) string {
	if res.ScopeText != "" {
		return res.ScopeText
	}
	return "Use " + upstreamName(res) + " as you, with everything you can do there."
}

// ownName is client's name as the consent page shows it, and whether it is only the client's own word: one
// that nobody the operator trusts vouches for, the client ID that stands in for a name that shows as nothing
// included (a CIMD client's is a URL it chose). The page then says so in words, "an app calling itself “X”",
// so a name can't pass for the page's text, a trust label among it (#1309).
func ownName(client registration.Client) (name string, own bool) {
	name = displayName(client.Name(), displayName(client.ID(), client.ID()))
	if client.Trust() == registration.Verified {
		return name, false
	}
	return quotationMarks.ReplaceAllString(name, "'"), true
}

// quotationMarks matches the usual double quotation marks and two or more single ones in a row, to be made a
// single one, so the name doesn't end its quotation marks by accident. One single mark, as in O’Brien, stays.
// It is no defence by itself: other characters look like a quotation mark too. The words before the name are.
var quotationMarks = regexp.MustCompile("[" + singleMarks + "]*[" + doubleMarks + "][" + singleMarks + doubleMarks + "]*|[" + singleMarks + "]{2,}")

const (
	doubleMarks = "\"“”„‟″‴‶‷⁗〃〝〞〟＂ʺ˝ˮ״❝❞❠🙶🙷🙸"
	singleMarks = "'‘’‚‛′‵`´ʹʻʼʽˈ׳＇❛❜❟"
)

// maxShownURI is how many characters of a redirect URI the error page shows.
const maxShownURI = 200

// redirectRefusal is err, a client's refused redirect URI, for the error page: each URI by its scheme, host
// and path only, cleaned as a name is and cut (#1309). A query, which can hold a secret or a text to
// mislead the reader, is never shown, nor is that of a registered URI.
func redirectRefusal(err error) string {
	var e *registration.RedirectError
	if !errors.As(err, &e) {
		return "Ask your operator to check the app's redirect URI."
	}
	return e.Text(func(u string) string { return cleaned(shownRedirect(u), maxShownURI) })
}

// shownRedirect is raw as logging.URL shows it, or its scheme and host with "/…" when that won't show it
// for an @ past the host (in the path, query or fragment), as in https://app.example/@team/cb: the reader needs the host most.
func shownRedirect(raw string) string {
	if shown := logging.URL(raw); shown != logging.InvalidURL {
		return shown
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return logging.InvalidURL
	}
	origin := url.URL{Scheme: u.Scheme, Host: u.Host}
	return origin.String() + "/…"
}

// displayName is name cleaned and cut to 80 characters. One with no character of its own left, only spaces
// and combining marks, falls back, so the page never shows a blank client.
func displayName(name, fallback string) string {
	clean := cleaned(name, maxNameRunes)
	if strings.ContainsFunc(clean, func(r rune) bool { return r != ' ' && !unicode.IsMark(r) }) {
		return clean
	}
	return fallback
}

// maxStackedMarks is how many combining marks cleaned leaves on one character: enough for nearly every name, too few
// to draw over the lines above and below.
const maxStackedMarks = 4

// cleaned strips control and format characters (bidi overrides among them) and the other
// default-ignorable ones, which show as nothing (U+3164 HANGUL FILLER, #739), takes one that shows as
// blank for a space (#1309), leaves at most maxStackedMarks marks on a character, joins spaces, and cuts the
// text to most characters.
func cleaned(text string, most int) string {
	marks := 0 // on the current character; a spacing mark (Mc) neither counts nor starts another
	clean := strings.Map(func(r rune) rune {
		switch {
		case invisible.Blank(r):
			marks = 0
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || invisible.DefaultIgnorable(r):
			return -1
		case unicode.In(r, unicode.Mn, unicode.Me):
			if marks++; marks > maxStackedMarks {
				return -1
			}
		case !unicode.Is(unicode.Mc, r):
			marks = 0
		}
		return r
	}, text)
	clean = strings.Join(strings.Fields(clean), " ")
	if rs := []rune(clean); len(rs) > most {
		clean = string(rs[:most-1]) + "…"
	}
	return clean
}

func trustLabel(t registration.TrustLevel) string {
	switch t {
	case registration.Verified:
		return "Trusted by your operator"
	case registration.Domain:
		return "Identified by its web address"
	default:
		return "Not verified"
	}
}

// requestedScopes lists the client's scopes, then the IdP's, each once.
func requestedScopes(client []string, idpScopes string) []string {
	var out []string
	for _, s := range append(append([]string{}, client...), strings.Fields(idpScopes)...) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// returnsTo names where the browser goes after sign-in. Redirect URIs are validated (ADR-0009):
// https, or http on a loopback address. A host that is not plain ASCII is shown as written (minus
// invisible characters) with the ASCII name the browser will really use beside it (ADR-0010 §4),
// so look-alikes and full-width dots show their real spelling, and a host the browser refuses (a stray
// zero-width joiner, invalid punycode) is marked as not a valid address.
func returnsTo(redirect string) (string, bool) {
	u, err := url.Parse(redirect)
	if err != nil {
		return redirect, false
	}
	if u.Scheme == "http" {
		return "an app on this computer", true
	}
	return showHost(u.Hostname()), false
}

// showHost names a host as the user reads it: a host that is not plain ASCII is shown as written
// (minus invisible characters) with the ASCII name the browser will really use beside it
// (host.BrowserNameOK, which the denylist matches by too), and an xn-- name with its Unicode
// spelling beside it (ADR-0010 §4). A host the browser refuses, or that no DNS name can be (an empty
// label), is shown as written (minus invisible characters) and marked as not a valid address: the
// mapping it got that far is no destination (xn--claude-.ai decodes to claude.ai), so it is never
// named as one. A host of invisible characters only names nothing: "?".
func showHost(h string) string {
	ascii, ok := host.BrowserNameOK(h)
	if !ok {
		if shown := displayName(h, ""); shown != "" {
			return shown + " (not a valid address)"
		}
		return "?"
	}
	if !strings.ContainsFunc(h, func(r rune) bool { return r >= utf8.RuneSelf }) { // plain ASCII as written
		if uni := host.BrowserUnicode(ascii); uni != ascii {
			return cleaned(uni, len(uni)) + " (" + ascii + ")" // uncut: only its stacked marks can go
		}
		return h
	}
	if shown := displayName(h, "?"); shown != ascii {
		return shown + " (" + ascii + ")"
	}
	return ascii
}

// metadataPublisher is a client identified by a Client ID Metadata Document.
type metadataPublisher interface{ MetadataHost() string }

// otherSite reports whether an https redirect leaves the CIMD host's registrable domain (eTLD+1,
// public suffix list), so app.example.com returning to auth.example.com is not flagged but
// claude.ai returning to evil.example is (ADR-0010 §4, amended). IP addresses and hosts without a
// registrable domain (a public suffix) are compared exactly.
func otherSite(cimdHost, redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil {
		return true
	}
	return site(cimdHost) != site(u.Hostname())
}

// site is host's registrable domain, from the name the browser goes to (host.BrowserNameOK),
// so a full-width or Unicode spelling of a CIMD host's site is that site. A host the browser refuses
// is compared as written, lower-cased and without a trailing dot: the mapping it got that far is no
// site, and must not hide a warning.
func site(h string) string {
	if ascii, ok := host.BrowserNameOK(h); ok {
		h = ascii
	} else {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(h); err == nil {
		return s
	}
	return h // an IP address, a public suffix or a single label is its own site
}

// The template "app" is the client's name wherever the page shows it: isolated (bdi), so a name in a
// right-to-left script reorders nothing beside it.
var consentTemplate = template.Must(template.New("consent").Parse(`{{define "app"}}{{if .OwnName}}“{{end}}<bdi>{{.Client}}</bdi>{{if .OwnName}}”{{end}}{{end}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Allow {{if .OwnName}}an app calling itself “{{.Client}}”{{else}}{{.Client}}{{end}} to use {{.Upstream}}?</title><link rel="stylesheet" href="{{.Stylesheet}}"></head>
<body><main>
<h1>{{if .OwnName}}An app calling itself {{end}}<span class="name">{{template "app" .}}</span> wants to use <span class="name">{{.Upstream}}</span> as you</h1>
{{if .Notice}}<p class="notice" role="status">{{.Notice}}</p>{{end}}
<dl>
<dt>App</dt><dd>{{template "app" .}}{{if .OwnName}} <span class="trust">(the name it gives itself)</span>{{end}}</dd>
<dt>Trust</dt><dd>{{.Trust}}</dd>
{{if .PublishedBy}}<dt>Published by</dt><dd>{{.PublishedBy}}</dd>{{end}}
<dt>Returns to</dt><dd>{{.ReturnsTo}}</dd>
<dt>It will be able to</dt><dd>{{.ScopeText}}</dd>
<dt>For</dt><dd>{{.Lifetime}}, unless access is revoked</dd>
{{if .Remembered}}<dt>Remembered</dt><dd>We'll remember your choice for this app for {{.Remembered}}. Your operator can revoke it.</dd>{{end}}
</dl>
{{if .OtherSite}}<p class="warning"><strong>This app returns to {{.ReturnsTo}}, which is not part of {{.PublishedBy}}.</strong> Only allow this if you expected that.</p>{{end}}
{{if .Loopback}}<p class="warning"><strong>Only allow this if you just started connecting from an app on this computer.</strong> Any app on this computer could have opened this page.</p>{{end}}
<details><summary>Technical details</summary><p>Requested permissions:</p><ul>{{range .Raw}}<li><code>{{.}}</code></li>{{end}}</ul></details>
<form method="post" action="{{.ContinueURL}}" autocomplete="off">
<input type="hidden" name="flow" value="{{.Flow}}">
{{/* The form's default button, which Enter in the box presses (implicit submission): the page again, never Deny (consent.go actionReview, #1178). */}}<button type="submit" name="action" value="review" formnovalidate hidden aria-hidden="true" tabindex="-1"></button>
{{/* The box sits inside its label, with no id: an id is a fragment target, and /authorize?…#confirm would scroll to the box and focus it (ADR-0010 §7: nothing on the page is auto-focused). */}}<label class="confirm"><input type="checkbox" name="confirm" value="yes" required><span>I want to allow {{if .OwnName}}the app calling itself {{end}}{{template "app" .}} to use {{.Upstream}} as me</span></label>
<div class="actions"><button type="submit" name="action" value="deny" formnovalidate>Deny</button><button type="submit" name="action" value="allow">Allow</button></div>
</form>
<p class="next">If you allow, you'll sign in with {{.IdP}} next.</p>
<footer>{{if .Operator}}Run by {{.Operator}}. {{end}}Reference: <code>{{.RequestID}}</code></footer>
</main></body></html>
`))
