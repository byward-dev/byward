package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/idp"
)

// duplicates is what two entries of a multi-entry setting are the same by, for the warning that they
// are (#1104): the setting's check keeps one of them, often the last, so the other does nothing. Every
// multi-entry setting has one (checkDuplicates, at init), so a new one warns with no other code.
type duplicates struct {
	what  string // the kind of entry, completing "name the same …"
	folds string // what key folds, as the warning says it; "" when it compares entries exactly
	// key is an entry as the setting's check compares it; nil for a list a check of its own warns of
	// (browserListWarnings, serverListWarnings, DenylistWarnings), which also knows its always-allowed
	// entries.
	key func(entry string) string
}

// exactly keys a list whose check compares entries as given; inAnyCase one whose check compares them
// in lower case.
func exactly(what string) *duplicates {
	return &duplicates{what, "", func(e string) string { return e }}
}

func inAnyCase(what string) *duplicates { return &duplicates{what, "case", strings.ToLower} }

// Keys of the other multi-entry settings, each as its own check compares entries.
var (
	ownWarning   = &duplicates{}
	proxyEntries = &duplicates{"address range", "an address's spelling, an address as its /32 or /128, an address's bits past the prefix length, an IPv4-mapped address", proxyKey}
	rateEntries  = &duplicates{"endpoint", "", func(e string) string { name, _, _ := strings.Cut(e, "="); return strings.TrimSpace(name) }} // as parseRateLimits reads the endpoint
	// A gate group is a GUID with Entra, compared in any case, and a name with any other IdP, compared
	// exactly (gate.guids, gate.names).
	groupEntries = &duplicates{"group", "the case of a group object ID", func(e string) string {
		if idp.IsGUID(e) {
			return strings.ToLower(e)
		}
		return e
	}}
	stripEntries = &duplicates{"header", "case, _ read as -", CanonicalHeader}
	pathEntries  = &duplicates{"path", "a :rw suffix", func(e string) string { p, _ := strings.CutSuffix(e, ":rw"); return p }} // as parseIsolationPaths reads the path
)

// proxyKey is a trusted-proxies entry as parseProxies reads it, the prefix the client address is
// compared against; the entry itself when it is not one, which validate has refused before any key is
// taken. The Value names no setting: the registry holds proxyKey, and the error is never shown.
func proxyKey(e string) string {
	p, err := parseProxies(Value{Setting: Setting{shape: listShape}, Given: NewOpaque(e)})
	if err != nil || len(p) != 1 {
		return e
	}
	return p[0].String()
}

// checkDuplicates panics on a multi-entry setting of reg, one whose resource key is a JSON list
// (jsonListSeparator), that has no duplicates, or on another setting that has one.
func checkDuplicates(reg []Setting) {
	for _, s := range reg {
		switch _, multi := jsonListSeparator(s); {
		case multi && s.duplicates == nil:
			panic("config: setting " + s.Name + " takes several entries, so it must say what two of them are the same by (duplicates, #1104)")
		case !multi && s.duplicates != nil:
			panic("config: setting " + s.Name + " takes one value, so it takes no duplicates")
		}
	}
}

// duplicateWarnings are the warnings of the multi-entry settings given in any Values c holds (the
// proxy's, each resource's and each gateway upstream's), each entry keyed as its setting's duplicates
// say. A resource's Values also hold the proxy's settings, named alike, so a warning is given once.
// The lists a check of their own warns of are left to it. validate walks the same Values to clear
// their environment.
func (c *Config) duplicateWarnings() []ListWarning {
	all := []*Values{c.Values}
	for i := range c.Resources {
		all = append(all, c.Resources[i].values)
	}
	for _, u := range c.Upstreams() {
		all = append(all, u.values)
	}
	var out []ListWarning
	for _, v := range all {
		if v == nil {
			continue
		}
		for _, val := range v.Effective() {
			d := val.Setting.duplicates
			if d == nil || d.key == nil || val.Source == SourceDefault || v.refusedOffMode(val.Setting.Name) {
				continue
			}
			for _, w := range foldedDuplicates(val.nameAsGiven(), d.what, d.folds, parseDuplicateKeys(val), alwaysAllowed{}) {
				if !slices.Contains(out, w) {
					out = append(out, w)
				}
			}
		}
	}
	return out
}

// parseDuplicateKeys are the entries of val, a multi-entry setting split as its resource key's JSON list
// is joined (jsonListSeparator), each keyed by its setting's duplicates. Only the keys leave it, never
// shown: a warning names entries by their places (ADR-0031 §1).
func parseDuplicateKeys(val Value) []string {
	entries := splitList(val.Given.raw())
	if sep, _ := jsonListSeparator(val.Setting); sep == " " {
		entries = strings.Fields(val.Given.raw())
	}
	keys := make([]string, len(entries))
	for i, e := range entries {
		keys[i] = val.Setting.duplicates.key(e)
	}
	return keys
}

// trustAllWarnings warn of a trusted-proxies entry that trusts every client address of its family,
// 0.0.0.0/0 or ::/0: accepted, as an operator behind a proxy they cannot name may need it, but any
// client then chooses its own X-Forwarded-For (#1104). The entry is named by its place, and the
// range by what parseProxies read.
func (c *Config) trustAllWarnings() []ListWarning {
	var out []ListWarning
	for i, p := range c.TrustedProxies {
		if p.Bits() != 0 {
			continue
		}
		family := "IPv6"
		if p.Addr() == netip.IPv4Unspecified() {
			family = "IPv4"
		}
		out = append(out, ListWarning{c.Values.NameAsGiven("trusted-proxies"),
			fmt.Sprintf("%s is %s, which trusts the X-Forwarded-For of every %s client: any such client chooses the address it is rate-limited by and the remote_ip that is logged and audited", entry{i, len(c.TrustedProxies)}, p, family),
			"list only your reverse proxies' addresses or ranges"})
	}
	return out
}
