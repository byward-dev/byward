package config

import (
	"slices"
	"strings"
)

// parseAuditMCPMethods reads BYWARD_AUDIT_MCP_METHODS: all, none, or Mcp-Method values, kept as
// given, since a request's header is compared exactly. A refused entry is never shown (ADR-0031 §1),
// but all or none in the wrong place, which are fixed words. A value of nothing is refused, never
// read as none: whether requests are audited is the operator's to say, as with assertion-claims.
func parseAuditMCPMethods(val Value) (all bool, methods []string, errs []error) {
	switch strings.TrimSpace(val.Given.raw()) {
	case "all":
		return true, nil, nil
	case "none":
		return false, nil, nil
	}
	const want = "all, none, or MCP methods such as tools/call"
	if val.Given.raw() == "" {
		return false, nil, []error{refusedForm(val, whole, "", want, "")}
	}
	list, at, err := parseEntries(val)
	if err != nil {
		return false, nil, []error{err}
	}
	for i, m := range list {
		switch word := strings.ToLower(m); {
		case (word == "all" || word == "none") && len(list) == 1: // in another case
			errs = append(errs, refusedMeaning(val, at(i), word, want, "give "+word+" in lower case, with nothing beside it"))
		case word == "all" || word == "none":
			errs = append(errs, refusedMeaning(val, at(i), word, want, word+" stands alone: list methods, or give only "+word))
		case !isMCPMethod(m):
			errs = append(errs, refusedForm(val, at(i), m, want, "an MCP method is letters, digits and / _ - . only, such as tools/call"))
		case !slices.Contains(methods, m):
			methods = append(methods, m)
		}
	}
	if len(errs) > 0 {
		return false, nil, errs
	}
	return false, methods, nil
}

// isMCPMethod reports whether s has the form of an MCP method name: letters, digits, /, _, - and .,
// as in tools/call or notifications/resources/updated.
func isMCPMethod(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("/_-.", c) {
			return false
		}
	}
	return s != ""
}
