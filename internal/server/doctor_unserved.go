package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/gateway"
)

// unservedNamesScope is what doctor can know of the names an upstream serves, stated with every
// result (ADR-0036 §24 point 6 as amended 2026-12-17).
const unservedNamesScope = "doctor sees only the lists some caller made on the replica it reaches, since that replica started"

// unservedNamesResults are doctor's unserved names check (§24 point 6 as amended, #1042): each name a
// rule of a gateway upstream allows exactly that no list of the upstream has held on the running
// proxy's replica, read from its internal listener, one warning each, named by its resource and
// upstream. An upstream and kind of which no list was seen yet is a skip, never a warning per name;
// one whose allowed names on the running proxy differ from this configuration's is one warning, since
// the proxy runs other rules. None without an exactly allowed name; a skip when the internal listener
// is off, does not answer, or answers anything but this configuration's gateway upstreams.
func unservedNamesResults(ctx context.Context, cfg *config.Config, client *http.Client) []doctor.Result {
	want := allowedNamesOf(cfg)
	if len(want) == 0 {
		return nil
	}
	check, setting := doctor.CheckUnservedNames, config.Setting{Name: "internal-listen"}.Env()
	if cfg.InternalListen == "" {
		return []doctor.Result{check.Result(doctor.Skip, "the internal listener is off ("+setting+"), and doctor reads there which allowed names the upstreams' lists held",
			"set "+setting+"; or compare each upstream's tools/list with its rules")}
	}
	target := "http://" + localAddr(cfg.InternalListen) + "/doctor/unserved-names"
	doc, err := readUnservedNames(ctx, client, target)
	if err != nil {
		return []doctor.Result{check.Result(doctor.Skip, "cannot read the allowed names' lists at "+target+": "+err.Error(),
			"start the proxy, and run doctor where it reaches "+setting+"; or compare each upstream's tools/list with its rules")}
	}
	if err := knownUpstreams(cfg, doc); err != nil {
		return []doctor.Result{check.Result(doctor.Skip, "cannot use the allowed names' lists at "+target+": "+err.Error(),
			"run doctor with the configuration the running proxy started with, or restart the proxy with this one")}
	}
	var out []doctor.Result
	warned := false
	result := func(s doctor.Status, resource, upstream, message, fix string) {
		r := check.Result(s, message+"; "+unservedNamesScope, fix).For(resource)
		r.Upstream = upstream
		out = append(out, r)
		warned = warned || s != doctor.Pass
	}
	served := map[string]allowedEntry{}
	for _, e := range doc.Upstreams {
		served[e.Resource+"\x00"+e.Upstream+"\x00"+e.Kind] = e
	}
	for _, a := range want {
		key := a.resource + "\x00" + a.upstream + "\x00" + a.kind.Noun
		mine, theirs := a.entry().Allowed, served[key]
		delete(served, key)
		switch {
		case !slices.Equal(mine, slices.Sorted(slices.Values(theirs.Allowed))): // compared as sets: mine is sorted
			result(doctor.Warn, a.resource, a.upstream, "the running proxy's rules for upstream "+a.upstream+"'s "+a.kind.Noun+"s differ from this configuration, so doctor cannot say which allowed names it serves",
				"run doctor with the configuration the running proxy started with, or restart the proxy with this one")
		case !theirs.Listed:
			names := fmt.Sprintf("%d names", len(mine)) // as internal/upstream/stdio's count words it
			if len(mine) == 1 {
				names = "1 name"
			}
			result(doctor.Skip, a.resource, a.upstream, fmt.Sprintf("no list of upstream %s's %ss is seen yet, so whether it serves the %s its rules allow is not known", a.upstream, a.kind.Noun, names),
				"list them as a caller its rules allow, then run doctor again")
		default:
			for _, n := range theirs.Unserved {
				result(doctor.Warn, a.resource, a.upstream, fmt.Sprintf("%s %q is allowed by a rule, but no list of upstream %s has held it", a.kind.Noun, n, a.upstream),
					"correct the name in the rule, or remove it if upstream "+a.upstream+" no longer serves it; until then the rule grants nothing for it")
			}
		}
	}
	for _, e := range doc.Upstreams { // rules the running proxy has where this configuration has none
		if _, left := served[e.Resource+"\x00"+e.Upstream+"\x00"+e.Kind]; left {
			result(doctor.Warn, e.Resource, e.Upstream, "the running proxy's rules for upstream "+e.Upstream+"'s "+e.Kind+"s differ from this configuration, so doctor cannot say which allowed names it serves",
				"run doctor with the configuration the running proxy started with, or restart the proxy with this one")
		}
	}
	if !warned {
		return []doctor.Result{check.Result(doctor.Pass, "every name a rule allows exactly is held by a list of its upstream; "+unservedNamesScope, "")}
	}
	return out
}

// knownUpstreams checks that every entry of doc is of a kind the proxy gives, at a gateway resource
// and upstream of cfg, its unserved names among its allowed ones. Any other name is never printed.
func knownUpstreams(cfg *config.Config, doc unservedNamesDoc) error {
	for _, e := range doc.Upstreams {
		if !slices.Contains([]string{gateway.Tools.Noun, gateway.Prompts.Noun, gateway.Resources.Noun}, e.Kind) || !hasGatewayUpstream(cfg, e.Resource, e.Upstream) {
			return errors.New("its answer names a kind, resource or upstream this configuration has not")
		}
		for _, n := range e.Unserved {
			if !slices.Contains(e.Allowed, n) {
				return errors.New("its answer names an unserved name it does not allow")
			}
		}
	}
	return nil
}

// readUnservedNames gets the unserved names document at target (readDoctorDoc): a list of entries,
// each with its lists of names.
func readUnservedNames(ctx context.Context, client *http.Client, target string) (unservedNamesDoc, error) {
	var doc unservedNamesDoc
	if err := readDoctorDoc(ctx, client, target, "the unserved names document", &doc); err != nil {
		return doc, err
	}
	bad := doc.Upstreams == nil || slices.ContainsFunc(doc.Upstreams, func(e allowedEntry) bool { return e.Allowed == nil || e.Unserved == nil })
	if bad {
		return doc, errors.New("its answer is not the unserved names document")
	}
	return doc, nil
}
