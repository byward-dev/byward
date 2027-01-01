package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/doctor"
	"github.com/byward-dev/byward/internal/gateway"
	"github.com/byward-dev/byward/internal/logging"
)

// maxDoctorDocBytes bounds doctor's read of a document the internal listener answers: the hidden
// names (maxHiddenNames names, each cut to maxShownTool bytes) fit in well under it, and the unserved
// names are bounded by the configuration's exactly allowed names, each shown cut.
const maxDoctorDocBytes = 4 << 20

// hiddenNamesScope is what doctor can know of hidden names, stated with every result (#1004).
const hiddenNamesScope = "doctor sees only the names some caller's list has held on the replica it reaches, since that replica started"

// hiddenNamesResults are doctor's hidden names check (ADR-0036 §6, #1004): the tools, prompts and
// resources the running proxy's gateway resources hid, read from its internal listener, one warning
// each, named by its resource and upstream. None without a gateway resource; a skip when the
// internal listener is off, does not answer, or answers anything but this configuration's hidden
// names, since doctor never lists an upstream itself.
func hiddenNamesResults(ctx context.Context, cfg *config.Config, client *http.Client) []doctor.Result {
	if !hasGateway(cfg) {
		return nil
	}
	check, setting := doctor.CheckHiddenNames, config.Setting{Name: "internal-listen"}.Env()
	if cfg.InternalListen == "" {
		return []doctor.Result{check.Result(doctor.Skip, "the internal listener is off ("+setting+"), and doctor reads the hidden names there",
			"set "+setting+", or read the tool_hidden, prompt_hidden and resource_hidden audit records")}
	}
	target := "http://" + localAddr(cfg.InternalListen) + "/doctor/hidden-names"
	doc, err := readHiddenNames(ctx, client, target)
	if err != nil {
		return []doctor.Result{check.Result(doctor.Skip, "cannot read the hidden names at "+target+": "+err.Error(),
			"start the proxy, and run doctor where it reaches "+setting+"; or read the tool_hidden, prompt_hidden and resource_hidden audit records")}
	}
	// A proxy started before its resources file changed answers names doctor's configuration has not.
	if err := gatewayNames(cfg, doc); err != nil {
		return []doctor.Result{check.Result(doctor.Skip, "cannot use the hidden names at "+target+": "+err.Error(),
			"run doctor with the configuration the running proxy started with, or restart the proxy with this one; or read the tool_hidden, prompt_hidden and resource_hidden audit records")}
	}
	if len(doc.Names) == 0 && doc.Dropped == 0 {
		return []doctor.Result{check.Result(doctor.Pass, "no tool, prompt or resource is hidden; "+hiddenNamesScope, "")}
	}
	var out []doctor.Result
	for _, n := range doc.Names {
		shown := shownName(n.Kind, n.Name)
		what := fmt.Sprintf("%s %q", n.Kind, shown)
		fix := "rename it in upstream " + n.Upstream + " so that, with the prefix " + n.Upstream + "_, it is at most 128 characters of A-Z a-z 0-9 _ . -; until then no caller sees it"
		if n.Kind == gateway.Resources.Noun {
			if shown == logging.Hidden {
				what = "a resource whose URI holds @ (not shown: it may hold a password)"
			}
			fix = "give it an absolute URI in upstream " + n.Upstream + "; until then no caller sees it"
		}
		r := check.Result(doctor.Warn, what+" is hidden: "+whyHidden(n.Kind)+"; "+hiddenNamesScope, fix).For(n.Resource)
		r.Upstream = n.Upstream
		out = append(out, r)
	}
	if doc.Dropped > 0 {
		out = append(out, check.Result(doctor.Warn, fmt.Sprintf("at least %d more are hidden, past the %d names a replica keeps for doctor; %s", doc.Dropped, maxHiddenNames, hiddenNamesScope),
			"read the tool_hidden, prompt_hidden and resource_hidden audit records: each upstream of a gateway resource has its first 1000 hidden names on a replica audited, and one more, and no further ones (#1169, #1307)"))
	}
	return out
}

// gatewayNames checks that doc is this configuration's hidden names: each of a kind the proxy gives,
// in a gateway resource and upstream of cfg. Any other name is never printed.
func gatewayNames(cfg *config.Config, doc hiddenNamesDoc) error {
	for _, n := range doc.Names {
		if !isGatewayKind(n.Kind) || !hasGatewayUpstream(cfg, n.Resource, n.Upstream) {
			return errors.New("its answer names a kind, resource or upstream this configuration has not")
		}
	}
	return nil
}

// hasGatewayUpstream reports whether cfg has a gateway resource named resource with an upstream named upstream.
func hasGatewayUpstream(cfg *config.Config, resource, upstream string) bool {
	for i := range cfg.Resources {
		if r := &cfg.Resources[i]; r.IsGateway() && r.Name == resource {
			return slices.ContainsFunc(r.Gateway, func(u config.Upstream) bool { return u.Name == upstream })
		}
	}
	return false
}

// hasGateway reports whether any resource of cfg is a gateway resource.
func hasGateway(cfg *config.Config) bool {
	for i := range cfg.Resources {
		if cfg.Resources[i].IsGateway() {
			return true
		}
	}
	return false
}

// localAddr is listen, a listener's host:port, as a client on the same host dials it: an
// unspecified host (empty, 0.0.0.0 or ::) is the loopback address of its family.
func localAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	switch a, err := netip.ParseAddr(host); {
	case host == "", err == nil && a == netip.IPv4Unspecified():
		host = "127.0.0.1"
	case err == nil && a == netip.IPv6Unspecified():
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

// readHiddenNames gets the hidden names document at target, never following a redirect: a list and a
// count of none or more; anything else answered at the internal listener's address is not byward's.
func readHiddenNames(ctx context.Context, client *http.Client, target string) (hiddenNamesDoc, error) {
	var doc hiddenNamesDoc
	if err := readDoctorDoc(ctx, client, target, "the hidden names document", &doc); err != nil {
		return doc, err
	}
	if doc.Names == nil || doc.Dropped < 0 {
		return doc, errors.New("its answer is not the hidden names document")
	}
	return doc, nil
}

// readDoctorDoc decodes into doc, which what names, the JSON the internal listener answers at target
// for doctor (readHiddenNames, readUnservedNames), never following a redirect, and at most
// maxDoctorDocBytes of it.
func readDoctorDoc(ctx context.Context, client *http.Client, target, what string, doc any) error {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return logging.URLError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("it answered %d, want 200", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDoctorDocBytes+1))
	if err != nil {
		return logging.BodyError(err)
	}
	if len(b) > maxDoctorDocBytes {
		return fmt.Errorf("its answer is over %d bytes", maxDoctorDocBytes)
	}
	if err := json.Unmarshal(b, doc); err != nil {
		return fmt.Errorf("its answer is not %s: %w", what, err)
	}
	return nil
}
