package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/permission"
)

// accessFile is a gateway resource g whose upstream a has rules over two caller sets and a toolset,
// beside an upstream b without rules. widen gives staff a second group.
func accessFile(t *testing.T, widen bool) string {
	t.Helper()
	groups := `"00000000-0000-0000-0000-0000000000AB"`
	if widen {
		groups += `, "00000000-0000-0000-0000-0000000000CD"`
	}
	file := filepath.Join(t.TempDir(), "resources.json")
	body := `{"callers": {"admins": {"roles": ["Admin"]}, "staff": {"groups": [` + groups + `]}},
	 "resources": [{"name": "g", "path": "/mcp", "upstreams": [
	  {"name": "a", "upstream-url": "http://a:9000/mcp", "toolsets": {"read": ["list", "get"]},
	   "tools": [{"callers": ["staff"], "toolsets": ["read"]}, {"callers": ["admins"], "allow": ["*"]}]},
	  {"name": "b", "upstream-url": "http://b:9000/mcp"}]}]}`
	return writeFile(t, file, body, 0o600)
}

func accessEnv(t *testing.T, file string) []string {
	t.Helper()
	return append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example", "BYWARD_RESOURCES_FILE="+file, "BYWARD_GATE_ROLES=Admin,User")
}

// check --offline prints the effective access by resource, upstream and kind, with the caller set
// and rule behind each line, and --explain the conditions too (ADR-0036 §4, §24 point 6).
func TestCheckPrintsTheEffectiveAccessByUpstreamAndCallerSet(t *testing.T) {
	env := accessEnv(t, accessFile(t, false))
	code, stdout, stderr := runWith([]string{"check", "--offline", "--explain"}, env...)
	if code != exitOK || stderr != "" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	for _, line := range []string{
		"access resource g, upstream a at http://a:9000/mcp, tools: get (toolset read), list (toolset read) ← users in caller set staff (rule a.tools[0])\n",
		"         sends assertion claims=\"roles\"\n",
		"         if groups in 00000000-0000-0000-0000-0000000000ab (caller set staff)\n",
		"access resource g, upstream a at http://a:9000/mcp, tools: every one ← users in caller set admins (rule a.tools[1])\n",
		"access resource g, upstream b at http://b:9000/mcp, prompts: every one ← every user the gate admits (no rules here)\n",
		"         if roles in Admin, User (gate)\n",
		"configuration OK",
	} {
		if !strings.Contains(stdout, line) {
			t.Errorf("stdout lacks %q:\n%s", line, stdout)
		}
	}
	if strings.Contains(stdout, "upstream a at http://a:9000/mcp, prompts") {
		t.Errorf("a's prompts are denied to everyone, but are printed:\n%s", stdout)
	}
}

// With --json, stdout is the report alone, which --diff reads back; the warnings and the verdict go
// to stderr.
func TestCheckJSONIsTheReportAloneOnStdout(t *testing.T) {
	code, stdout, stderr := runWith([]string{"check", "--offline", "--json"}, accessEnv(t, accessFile(t, false))...)
	r, err := permission.ReadReport([]byte(stdout))
	if code != exitOK || err != nil || len(r.Access) == 0 || !strings.Contains(stderr, "configuration OK") {
		t.Fatalf("code %d, report %v (%v), stderr %q", code, r, err, stderr)
	}
	// The report's keys are a contract: CI keeps reports as baselines, so a renamed key needs a new
	// version.
	for _, key := range []string{`"version": 1`, `"access": [`, `"resource": "g"`, `"upstream": "a"`, `"kind": "tools"`, `"name": "list"`,
		`"target": "http://a:9000/mcp"`, `"sends": "assertion claims=\"roles\""`, `"principal": "user"`, `"conditions": [`, `"kind": "roles"`, `"values": [`, `"from": "caller set staff"`, `"caller_set": "staff"`,
		`"rule": "a.tools[0]"`, `"toolset": "read"`} {
		if !strings.Contains(stdout, key) {
			t.Errorf("the report lacks %s:\n%s", key, stdout)
		}
	}
	code, stdout, stderr = runWith([]string{"check", "--offline", "--json", "--as", "roles=User"}, accessEnv(t, accessFile(t, false))...)
	if r, err := permission.ReadReport([]byte(stdout)); code != exitOK || err != nil || len(r.Access) == 0 || !strings.Contains(stderr, "--as: the decision read roles=User") {
		t.Fatalf("with --as: code %d, report %v (%v), stderr %q", code, r, err, stderr)
	}
}

// With authentication off, every name goes to anyone, and the upstream is sent nothing about a
// caller, as no caller is known.
func TestCheckWithoutAuthenticationGivesEveryNameToAnyone(t *testing.T) {
	env := []string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp", "BYWARD_INSECURE_NO_AUTH=true"}
	code, stdout, stderr := runWith([]string{"check", "--offline", "--explain"}, env...)
	if code != exitOK || strings.Contains(stdout, "sends") {
		t.Fatalf("code %d stderr %q stdout %q", code, stderr, stdout)
	}
	for _, k := range []string{"tools", "prompts", "resources"} {
		if want := k + ": every one ← anyone (authentication is off)"; !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

// saveBaseline writes the --json report of env, changed by edit when it is not nil, as a baseline
// file for --diff, and returns its path.
func saveBaseline(t *testing.T, env []string, edit func(*permission.Report)) string {
	t.Helper()
	code, out, stderr := runWith([]string{"check", "--offline", "--json"}, env...)
	if code != exitOK {
		t.Fatalf("check --json: code %d stderr %q", code, stderr)
	}
	if edit != nil {
		r, err := permission.ReadReport([]byte(out))
		if err != nil {
			t.Fatal(err)
		}
		edit(&r)
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = string(data)
	}
	return writeFile(t, filepath.Join(t.TempDir(), "baseline.json"), out, 0o600)
}

// --diff prints what a configuration adds and removes since a baseline report, and with
// --no-new-access exits 1 on any added access, never on access taken away.
func TestCheckDiffFailsOnNewAccessOnly(t *testing.T) {
	path := saveBaseline(t, accessEnv(t, accessFile(t, false)), nil)
	code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, accessEnv(t, accessFile(t, true))...)
	if code != exitNewAccess || !strings.Contains(stdout, "added  resource g, upstream a at http://a:9000/mcp, tools: get (toolset read), list (toolset read) ← users in caller set staff") ||
		!strings.Contains(stderr, "--no-new-access: 2 new access since the baseline") {
		t.Fatalf("widened: code %d stdout %q stderr %q", code, stdout, stderr)
	}
	if code, stdout, _ := runWith([]string{"check", "--offline", "--diff", path}, accessEnv(t, accessFile(t, true))...); code != exitOK || !strings.Contains(stdout, "2 added, 0 removed") {
		t.Fatalf("widened without --no-new-access: code %d stdout %q", code, stdout)
	}
	env := append(accessEnv(t, accessFile(t, false)), "BYWARD_GATE_ROLES=Admin")
	if code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, env...); code != exitOK || !strings.Contains(stdout, "0 added, 5 removed") || !strings.Contains(stdout, "removed resource g") {
		t.Fatalf("narrowed: code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// A baseline from an older check, without upstream targets, makes every grant new, and says to
// re-save it.
func TestCheckDiffAgainstABaselineWithoutTargetsFailsAndSaysToResaveIt(t *testing.T) {
	env := accessEnv(t, accessFile(t, false))
	var n int
	path := saveBaseline(t, env, func(r *permission.Report) {
		n = len(r.Access)
		for i := range r.Access {
			r.Access[i].Target = ""
		}
	})
	code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, env...)
	if want := fmt.Sprintf("%d added, %d removed", n, n); code != exitNewAccess || !strings.Contains(stdout, want) ||
		!strings.Contains(stdout, "info  the baseline has no upstream targets") || !strings.Contains(stderr, "re-save the baseline") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// An upstream pointed at another server is new access, and the lines name both servers, so the
// operator sees what moved.
func TestCheckDiffNamesTheServersOfARepointedUpstream(t *testing.T) {
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u:9000/mcp")
	path := saveBaseline(t, env, nil)
	code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, append(env, "BYWARD_UPSTREAM_URL=http://v:9000/mcp")...)
	if code != exitNewAccess || !strings.Contains(stdout, "added  resource at http://v:9000/mcp, tools: every one") ||
		!strings.Contains(stdout, "removed resource at http://u:9000/mcp, tools: every one") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// Telling an upstream more about each caller is new disclosure to the upstream, so new access, and
// the added lines say what it is now sent (#1059).
func TestCheckDiffShowsWhatAnUpstreamIsNewlySent(t *testing.T) {
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u:9000/mcp")
	path := saveBaseline(t, env, nil)
	code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, append(env, "BYWARD_IDENTITY_HEADERS=true")...)
	if code != exitNewAccess || !strings.Contains(stdout, "added  resource at http://u:9000/mcp, tools: every one ← every user the gate admits (no rules here)\n         sends assertion claims=\"roles\"; identity-headers\n") ||
		!strings.Contains(stdout, "removed resource at http://u:9000/mcp, tools: every one ← every user the gate admits (no rules here)\n         sends assertion claims=\"roles\"\n") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// One grant more than the baseline is enough to fail --no-new-access.
func TestCheckDiffFailsOnASingleNewGrant(t *testing.T) {
	env := accessEnv(t, accessFile(t, false))
	path := saveBaseline(t, env, func(r *permission.Report) {
		if len(r.Access) < 2 {
			t.Fatalf("report has %d grants, want 2 or more", len(r.Access))
		}
		r.Access = r.Access[1:]
	})
	if code, stdout, stderr := runWith([]string{"check", "--offline", "--diff", path, "--no-new-access"}, env...); code != exitNewAccess ||
		!strings.Contains(stdout, "1 added, 0 removed") || !strings.Contains(stderr, "--no-new-access: 1 new access") {
		t.Fatalf("code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// --as prints what a caller with the claims it gives reaches, and names the claims the decision
// read: a claim set, not a user.
func TestCheckAsPrintsTheAccessOfAClaimSet(t *testing.T) {
	code, stdout, stderr := runWith([]string{"check", "--offline", "--as", "groups=00000000-0000-0000-0000-0000000000AB", "--as", "roles=User"}, accessEnv(t, accessFile(t, false))...)
	if code != exitOK || stderr != "" {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	for _, want := range []string{"the decision read roles=User and groups=00000000-0000-0000-0000-0000000000ab: a claim set, not a user",
		"tools: get (toolset read), list (toolset read) ← users in caller set staff", "upstream b at http://b:9000/mcp, tools: every one"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "caller set admins") {
		t.Errorf("the admins' access is printed for a caller without Admin:\n%s", stdout)
	}
	if _, stdout, _ := runWith([]string{"check", "--offline", "--as", "roles=User"}, accessEnv(t, accessFile(t, false))...); strings.Contains(stdout, "caller set staff") ||
		!strings.Contains(stdout, "upstream b at http://b:9000/mcp, tools: every one") {
		t.Errorf("without staff's group:\n%s", stdout)
	}
	// --as is a user's claims: an app-only caller's access is never theirs.
	apps := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u:9000/mcp", "BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=Reader")
	if code, stdout, stderr := runWith([]string{"check", "--offline", "--as", "roles=Reader"}, apps...); code != exitOK || strings.Contains(stdout, "app-only") ||
		!strings.Contains(stdout, "tools: every one ← every user the gate admits") {
		t.Errorf("with app tokens: code %d stdout %q stderr %q", code, stdout, stderr)
	}
}

// A command line check does not take, and a baseline it cannot read as a report, exit 2.
func TestCheckRefusesAFlagItDoesNotTakeOrABaselineItCannotRead(t *testing.T) {
	dir := t.TempDir()
	bad := writeFile(t, filepath.Join(dir, "bad.json"), `{"version": 2, "access": []}`, 0o600)
	env := accessEnv(t, accessFile(t, false))
	for name, tc := range map[string]struct {
		args   []string
		stderr string
	}{
		"--json without --offline":       {[]string{"check", "--json"}, "usage: byward check --offline"},
		"--as without a value":           {[]string{"check", "--offline", "--as"}, "usage: byward check --offline"},
		"--as of another kind":           {[]string{"check", "--offline", "--as", "tenants=x"}, "usage: byward check --offline"},
		"--as with a token pasted":       {[]string{"check", "--offline", "--as", "roles=ghp_" + strings.Repeat("a", 36)}, "usage: byward check --offline"},
		"--as with no values":            {[]string{"check", "--offline", "--as", "roles="}, "usage: byward check --offline"},
		"--no-new-access without --diff": {[]string{"check", "--offline", "--no-new-access"}, "usage: byward check --offline"},
		"--diff with --json":             {[]string{"check", "--offline", "--json", "--diff", bad}, "usage: byward check --offline"},
		"--diff with --as":               {[]string{"check", "--offline", "--as", "roles=A", "--diff", bad}, "usage: byward check --offline"},
		"--diff twice":                   {[]string{"check", "--offline", "--diff", bad, "--diff", bad}, "usage: byward check --offline"},
		"a baseline of another version":  {[]string{"check", "--offline", "--diff", bad}, "--diff: want a report of version 1; got version 2"},
		"a baseline that cannot be read": {[]string{"check", "--offline", "--diff", filepath.Join(dir, "none.json")}, "--diff: want a readable baseline report"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runWith(tc.args, env...)
			if code != exitConfig || !strings.Contains(stderr, tc.stderr) || strings.Contains(stdout, "configuration OK") || strings.Contains(stdout+stderr, "ghp_") {
				t.Fatalf("code %d stdout %q stderr %q, want exit 2 and %q", code, stdout, stderr, tc.stderr)
			}
		})
	}
}

// --print-config points to check for the effective access, one line per resource, so there is one
// printer of it (ADR-0036 §24 point 6, as amended).
func TestPrintConfigPointsToCheckForEachResourcesAccess(t *testing.T) {
	code, stdout, _ := runWith([]string{"--print-config"}, accessEnv(t, accessFile(t, false))...)
	if code != exitOK || !strings.Contains(stdout, "BYWARD_RESOURCES_FILE: resource g: access=see byward check --offline") || strings.Contains(stdout, "caller set") {
		t.Fatalf("code %d stdout %q", code, stdout)
	}
}

// Beside a resources file, the effective access gives app-only callers a line per caller set the
// gate names, and one per set a rule names, but nothing at an upstream that needs On-Behalf-Of
// (ADR-0036 §7).
func TestCheckPrintsWhatEachAppCallerSetReaches(t *testing.T) {
	body := `{"callers": {"ci": {"app-roles": ["Builder"]}, "bots": {"app-roles": ["Robot"]}},
	 "resources": [{"name": "g", "path": "/mcp", "gate-app-callers": ["ci"], "upstreams": [
	  {"name": "a", "upstream-url": "http://a:9000/mcp", "tools": [{"callers": ["bots"], "allow": ["x"]}]},
	  {"name": "b", "upstream-url": "http://b:9000/mcp"},
	  {"name": "o", "upstream-url": "http://o:9000/mcp", "obo-scopes": ["https://graph.microsoft.com/User.Read"]}]}]}`
	file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), body, 0o600)
	code, stdout, stderr := runWith([]string{"check", "--offline", "--explain"}, append(accessEnv(t, file), "BYWARD_APP_TOKENS=entra")...)
	if code != exitOK {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	for _, line := range []string{
		"access resource g, upstream a at http://a:9000/mcp, tools: x ← app-only callers in caller set bots, through the gate by caller set ci (rule a.tools[0])\n",
		"access resource g, upstream b at http://b:9000/mcp, tools: every one ← app-only callers in caller set ci, which the gate names (no rules here)\n",
		"         if app-roles in Builder (caller set ci)\n",
		"         if app-roles in Robot (caller set bots)\n",
	} {
		if !strings.Contains(stdout, line) {
			t.Errorf("stdout lacks %q:\n%s", line, stdout)
		}
	}
	if strings.Contains(stdout, "upstream o at http://o:9000/mcp, tools: every one ← app-only") {
		t.Errorf("an app-only caller is given the On-Behalf-Of upstream o:\n%s", stdout)
	}
	// With --json, the line naming o as unreachable goes with the other notes to standard error, so
	// stdout stays a report --diff reads back.
	code, stdout, stderr = runWith([]string{"check", "--offline", "--json"}, append(accessEnv(t, file), "BYWARD_APP_TOKENS=entra")...)
	if r, err := permission.ReadReport([]byte(stdout)); code != exitOK || err != nil || len(r.Access) == 0 ||
		!strings.Contains(stderr, "info  resource g: app-only callers (ci) never reach upstream o") {
		t.Errorf("with --json: code %d, report %v (%v), stderr %q", code, r, err, stderr)
	}
}

// Without a resources file, app-only tokens give every name to every app the flat app gate admits.
func TestCheckGivesEveryNameToTheAppsTheFlatAppGateAdmits(t *testing.T) {
	env := append(authEnv(t), "BYWARD_PUBLIC_URL=https://m.example/mcp", "BYWARD_UPSTREAM_URL=http://u:9000/mcp", "BYWARD_GATE_ROLES=Admin",
		"BYWARD_APP_TOKENS=entra", "BYWARD_APP_ROLES=Reader")
	code, stdout, stderr := runWith([]string{"check", "--offline"}, env...)
	if code != exitOK {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	for _, k := range []string{"tools", "prompts", "resources"} {
		if want := k + ": every one ← every app-only caller the app gate admits (no rules here)"; !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}
