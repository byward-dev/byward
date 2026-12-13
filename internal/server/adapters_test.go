package server

import (
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// bywardModule prefixes every import of a byward package (go.mod's module line); a literal copy of
// what internal/host/imports_test.go's module reads from go.mod.
const bywardModule = "github.com/byward-dev/byward/"

// adapterKinds are the directories whose packages are concrete adapters, one per subdirectory
// (AGENTS.md layout rule 3): internal/idp/<provider>, internal/upstream/<kind>, internal/store/<impl>.
var adapterKinds = []string{"internal/idp/", "internal/upstream/", "internal/store/"}

// notAdapters are packages in an adapter kind's directory that are not adapters, each with what
// allows it.
var notAdapters = map[string]string{
	"internal/upstream/answer": "the proxy answer both upstream adapters write (ADR-0025, ADR-0018 §7): shared by the adapters, not one of them",
	"internal/store/storetest": "the conformance suite every store adapter's tests run (ADR-0007 §1); no production package imports it",
}

// mayWire reports whether the package in dir may import a concrete adapter: internal/server, which
// wires them (AGENTS.md layout rule 3), and the test-only packages under internal/testutil (rule 5:
// the shared fakes, and test commands such as pageserver).
func mayWire(dir string) bool {
	return dir == "internal/server" || strings.HasPrefix(dir, "internal/testutil/")
}

// adapterOf is the concrete adapter p is, or is inside, or "" when p is no adapter.
func adapterOf(p string) string {
	for _, kind := range adapterKinds {
		rest, ok := strings.CutPrefix(p, kind)
		if !ok || rest == "" {
			continue
		}
		adapter := kind + strings.SplitN(rest, "/", 2)[0]
		if _, shared := notAdapters[adapter]; shared {
			return ""
		}
		return adapter
	}
	return ""
}

// adapterImportRefusals is every import, in imports (a package directory to the byward packages its
// non-test files import, both relative to the repository and slash-separated), of a concrete adapter
// by a package that may not wire one. An adapter may import its own subpackages.
func adapterImportRefusals(imports map[string][]string) []string {
	var out []string
	for dir, ps := range imports {
		for _, p := range ps {
			adapter := adapterOf(p)
			if adapter == "" || mayWire(dir) || adapterOf(dir) == adapter {
				continue
			}
			out = append(out, dir+" imports "+p+", a concrete adapter: only internal/server wires adapters (AGENTS.md layout rule 3); depend on its interface instead")
		}
	}
	slices.Sort(out)
	return out
}

func TestOnlyServerAndTheSharedFakesImportAConcreteAdapter(t *testing.T) {
	for _, tc := range []struct {
		name    string
		imports map[string][]string
		want    int // refusals
	}{
		{"server wires an adapter of each kind", map[string][]string{"internal/server": {"internal/idp/entra", "internal/upstream/stdio", "internal/store/sqlite"}}, 0},
		{"a shared fake runs a store adapter", map[string][]string{"internal/testutil/memstore": {"internal/store/memory"}}, 0},
		{"a core package uses the interface package", map[string][]string{"internal/broker": {"internal/idp", "internal/store"}}, 0},
		{"an upstream adapter writes the shared proxy answer", map[string][]string{"internal/upstream/relay": {"internal/upstream/answer"}}, 0},
		{"an adapter imports its own subpackage", map[string][]string{"internal/store/sqlite": {"internal/store/sqlite/migrations"}}, 0},
		{"the command imports an adapter", map[string][]string{"cmd/byward": {"internal/upstream/stdio"}}, 1},
		{"a core package imports an adapter", map[string][]string{"internal/broker": {"internal/idp/entra"}}, 1},
		{"an adapter imports another adapter", map[string][]string{"internal/upstream/relay": {"internal/upstream/stdio"}}, 1},
		{"a core package imports inside an adapter", map[string][]string{"internal/broker": {"internal/store/sqlite/migrations"}}, 1},
		{"a package under server is not server", map[string][]string{"internal/server/wire": {"internal/store/postgres"}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := adapterImportRefusals(tc.imports); len(got) != tc.want {
				t.Fatalf("refusals %q, want %d", got, tc.want)
			}
		})
	}
	got := adapterImportRefusals(map[string][]string{"cmd/byward": {"internal/upstream/stdio"}})
	if want := "cmd/byward imports internal/upstream/stdio, a concrete adapter: only internal/server wires adapters (AGENTS.md layout rule 3); depend on its interface instead"; len(got) != 1 || got[0] != want {
		t.Fatalf("refusal %q, want %q: it names the importer, the adapter and the rule", got, want)
	}
}

// bywardImports is, for each directory of the repository holding non-test Go files, the byward
// packages those files import, relative to the repository. Build constraints are not applied, so
// every platform's files count.
func bywardImports(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, rel := range gosource.Tree(t, repoRoot) {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(repoRoot, filepath.FromSlash(rel)), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		dir := path.Dir(rel)
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, bywardModule) {
				out[dir] = append(out[dir], strings.TrimPrefix(p, bywardModule))
			}
		}
	}
	return out
}

// No package but internal/server and the shared fakes imports a concrete adapter (AGENTS.md layout
// rule 3).
func TestNoPackageButServerImportsAConcreteAdapter(t *testing.T) {
	imports := bywardImports(t)
	// The scan must see server wire an adapter of each kind, or it has gone blind.
	for _, kind := range adapterKinds {
		if !slices.ContainsFunc(imports["internal/server"], func(p string) bool { return adapterOf(p) != "" && strings.HasPrefix(p, kind) }) {
			t.Fatalf("the scan sees internal/server import no adapter under %s: it went blind, or the wiring moved and this test should say so", kind)
		}
	}
	for shared := range notAdapters {
		if len(gosource.Package(t, filepath.Join(repoRoot, filepath.FromSlash(shared)))) == 0 {
			t.Errorf("%s is listed as not an adapter but holds no Go file: drop it from notAdapters", shared)
		}
	}
	for _, r := range adapterImportRefusals(imports) {
		t.Error(r)
	}
}
