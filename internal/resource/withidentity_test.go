package resource

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// identityAttachers are the only files that may use WithIdentity. An identity in a request's
// context becomes the upstream's identity assertion and, through its grant, the user's IdP token
// (On-Behalf-Of): Guard attaches the one it admitted, and a gateway replays one Guard admitted for a
// legacy upstream session's DELETE after the caller's request, and for its GET listener while the
// session lives and that identity is neither expired nor revoked (ADR-0036 §3), and the newest one
// Guard admitted for a caller's client streams for its listen to a 2026-07-28 upstream, while one of
// those streams is open and that identity is neither expired nor revoked (§10 as amended, #1122). A
// new caller is a security review first, then a row here.
var identityAttachers = map[string]bool{"internal/resource/resource.go": true, "internal/gateway/legacyup.go": true, "internal/gateway/listener.go": true,
	"internal/gateway/upstreamlisten.go": true}

// usesWithIdentity reports whether f names WithIdentity anywhere: as a selector's name, chained or
// nested in any expression, or bare. A name of another thing that is also WithIdentity fails loudly
// here, never quietly.
func usesWithIdentity(f *ast.File) bool {
	used := false
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "WithIdentity" {
			used = true
		}
		return !used
	})
	return used
}

func TestOnlyGuardAndTheGatewayAttachAnIdentity(t *testing.T) {
	root := filepath.Join("..", "..")
	seen := map[string]bool{}
	for _, rel := range gosource.Tree(t, root) {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		seen[rel] = usesWithIdentity(f)
	}
	for rel, used := range seen {
		if used && !identityAttachers[rel] {
			t.Errorf("%s uses WithIdentity: only Guard and the gateway attach an identity (identityAttachers)", rel)
		}
	}
	for rel := range identityAttachers {
		if !seen[rel] {
			t.Errorf("the scan sees no WithIdentity in %s: it went blind, or the use moved and identityAttachers should say so", rel)
		}
	}
}

// The scan sees every form a use takes, chained and nested ones included.
func TestTheIdentityScanSeesEveryFormOfAUse(t *testing.T) {
	for _, c := range []struct {
		name, body string
		used       bool
	}{
		{"a call", `var _ = resource.WithIdentity(ctx, id)`, true},
		{"a chained call", `var _ = resource.WithIdentity(ctx, id).Value(k)`, true},
		{"nested in arguments", `var _ = r.WithContext(resource.WithIdentity(ctx, id)).Clone(ctx)`, true},
		{"a function value", `var f = resource.WithIdentity`, true},
		{"bare, in package resource", `var _ = WithIdentity(ctx, id)`, true},
		{"none", `var _ = resource.IdentityFrom(ctx)`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := parser.ParseFile(token.NewFileSet(), "x.go", "package x\n"+c.body+"\n", parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if got := usesWithIdentity(f); got != c.used {
				t.Errorf("uses WithIdentity: %v, want %v", got, c.used)
			}
		})
	}
}
