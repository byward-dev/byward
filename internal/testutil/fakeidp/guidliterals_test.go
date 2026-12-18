package fakeidp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// guidShape is a GUID as Entra writes its IDs, in either case: 8-4-4-4-12 hex digits.
var guidShape = regexp.MustCompile(`[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`)

// The all-zero GUID is exempt: tests use it as "no ID", where case cannot matter.
const zeroGUID = "00000000-0000-0000-0000-000000000000"

// No test's GUID literal is digits only: a compare that is wrongly case-sensitive passes every test
// whose IDs have no letters to fold (#1071, #1078). NewGUID gives random ones with letters.
func TestEveryTestGUIDLiteralHasALetter(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	fset := token.NewFileSet()
	for _, rel := range gosource.TestTree(t, root) {
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range letterlessGUIDs(fset, f) {
			t.Errorf("%s: a GUID with no letter a-f: give it one, or use NewGUID", at)
		}
	}
}

// letterlessGUIDs are the positions and values of f's GUID-shaped string literals with no hex
// letter, but the all-zero GUID.
func letterlessGUIDs(fset *token.FileSet, f *ast.File) []string {
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		for _, g := range guidShape.FindAllString(lit.Value, -1) {
			if g != zeroGUID && !strings.ContainsAny(g, "abcdefABCDEF") {
				out = append(out, fset.Position(lit.Pos()).String()+" "+g)
			}
		}
		return true
	})
	return out
}
