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

// No GUID literal in a _test.go file is digits only: a compare that is wrongly case-sensitive passes
// every test whose IDs have no letters to fold (#1071, #1078). NewGUID's random ones almost surely
// have letters. The helper programs under internal/testutil are not read.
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
// letter, but the all-zero GUID. The other scan of every test file's literals is
// fixtures.testLiteralEmails (privacy_test.go); extract a shared one at a third.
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

// The scan finds a GUID of digits alone wherever it sits in a string literal, raw ones included,
// and none with a letter of either case, the all-zero GUID, or one in a comment.
func TestTheGUIDScanFindsOnlyALetterlessGUIDInALiteral(t *testing.T) {
	for _, c := range []struct {
		name, src string
		want      int
	}{
		{"digits alone", `var x = "GUID"`, 1},
		{"in a URL", `var x = "https://login.example/GUID/v2.0"`, 1},
		{"in a raw literal", "var x = `{\"tid\":\"GUID\"}`", 1},
		{"two in one literal", `var x = "GUID:GUID"`, 2},
		{"a lowercase letter", `var x = "1234567a-1234-1234-1234-123456789012"`, 0},
		{"an uppercase letter", `var x = "1234567A-1234-1234-1234-123456789012"`, 0},
		{"the all-zero GUID", `var x = "00000000-0000-0000-0000-000000000000"`, 0},
		{"in a comment", "// GUID\nvar x = 1", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			fset := token.NewFileSet()
			src := strings.ReplaceAll(c.src, "GUID", "12345678"+"-1234-1234-1234-123456789012") // two literals: none is a GUID to this scan
			f, err := parser.ParseFile(fset, "x_test.go", "package p\n\n"+src+"\n", parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if got := letterlessGUIDs(fset, f); len(got) != c.want {
				t.Errorf("found %v, want %d", got, c.want)
			}
		})
	}
}
