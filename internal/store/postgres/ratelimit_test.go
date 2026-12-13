package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/testutil/gosource"
)

// Production takes a rate-limit token on the database's clock only (#902): the one call of take
// outside the tests is Take's, and it passes nil for the time, which is NULL in the statement.
// A time from a replica's clock would let replicas whose clocks disagree refill one bucket twice.
func TestProductionTakesOnTheDatabaseClockOnly(t *testing.T) {
	var calls []string
	fset := token.NewFileSet()
	for _, name := range gosource.Package(t, ".") {
		src, err := os.ReadFile(name) //nolint:gosec // G304: this package's own source files, listed by Glob
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "take" {
					last := call.Args[len(call.Args)-1]
					arg := string(src[fset.Position(last.Pos()).Offset:fset.Position(last.End()).Offset])
					calls = append(calls, fn.Name.Name+"("+arg+")")
				}
				return true
			})
		}
	}
	if len(calls) != 1 || calls[0] != "Take(nil)" {
		t.Fatalf("take is called as %v outside the tests; want only by Take, with nil for the time", calls)
	}
	src, err := os.ReadFile("ratelimit.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "time.Now") {
		t.Fatal("ratelimit.go reads the replica's clock; want the database's alone")
	}
}
