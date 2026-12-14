package config

import (
	"go/ast"
	"go/token"
	"strings"
	"testing"
)

// No child process byward starts inherits byward's environment (ADR-0036 §2, invariants 1 and 20):
// a secret read from a variable must not reach an upstream process. In the proxy's production code,
// outside internal/testutil, every exec.Cmd is built as a literal that sets Env to something other
// than nil or os.Environ(); exec.Command, exec.CommandContext, os.StartProcess and syscall.ForkExec,
// which inherit or take an environment the scan cannot follow, are not called; and os.Environ() and
// an exec(2) are called only where childEnvAllowed says why.
func TestNoChildProcessInheritsTheEnvironment(t *testing.T) {
	childEnvAllowed := map[string]string{
		"cmd/byward/main.go: os.Environ":                     "reads byward's environment once, as Load's environ; no child process takes it",
		"internal/isolation/landlock_linux.go: syscall.Exec": "the isolation launcher execs the upstream command with its own environment, which byward built for the upstream process (an exec.Cmd literal with Env)",
		"internal/isolation/landlock_linux.go: os.Environ":   "that environment, passed on by the launcher",
	}
	forbidden := map[string]bool{"exec.Command": true, "exec.CommandContext": true, "os.StartProcess": true, "syscall.ForkExec": true, "syscall.StartProcess": true}
	seen := map[string]bool{}
	var cmdLiterals int
	eachProductionGoFile(t, func(rel string, fset *token.FileSet, f *ast.File) {
		if strings.HasPrefix(rel, "internal/testutil/") {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if qualifiedName(n.Type) != "exec.Cmd" {
					return true
				}
				cmdLiterals++
				if env := keyedValue(n, "Env"); env == nil || isIdent(env, "nil") || qualifiedName(callFun(env)) == "os.Environ" {
					t.Errorf("%s: an exec.Cmd without an Env of its own inherits byward's environment", fset.Position(n.Pos()))
				}
			case *ast.CallExpr:
				name := qualifiedName(n.Fun)
				if forbidden[name] {
					t.Errorf("%s: %s starts a process the scan cannot check: build an exec.Cmd literal with Env", fset.Position(n.Pos()), name)
				}
				if name == "os.Environ" || name == "syscall.Exec" || name == "unix.Exec" {
					key := rel + ": " + name
					if _, ok := childEnvAllowed[key]; !ok {
						t.Errorf("%s: %s, where no child process may take byward's environment", fset.Position(n.Pos()), name)
					}
					seen[key] = true
				}
			}
			return true
		})
	})
	if cmdLiterals == 0 {
		t.Error("the scan found no exec.Cmd literal; the stdio upstream builds one, so the scan reads nothing")
	}
	for key, why := range childEnvAllowed {
		if !seen[key] {
			t.Errorf("%s is allowed (%s), but the scan finds none there: remove it", key, why)
		}
	}
}

// callFun is the function e calls, or nil when e is no call.
func callFun(e ast.Expr) ast.Expr {
	if c, ok := e.(*ast.CallExpr); ok {
		return c.Fun
	}
	return nil
}

// keyedValue is the value lit gives the field key, or nil.
func keyedValue(lit *ast.CompositeLit, key string) ast.Expr {
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok && isIdent(kv.Key, key) {
			return kv.Value
		}
	}
	return nil
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}
