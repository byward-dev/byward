package server

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/gateway"
	replicalocal "github.com/byward-dev/byward/internal/replica" // package server declares replica (replicas_integration_test.go)
	"github.com/byward-dev/byward/internal/testutil/pgtest"
	"github.com/byward-dev/byward/internal/upstream/stdio"
)

// Each part that keeps replica-local state declares it, in one form (ADR-0036 §10): every field of
// its structs holds configuration only or is declared, and every declaration names a field and says
// what it holds and how byward stays right across replicas, or that it cannot (replicalocal.OneReplica).
// A part that cannot is refused beside the PostgreSQL store, which is for several replicas, wherever
// a resources file builds it, a gateway resource's stdio upstream included; a part that can is
// served beside it. A field added without a declaration fails here by name.
func TestEveryPartsReplicaLocalStateIsDeclaredAndThePostgreSQLStoreFollows(t *testing.T) {
	pgtest.ClearEnv(t)
	httpUp := map[string]any{"name": "web", "upstream-url": "http://web/mcp"}
	stdioUp := map[string]any{"name": "files", "upstream-command": []string{"/bin/cat"}}
	direct := func(t *testing.T) string {
		return fileAt(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources": [{"name": "s", "path": "/s", "upstream-command": ["/bin/cat"]}]}`, 0o600)
	}
	for _, part := range []struct {
		name   string
		decl   map[string]replicalocal.Local
		types  []reflect.Type
		config []string // the fields that hold configuration only
		// builtBy are resources files whose resources build the part, each with its environment.
		builtBy map[string]func(t *testing.T) (file string, env []string)
	}{
		{"gateway", gateway.ReplicaLocal, []reflect.Type{reflect.TypeFor[gateway.Gateway]()}, []string{"Gateway.c"},
			map[string]func(t *testing.T) (string, []string){
				"a gateway resource of HTTP upstreams": func(t *testing.T) (string, []string) { return gatewayFile(t, httpUp), authEnv(t) },
			}},
		{"stdio", stdio.ReplicaLocal, []reflect.Type{reflect.TypeFor[stdio.Pool](), reflect.TypeFor[stdio.Manager](), reflect.TypeFor[stdio.Bridge]()},
			[]string{"Pool.mu", "Pool.maxProcesses", "Pool.maxPerUser", "Pool.maxForResource", "Manager.cfg", "Manager.cmd", "Manager.log",
				"Manager.start", "Manager.pool", "Manager.mu", "Bridge.c", "Bridge.mu", "Bridge.probeTimeout", "Bridge.drainOnce"},
			map[string]func(t *testing.T) (string, []string){
				"a direct stdio resource":             func(t *testing.T) (string, []string) { return direct(t), stdioAuthEnv(t) },
				"a gateway resource's stdio upstream": func(t *testing.T) (string, []string) { return gatewayFile(t, httpUp, stdioUp), authEnv(t) },
			}},
	} {
		t.Run(part.name, func(t *testing.T) {
			var fields []string
			for _, typ := range part.types {
				for i := range typ.NumField() {
					f := typ.Name() + "." + typ.Field(i).Name
					fields = append(fields, f)
					if _, ok := part.decl[f]; !ok && !slices.Contains(part.config, f) {
						t.Errorf("%s is neither configuration nor declared in %s's ReplicaLocal", f, part.name)
					}
				}
			}
			oneReplica := false
			for f, l := range part.decl {
				if !slices.Contains(fields, f) || l.Holds == "" || l.Across == "" {
					t.Errorf("%s's ReplicaLocal declares %s, which has no field or does not explain it", part.name, f)
				}
				oneReplica = oneReplica || l.Across == replicalocal.OneReplica
			}
			for name, build := range part.builtBy {
				file, env := build(t)
				env = slices.DeleteFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "BYWARD_STORE_DIR=") })
				dsn := fileAt(t, filepath.Join(t.TempDir(), "dsn"), "postgres://byward@db.example.com/byward?sslmode=verify-full", 0o600)
				_, _, err := config.Load(nil, append(env, "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE="+file,
					"BYWARD_STORE_POSTGRES_DSN_FILE="+dsn), os.ReadFile)
				refused := err != nil && strings.Contains(err.Error(), "the PostgreSQL store is for several replicas")
				if refused != oneReplica {
					t.Errorf("%s beside the PostgreSQL store: %v; want it refused: %t, as the part declares state that %s",
						name, err, oneReplica, map[bool]string{true: "cannot be served from several replicas", false: "can"}[oneReplica])
				}
				if !oneReplica && err != nil {
					t.Errorf("%s beside the PostgreSQL store: %v, want it served", name, err)
				}
			}
		})
	}
}
