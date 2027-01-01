package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// shapesDir holds one example per deployment shape (ADR-0036 §9), which the docs link to.
const shapesDir = "../../docs/examples/shapes"

// idpBase is the IdP settings every example leaves to the operator.
var idpBase = []string{
	"BYWARD_ENTRA_TENANT=00000000-0000-0000-0000-0000000000a1",
	"BYWARD_ENTRA_CLIENT_ID=00000000-0000-0000-0000-0000000000a2",
	"BYWARD_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra",
}

// Each deployment shape's example file is loaded as startup loads it, and each resources file is
// valid under the generated schema an editor reads, so an example the docs link to never drifts
// from what byward accepts (ADR-0036 §9).
func TestEachDeploymentShapesExampleLoadsAsDocumented(t *testing.T) {
	files := []string{"1-one-server.env", "2-several-resources.jsonc", "3-one-gateway.jsonc", "4-mixed.jsonc", "5-groups-by-team.jsonc"}
	entries, err := os.ReadDir(shapesDir)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk []string
	for _, e := range entries {
		onDisk = append(onDisk, e.Name())
	}
	if !slices.Equal(onDisk, files) { // an example the docs could link to is never left unloaded
		t.Errorf("%s holds %v, the test loads %v: add a row for each example", shapesDir, onDisk, files)
	}
	secrets := []string{"FINANCE_TOKEN=s3cret-finance", "WEATHER_API_KEY=s3cret-weather", "TICKETS_TOKEN=s3cret-tickets"}
	for _, tc := range []struct {
		file string
		want []string // each upstream: its resource's name, path and gate-roles, its label (none for the flat one), its URL or command, and its credential
	}{
		{"1-one-server.env", []string{"/mcp |  | http://tickets:3001/mcp"}},
		{"2-several-resources.jsonc", []string{
			"tickets /mcp Tickets.User | resource tickets | http://tickets:3001/mcp",
			"finance /mcp/finance Finance.User | resource finance | http://finance:3002/mcp s3cret-finance",
		}},
		{"3-one-gateway.jsonc", []string{
			"tools /mcp | resource tools, upstream weather | http://weather:9000/mcp s3cret-weather",
			"tools /mcp | resource tools, upstream files | http://files:9000/mcp",
		}},
		{"4-mixed.jsonc", []string{
			"tools /mcp | resource tools, upstream weather | http://weather:9000/mcp",
			"tools /mcp | resource tools, upstream tickets | http://tickets:3001/mcp s3cret-tickets",
			"finance /mcp/finance | resource finance | http://finance:3002/mcp",
			"files /mcp/files | resource files | /usr/local/bin/files-mcp --stdio",
		}},
		{"5-groups-by-team.jsonc", []string{
			"engineering /mcp/engineering Engineering.User | resource engineering, upstream tickets | http://tickets:3001/mcp",
			"engineering /mcp/engineering Engineering.User | resource engineering, upstream builds | http://builds:9000/mcp",
			"finance /mcp/finance Finance.User | resource finance, upstream invoices | http://invoices:3002/mcp",
			"finance /mcp/finance Finance.User | resource finance, upstream budgets | http://budgets:3003/mcp",
			"handbook /mcp/handbook | resource handbook | http://handbook:9000/mcp",
		}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path, err := filepath.Abs(filepath.Join(shapesDir, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			env := append(slices.Clone(idpBase), secrets...)
			data, err := os.ReadFile(path) //nolint:gosec // G304: an example file of this repository the test names
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasSuffix(tc.file, ".env") {
				env = append(env, envLines(string(data))...)
			} else {
				env = append(env, "BYWARD_PUBLIC_URL=https://mcp.example.com", "BYWARD_RESOURCES_FILE="+path)
				if err := validateResourcesFile(t, data); err != nil {
					t.Errorf("the schema refuses the example: %v", err)
				}
			}
			c, _, err := Load(nil, env, func(p string) ([]byte, error) {
				if p == path {
					return os.ReadFile(p) //nolint:gosec // G304: an example file of this repository the test names
				}
				return baseFiles(p)
			})
			if err != nil {
				t.Fatalf("the example does not load: %v", err)
			}
			var got []string
			for r, u := range c.Upstreams() {
				target := strings.Join(u.Command, " ")
				if u.URL != nil {
					target = u.URL.String()
				}
				who := strings.TrimSpace(r.Name + " " + c.URL(r).Path + " " + strings.Join(r.Gate.Roles, ","))
				got = append(got, strings.TrimSpace(who+" | "+u.Label()+" | "+target+" "+u.Credential))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("upstreams =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}
