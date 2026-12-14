package config

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The Helm chart (charts/byward, #946) refuses three lists of variables in its env map, by name, in
// its values schema. These tests keep each list equal to what it stands for, so a new secret or stdio
// setting in the registry is refused by the chart too, and a variable the chart starts to set from its
// own values cannot also be given, and overridden, through env.
const (
	chartSchemaPath     = "../../charts/byward/values.schema.json"
	chartDeploymentPath = "../../charts/byward/templates/deployment.yaml"
)

// chartSchemaEnum reads one of the chart schema's definitions, an enum of variable names.
func chartSchemaEnum(t *testing.T, definition string) []string {
	t.Helper()
	raw, err := os.ReadFile(chartSchemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Definitions map[string]struct {
			Enum []string `json:"enum"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("%s: %v", chartSchemaPath, err)
	}
	enum := schema.Definitions[definition].Enum
	if len(enum) == 0 {
		t.Fatalf("%s: definitions.%s has no enum", chartSchemaPath, definition)
	}
	return enum
}

// sortedSet sorts names and drops repeats, for comparing a list to a set.
func sortedSet(names []string) []string {
	out := slices.Clone(names)
	slices.Sort(out)
	return slices.Compact(out)
}

func TestTheHelmChartRefusesEverySecretGivenInline(t *testing.T) {
	var want []string
	for _, s := range registry {
		if s.Secret() {
			want = append(want, s.Env())
		}
	}
	if got := chartSchemaEnum(t, "inlineSecret"); !slices.Equal(sortedSet(got), sortedSet(want)) {
		t.Errorf("the chart schema's inlineSecret is\n%v\nwant every secret's own variable:\n%v", sortedSet(got), sortedSet(want))
	}
}

func TestTheHelmChartRefusesEveryStdioSetting(t *testing.T) {
	var want []string
	for _, s := range SettingsIn(GroupStdioUpstream) {
		want = append(want, s.Env())
		if s.Secret() {
			want = append(want, s.FileEnv())
		}
	}
	if len(want) == 0 {
		t.Fatal("the registry has no stdio settings: the walk checks nothing")
	}
	if got := chartSchemaEnum(t, "stdioSetting"); !slices.Equal(sortedSet(got), sortedSet(want)) {
		t.Errorf("the chart schema's stdioSetting is\n%v\nwant every stdio setting's variables:\n%v", sortedSet(got), sortedSet(want))
	}
}

// The variables the deployment template sets itself are exactly the schema's chartSetting, the names
// env may not hold, and each is a variable byward reads.
func TestTheHelmChartRefusesInEnvTheVariablesItSets(t *testing.T) {
	raw, err := os.ReadFile(chartDeploymentPath)
	if err != nil {
		t.Fatal(err)
	}
	var set []string
	for _, m := range regexp.MustCompile(`\{name: ([A-Z][A-Z0-9_]*),`).FindAllStringSubmatch(string(raw), -1) {
		set = append(set, m[1])
	}
	// The IdP credential's variable is built from the IdP's prefix (byward.idpCredential).
	set = append(set, "BYWARD_ENTRA_CLIENT_SECRET_FILE", "BYWARD_OIDC_CLIENT_SECRET_FILE", "BYWARD_ENTRA_CLIENT_CERTIFICATE_FILE", "BYWARD_OIDC_CLIENT_KEY_FILE")
	// The data directory is the data volume's mount path; moving it would leave the store off the volume.
	set = append(set, "BYWARD_DATA_DIR")
	if len(set) < 15 {
		t.Fatalf("found only %d variables in %s: has its env list changed shape?", len(set), chartDeploymentPath)
	}

	got := chartSchemaEnum(t, "chartSetting")
	if !slices.Equal(sortedSet(got), sortedSet(set)) {
		t.Errorf("the chart schema's chartSetting is\n%v\nwant the variables the deployment template sets:\n%v", sortedSet(got), sortedSet(set))
	}

	known := map[string]bool{"SSL_CERT_DIR": true}
	for _, s := range registry {
		known[s.Env()] = true
		if s.Secret() {
			known[s.FileEnv()] = true
		}
	}
	for _, name := range got {
		if !known[name] {
			t.Errorf("chartSetting names %s, which byward does not read", name)
		}
		if strings.HasPrefix(name, "BYWARD_STDIO_") {
			t.Errorf("chartSetting names the stdio setting %s", name)
		}
	}
}
