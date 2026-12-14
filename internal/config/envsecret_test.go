package config

import (
	"cmp"
	"slices"
	"strings"
	"testing"
)

// Only a scalar secret may come from the environment (ADR-0036 §2): the client secrets, the
// PostgreSQL DSN and the upstream credential. The PEM keys and upstream-env stay file-only, and so do
// the key directories, the TLS key and the static clients file, which are paths. The trace exporter's
// client key is no registry setting: the OTLP exporter reads its file itself (internal/tracing).
func TestOnlyScalarSecretsComeFromTheEnvironment(t *testing.T) {
	want := []string{"upstream-credential", "entra-client-secret", "oidc-client-secret", "obo-client-secret", "store-postgres-dsn"}
	var got []string
	for _, s := range registry {
		if s.FromEnv {
			got = append(got, s.Name)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("FromEnv settings = %v, want %v", got, want)
	}
	for _, name := range []string{"upstream-env", "entra-client-certificate", "oidc-client-key", "obo-client-key",
		"keys-dir", "assertion-keys-dir", "tls-key-file", "tls-cert-file", "static-clients-file", "entra-federated-token-file"} {
		if lookup(name).FromEnv {
			t.Errorf("%s is FromEnv; ADR-0036 §2 keeps it file-only", name)
		}
	}
}

// A FromEnv mark on a setting that is not a secret stops the program at init.
func TestAFromEnvSettingThatIsNotASecretPanics(t *testing.T) {
	defer func() {
		if r, want := recover(), "config: setting listen is FromEnv, which only a secret may be (ADR-0036 §2)"; r != want {
			t.Fatalf("recovered %v, want %q", r, want)
		}
	}()
	checkFromEnv([]Setting{{Name: "listen", FromEnv: true, shape: asGivenShape}})
}

// Each FromEnv secret loads from its own variable without --dev, in the configuration that reads it
// (emptyFileContext), read as its file is, without a trailing line end; it is listed by its variable
// and its file form, and is no development relaxation. Holding only a line end or only whitespace,
// it is refused as an empty or a blank file is, by that refusal alone, naming the variable: never
// read as not given, which would take the PostgreSQL DSN for SQLite.
func TestAFlatSecretComesFromItsOwnVariableWithoutDev(t *testing.T) {
	special := map[string]struct {
		value string
		env   []string
	}{
		"store-postgres-dsn":  {value: pgDSN},
		"upstream-credential": {env: []string{"BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"}},
	}
	read := map[string]func(*Config) string{ // the field the proxy is handed, not the registry's value
		"upstream-credential": func(c *Config) string { return c.Resources[0].Upstream.Credential },
		"entra-client-secret": func(c *Config) string { return c.EntraClientSecret },
		"oidc-client-secret":  func(c *Config) string { return c.OIDCClientSecret },
		"obo-client-secret":   func(c *Config) string { return c.OBOClientSecret },
		"store-postgres-dsn":  func(c *Config) string { return c.StorePostgresDSN },
	}
	walked := 0
	for _, s := range registry {
		if !s.FromEnv {
			continue
		}
		walked++
		t.Run(s.Name, func(t *testing.T) {
			value := cmp.Or(special[s.Name].value, "s3cret-from-env")
			env := append(emptyFileContext[s.Name](), special[s.Name].env...)
			c, _, err := Load(nil, append(slices.Clone(env), s.Env()+"="+value+"\r\n"), filesPlusEmptyAndBlank)
			if err != nil {
				t.Fatal(err)
			}
			if read[s.Name] == nil {
				t.Fatalf("add %s's Config field to read", s.Name)
			}
			if got := read[s.Name](c); got != value {
				t.Errorf("read %q, want the variable's value without its line end", got)
			}
			want := []EnvSecret{{Variable: s.Env(), From: s.Env(), FileForm: s.FileEnv()}}
			if got := c.SecretsFromEnvironment(); !slices.Equal(got, want) {
				t.Errorf("SecretsFromEnvironment = %+v, want %+v", got, want)
			}
			for _, r := range c.Relaxations {
				if strings.Contains(r, s.Env()) {
					t.Errorf("relaxation %q: a secret the environment may hold is no development relaxation", r)
				}
			}
			for held, refusal := range map[string]string{"\r\n": "the variable is empty", " \t \n": "the variable holds only whitespace"} {
				_, _, err := Load(nil, append(slices.Clone(env), s.Env()+"="+held), filesPlusEmptyAndBlank)
				if want := s.Env() + ": " + refusal; !isConfigError(err) || err.Error() != want {
					t.Errorf("%q: err = %v, want %q", held, err, want)
				}
			}
		})
	}
	if walked == 0 {
		t.Fatal("the registry has no FromEnv secret")
	}
}

// A file-only secret given inline under --dev is read as its file is too: only a line end there is
// empty and refused, never a credential left unset.
func TestAFileOnlySecretInlineUnderDevIsReadAsItsFileIs(t *testing.T) {
	_, _, err := Load(nil, withoutSecret("BYWARD_DEV=true", "BYWARD_ENTRA_CLIENT_CERTIFICATE=\n"), filesPlusEmptyAndBlank)
	if want := "BYWARD_ENTRA_CLIENT_CERTIFICATE: the variable is empty"; !isConfigError(err) || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

// resourcesOf is a resources file of the given resources (as resources_test.go's cases build one).
func resourcesOf(entries ...string) string {
	return `{"resources": [` + strings.Join(entries, ",") + `]}`
}

// graphEnv is a resources file whose HTTP resource names the variable holding its credential.
func graphEnv(key string) string {
	return resourcesOf(`{"name": "graph", "path": "/graph", "upstream-url": "http://graph:9000/mcp", "upstream-credential-header": "X-Api-Key", "upstream-credential-env": ` + key + `}`)
}

// A resource's -env key names the variable that holds its secret (ADR-0036 §2): the secret is read
// from it, shown redacted from the environment, and listed by the key and the variable, with the
// resource's file key as the file form.
func TestAResourcesSecretComesFromTheVariableItsEnvKeyNames(t *testing.T) {
	c, err := loadResources(t, graphEnv(`"GRAPH_TOKEN"`), nil, "GRAPH_TOKEN=k3y-from-env\n") // read as its file is, without the line end
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Resources[0].Upstream.Credential; got != "k3y-from-env" {
		t.Errorf("credential %q, want the variable's value", got)
	}
	key := "BYWARD_RESOURCES_FILE: resource graph: upstream-credential-env"
	want := []EnvSecret{{Variable: "GRAPH_TOKEN", From: key, FileForm: "BYWARD_RESOURCES_FILE: resource graph: upstream-credential-file"}}
	if got := c.SecretsFromEnvironment(); !slices.Equal(got, want) {
		t.Errorf("SecretsFromEnvironment = %+v, want %+v", got, want)
	}
	if !slices.Contains(c.Shown(), ShownSetting{key, "<redacted>", "env"}) {
		t.Errorf("Shown = %+v, want %s redacted from env", c.Shown(), key)
	}
	if got, want := want[0].String(), key+" (variable GRAPH_TOKEN)"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
	if c.Values.environ != nil || c.Resources[0].values.environ != nil {
		t.Error("a loaded Config keeps a copy of the environment")
	}
	// Any name a shell accepts: lower case, and digits after the first character.
	if _, err := loadResources(t, graphEnv(`"team_key_09z"`), nil, "team_key_09z=k3y"); err != nil {
		t.Errorf("a lower-case name with digits: %v", err)
	}
}

// In a gateway resource the -env key is an upstream's, as its file key is (ADR-0036 §1, §2): each
// upstream reads its own secret from the variable it names, listed by the upstream's key; on the
// resource it is refused as an upstream's key, and a loaded Config keeps no copy of the environment.
func TestAGatewayUpstreamsSecretComesFromTheVariableItsEnvKeyNames(t *testing.T) {
	f := resourcesOf(`{"name": "g", "path": "/g", "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp", "upstream-credential-header": "X-Api-Key", "upstream-credential-env": "A_TOKEN"}, {"name": "b", "upstream-url": "http://b:9000/mcp"}]}`)
	c, err := loadResources(t, f, nil, "A_TOKEN=a-k3y")
	if err != nil {
		t.Fatal(err)
	}
	if a, b := c.Resources[0].Gateway[0].Credential, c.Resources[0].Gateway[1].Credential; a != "a-k3y" || b != "" {
		t.Errorf("credentials %q and %q, want a's variable's value for a alone", a, b)
	}
	const key = "BYWARD_RESOURCES_FILE: resource g: upstream a: upstream-credential-env"
	want := []EnvSecret{{Variable: "A_TOKEN", From: key, FileForm: "BYWARD_RESOURCES_FILE: resource g: upstream a: upstream-credential-file"}}
	if got := c.SecretsFromEnvironment(); !slices.Equal(got, want) {
		t.Errorf("SecretsFromEnvironment = %+v, want %+v", got, want)
	}
	for _, u := range c.Upstreams() {
		if u.values != nil && u.values.environ != nil {
			t.Errorf("upstream %s keeps a copy of the environment", u.Name)
		}
	}
	if c.Resources[0].values.environ != nil {
		t.Error("the gateway resource keeps a copy of the environment")
	}
	onResource := resourcesOf(`{"name": "g", "path": "/g", "upstream-credential-env": "A_TOKEN", "upstreams": [{"name": "a", "upstream-url": "http://a:9000/mcp"}]}`)
	if _, err := loadResources(t, onResource, nil, "A_TOKEN=a-k3y"); !isConfigError(err) || !strings.Contains(err.Error(), "upstream-credential-env is an upstream's key") {
		t.Errorf("on the resource: %v, want it refused as an upstream's key", err)
	}
}

// A resource's -env key is refused, naming the resource and the key, never the variable's name nor
// its value: a secret pasted where the name belongs would be shown. Exactly one source per secret.
func TestAResourcesEnvKeyIsRefusedWithoutShowingTheName(t *testing.T) {
	const at = "BYWARD_RESOURCES_FILE: resource graph: upstream-credential-env"
	const want = "the name of an environment variable holding the secret, such as GRAPH_TOKEN"
	for _, tc := range []struct {
		name, key string
		env       []string
		err       string
	}{
		{"not a string", `1`, nil, at + ": want " + want + "; got a number"},
		{"empty", `""`, nil, at + ": want " + want + "; got nothing"},
		{"null", `null`, nil, at + ": want " + want + "; got null"},
		{"a secret pasted in place of the name", `"Bearer ghp_Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7Q7"`, nil, at + ": want " + want + "; got a name that is not one (not shown)"},
		{"a name starting with a digit", `"1VAR"`, nil, at + ": want " + want + "; got a name that is not one (not shown)"},
		{"a name with a non-ASCII letter", `"VARÉ"`, nil, at + ": want " + want + "; got a name that is not one (not shown)"},
		{"one of byward's own variables", `"BYWARD_ENTRA_CLIENT_SECRET"`, nil, at + ": want " + want + "; got a BYWARD_ variable (not shown)"},
		{"an unset variable", `"TEAM_KEY_VAR"`, nil, at + ": the variable it names is not set (its name is not shown)"},
		{"a variable set to nothing", `"TEAM_KEY_VAR"`, []string{"TEAM_KEY_VAR="}, at + ": the variable it names is empty (its name is not shown)"},
		{"a variable of whitespace", `"TEAM_KEY_VAR"`, []string{"TEAM_KEY_VAR= \t "}, at + ": the variable it names holds only whitespace (its name is not shown)"},
		{"a variable of only a line end", `"TEAM_KEY_VAR"`, []string{"TEAM_KEY_VAR=\r\n"}, at + ": the variable it names is empty (its name is not shown)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadResources(t, graphEnv(tc.key), nil, tc.env...)
			if !isConfigError(err) || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("got %v\nwant a config error containing %q", err, tc.err)
			}
			for _, leak := range []string{"TEAM_KEY_VAR", "ghp_", "1VAR", "VARÉ", "ENTRA_CLIENT_SECRET"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("the refusal shows the name or the value (%s): %v", leak, err)
				}
			}
		})
	}
}

// A resource that gives its secret's file key and its -env key both is refused, naming both keys.
func TestAResourcesSecretFromAFileAndAVariableIsRefused(t *testing.T) {
	f := resourcesOf(`{"name": "graph", "path": "/graph", "upstream-url": "http://graph:9000/mcp", "upstream-credential-header": "X-Api-Key", "upstream-credential-file": "graph.key", "upstream-credential-env": "GRAPH_TOKEN"}`)
	_, err := loadResources(t, f, map[string]string{"/etc/byward/graph.key": "k"}, "GRAPH_TOKEN=k", "BYWARD_DEV=true")
	const want = "BYWARD_RESOURCES_FILE: resource graph: upstream-credential-file and BYWARD_RESOURCES_FILE: resource graph: upstream-credential-env are both set; give one of them"
	if !isConfigError(err) || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// Beside a stdio upstream, an HTTP upstream's -env key is refused for the mode, as its file key is,
// and its variable is never read: unset, it adds no refusal of its own (#631).
func TestAnEnvKeyRefusedForTheUpstreamModeIsNotRead(t *testing.T) {
	f := resourcesOf(`{"name": "tools", "path": "/tools", "upstream-command": ["/bin/x"], "upstream-credential-env": "GRAPH_TOKEN"}`)
	_, err := loadResources(t, f, nil)
	if !isConfigError(err) || !strings.Contains(err.Error(), "upstream-credential-env") || strings.Contains(err.Error(), "not set") {
		t.Fatalf("got %v, want the mode's refusal of upstream-credential-env alone", err)
	}
}
