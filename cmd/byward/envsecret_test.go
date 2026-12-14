package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A secret read from its own variable (ADR-0036 §2) is named by its variable at startup, by check
// --offline and by doctor, with the file form doctor and check prefer; its value never; and the
// variable is unset once the configuration is loaded, by every command that loads it.
func TestASecretFromTheEnvironmentIsNamedAndThenUnset(t *testing.T) {
	const variable = "BYWARD_ENTRA_CLIENT_SECRET"
	for _, tc := range []struct {
		name string
		args []string
		code int
		want []string
	}{
		{"startup", nil, exitOK, []string{`"msg":"secret read from the environment","setting":"BYWARD_ENTRA_CLIENT_SECRET","variable":"BYWARD_ENTRA_CLIENT_SECRET"`}},
		{"check --offline", []string{"check", "--offline"}, exitOK, []string{"warn  secret read from the environment: BYWARD_ENTRA_CLIENT_SECRET; the file form BYWARD_ENTRA_CLIENT_SECRET_FILE is preferred\n"}},
		{"doctor", []string{"doctor"}, -1, []string{"secret read from the environment: BYWARD_ENTRA_CLIENT_SECRET", "prefer the file form, BYWARD_ENTRA_CLIENT_SECRET_FILE"}},
		{"--print-config", []string{"--print-config"}, exitOK, []string{"BYWARD_ENTRA_CLIENT_SECRET=<redacted> (env)\n"}},
		{"jwks", []string{"jwks"}, exitOK, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(variable, entraSecret) // as the platform sets it; run reads os.Environ() in main
			env := append(without(authEnv(t), variable+"_FILE="), serveEnv("https://m.example/mcp", "127.0.0.1:0")...)
			code, stdout, stderr := runDone(tc.args, append(env, variable+"="+entraSecret)...)
			checkNamedAndUnset(t, variable, entraSecret, tc.code, code, stdout+stderr, tc.want)
		})
	}
}

// A resource's secret, read from the variable its -env key names, and a file-only secret given inline
// under --dev are unset once loaded too.
func TestAResourceOrDevInlineSecretVariableIsUnsetOnceLoaded(t *testing.T) {
	const secret = "s3cret-from-a-variable"
	resources := func(t *testing.T) []string {
		file := writeFile(t, filepath.Join(t.TempDir(), "resources.json"), `{"resources":[{"name":"a","path":"/a","upstream-url":"http://127.0.0.1:9/mcp",
			"upstream-credential-header":"X-Api-Key","upstream-credential-env":"TEAM_TOKEN_9"}]}`, 0o600)
		return append(append(authEnv(t), originServe...), "BYWARD_RESOURCES_FILE="+file)
	}
	for _, tc := range []struct {
		name, variable, value string
		env                   func(*testing.T) []string
		args                  []string
		code                  int
		want                  []string
	}{
		{"a resource's -env variable", "TEAM_TOKEN_9", secret, resources, []string{"check", "--offline"}, exitOK,
			[]string{"secret read from the environment: BYWARD_RESOURCES_FILE: resource a: upstream-credential-env (variable TEAM_TOKEN_9); the file form BYWARD_RESOURCES_FILE: resource a: upstream-credential-file is preferred"}},
		{"a file-only secret inline under --dev", "BYWARD_UPSTREAM_ENV", "TEAM_VAR=" + secret, func(t *testing.T) []string { return append(stdioServeEnv(t), "BYWARD_DEV=true") },
			[]string{"--print-config"}, exitOK, []string{"BYWARD_UPSTREAM_ENV=<redacted> (env)\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.variable, tc.value)
			code, stdout, stderr := runDone(tc.args, append(tc.env(t), tc.variable+"="+tc.value)...)
			checkNamedAndUnset(t, tc.variable, secret, tc.code, code, stdout+stderr, tc.want)
		})
	}
}

// checkNamedAndUnset fails t unless the command exited with wantCode (-1 for any), its output holds
// every want and never secret, and variable is no longer set in the process.
func checkNamedAndUnset(t *testing.T, variable, secret string, wantCode, code int, got string, want []string) {
	t.Helper()
	if wantCode >= 0 && code != wantCode {
		t.Errorf("exit %d, want %d; output:\n%s", code, wantCode, got)
	}
	if !containsAll(got, want) {
		t.Errorf("output lacks one of %q:\n%s", want, got)
	}
	if strings.Contains(got, secret) {
		t.Errorf("output shows the secret:\n%s", got)
	}
	if _, set := os.LookupEnv(variable); set {
		t.Errorf("%s is still set after the configuration was loaded", variable)
	}
}

// A file-only secret given inline without --dev refuses to start, as before ADR-0036, without its
// value; the configuration never loaded, so its variable is left as it was.
func TestAFileOnlySecretInlineIsStillRefusedWithoutDev(t *testing.T) {
	const variable, value = "BYWARD_UPSTREAM_ENV", "TEAM_VAR=s3cret-from-a-variable"
	t.Setenv(variable, value)
	env := append(stdioServeEnv(t), variable+"="+value)
	code, stdout, stderr := runDone([]string{"--print-config"}, env...)
	got := stdout + stderr
	if code != exitConfig || !strings.Contains(got, "BYWARD_UPSTREAM_ENV: secrets must come from a file (BYWARD_UPSTREAM_ENV_FILE)") || strings.Contains(got, "s3cret") {
		t.Fatalf("exit %d, output:\n%s\nwant the refusal, never the value", code, got)
	}
	if _, set := os.LookupEnv(variable); !set {
		t.Errorf("%s was unset, though the configuration did not load", variable)
	}
}
