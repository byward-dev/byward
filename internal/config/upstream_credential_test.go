package config

import (
	"slices"
	"strings"
	"testing"
)

const credFile = "/run/secrets/upstream"

// loadCred loads base plus env, with credFile holding cred.
func loadCred(t *testing.T, args []string, cred string, env ...string) (*Config, error) {
	t.Helper()
	files := func(p string) ([]byte, error) {
		if p == credFile {
			return []byte(cred), nil
		}
		return baseFiles(p)
	}
	c, _, err := Load(args, append(append([]string{}, base...), env...), files)
	return c, err
}

func TestNoUpstreamCredentialByDefault(t *testing.T) {
	c, err := load(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.Credential != "" || c.Resources[0].Upstream.CredentialHeader != "" {
		t.Fatalf("credential %q in %q", c.Resources[0].Upstream.Credential, c.Resources[0].Upstream.CredentialHeader)
	}
}

// neverShown fails the test if any setting, as --print-config and the startup log show it, contains
// the credential.
func neverShown(t *testing.T, c *Config) {
	t.Helper()
	for _, v := range c.Values.Effective() {
		if strings.Contains(v.Display(), "k-123") {
			t.Fatalf("%s shows the credential", v.Setting.Env())
		}
	}
}

// The file fills the header the operator chose (Authorization by default, beside an assertion
// moved elsewhere), without its trailing newline; a tab inside the value is allowed, as in any
// header value; and the effective configuration never shows it.
func TestTheUpstreamCredentialFileFillsTheChosenHeaderAndIsRedacted(t *testing.T) {
	for _, tc := range []struct {
		name, cred, want, wantHeader string
		env                          []string
	}{
		{"in Authorization, the assertion moved", "Bearer k-123\n", "Bearer k-123", "Authorization", []string{"BYWARD_ASSERTION_HEADER=X-Byward-Identity"}},
		{"in a header of its own", "k-123\n", "k-123", "X-Api-Key", []string{"BYWARD_UPSTREAM_CREDENTIAL_HEADER=x-api-key"}},
		{"with a tab inside", "k-123\tv2", "k-123\tv2", "X-Api-Key", []string{"BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := loadCred(t, nil, tc.cred, append([]string{"BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credFile}, tc.env...)...)
			if err != nil {
				t.Fatal(err)
			}
			if c.Resources[0].Upstream.Credential != tc.want || c.Resources[0].Upstream.CredentialHeader != tc.wantHeader {
				t.Fatalf("header %q", c.Resources[0].Upstream.CredentialHeader)
			}
			neverShown(t, c)
		})
	}
}

// Without authentication there is no assertion, so the credential may keep Authorization.
func TestWithoutAuthenticationTheCredentialMayUseAuthorization(t *testing.T) {
	c, _, err := Load(nil, []string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_UPSTREAM_URL=http://u/mcp", "BYWARD_INSECURE_NO_AUTH=true",
		"BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credFile}, func(string) ([]byte, error) { return []byte("Bearer k-123\n"), nil })
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.Credential != "Bearer k-123" || c.Resources[0].Upstream.CredentialHeader != "Authorization" {
		t.Fatalf("header %q", c.Resources[0].Upstream.CredentialHeader)
	}
	neverShown(t, c)
}

// What cannot work refuses to start, and no error shows the credential.
func TestUpstreamCredentialSettingsRefuseWhatCannotWork(t *testing.T) {
	file := "BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credFile
	for _, tc := range []struct {
		name  string
		cred  string
		env   []string
		inErr string
	}{
		{"the default header, where the assertion is too", "k-123", []string{file},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER and BYWARD_ASSERTION_HEADER name the same header, but the credential and the identity assertion never share a header (ADR-0016 §7): set BYWARD_ASSERTION_HEADER"},
		{"the assertion's header in another spelling", "k-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X_Byward_Identity", "BYWARD_ASSERTION_HEADER=X-Byward-Identity"},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER and BYWARD_ASSERTION_HEADER name the same header"},
		{"a header without a credential", "", []string{"BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER is set, but there is no credential: set BYWARD_UPSTREAM_CREDENTIAL_FILE too"},
		// Set to nothing is as if unset (#428), so the header still has no credential to send.
		{"a header beside a credential set to nothing", "", []string{"BYWARD_UPSTREAM_CREDENTIAL=", "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER is set, but there is no credential: set BYWARD_UPSTREAM_CREDENTIAL_FILE too"},
		{"a reserved header", "k-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=Cookie"},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER: want a header name such as Authorization or X-Api-Key; got Cookie: the proxy, the transport or MCP relies on it"},
		{"not a header name", "k-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X Api Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_HEADER: want a header name"},
		{"an empty file", "\n", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: the file is empty"},
		{"two lines", "k-123\nk-456", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (11 characters, not shown): it has a control character other than a tab, or a line break"},
		{"a DEL character", "k-123\x7f", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it has a control character other than a tab, or a line break"},
		{"surrounding white space", " k-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it starts or ends with white space"},
		// A tab is allowed inside the value (RFC 9110 §5.5), but not at either end, as any white space.
		{"a tab at the start", "\tk-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it starts or ends with white space"},
		{"a tab at the end", "k-123\t\n", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it starts or ends with white space"},
		{"only white space", " \t \n", []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: the file holds only whitespace"},
		// The limit counts bytes: 2049 two-byte characters are over it, shown by their number.
		{"too long in bytes, not characters", strings.Repeat("é", 2049), []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (2049 characters, not shown): it is 4098 bytes long"},
		{"too long", "k-123" + strings.Repeat("k", maxUpstreamCredential-4), []string{file, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL_FILE: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (4097 characters, not shown): it is 4097 bytes long"},
		{"a credential from the environment beside its file", "k-123", []string{file, "BYWARD_UPSTREAM_CREDENTIAL=k-123", "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"},
			"BYWARD_UPSTREAM_CREDENTIAL and BYWARD_UPSTREAM_CREDENTIAL_FILE are both set; give one of them"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadCred(t, nil, tc.cred, tc.env...)
			if err == nil || !strings.Contains(err.Error(), tc.inErr) {
				t.Fatalf("err = %v, want %q", err, tc.inErr)
			}
			if strings.Contains(err.Error(), "k-123") {
				t.Fatalf("the error shows the credential: %v", err)
			}
		})
	}
}

// Each error names the credential setting as the operator gave it: the env variable, the _FILE
// variable or the flag; an inline value is accepted only under --dev.
func TestUpstreamCredentialErrorsNameTheSettingAsGiven(t *testing.T) {
	header := "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key"
	long := "k-123" + strings.Repeat("k", maxUpstreamCredential-4)
	for _, tc := range []struct {
		name  string
		args  []string
		cred  string // the file's content, for the file cases
		env   []string
		inErr string
	}{
		{"inline, white space", []string{"--dev"}, "", []string{"BYWARD_UPSTREAM_CREDENTIAL= k-123", header},
			"BYWARD_UPSTREAM_CREDENTIAL: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it starts or ends with white space"},
		{"inline, a control character", []string{"--dev"}, "", []string{"BYWARD_UPSTREAM_CREDENTIAL=k-123\x01", header},
			"BYWARD_UPSTREAM_CREDENTIAL: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it has a control character other than a tab, or a line break"},
		{"inline, too long", []string{"--dev"}, "", []string{"BYWARD_UPSTREAM_CREDENTIAL=" + long, header},
			"BYWARD_UPSTREAM_CREDENTIAL: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (4097 characters, not shown): it is 4097 bytes long"},
		{"the flag, white space", []string{"--upstream-credential-file=" + credFile}, " k-123", []string{header},
			"--upstream-credential-file: want one header value of at most 4096 bytes on one line, without control characters other than a tab, or white space at either end; got a value (6 characters, not shown): it starts or ends with white space"},
		{"the flag, an empty file", []string{"--upstream-credential-file=" + credFile}, "\n", []string{header},
			"--upstream-credential-file: the file is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadCred(t, tc.args, tc.cred, tc.env...)
			if err == nil || !strings.Contains(err.Error(), tc.inErr) {
				t.Fatalf("err = %v, want %q", err, tc.inErr)
			}
			if strings.Contains(err.Error(), "k-123") {
				t.Fatalf("the error shows the credential: %v", err)
			}
		})
	}
}

// A stdio upstream gets its credentials in its environment; this setting would do nothing there.
// The refusal names the setting as the operator gave it.
func TestTheUpstreamCredentialIsRefusedForAStdioUpstreamNamingTheSettingAsGiven(t *testing.T) {
	env := []string{"BYWARD_PUBLIC_URL=https://mcp.example.com/mcp", "BYWARD_ENTRA_TENANT=00000000-0000-0000-0000-000000000001",
		"BYWARD_ENTRA_CLIENT_ID=00000000-0000-0000-0000-000000000002", "BYWARD_ENTRA_CLIENT_SECRET_FILE=/run/secrets/entra"}
	files := func(p string) ([]byte, error) {
		if p == credFile {
			return []byte("k-123"), nil
		}
		return baseFiles(p)
	}
	for _, tc := range []struct {
		name  string
		given []string
		args  []string
		named string
	}{
		{"the _FILE variable", []string{"BYWARD_UPSTREAM_CREDENTIAL_FILE=" + credFile}, nil, "BYWARD_UPSTREAM_CREDENTIAL_FILE"},
		{"inline, under --dev", []string{"BYWARD_UPSTREAM_CREDENTIAL=k-123"}, []string{"--dev"}, "BYWARD_UPSTREAM_CREDENTIAL"},
		{"the --upstream-credential-file flag", nil, []string{"--upstream-credential-file", credFile}, "--upstream-credential-file"}, // #429
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(append(tc.args, "--", "/usr/local/bin/server"), append(slices.Clone(env), tc.given...), files)
			want := tc.named + " is for an HTTP upstream; give a stdio upstream its credential with BYWARD_UPSTREAM_ENV_FILE"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("err = %v, want %q", err, want)
			}
		})
	}
}

// A credential of exactly the limit, 4096 bytes, is taken.
func TestAnUpstreamCredentialOfTheLimitIsTaken(t *testing.T) {
	cred := strings.Repeat("k", maxUpstreamCredential)
	c, err := loadCred(t, nil, cred, "BYWARD_UPSTREAM_CREDENTIAL_FILE="+credFile, "BYWARD_UPSTREAM_CREDENTIAL_HEADER=X-Api-Key")
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.Credential != cred {
		t.Fatalf("want the credential of %d bytes taken", maxUpstreamCredential)
	}
}
