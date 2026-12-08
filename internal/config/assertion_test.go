package config

import (
	"slices"
	"strings"
	"testing"
)

func TestAssertionSettingsDefaultToAuthorizationWithRolesInTheDataDirectory(t *testing.T) {
	c, err := load(t, nil, "BYWARD_DATA_DIR=/srv/byward")
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.AssertionHeader != "Authorization" || !slices.Equal(c.Resources[0].Upstream.AssertionClaims, []string{"roles"}) || c.AssertionKeysDir != "/srv/byward/assertion-keys" || c.Resources[0].Upstream.AssertionUnverifiedEmail {
		t.Fatalf("header %q claims %v keys %q unverified email %v", c.Resources[0].Upstream.AssertionHeader, c.Resources[0].Upstream.AssertionClaims, c.AssertionKeysDir, c.Resources[0].Upstream.AssertionUnverifiedEmail)
	}
}

func TestAssertionClaimsAndHeaderAreRead(t *testing.T) {
	for _, tc := range []struct {
		env    []string
		header string
		claims []string
	}{
		{[]string{"BYWARD_ASSERTION_CLAIMS=none"}, "Authorization", nil},
		{[]string{"BYWARD_ASSERTION_CLAIMS=Email, roles,groups,name,roles"}, "Authorization", []string{"email", "roles", "groups", "name"}},
		{[]string{"BYWARD_ASSERTION_HEADER=x-byward-identity"}, "X-Byward-Identity", []string{"roles"}},
		// Padding around either value is trimmed.
		{[]string{"BYWARD_ASSERTION_CLAIMS= none "}, "Authorization", nil},
		{[]string{"BYWARD_ASSERTION_HEADER= x-byward-identity "}, "X-Byward-Identity", []string{"roles"}},
		// Set to nothing is as if unset (#428): the default claims, never none.
		{[]string{"BYWARD_ASSERTION_CLAIMS="}, "Authorization", []string{"roles"}},
	} {
		t.Run(strings.Join(tc.env, " "), func(t *testing.T) {
			c, err := load(t, nil, tc.env...)
			if err != nil {
				t.Fatal(err)
			}
			if c.Resources[0].Upstream.AssertionHeader != tc.header || !slices.Equal(c.Resources[0].Upstream.AssertionClaims, tc.claims) {
				t.Fatalf("header %q claims %v", c.Resources[0].Upstream.AssertionHeader, c.Resources[0].Upstream.AssertionClaims)
			}
		})
	}
}

func TestAssertionSettingsRefuseWhatCannotWork(t *testing.T) {
	for env, inErr := range map[string]string{
		"BYWARD_ASSERTION_HEADER=X Identity":       "BYWARD_ASSERTION_HEADER: want a header name",
		"BYWARD_ASSERTION_HEADER=Host":             "got Host: the proxy, the transport or MCP relies on it",
		"BYWARD_ASSERTION_HEADER=mcp-session-id":   "got Mcp-Session-Id: the proxy, the transport or MCP relies on it",
		"BYWARD_ASSERTION_HEADER=X-Forwarded-User": "got a header starting X-Forwarded-: the proxy, the transport or MCP relies on it",
		"BYWARD_ASSERTION_HEADER=Sec-Fetch-Site":   "got a header starting Sec-: the proxy, the transport or MCP relies on it",
		"BYWARD_ASSERTION_CLAIMS=roles,phone":      "BYWARD_ASSERTION_CLAIMS: want claims from roles, groups, email or name, or none; got entry 2 of 2 (5 characters, not shown): it is not one of them",
		"BYWARD_ASSERTION_CLAIMS=NONE":             "BYWARD_ASSERTION_CLAIMS: want claims from roles, groups, email or name, or none; got entry 1 of 1, none: give none in lower case, with nothing beside it",
		"BYWARD_ASSERTION_CLAIMS=none,":            "BYWARD_ASSERTION_CLAIMS: want claims from roles, groups, email or name, or none; got entry 1 of 1, none: give none in lower case, with nothing beside it",
		"BYWARD_ASSERTION_CLAIMS=roles,none":       "BYWARD_ASSERTION_CLAIMS: want claims from roles, groups, email or name, or none; got entry 2 of 2, none: none stands alone: list claims, or give only none",
		"BYWARD_ASSERTION_CLAIMS= ":                "BYWARD_ASSERTION_CLAIMS: want at least one entry; got a list of none",
	} {
		t.Run(env, func(t *testing.T) {
			if _, err := load(t, nil, env); err == nil || !strings.Contains(err.Error(), inErr) {
				t.Fatalf("err = %v, want %q", err, inErr)
			}
		})
	}
}
