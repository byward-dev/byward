package config

import (
	"slices"
	"strings"
	"testing"
)

func TestAuditMCPMethodsAreRead(t *testing.T) {
	for _, tc := range []struct {
		env     string // none: unset
		all     bool
		methods []string
	}{
		{"", true, nil}, // the default records every request
		{"BYWARD_AUDIT_MCP_METHODS=all", true, nil},
		{"BYWARD_AUDIT_MCP_METHODS= all ", true, nil},
		{"BYWARD_AUDIT_MCP_METHODS=none", false, nil},
		{"BYWARD_AUDIT_MCP_METHODS= none ", false, nil},
		// Kept as given, since the header is compared exactly; a repeat is dropped.
		{"BYWARD_AUDIT_MCP_METHODS=tools/call, resources/read,tools/call", false, []string{"tools/call", "resources/read"}},
		{"BYWARD_AUDIT_MCP_METHODS=Tools/Call", false, []string{"Tools/Call"}},
		{"BYWARD_AUDIT_MCP_METHODS=notifications/resources/updated,x_vendor-1.0/do", false, []string{"notifications/resources/updated", "x_vendor-1.0/do"}},
		// Set to nothing is as if unset (#428): every request, never none.
		{"BYWARD_AUDIT_MCP_METHODS=", true, nil},
	} {
		t.Run(tc.env, func(t *testing.T) {
			var env []string
			if tc.env != "" {
				env = []string{tc.env}
			}
			c, err := load(t, nil, env...)
			if err != nil {
				t.Fatal(err)
			}
			if c.AuditAllMCPMethods != tc.all || !slices.Equal(c.AuditMCPMethods, tc.methods) {
				t.Fatalf("all %v methods %q", c.AuditAllMCPMethods, c.AuditMCPMethods)
			}
		})
	}
}

func TestAuditMCPMethodsRefuseABadEntryShowingOnlyItsPlaceOrAFixedWord(t *testing.T) {
	const want = "BYWARD_AUDIT_MCP_METHODS: want all, none, or MCP methods such as tools/call; got "
	for env, inErr := range map[string]string{
		"BYWARD_AUDIT_MCP_METHODS=tools/call,tools call": want + "entry 2 of 2 (10 characters, not shown): an MCP method is letters, digits and / _ - . only, such as tools/call",
		"BYWARD_AUDIT_MCP_METHODS=tools/call;x":          want + "entry 1 of 1 (12 characters, not shown): an MCP method is letters, digits and / _ - . only",
		"BYWARD_AUDIT_MCP_METHODS=tools/caĺl":            want + "entry 1 of 1 (10 characters, not shown)",
		"BYWARD_AUDIT_MCP_METHODS=ALL":                   want + "entry 1 of 1, all: give all in lower case, with nothing beside it",
		"BYWARD_AUDIT_MCP_METHODS=none,":                 want + "entry 1 of 1, none: give none in lower case, with nothing beside it",
		"BYWARD_AUDIT_MCP_METHODS=tools/call,none":       want + "entry 2 of 2, none: none stands alone: list methods, or give only none",
		"BYWARD_AUDIT_MCP_METHODS=All,tools/call":        want + "entry 1 of 2, all: all stands alone: list methods, or give only all",
		"BYWARD_AUDIT_MCP_METHODS= ":                     "BYWARD_AUDIT_MCP_METHODS: want at least one entry; got a list of none",
	} {
		t.Run(env, func(t *testing.T) {
			if _, err := load(t, nil, env); err == nil || !strings.Contains(err.Error(), inErr) {
				t.Fatalf("err = %v, want %q", err, inErr)
			}
		})
	}
}
