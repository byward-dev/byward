package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// resourcesSchema is the JSON Schema of the resources file (ADR-0035 §2), generated from the
// registry: a resource's own keys, name and path, and a key per per-resource setting, a secret's
// by its file key. It describes the form; config's checks, which name the resource and the key,
// stay the authority (a secret-looking value, a reserved path, a header clash).
func resourcesSchema() string {
	props := map[string]any{
		"name": map[string]any{"type": "string", "pattern": fmt.Sprintf("^[a-z0-9-]{1,%d}$", maxResourceName),
			"description": "the resource's name, unique in the file: 1 to 32 characters a to z, 0 to 9 and -"},
		"path": map[string]any{"type": "string", "pattern": "^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$", "maxLength": maxResourcePath,
			"description": "the resource's MCP endpoint path on the public URL's origin, unique in the file: absolute, without a trailing slash, not under a path byward serves itself"},
	}
	for key, s := range resourceSettings() {
		props[key] = keySchema(s)
	}
	for key, s := range resourceEnvSettings() {
		props[key] = map[string]any{"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*$",
			"description": "instead of " + s.ResourceKey() + ": the name of an environment variable holding " + s.Name + ", not a BYWARD_ one; never the secret itself (ADR-0036 §2): " + s.Help}
	}
	resource := map[string]any{"type": "object", "required": []string{"name", "path"}, "additionalProperties": false, "properties": props}
	schema := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"title":                "byward resources file",
		"description":          "Generated from the settings registry (internal/config); do not edit by hand. See docs/reference/settings.md#resources-file.",
		"type":                 "object",
		"required":             []string{"resources"},
		"additionalProperties": false,
		"properties": map[string]any{"resources": map[string]any{"type": "array", "minItems": 1, "maxItems": maxResources, "items": resource},
			"$schema": map[string]any{"type": "string", "minLength": 1, "description": "the URL of this schema, for an editor; byward does not read it"}},
	}
	out, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		panic("config: the resources file's schema does not marshal: " + err.Error()) // maps of strings, numbers and slices always marshal
	}
	return string(out) + "\n"
}

// keySchema is the schema of s's key in a resource, in the JSON form jsonForm reads.
func keySchema(s Setting) map[string]any {
	k := map[string]any{"description": s.Help}
	nonEmpty := map[string]any{"type": "string", "minLength": 1}
	_, isList := jsonListSeparator(s)
	switch {
	case s.Secret():
		k["type"], k["minLength"] = "string", 1
		k["description"] = "the path of a file holding " + s.Name + ", relative to the resources file's directory or absolute: " + s.Help
	case s.Bool:
		k["type"] = "boolean"
	case s.Name == commandSetting: // an argument may be empty; config refuses an empty program
		k["type"], k["minItems"], k["items"] = "array", 1, map[string]any{"type": "string"}
	case isList:
		k["type"], k["minItems"], k["items"] = "array", 1, nonEmpty
	default:
		k["type"], k["minLength"] = "string", 1
	}
	return k
}

// resourcesReference is the settings reference's section on the resources file: its form, and a
// resource's keys with the setting each stands for.
func resourcesReference() string {
	var b strings.Builder
	b.WriteString("\n## Resources file\n\n")
	b.WriteString("Served for HTTP and stdio resources, On-Behalf-Of, the token exchange and gate rules per resource included; `doctor` checks each resource (ADR-0035).\n\n")
	b.WriteString("`--resources-file` names a JSON file of several protected resources, each its own MCP endpoint and upstream. Beside it,\n")
	b.WriteString("`--public-url` is the origin only, and every setting in the table below comes from the file, never a flag or variable.\n")
	b.WriteString("A resource's key it leaves out takes the setting's default, never another resource's value. Lists are JSON arrays,\n")
	b.WriteString("`\"\"` and `null` are refused, and a secret comes from its `-file` key, a path relative to the file's directory or\n")
	b.WriteString("absolute, or, where the table lists one, its `-env` key, the name of an environment variable holding it; exactly one\n")
	b.WriteString("of the two, and never the secret itself (ADR-0036 §2). Errors name the file, the resource and the key, such as `--resources-file: resource graph: upstream-url`.\n")
	b.WriteString("Its JSON Schema, generated from the registry, is [resources-file.schema.json](resources-file.schema.json).\n")
	b.WriteString("The file may hold `//` and `/* */` comments, trailing commas and a top-level `\"$schema\"` string for an editor, which\n")
	b.WriteString("byward does not read (ADR-0036 §9). A file that does not parse is refused by line and column, never with its text.\n\n")
	b.WriteString("```json\n{\"resources\": [\n  {\"name\": \"graph\", \"path\": \"/graph/mcp\", \"upstream-url\": \"http://graph:9000/mcp\", \"upstream-credential-file\": \"graph.key\"},\n  {\"name\": \"tools\", \"path\": \"/tools\", \"upstream-command\": [\"/usr/local/bin/tools\", \"--stdio\"]}\n]}\n```\n\n")
	b.WriteString("| Key | Setting | Default |\n|---|---|---|\n")
	b.WriteString("| `name` | — | required: 1 to 32 characters a to z, 0 to 9 and -, unique |\n")
	b.WriteString("| `path` | — | required: absolute, no trailing slash, unique, not under " + strings.Join(ReservedPaths, ", ") + " |\n")
	for _, s := range registry {
		if !s.resourceKey() {
			continue
		}
		def := s.Default
		if def == "" {
			def = "—"
		}
		fmt.Fprintf(&b, "| `%s` | [`%s`](#%s) | %s |\n", s.ResourceKey(), "--"+s.Name, anchor(string(s.Group)), def)
		if s.FromEnv && s.PerResource {
			fmt.Fprintf(&b, "| `%s` | [`%s`](#%s) | — |\n", s.EnvKey(), "--"+s.Name, anchor(string(s.Group)))
		}
	}
	return b.String()
}
