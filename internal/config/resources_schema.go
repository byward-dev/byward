package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/byward-dev/byward/internal/permission"
)

// resourcesSchema is the JSON Schema of the resources file (ADR-0035 §2), generated from the
// registry: a resource's own keys, name and path, and a key per per-resource setting, a secret's
// by its file key. A resource is in direct mode, with every key, or in gateway mode (ADR-0036 §1),
// with the resource's own keys and upstreams that each take the upstream's keys. It describes the
// form; config's checks, which name the resource and the key, stay the authority (a secret-looking
// value, a reserved path, a header clash).
func resourcesSchema() string {
	own := func() map[string]any {
		return map[string]any{
			"name": map[string]any{"type": "string", "pattern": fmt.Sprintf("^[a-z0-9-]{1,%d}$", maxResourceName),
				"description": "the resource's name, unique in the file: 1 to 32 characters a to z, 0 to 9 and -"},
			"path": map[string]any{"type": "string", "pattern": "^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$", "maxLength": maxResourcePath,
				"description": "the resource's MCP endpoint path on the public URL's origin, unique in the file: absolute, without a trailing slash, not under a path byward serves itself"},
		}
	}
	direct, gateway := own(), own()
	gname := func(eg string) map[string]any {
		return map[string]any{"type": "string", "pattern": "^[a-z0-9]+(-[a-z0-9]+)*$", "maxLength": maxUpstreamName,
			"description": gatewayNameWant(eg)}
	}
	upstream := map[string]any{"name": withDescription(gname("weather"), "the upstream's name, unique in its resource and the prefix of its tools: "+gatewayNameWant("weather"))}
	for key, s := range resourceSettings() {
		direct[key] = keySchema(s)
		if s.level() == levelResource {
			gateway[key] = keySchema(s)
		} else {
			upstream[key] = keySchema(s)
		}
	}
	for key, s := range resourceEnvSettings() {
		envKey := map[string]any{"type": "string", "pattern": "^[A-Za-z_][A-Za-z0-9_]*$",
			"description": "instead of " + s.ResourceKey() + ": the name of an environment variable holding " + s.Name + ", not a BYWARD_ one; never the secret itself (ADR-0036 §2): " + s.Help}
		direct[key] = envKey
		if s.level() == levelResource {
			gateway[key] = envKey
		} else {
			upstream[key] = envKey
		}
	}
	values := map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string", "minLength": 1}}
	upstream["toolsets"] = map[string]any{"type": "object", "minProperties": 1, "propertyNames": gname("read-only"),
		"description":          "named lists of this upstream's exact tool names, which its tools rules may allow (ADR-0036 §24)",
		"additionalProperties": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string", "minLength": 1, "not": map[string]any{"const": "*"}}}}
	for _, pk := range permission.Kinds {
		k := string(pk)
		props := map[string]any{"callers": withDescription(values, "the caller sets this rule allows, defined in callers"),
			"allow": withDescription(values, "the "+k+" it allows, by the upstream's own exact names (a resource's URI), or * for every one")}
		if k == "tools" {
			props["toolsets"] = withDescription(values, "this upstream's toolsets it allows")
		}
		upstream[k] = map[string]any{"type": "array", "minItems": 1,
			"description": "tool permissions for this upstream's " + k + " (ADR-0036 §4): once any rule list is given, every tool, prompt and resource no rule allows is hidden",
			"items":       map[string]any{"type": "object", "required": []string{"callers"}, "additionalProperties": false, "properties": props}}
	}
	gateway[appCallersKey] = withDescription(values, "the caller sets of app-only callers this resource admits, each defined in callers with app-roles (ADR-0036 §7); without it every app-only token gets 403 here")
	gateway["tools-view"] = map[string]any{"enum": []string{"merged"}, "description": "how tools/list shows the upstreams' tools: merged, under prefixed names (the search view is not built yet)"}
	gateway["merged-addons"] = map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"enum": []string{AddOnGroups}},
		"description": "the merged view's add-ons, in order (ADR-0036 §22): groups serves tool groups, one per upstream, to a client that opts in (preview: tracks an unmerged draft)"}
	gateway["upstreams"] = map[string]any{"type": "array", "minItems": 1, "maxItems": MaxGatewayUpstreams,
		"description": "a gateway resource's upstreams (ADR-0036), each HTTP or stdio",
		"items":       map[string]any{"type": "object", "required": []string{"name"}, "additionalProperties": false, "properties": upstream}}
	resource := map[string]any{"oneOf": []any{
		map[string]any{"title": "a resource in direct mode", "type": "object", "required": []string{"name", "path"}, "additionalProperties": false, "properties": direct},
		map[string]any{"title": "a resource in gateway mode", "type": "object", "required": []string{"name", "path", "upstreams"}, "additionalProperties": false, "properties": gateway},
	}}
	schema := map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"title":                "byward resources file",
		"description":          "Generated from the settings registry (internal/config); do not edit by hand. See docs/reference/settings.md#resources-file.",
		"type":                 "object",
		"required":             []string{"resources"},
		"additionalProperties": false,
		"properties": map[string]any{"resources": map[string]any{"type": "array", "minItems": 1, "maxItems": maxResources, "items": resource},
			"callers": map[string]any{"type": "object", "minProperties": 1, "propertyNames": gname("admins"),
				"description": "caller sets by name, which gateway upstreams' tool permissions and gateway resources' gate-app-callers name (ADR-0036 §4, §7): each gives roles and groups, or app-roles and app-client-ids, never both",
				"additionalProperties": map[string]any{"type": "object", "minProperties": 1, "additionalProperties": false, "dependentRequired": map[string]any{"app-client-ids": []string{"app-roles"}}, "properties": map[string]any{
					"roles": withDescription(values, "app roles, any one of which matches"), "groups": withDescription(values, "groups, any one of which matches; every kind a set gives must match"),
					"app-roles": withDescription(values, "app roles on byward's app, any one of which an app-only caller needs; required in a set of app-only callers"), "app-client-ids": withDescription(values, "app-only callers' application (client) IDs, any one of which matches; they narrow a set's app-roles")}}},
			"$schema": map[string]any{"type": "string", "minLength": 1, "description": "the URL of this schema, for an editor; byward does not read it"}},
	}
	out, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		panic("config: the resources file's schema does not marshal: " + err.Error()) // maps of strings, numbers and slices always marshal
	}
	return string(out) + "\n"
}

// withDescription is a copy of schema with its description.
func withDescription(schema map[string]any, d string) map[string]any {
	out := map[string]any{}
	for k, v := range schema {
		out[k] = v
	}
	out["description"] = d // over schema's own
	return out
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
	b.WriteString("A resource with `upstreams` is in gateway mode (ADR-0036): it keeps the keys marked *resource* below, and each\n")
	fmt.Fprintf(&b, "upstream, of 1 to %d, has its own `name` and the keys marked *upstream*; a key at the other level is refused.\n", MaxGatewayUpstreams)
	b.WriteString("An upstream is HTTP or stdio, and speaks MCP 2026-07-28 or 2025-11-25; `tools-view` takes only `merged`, the default.\n")
	b.WriteString("`stdio-max-processes-per-resource` caps the processes of all the resource's stdio upstreams together, and a gateway's\n")
	b.WriteString("stdio upstreams may not outnumber `--stdio-max-processes-per-user`, nor the resource's `stdio-max-processes-per-resource`, as a user holds a process for each (ADR-0036 §14).\n\n")
	b.WriteString("Tool permissions (ADR-0036 §4, §24): the file's top-level `callers` names caller sets, each with `roles` and\n")
	b.WriteString("`groups` (any one value of a kind matches; every kind a set gives must match), each value checked as the access\n")
	b.WriteString("gate's: with Entra, group object IDs and app role values, so a group's display name is refused. A gateway upstream's `tools`, `prompts`\n")
	b.WriteString("and `resources` are rule lists, `[{\"callers\": [...], \"allow\": [...]}]`, by the upstream's own names or `*`; a tools\n")
	b.WriteString("rule may also allow the upstream's `toolsets`. Once an upstream has any rule, every tool, prompt and resource of it that\n")
	b.WriteString("no rule allows the caller is hidden: missing from lists, and a call to it answers as an unknown name. The rules need\n")
	b.WriteString("authentication. Access tokens carry the roles and groups the caller sets name, so a change at the IdP, an addition or a\n")
	b.WriteString("removal, takes effect at the user's next refresh, within one access-token lifetime; `byward revoke-user` ends it within seconds.\n\n")
	b.WriteString("App-only callers (ADR-0036 §7, with the `app-tokens` setting `entra`): a caller set of `app-roles`, narrowed by\n")
	b.WriteString("`app-client-ids` if given, names app-only callers; `app-roles` is required. A gateway resource admits the sets its\n")
	b.WriteString("`gate-app-callers` names, and its rules may name them too; every other resource answers an app-only token 403. An\n")
	b.WriteString("upstream with On-Behalf-Of is hidden from app-only callers. The `app-roles` and `app-client-ids` settings are\n")
	b.WriteString("refused beside the file.\n\n")
	b.WriteString("```json\n{\"callers\": {\"admins\": {\"roles\": [\"Tools.Admin\"]}, \"staff\": {\"groups\": [\"00000000-0000-0000-0000-000000000001\"]}},\n \"resources\": [\n  {\"name\": \"tools\", \"path\": \"/mcp\", \"upstreams\": [\n    {\"name\": \"files\", \"upstream-url\": \"http://files:9000/mcp\",\n     \"toolsets\": {\"read\": [\"list\", \"get\"]},\n     \"tools\": [{\"callers\": [\"staff\"], \"toolsets\": [\"read\"]}, {\"callers\": [\"admins\"], \"allow\": [\"*\"]}],\n     \"resources\": [{\"callers\": [\"admins\", \"staff\"], \"allow\": [\"*\"]}]}\n  ]}\n]}\n```\n\n")
	b.WriteString("```json\n{\"resources\": [\n  {\"name\": \"tools\", \"path\": \"/mcp\", \"upstreams\": [\n    {\"name\": \"weather\", \"upstream-url\": \"http://weather:9000/mcp\"},\n    {\"name\": \"files\", \"upstream-url\": \"http://files:9000/mcp\", \"assertion-claims\": [\"email\"]}\n  ]}\n]}\n```\n\n")
	b.WriteString("| Key | Setting | Level | Default |\n|---|---|---|---|\n")
	b.WriteString("| `name` | — | both | required: a resource's 1 to 32 characters a to z, 0 to 9 and -, unique; an upstream's 1 to 64, single hyphens, none first or last, unique in its resource |\n")
	b.WriteString("| `path` | — | resource | required: absolute, no trailing slash, unique, not under " + strings.Join(ReservedPaths, ", ") + " |\n")
	b.WriteString("| `upstreams` | — | resource | a gateway resource's upstreams |\n")
	b.WriteString("| `tools-view` | — | resource | `merged`, in a gateway resource |\n")
	b.WriteString("| `gate-app-callers` | — | resource | none: a gateway resource's app-only caller sets, above |\n")
	b.WriteString("| `merged-addons` | — | resource | none; `[\"groups\"]` serves tool groups to a client that opts in (preview), in a gateway resource |\n")
	b.WriteString("| `toolsets`, `tools`, `prompts`, `resources` | — | upstream | a gateway upstream's tool permissions, below |\n")
	for _, s := range registry {
		if !s.resourceKey() {
			continue
		}
		def := s.Default
		if def == "" {
			def = "—"
		}
		fmt.Fprintf(&b, "| `%s` | [`%s`](#%s) | %s | %s |\n", s.ResourceKey(), "--"+s.Name, anchor(string(s.Group)), s.level(), def)
		if s.FromEnv && s.PerResource {
			fmt.Fprintf(&b, "| `%s` | [`%s`](#%s) | %s | — |\n", s.EnvKey(), "--"+s.Name, anchor(string(s.Group)), s.level())
		}
	}
	return b.String()
}
