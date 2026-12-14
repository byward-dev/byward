package config

import "strings"

// EnvSecret is a secret read from an environment variable instead of a file (ADR-0036 §2): a flat
// setting's own variable, or the variable a resource's EnvKey names.
type EnvSecret struct {
	// Variable is the variable the secret was read from. byward reads it once, as Load's environ, and
	// the command unsets it once the configuration is loaded.
	Variable string
	// From names the setting as the operator gave it: the variable, or the resource's key.
	From string
	// FileForm is the file form doctor suggests in its place: the secret's _FILE variable, or the
	// resource's file key.
	FileForm string
}

// SecretsFromEnvironment lists every secret read from the environment: the proxy's own, in registry
// order, then each resource's. A file-only secret given inline with --dev is listed too, so it is
// unset like the others. Only names are listed, never a value.
func (c *Config) SecretsFromEnvironment() []EnvSecret {
	var out []EnvSecret
	if v := c.Values; v != nil { // nil only in a Config built by hand
		for _, val := range v.Effective() {
			if val.fromVariable() {
				out = append(out, EnvSecret{Variable: val.Setting.Env(), From: val.nameAsGiven(), FileForm: val.Setting.FileEnv()})
			}
		}
	}
	for _, r := range c.Resources {
		for _, val := range r.settings {
			if val.fromVariable() {
				out = append(out, EnvSecret{Variable: val.Variable, From: val.From, FileForm: strings.TrimSuffix(val.From, val.Setting.EnvKey()) + val.Setting.ResourceKey()})
			}
		}
	}
	return out
}

// String names the secret for a warning: the setting as given, and the variable when the setting is a
// resource's key that names it. Never the value.
func (s EnvSecret) String() string {
	if s.From == s.Variable {
		return s.From
	}
	return s.From + " (variable " + s.Variable + ")"
}
