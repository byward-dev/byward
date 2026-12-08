# ADR-0020: Configuration — flags and env, secrets from files, one registry

- Status: Accepted; amended 2026-11-17 (#458); amended by ADR-0031 (§4, §6), ADR-0032 (§4); amended by ADR-0035 (proposed); amended by ADR-0036 (proposed)
- Date: 2026-11-06
- Issue: #19 (F18)

## Context

The proxy runs from a container image, under Kubernetes, compose or systemd (ADR-0019). It fronts
exactly one upstream (ADR-0001: no aggregation), and the access gate takes plain allowlists (ADR-0015).

Standards (fetched 2026-11-05/06): clig.dev, "Apply configuration parameters in order of
precedence" (flags, then environment) and "**Do not read secrets from environment variables.** …
Secrets should only be accepted via credential files"; Twelve-Factor §III, "stores config in
*environment variables*"; Docker Compose, "Secrets are mounted as a file in `/run/secrets/<secret_name>`",
and the `_FILE` convention of Docker Official Images; Kubernetes Secrets "can be mounted as data
volumes"; systemd credentials, a file per credential in `$CREDENTIALS_DIRECTORY`, "not propagated
down the process tree", and systemd.exec, "environment variables are not suitable for passing secrets".

Competitors (source): babs reads env only, needs 6 keys, logs a redacted `startup_config`; oauth2-proxy
rejects unknown keys and has `--config-test` but prints converted config unredacted; Pomerium turns
removed keys into hard errors with a docs URL; agentgateway generates its config docs and serves a
redacted config dump. None suggests a correction for a misspelt key or rejects unknown environment
variables.

## Decision

1. **Sources: flags > `BYWARD_*` env > defaults.** Every setting has both a flag and an env
   name. No general config file; lists are comma-separated.
2. **Secrets only from files:** `*_FILE` env or `--*-file` flags. An inline secret is accepted only
   with `--dev` and logs a warning. _Amended 2026-11-21 (#590):_ a secret given inline, not empty,
   beside its `*_FILE` or `--*-file` is refused, even with `--dev`, naming both settings and never
   the value: the file would win in silence.
   _Amended by ADR-0036 (proposed, built after v0.7):_ a secret comes from a file or from the environment, exactly
   one source. A flat setting's own variable may hold it directly (`BYWARD_ENTRA_CLIENT_SECRET`); in the
   resources file a `-env` key names the variable. Files stay the documented default. A secret read from
   the environment is a logged relaxation naming the variable, never the value. Key directories, PEM
   keys, the OTLP client key, the static clients file and `upstream-env` stay file-only. No `${VAR}` expansion.
3. **Structured settings come from files:**
   - signing and sealing keys from a directory, the file name being the key ID (ADR-0007); rotation
     adds a file and restarts;
   - static clients from one JSON file, `--static-clients-file` (client ID, authentication method,
     redirect URIs, secret file; ADR-0008).
   _Amended by ADR-0035 (proposed, planned for v0.7):_ per-resource settings may come from one JSON file,
   `--resources-file`; with it, the flat form of a per-resource setting is refused. A relative secret
   file path in it resolves against the file's directory, as the static clients file's do.
   _Amended by ADR-0036 (proposed, built after v0.7):_ the resources file accepts comments and trailing commas
   (`github.com/tailscale/hujson`, then the same strict reader), and holds the gateway resources' upstreams,
   `callers` and tool permissions.
4. **One registry in code** holds every setting: name, env, flag, default, secret or not, version
   introduced, deprecation. It generates the docs reference, `--help` and `--help-config <KEY>`, and
   drives validation and redaction. _Amended by ADR-0031._ _Amended by ADR-0032._
5. **Strict startup:**
   - an unknown `BYWARD_*` variable is an error with a "did you mean" suggestion;
   - a removed key is an error with a docs link;
   - a deprecated key works with a warning for at least one minor release;
   - configuration errors exit with their own code, distinct from runtime failures.
6. **Effective configuration** is logged at startup with each value's source
   (`default|env|flag|file`), secrets as `<redacted>`; `--print-config` prints it and exits.
   _Amended 2026-11-17 (#458):_ a URL setting is shown by its scheme, host and path, with `;…`, `?…` or
   `#…` where path parameters, a query or a fragment are left out, as these can hold an API key; the
   stdio upstream's command is shown by its program and how many arguments follow, as one can be a
   token. The proxy uses both whole. _Amended by ADR-0031._
7. **`check --offline`** validates the configuration without network access; `doctor` adds the network
   checks (F20).
8. **IdP presets by name** (`BYWARD_IDP=entra`). A test keeps the Entra quickstart at five or
   fewer required keys. `init entra` prints the `az` commands and a minimal env file; it never runs
   `az` (ADR-0012).
9. **No hot reload;** a restart applies changes.

## Consequences

- Setting names and the static-clients file format are public interface, versioned through the
  registry's `since` and deprecation fields.
- Kubernetes secret rotation needs a rollout; that is the supported path.
- Later: a JSON Schema if a config file is ever added. (Reloading TLS certificate files shipped with
  #183: a replaced file is served from the next connection on, ADR-0019's amendment.)

## Considered options

- A YAML or TOML config file (dex, Pomerium, oauth2-proxy): rejected; it adds a parser, a schema and a
  third precedence layer, and every target already handles env plus files.
- Secrets in plain env (babs): rejected; env leaks into child processes and diagnostics, against
  clig.dev and systemd guidance.
- Hot reload (Pomerium): rejected; swapping keys or IdPs mid-flight risks partial application.
