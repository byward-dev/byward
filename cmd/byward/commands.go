package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/byward-dev/byward/internal/config"
	"github.com/byward-dev/byward/internal/logging"
	"github.com/byward-dev/byward/internal/server"
)

// command is a subcommand of byward. Each reads the same BYWARD_* environment as the proxy, unless its
// usage says otherwise.
type command struct {
	usage string                                                                          // for --help: the call, then indented lines
	run   func(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int // args exclude the command name
}

var commands = map[string]command{
	"revoke-user": {
		usage: "byward revoke-user (--key=<user key> | <user key>) [-- stdio-upstream-command [args...]]\n      end one user's access: their grants go, and every proxy refuses their tokens within seconds;\n      works while the proxy runs",
		run:   revokeUser,
	},
	"revoke-all": {
		usage: "byward revoke-all --yes [-- stdio-upstream-command [args...]]\n      end every user's access at once (incident response); works while the proxy runs",
		run:   revokeAll,
	},
	"store": {
		usage: "byward store new-epoch --yes [-- stdio-upstream-command [args...]]\n      after restoring the PostgreSQL store (pg_restore, point-in-time recovery): start a new epoch, so refresh tokens\n      from before it stop working and their users sign in again; works while the proxy runs",
		run:   storeCommand,
	},
	"check": {
		usage: "byward check --offline [--json] [--explain] [--as roles=<a,b>] [--as groups=<a,b>] [--diff <baseline.json> [--no-new-access]] [-- stdio-upstream-command [args...]]\n      validate the configuration, keys and static clients without network access, and print the effective access: who may reach each tool, prompt and resource; exit 0, 2, or 1 when --no-new-access finds access the baseline does not give",
		run:   checkOffline,
	},
	"doctor": {
		usage: "byward doctor [--json] [-- stdio-upstream-command [args...]]\n      probe the running proxy as MCP clients do, and the IdP app; exit 0, 2 (configuration), 4 (proxy), 8 (IdP) or 12 (both)",
		run:   runDoctor,
	},
	"jwks": {
		usage: "byward jwks [--ml-dsa]\n      print the public keys of the identity assertion as a JWKS, for an upstream that loads them from a file: the ES256 keys, or with --ml-dsa the ML-DSA keys; run again after every key rotation",
		run:   exportJWKS,
	},
	"init": {
		usage: "byward init entra --tenant <tenant-id> [--public-url <url>] [--upstream-url <url>] [--secret-years 1|2] [--credential secret|certificate]\n      print the az commands for the Entra app registration and a minimal env file; runs nothing\n" +
			"  byward init resources [--upstream <name>=<url>]...\n      print a starting resources file: one gateway resource at /mcp over those upstreams, or BYWARD_UPSTREAM_URL as main at BYWARD_PUBLIC_URL's path; writes no file",
		run: initIdP,
	},
	"downstream-token": {
		usage: "byward downstream-token [--json]\n      run by a stdio upstream process or one of its descendants: print its user's On-Behalf-Of token\n      (--json: with expires_at); reads only BYWARD_DOWNSTREAM_TOKEN_SOCKET; on an error answer, its code alone on stderr and exit 1",
		run:   downstreamToken,
	},
}

// commandsUsage is the commands block of --help, in name order.
func commandsUsage() string {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	slices.Sort(names)
	var b strings.Builder
	b.WriteString("\nCommands (read the same BYWARD_* environment as the proxy, unless their line says otherwise):\n")
	for _, n := range names {
		fmt.Fprintf(&b, "  %s\n", commands[n].usage)
	}
	return b.String()
}

// commandHint explains a command that came after flags: commands go first and read settings from
// the environment only.
func commandHint(args []string) string {
	for _, a := range args {
		if _, ok := commands[a]; ok {
			return fmt.Sprintf(" (to run %s, put it first: byward %s ...; commands take their settings from BYWARD_* environment variables, not flags)", a, a)
		}
	}
	return ""
}

// operatorLoad reads the configuration for a command that takes a stdio upstream command after --;
// args is nil, or "--" and a stdio upstream command, as the proxy takes it. A failure is reported
// on stderr and returns false; the caller exits with exitConfig.
func operatorLoad(args, environ []string, stderr io.Writer) (*config.Config, bool) {
	cfg, _, err := config.Load(args, environ, os.ReadFile)
	if err != nil {
		reportConfigError(stderr, err)
		return nil, false
	}
	forgetSecretVariables(cfg)
	return cfg, true
}

// noGrantDeleted is revoke-user's warning when it deleted no grant (#1320): the revocation is stored, but
// for a mistyped key it cuts nobody off. It names who has none all the same.
const noGrantDeleted = "no grant was deleted for this key; if it is mistyped, the user still has access: compare it with user_key in a token_issued audit record (app_token_accepted for an app-only caller), not in grant_revoked, which this command wrote with the key you gave. An app-only caller, or a user whose sign-ins have all ended, has no grant, and one made after this host's clock is kept"

// revokeUser is revoke-user (ADR-0006 §9).
func revokeUser(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	flags, upstream := splitAtDashes(args)
	const usage = "byward: usage: byward revoke-user (--key=<user key> | <user key>) [-- stdio-upstream-command [args...]]"
	var key string
	switch {
	case len(flags) == 1 && (flags[0] == "-h" || flags[0] == "--help"):
		_, _ = fmt.Fprintln(stdout, usage)
		return exitOK
	case len(flags) == 1 && strings.HasPrefix(flags[0], "--key="):
		key = strings.TrimPrefix(flags[0], "--key=")
		if key == "" {
			_, _ = fmt.Fprintln(stderr, usage)
			return exitConfig
		}
	case len(flags) == 1 && !strings.HasPrefix(flags[0], "-"):
		key = flags[0]
	default:
		_, _ = fmt.Fprintln(stderr, usage)
		return exitConfig
	}
	cfg, ok := operatorLoad(upstream, environ, stderr)
	if !ok {
		return exitConfig
	}
	user, where, grants, err := server.RevokeUser(ctx, cfg, logging.New(stderr, cfg.LogFormat), key)
	switch {
	case errors.Is(err, server.ErrNotAUserKey):
		_, _ = fmt.Fprintf(stderr, "byward: revoke-user %s: %v\n", logging.NotShown(key), err)
		return exitConfig
	case errors.As(err, new(server.ConfigError)):
		return reportConfigError(stderr, err)
	case err != nil:
		return operatorFailure(stderr, "revoke-user", err)
	}
	deleted := fmt.Sprintf("%d grants deleted", grants) // as stdio's count, with words of its own for none (a 2nd copy)
	switch grants {
	case 0:
		deleted = "no grant to delete"
	case 1:
		deleted = "1 grant deleted"
	}
	shown := logging.AsGiven(user)
	if logging.LooksSecret(user) {
		// A key shaped like a credential, under any subject claim (#594), is revoked, as it may be a real
		// user's, but never shown, as it may be a token pasted in its place.
		shown = logging.NotShown(user) + ", a key that looks like a credential,"
	}
	_, _ = fmt.Fprintf(stdout, "revoked user %s in %s: %s, and any token issued to them before now stops working within seconds\n", shown, where, deleted)
	if grants == 0 {
		if logging.LooksSecret(user) {
			_, _ = fmt.Fprintln(stdout, "if you pasted a token, it revoked nothing: no user has that key")
		}
		_, _ = fmt.Fprintln(stderr, "byward: revoke-user: warning: "+noGrantDeleted)
	}
	return exitOK
}

// operatorFailure reports an operator command's failure: exit 2 for these configuration mistakes:
// settings that point at no store (L152), turn authentication off, or give new-epoch the SQLite
// store; exit 1 for any other.
func operatorFailure(stderr io.Writer, command string, err error) int {
	if errors.Is(err, server.ErrNoStore) || errors.Is(err, server.ErrNeedsAuthentication) || errors.Is(err, server.ErrNewEpochNeedsPostgres) {
		_, _ = fmt.Fprintf(stderr, "byward: %s: %v\n", command, err)
		return exitConfig
	}
	_, _ = fmt.Fprintf(stderr, "byward: %s failed: %v\n", command, err)
	return exitRuntime
}

// revokeAll is revoke-all (ADR-0006 §9); --yes, because it signs every user out.
func revokeAll(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	flags, upstream := splitAtDashes(args)
	if !slices.Equal(flags, []string{"--yes"}) {
		_, _ = fmt.Fprintln(stderr, "byward: usage: byward revoke-all --yes [-- stdio-upstream-command [args...]] (signs every user out)")
		return exitConfig
	}
	cfg, ok := operatorLoad(upstream, environ, stderr)
	if !ok {
		return exitConfig
	}
	where, err := server.RevokeAll(ctx, cfg, logging.New(stderr, cfg.LogFormat))
	if err != nil {
		return operatorFailure(stderr, "revoke-all", err)
	}
	_, _ = fmt.Fprintf(stdout, "revoked every user in %s: their grants are gone and their tokens stop working within seconds\n", where)
	return exitOK
}

// storeCommand is `store new-epoch --yes` (ADR-0007 §9); --yes, because users sign in again.
func storeCommand(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	flags, upstream := splitAtDashes(args)
	if !slices.Equal(flags, []string{"new-epoch", "--yes"}) {
		_, _ = fmt.Fprintln(stderr, "byward: usage: byward store new-epoch --yes [-- stdio-upstream-command [args...]] (refresh tokens from before it stop working)")
		return exitConfig
	}
	cfg, ok := operatorLoad(upstream, environ, stderr)
	if !ok {
		return exitConfig
	}
	epoch, where, err := server.NewEpoch(ctx, cfg, logging.New(stderr, cfg.LogFormat))
	if err != nil {
		return operatorFailure(stderr, "store new-epoch", err)
	}
	_, _ = fmt.Fprintf(stdout, "started store epoch %d in %s: refresh tokens from before it stop working, and their users sign in again\n", epoch, where)
	return exitOK
}
