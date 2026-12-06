package postgres

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jackc/pgservicefile"
)

// SecretFile is a file the PostgreSQL driver reads that holds a secret (#851).
type SecretFile struct {
	// Setting is pgx's name for it: sslkey (the TLS client key), passfile (the password file) or
	// servicefile (the service file, which can hold a password).
	Setting string
	// Source says where the setting came from: "the DSN", a PG* variable, "service <name>" (a
	// section of the service file) or "the default" (under HOME).
	Source string
	// Path is absolute: pgx reads a relative one from the working directory.
	Path string
}

// SecretFiles lists the secret files pgx reads for dsn, resolved as pgx v5.13.0's
// ParseConfigWithOptions resolves them (pgconn/config.go): the defaults under HOME, then the PG*
// variables, then the named service's section of the service file, then the DSN, each overriding
// the one before. lookup and home are the process's: pgx reads os.LookupEnv and os.UserHomeDir.
//
//   - sslkey is read once set, with sslcert, unless sslcertmode is disable; the default is
//     ~/.postgresql/postgresql.key, only when it and postgresql.crt both exist.
//   - passfile is read only when no password is given, and listed only when it is a regular file
//     (pgx skips one it cannot read, and /dev/null holds nothing); the default is ~/.pgpass.
//   - servicefile is read only when a service is named; the default is ~/.pg_service.conf.
//
// A service file that cannot be read fails, as pgx fails; the error names the file, never the DSN.
func SecretFiles(dsn string, lookup func(string) (string, bool), home func() (string, error)) ([]SecretFile, error) {
	s, err := resolve(dsn, lookup, home)
	if err != nil {
		return nil, err
	}
	var files []SecretFile
	add := func(name string) error {
		p, err := filepath.Abs(s[name].value)
		if err != nil {
			return fmt.Errorf("postgres store: %s, from %s: %w", name, s[name].source, err)
		}
		files = append(files, SecretFile{Setting: name, Source: s[name].source, Path: p})
		return nil
	}
	if s["sslkey"].value != "" && s["sslcertmode"].value != "disable" {
		if err := add("sslkey"); err != nil {
			return nil, err
		}
	}
	if s["password"].value == "" && s["passfile"].value != "" {
		// pgx skips a passfile it cannot read; a device such as /dev/null, which turns the default
		// off, holds no secret.
		if fi, err := os.Stat(s["passfile"].value); err == nil && fi.Mode().IsRegular() {
			if err := add("passfile"); err != nil {
				return nil, err
			}
		}
	}
	if _, named := s["service"]; named {
		if err := add("servicefile"); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// setting is a resolved setting's value and where it came from.
type setting struct{ value, source string }

// envSettings are the PG* variables pgx reads (parseEnvSettings) that decide a secret file. pgx
// takes a variable only when it is not empty, apart from an empty PGSSLCERTMODE, which it keeps
// (and then refuses).
var envSettings = map[string]string{
	"PGPASSWORD":    "password",
	"PGPASSFILE":    "passfile",
	"PGSSLKEY":      "sslkey",
	"PGSSLCERT":     "sslcert",
	"PGSSLCERTMODE": "sslcertmode",
	"PGSERVICE":     "service",
	"PGSERVICEFILE": "servicefile",
}

// resolve merges the settings that decide the secret files, with their sources. When the service
// file cannot be read, it returns the settings before the service's section with the error, so a
// test can compare the file pgx failed to read.
func resolve(dsn string, lookup func(string) (string, bool), home func() (string, error)) (map[string]setting, error) {
	defaults := map[string]setting{}
	if h, err := home(); err == nil {
		defaults["passfile"] = setting{filepath.Join(h, ".pgpass"), "the default"}
		defaults["servicefile"] = setting{filepath.Join(h, ".pg_service.conf"), "the default"}
		cert, key := filepath.Join(h, ".postgresql", "postgresql.crt"), filepath.Join(h, ".postgresql", "postgresql.key")
		if _, err := os.Stat(cert); err == nil {
			if _, err := os.Stat(key); err == nil {
				defaults["sslcert"], defaults["sslkey"] = setting{cert, "the default"}, setting{key, "the default"}
			}
		}
	}
	env := map[string]setting{}
	for variable, name := range envSettings {
		if v, ok := lookup(variable); v != "" || ok && name == "sslcertmode" {
			env[name] = setting{v, variable}
		}
	}
	given, err := dsnSettings(dsn)
	if err != nil {
		return nil, err
	}
	fromDSN := map[string]setting{}
	for name, v := range given {
		fromDSN[name] = setting{v, "the DSN"}
	}
	s := merge(defaults, env, fromDSN)
	service, named := s["service"]
	if !named {
		return s, nil
	}
	read := s["servicefile"]
	file, err := pgservicefile.ReadServicefile(read.value)
	if err != nil {
		return s, fmt.Errorf("postgres store: the service file %s, from %s, cannot be read: %w", s["servicefile"].value, s["servicefile"].source, err)
	}
	section, err := file.GetService(service.value)
	if err != nil {
		return s, fmt.Errorf("postgres store: the service file %s has no service %q", s["servicefile"].value, service.value)
	}
	fromService := map[string]setting{}
	for name, v := range section.Settings {
		fromService[canonicalKey(name)] = setting{v, "service " + service.value}
	}
	s = merge(defaults, env, fromService, fromDSN)
	s["servicefile"] = read // the file pgx read, whatever the section sets
	return s, nil
}

func merge(sets ...map[string]setting) map[string]setting {
	s := map[string]setting{}
	for _, set := range sets {
		for k, v := range set {
			s[k] = v
		}
	}
	return s
}

// FileVariables are the PG* variables that name a file pgx reads (parseEnvSettings): the secret
// ones SecretFiles resolves, and the client and root certificates, which are public.
func FileVariables() []string {
	return []string{"PGPASSFILE", "PGSSLKEY", "PGSSLCERT", "PGSSLROOTCERT", "PGSERVICEFILE"}
}
