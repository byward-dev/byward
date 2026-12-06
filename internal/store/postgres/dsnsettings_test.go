package postgres

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/byward-dev/byward/internal/testutil/pgtest"
)

// The port in dsnsettings.go and the precedence in secretfiles.go were read off pgx v5.13.0: a new
// pgx fails here until both, and FileVariables, are checked against its pgconn/config.go,
// pgconn/parse_url.go and pgconn/defaults.go again (#851), as
// TestTheOTLPVariablesWereReadOffTheModuleVersionsInGoMod pins the OTel exporters (#846).
func TestThePortWasReadOffThePgxVersionInGoMod(t *testing.T) {
	mod, err := os.ReadFile("../../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mod), "github.com/jackc/pgx/v5 v5.13.0\n") {
		t.Fatal("go.mod no longer requires pgx v5.13.0: check dsnsettings.go, secretfiles.go and FileVariables against the new version's pgconn, then update the version here")
	}
}

// pgxEnv gives the test an empty home and no PG* variables (pgtest.ClearEnvKeepDefaults) and runs
// it in a new working directory. It returns that directory and the home.
func pgxEnv(t *testing.T) (dir, home string) {
	t.Helper()
	pgtest.ClearEnvKeepDefaults(t)
	dir = t.TempDir()
	t.Chdir(dir)
	return dir, os.Getenv("HOME")
}

// pgxRead returns the file pgx's error shows it failed to read for setting, or "" when the error is
// not that one.
func pgxRead(err error, setting string) string {
	switch setting {
	case "sslkey":
		if pe, ok := errors.AsType[*fs.PathError](err); ok && strings.Contains(err.Error(), "unable to read sslkey") {
			return pe.Path
		}
	case "servicefile":
		if inner := errors.Unwrap(err); inner != nil {
			if p, ok := strings.CutPrefix(inner.Error(), "failed to read service file: "); ok {
				return p
			}
		}
	}
	return ""
}

// ours returns the secret file SecretFiles lists for setting, or a zero SecretFile.
func ours(files []SecretFile, setting string) SecretFile {
	for _, f := range files {
		if f.Setting == setting {
			return f
		}
	}
	return SecretFile{}
}

// SecretFiles names the files pgx reads, resolved as pgx resolves them: pgx itself is the oracle.
// Each candidate key is a directory or missing, so pgx's error names the key it read; a missing
// service file is named by pgx's error; each candidate password file holds its own password, so the
// password pgx resolves names the file it read.
func TestSecretFilesNamesTheFilesPgxReads(t *testing.T) {
	const dirFile = "<dir>"
	tls := "host=db.example sslmode=require sslcert=$DIR/cert "
	for _, tc := range []struct {
		name, dsn       string
		env, files      map[string]string // paths and values may use $DIR and $HOME
		setting, source string            // what pgx shows it read, and where SecretFiles says it came from
		want            string            // the file, with $DIR and $HOME; "" for none
	}{
		// sslkey
		{"keyword/value", tls + "sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"keyword/value quoted, with escapes", tls + `sslkey='$DIR/a b\'c\\d'`, nil, nil, "sslkey", "the DSN", `$DIR/a b'c\d`},
		{"keyword/value unquoted escapes", tls + `sslkey=$DIR/a\ b`, nil, nil, "sslkey", "the DSN", "$DIR/a b"},
		{"keyword/value, dbname alias and spaces around =", tls + "dbname = d  sslkey =  $DIR/key ", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"the last of a repeated key", tls + "sslkey=$DIR/first sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL", "postgres://u@db.example/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL percent-encoded", "postgresql://db.example/d?sslmode=require&sslcert=$DIR/cert&ssl%6Bey=$DIR/a%20b", nil, nil, "sslkey", "the DSN", "$DIR/a b"},
		{"URL with a password and an @ in the query", "postgres://u:p%40ss@db.example/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, multi-host", "postgres://h1.example:5432,h2.example:5433/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"keyword/value, multi-host", "host=h1.example,h2.example port=5432,5433 sslmode=require sslcert=$DIR/cert sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"keyword/value on separate lines", "host=db.example\nsslmode=require\tsslcert=$DIR/cert\r\nsslkey=$DIR/key\n", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, port and no path", "postgres://db.example:5432?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, the last of a repeated key", "postgres://db.example/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/first&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, lowercase and digit escapes", "postgres://u:p%2f%39@db.example/d?sslmode=require&sslcert=$DIR/cert&ssl%6bey=$DIR/k%2fe%79", nil, nil, "sslkey", "the DSN", "$DIR/k/ey"},
		{"URL, spaces around a value", "postgres://db.example/d?sslmode=require&sslcert=$DIR/cert&sslkey= $DIR/key ", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, an @ in the query after a /", "postgres://db.example?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/a@b", nil, nil, "sslkey", "the DSN", "$DIR/a@b"},
		{"URL, an @ in the query before any /", "postgres://db.example?sslmode=require&sslkey=a@b.example?sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, IPv6 host", "postgres://[2001:db8::1]:5432/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, no path", "postgres://db.example?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"URL, uppercase escapes", "postgres://db.example/d?sslmode=require&sslcert=$DIR/cert&sslkey=$DIR/k%2Fe%4A%6a", nil, nil, "sslkey", "the DSN", "$DIR/k/eJj"},
		{"keyword/value, tab separators", "host=db.example\tsslmode=require\tsslcert=$DIR/cert\tsslkey\t=\t$DIR/key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"keyword/value quoted, then a newline", tls + "sslkey='$DIR/key'\n", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"keyword/value, a backslash at the end", tls + "sslkey=$DIR/key\\", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"relative, from the working directory", tls + "sslkey=key", nil, nil, "sslkey", "the DSN", "$DIR/key"},
		{"PGSSLKEY", "host=db.example sslmode=require", map[string]string{"PGSSLCERT": "$DIR/cert", "PGSSLKEY": "$DIR/key"}, nil, "sslkey", "PGSSLKEY", "$DIR/key"},
		{"the DSN over PGSSLKEY", tls + "sslkey=$DIR/key", map[string]string{"PGSSLKEY": "$DIR/env"}, nil, "sslkey", "the DSN", "$DIR/key"},
		{"the default", "host=db.example sslmode=require", nil, map[string]string{"$HOME/.postgresql/postgresql.crt": dirFile, "$HOME/.postgresql/postgresql.key": dirFile}, "sslkey", "the default", "$HOME/.postgresql/postgresql.key"},
		{"no default certificate without its key", "host=db.example sslmode=require", nil, map[string]string{"$HOME/.postgresql/postgresql.crt": dirFile}, "sslkey", "", ""},
		{"no default without its certificate", "host=db.example sslmode=require", nil, map[string]string{"$HOME/.postgresql/postgresql.key": dirFile}, "sslkey", "", ""},
		{"PGSSLKEY over the default", "host=db.example sslmode=require", map[string]string{"PGSSLKEY": "$DIR/key"},
			map[string]string{"$HOME/.postgresql/postgresql.crt": dirFile, "$HOME/.postgresql/postgresql.key": dirFile}, "sslkey", "PGSSLKEY", "$DIR/key"},
		{"a service's section", "host=db.example sslmode=require service=svc", nil,
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nsslcert=$DIR/cert\nsslkey=$DIR/key\n"}, "sslkey", "service svc", "$DIR/key"},
		{"PGSERVICE's section", "host=db.example sslmode=require", map[string]string{"PGSERVICE": "svc"},
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nsslcert=$DIR/cert\nsslkey=$DIR/key\n"}, "sslkey", "service svc", "$DIR/key"},
		{"the service over PGSSLKEY", "host=db.example sslmode=require service=svc", map[string]string{"PGSSLKEY": "$DIR/env", "PGSSLCERT": "$DIR/cert"},
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nsslkey=$DIR/key\n"}, "sslkey", "service svc", "$DIR/key"},
		{"the DSN over the service", tls + "sslkey=$DIR/key service=svc", nil,
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nsslkey=$DIR/svc\n"}, "sslkey", "the DSN", "$DIR/key"},
		{"sslcertmode=disable reads no key", tls + "sslkey=$DIR/key sslcertmode=disable", nil, nil, "sslkey", "", ""},
		{"PGSSLCERTMODE=disable reads no key", tls + "sslkey=$DIR/key", map[string]string{"PGSSLCERTMODE": "disable"}, nil, "sslkey", "", ""},
		// servicefile
		{"the default service file", "host=db.example sslmode=require service=svc", nil, nil, "servicefile", "the default", "$HOME/.pg_service.conf"},
		{"PGSERVICEFILE", "host=db.example sslmode=require service=svc", map[string]string{"PGSERVICEFILE": "$DIR/services"}, nil, "servicefile", "PGSERVICEFILE", "$DIR/services"},
		{"the DSN over PGSERVICEFILE", "host=db.example sslmode=require service=svc servicefile=$DIR/services", map[string]string{"PGSERVICEFILE": "$DIR/env"}, nil, "servicefile", "the DSN", "$DIR/services"},
		{"an empty service name", "host=db.example sslmode=require service=''", nil, nil, "servicefile", "the default", "$HOME/.pg_service.conf"},
		{"the file read, not the servicefile its section names", "host=db.example sslmode=require service=svc", nil,
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nservicefile=$DIR/other\npassword=from the default\n", "$DIR/other": "[svc]\npassword=from other\n"},
			"servicefile", "the default", "$HOME/.pg_service.conf"},
		{"no service, no service file", "host=db.example sslmode=require servicefile=$DIR/services", nil, nil, "servicefile", "", ""},
		// passfile
		{"the default password file", "host=db.example sslmode=require", nil, map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "the default", "$HOME/.pgpass"},
		{"PGPASSFILE over the default", "host=db.example sslmode=require", map[string]string{"PGPASSFILE": "$DIR/pass"},
			map[string]string{"$HOME/.pgpass": "the default", "$DIR/pass": "PGPASSFILE"}, "passfile", "PGPASSFILE", "$DIR/pass"},
		{"the DSN over PGPASSFILE", "host=db.example sslmode=require passfile=$DIR/dsn", map[string]string{"PGPASSFILE": "$DIR/pass"},
			map[string]string{"$DIR/pass": "PGPASSFILE", "$DIR/dsn": "the DSN"}, "passfile", "the DSN", "$DIR/dsn"},
		{"a service's password file", "host=db.example sslmode=require service=svc", nil,
			map[string]string{"$HOME/.pg_service.conf": "[svc]\npassfile=$DIR/svc\n", "$DIR/svc": "service", "$HOME/.pgpass": "the default"}, "passfile", "service svc", "$DIR/svc"},
		{"a service's password file over PGPASSFILE", "host=db.example sslmode=require service=svc", map[string]string{"PGPASSFILE": "$DIR/pass"},
			map[string]string{"$HOME/.pg_service.conf": "[svc]\npassfile=$DIR/svc\n", "$DIR/svc": "service", "$DIR/pass": "PGPASSFILE"}, "passfile", "service svc", "$DIR/svc"},
		{"none from /dev/null, which turns the default off", "host=db.example sslmode=require", map[string]string{"PGPASSFILE": "/dev/null"},
			map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "", ""},
		{"none with a password in the DSN", "host=db.example sslmode=require password=given", nil, map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "", ""},
		{"none with a password in the URL", "postgres://u:given@db.example/d?sslmode=require", nil, map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "", ""},
		{"none with PGPASSWORD", "host=db.example sslmode=require", map[string]string{"PGPASSWORD": "given"}, map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "", ""},
		{"the default password file beside a service", "host=db.example sslmode=require service=svc", nil,
			map[string]string{"$HOME/.pg_service.conf": "[svc]\nhost=db.example\n", "$HOME/.pgpass": "the default"}, "passfile", "the default", "$HOME/.pgpass"},
		{"an empty password at the end of the DSN", "host=db.example sslmode=require password=", nil, map[string]string{"$HOME/.pgpass": "the default"}, "passfile", "the default", "$HOME/.pgpass"},
		{"none when the file does not exist", "host=db.example sslmode=require passfile=$DIR/none", nil, nil, "passfile", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, home := pgxEnv(t)
			expand := strings.NewReplacer("$DIR", dir, "$HOME", home).Replace
			for k, v := range tc.env {
				t.Setenv(k, expand(v))
			}
			for p, content := range tc.files {
				p = expand(p)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				var err error
				switch {
				case content == dirFile:
					err = os.Mkdir(p, 0o700)
				case tc.setting == "passfile" && !strings.HasPrefix(content, "["):
					err = os.WriteFile(p, []byte("*:*:*:*:from "+content+"\n"), 0o600)
				default:
					err = os.WriteFile(p, []byte(expand(content)), 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			dsn, want := expand(tc.dsn), expand(tc.want)
			cfg, pgxErr := pgconn.ParseConfig(dsn)
			files, err := SecretFiles(dsn, os.LookupEnv, os.UserHomeDir)
			got := ours(files, tc.setting)

			var read string // the file pgx shows it read
			switch tc.setting {
			case "passfile":
				if pgxErr != nil {
					t.Fatalf("pgx: %v", pgxErr)
				}
				if from, ok := strings.CutPrefix(cfg.Password, "from "); ok {
					for p, content := range tc.files {
						if content == from {
							read = expand(p)
						}
					}
				}
			case "servicefile":
				if read = pgxRead(pgxErr, "servicefile"); read != "" {
					// pgx fails on the service file; so must SecretFiles, naming the same file
					s, rerr := resolve(dsn, os.LookupEnv, os.UserHomeDir)
					if rerr == nil || err == nil || s["servicefile"].value != read || s["servicefile"].source != tc.source {
						t.Fatalf("pgx failed to read the service file %s; SecretFiles: %v, resolved %+v", read, err, s["servicefile"])
					}
					got = SecretFile{Setting: "servicefile", Source: s["servicefile"].source, Path: read}
				} else if pgxErr == nil && err == nil {
					got = ours(files, "servicefile")
					// pgx read it: the password it took names the file it came from
					for p, content := range tc.files {
						if cfg.Password != "" && strings.Contains(content, "password="+cfg.Password+"\n") {
							read = expand(p)
						}
					}
				}
			default:
				read = pgxRead(pgxErr, tc.setting)
				if read == "" && pgxErr != nil {
					t.Fatalf("pgx refused for another reason: %v", pgxErr)
				}
			}
			if read != want {
				t.Fatalf("pgx read %q, the row says %q: fix the row", read, want)
			}
			if tc.setting != "servicefile" && err != nil {
				t.Fatalf("SecretFiles: %v", err)
			}
			if got.Path != want || want != "" && got.Source != tc.source {
				t.Fatalf("SecretFiles gives %s %q from %q, pgx read %q (from %s)", tc.setting, got.Path, got.Source, read, tc.source)
			}
		})
	}
}

// A service file without the named section fails, as pgx fails.
func TestAServiceMissingFromTheServiceFileFailsAsInPgx(t *testing.T) {
	_, home := pgxEnv(t)
	if err := os.WriteFile(filepath.Join(home, ".pg_service.conf"), []byte("[other]\nhost=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dsn := "host=db.example sslmode=require service=svc"
	if _, err := pgconn.ParseConfig(dsn); err == nil || !strings.Contains(err.Error(), "unable to find service") {
		t.Fatalf("pgx: %v, want it to fail on the missing service", err)
	}
	if _, err := SecretFiles(dsn, os.LookupEnv, os.UserHomeDir); err == nil || !strings.Contains(err.Error(), `has no service "svc"`) {
		t.Fatalf("SecretFiles: %v, want it to fail on the missing service", err)
	}
}

// Every DSN pgx parses, the port parses too; and where pgx shows the key or the service file it
// read, SecretFiles names the same one. A key SecretFiles names that does not exist, with TLS on,
// would have failed pgx.
func FuzzSecretFilesAgreesWithPgx(f *testing.F) {
	for _, s := range []string{
		"host=db.example sslmode=require sslcert=/c sslkey=/nonexistent/key",
		`host=db.example sslmode=require sslcert=/c sslkey='/nonexistent/a b\'c'`,
		"postgres://u:p%40ss@h1.example:1,[::1]:2/d?sslmode=require&sslcert=/c&ssl%6Bey=/nonexistent/k",
		"postgresql://db.example?sslmode=require&sslcert=/c&sslkey=rel",
		"host=db.example sslmode=require service=svc servicefile=/nonexistent/s",
		"host=db.example sslmode=require passfile=/nonexistent/p password=x",
		"postgres://@db.example/d?sslkey=/k&sslcert=/c&sslmode=require&sslcertmode=disable",
		"user= dbname = d sslkey=\\",
		"host=db.example sslkey='/k",
		"host=db.example sslkey='/k\\",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, dsn string) {
		pgxEnv(t)
		cfg, pgxErr := pgconn.ParseConfig(dsn)
		files, err := SecretFiles(dsn, os.LookupEnv, os.UserHomeDir)
		if pgxErr == nil && errors.Is(err, errDSNSyntax) {
			t.Fatalf("pgx parses %q, the port does not", dsn)
		}
		if read := pgxRead(pgxErr, "sslkey"); read != "" && ours(files, "sslkey").Path != read {
			t.Fatalf("pgx read the key %q, SecretFiles gives %+v (err %v) for %q", read, files, err, dsn)
		}
		if read := pgxRead(pgxErr, "servicefile"); read != "" {
			if s, rerr := resolve(dsn, os.LookupEnv, os.UserHomeDir); rerr == nil || s["servicefile"].value != read {
				t.Fatalf("pgx failed to read the service file %q, SecretFiles resolved %+v (err %v) for %q", read, s["servicefile"], rerr, dsn)
			}
		}
		if pgxErr == nil && cfg.TLSConfig != nil {
			if k := ours(files, "sslkey"); k.Path != "" {
				if _, err := os.Stat(k.Path); err != nil {
					t.Fatalf("SecretFiles names the key %q, which does not exist, yet pgx parsed %q", k.Path, dsn)
				}
			}
		}
	})
}
