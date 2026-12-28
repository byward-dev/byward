package config

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// stdioCommand gives the smallest stdio upstream: a command, never run by these tests.
const stdioCommand = `BYWARD_UPSTREAM_COMMAND=["/usr/bin/server"]`

// stdioBase is base with a stdio upstream instead of the HTTP one.
func stdioBase(extra ...string) []string {
	env := slices.DeleteFunc(slices.Clone(base), func(kv string) bool { return strings.HasPrefix(kv, "BYWARD_UPSTREAM_URL=") })
	return append(env, extra...)
}

func stdioFiles(envFile string) readFileFunc {
	return func(p string) ([]byte, error) {
		if p == "/run/secrets/upstream-env" {
			return []byte(envFile), nil
		}
		return baseFiles(p)
	}
}

func TestStdioCommandIsReadFromAfterDoubleDashOrTheEnvironmentWithDefaultCapsAndStreamIdleTimeout(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		env  []string
	}{
		"after --":    {[]string{"--listen", "127.0.0.1:7", "--", "/usr/bin/server", "--flag", "-x"}, nil},
		"environment": {nil, []string{`BYWARD_UPSTREAM_COMMAND=["/usr/bin/server","--flag","-x"]`}},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, err := Load(tc.args, stdioBase(tc.env...), baseFiles)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Resources[0].Upstream.Command, []string{"/usr/bin/server", "--flag", "-x"}) || c.Resources[0].Upstream.URL != nil {
				t.Fatalf("command %q, URL %v", c.Resources[0].Upstream.Command, c.Resources[0].Upstream.URL)
			}
			if c.StdioMaxProcesses != 64 || c.StdioMaxPerUser != 8 || c.Resources[0].Upstream.StdioStreamIdleTimeout != 10*time.Minute || c.Resources[0].Upstream.StdioRequestTimeout != 5*time.Minute {
				t.Fatalf("caps %d/%d, stream idle %s, request timeout %s; want the defaults 64/8, 10m and 5m",
					c.StdioMaxProcesses, c.StdioMaxPerUser, c.Resources[0].Upstream.StdioStreamIdleTimeout, c.Resources[0].Upstream.StdioRequestTimeout)
			}
		})
	}
}

func TestStdioEnvFileValuesAreParsedAndNeverDisplayed(t *testing.T) {
	envFile := "# comment\nAPI_KEY=sk-live-1=2\n\nEMPTY=\r\nSPACED=a b\n"
	c, _, err := Load([]string{"--", "/usr/bin/server"}, stdioBase("BYWARD_UPSTREAM_ENV_FILE=/run/secrets/upstream-env"), stdioFiles(envFile))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"API_KEY": "sk-live-1=2", "EMPTY": "", "SPACED": "a b"}
	if !maps.Equal(c.Resources[0].Upstream.Env, want) {
		t.Fatalf("env %q, want %q", c.Resources[0].Upstream.Env, want)
	}
	for _, v := range c.Values.Effective() {
		if strings.Contains(v.Display(), "sk-live") {
			t.Fatalf("%s displays a value from the env file: %q", v.Setting.Env(), v.Display())
		}
		if v.Setting.Name == "upstream-command" && v.Display() != "/usr/bin/server" {
			t.Fatalf("command displays as %q, want its program", v.Display())
		}
	}
}

// A command that takes no arguments loads with LoadEnvironment: a missing or malformed upstream URL
// names the stdio upstream's variable only, never a command after --, which such a command refuses.
// Load, for the proxy and the commands that take --, still names both (#499).
func TestLoadEnvironmentNeverSuggestsACommandAfterDashesWhereLoadDoes(t *testing.T) {
	for _, tc := range []struct {
		name, url, withoutDashes, withDashes string
	}{
		{"no upstream", "", "BYWARD_UPSTREAM_URL is required (or BYWARD_UPSTREAM_COMMAND)",
			"BYWARD_UPSTREAM_URL is required (or BYWARD_UPSTREAM_COMMAND, or a command after --)"},
		{"a malformed upstream URL", "BYWARD_UPSTREAM_URL=ftp://u/mcp", `BYWARD_UPSTREAM_URL: want an absolute http(s) URL such as http://127.0.0.1:9000/mcp; got a value (11 characters, not shown): it has a scheme other than http or https (or BYWARD_UPSTREAM_COMMAND)`,
			`BYWARD_UPSTREAM_URL: want an absolute http(s) URL such as http://127.0.0.1:9000/mcp; got a value (11 characters, not shown): it has a scheme other than http or https (or BYWARD_UPSTREAM_COMMAND, or a command after --)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := stdioBase()
			if tc.url != "" {
				env = append(env, tc.url)
			}
			if _, err := LoadEnvironment(env, baseFiles); !isConfigError(err) || err.Error() != tc.withoutDashes {
				t.Errorf("LoadEnvironment: got %v, want the config error %q", err, tc.withoutDashes)
			}
			if _, _, err := Load(nil, env, baseFiles); !isConfigError(err) || err.Error() != tc.withDashes {
				t.Errorf("Load: got %v, want the config error %q", err, tc.withDashes)
			}
		})
	}
}

// LoadEnvironment loads what Load loads without arguments, the whole Config or the same error: an
// HTTP or a stdio upstream, a container's no-auth relaxation (which needs the host checks), a
// missing public URL, refused once the settings are read, and an unknown variable, refused before any
// setting is validated. Each row also pins one result, so the two cannot agree on a wrong one.
func TestLoadEnvironmentLoadsWhatLoadLoadsWithoutArguments(t *testing.T) {
	for _, tc := range []struct {
		name     string
		env      []string
		readFile readFileFunc
		check    func(*Config, error) bool
	}{
		{"HTTP", base, baseFiles, func(c *Config, err error) bool {
			return err == nil && c != nil && c.Resources[0].Upstream.URL.String() == "http://upstream:9000/mcp"
		}},
		{"stdio", stdioBase(`BYWARD_UPSTREAM_COMMAND=["/usr/bin/server","--flag"]`), baseFiles,
			func(c *Config, err error) bool {
				return err == nil && c != nil && slices.Equal(c.Resources[0].Upstream.Command, []string{"/usr/bin/server", "--flag"})
			}},
		{"no-auth in a container", append(slices.Clone(anon), "BYWARD_LISTEN=0.0.0.0:8080"), fakeHost("/.dockerenv", bridgeNetdev),
			func(c *Config, err error) bool { return err == nil && c != nil && c.InContainer }},
		{"no public URL, refused once the settings are read", without("BYWARD_PUBLIC_URL")(slices.Clone(base)), baseFiles,
			func(c *Config, err error) bool { return isConfigError(err) && c == nil }},
		{"an unknown variable", append(slices.Clone(base), "BYWARD_TYPO=x"), baseFiles,
			func(_ *Config, err error) bool {
				return isConfigError(err) && strings.HasPrefix(err.Error(), "unknown setting BYWARD_TYPO")
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, gotErr := LoadEnvironment(tc.env, tc.readFile)
			want, _, wantErr := Load(nil, tc.env, tc.readFile)
			if !tc.check(got, gotErr) {
				t.Fatalf("LoadEnvironment: %+v, %v", got, gotErr)
			}
			loadsAlike(t, "LoadEnvironment (got) against Load (want)", got, want, gotErr, wantErr)
		})
	}
}

func TestInvalidStdioSettingsAreRejectedNamingTheSetting(t *testing.T) {
	for name, tc := range map[string]struct {
		args    []string
		env     []string
		envFile string
		want    string
	}{
		"no upstream":                {nil, nil, "", "BYWARD_UPSTREAM_URL is required (or BYWARD_UPSTREAM_COMMAND, or a command after --)"},
		"URL and command":            {[]string{"--", "/bin/x"}, []string{"BYWARD_UPSTREAM_URL=http://u/mcp"}, "", "both set"},
		"flag and --":                {[]string{"--upstream-command", `["/bin/x"]`, "--", "/bin/y"}, nil, "", "either after -- or with --upstream-command"},
		"environment and --":         {[]string{"--", "/bin/y"}, []string{`BYWARD_UPSTREAM_COMMAND=["/bin/x"]`}, "", "either after -- or with --upstream-command / BYWARD_UPSTREAM_COMMAND"},
		"not JSON":                   {nil, []string{"BYWARD_UPSTREAM_COMMAND=/bin/x --flag"}, "", "BYWARD_UPSTREAM_COMMAND: want a JSON array of strings whose first element is the program, such as [\"/usr/local/bin/server\",\"--flag\"]; got a value (13 characters, not shown): it is not one"},
		"empty array":                {nil, []string{"BYWARD_UPSTREAM_COMMAND=[]"}, "", "BYWARD_UPSTREAM_COMMAND: want a JSON array of strings whose first element is the program, such as [\"/usr/local/bin/server\",\"--flag\"]; got a value (2 characters, not shown): it is not one"},
		"empty program":              {nil, []string{`BYWARD_UPSTREAM_COMMAND=[""]`}, "", "BYWARD_UPSTREAM_COMMAND: want a JSON array of strings whose first element is the program, such as [\"/usr/local/bin/server\",\"--flag\"]; got a value (4 characters, not shown): it is not one"},
		"env file line without =":    {[]string{"--", "/bin/x"}, []string{"BYWARD_UPSTREAM_ENV_FILE=/run/secrets/upstream-env"}, "A=1\nsecret-without-equals", "BYWARD_UPSTREAM_ENV_FILE: want KEY=VALUE lines, each key once; got line 2: it is not KEY=VALUE"},
		"env duplicate":              {[]string{"--", "/bin/x"}, []string{"BYWARD_UPSTREAM_ENV_FILE=/run/secrets/upstream-env"}, "A=1\nA=2", "got line 2: its key is set on an earlier line too"},
		"inline env":                 {[]string{"--", "/bin/x"}, []string{"BYWARD_UPSTREAM_ENV=A=1"}, "", "secrets must come from a file"},
		"cap zero":                   {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_MAX_PROCESSES=0"}, "", "BYWARD_STDIO_MAX_PROCESSES: want a whole number from 1 to 10000; got 0: it is out of range"},
		"cap over, shown as parsed":  {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_MAX_PROCESSES=010001"}, "", "BYWARD_STDIO_MAX_PROCESSES: want a whole number from 1 to 10000; got 10001: it is out of range"},
		"cap too large for a number": {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_MAX_PROCESSES=99999999999999999999"}, "", "BYWARD_STDIO_MAX_PROCESSES: want a whole number from 1 to 10000; got a value (20 characters, not shown): it is out of range"},
		"cap not a number":           {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_MAX_PROCESSES=many"}, "", "BYWARD_STDIO_MAX_PROCESSES: want a whole number from 1 to 10000; got a value (4 characters, not shown): it is not a whole number"},
		"user cap over total":        {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_MAX_PROCESSES=4", "BYWARD_STDIO_MAX_PROCESSES_PER_USER=5"}, "", "must not exceed BYWARD_STDIO_MAX_PROCESSES"},
		"stream idle under 1m":       {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_STREAM_IDLE_TIMEOUT=59s"}, "", "BYWARD_STDIO_STREAM_IDLE_TIMEOUT: want a duration of at least 1m such as 10m, or 0 to keep quiet streams; got 59s: it is out of range"},
		"stream idle negative":       {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_STREAM_IDLE_TIMEOUT=-600s"}, "", "BYWARD_STDIO_STREAM_IDLE_TIMEOUT: want a duration of at least 1m such as 10m, or 0 to keep quiet streams; got -10m0s: it is out of range"},
		"isolation not a mode":       {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION=yes"}, "", "BYWARD_STDIO_ISOLATION: want auto, on or off; got a value (3 characters, not shown): it is not one of them"},
		"isolation path relative":    {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION_PATHS=/a,data:rw"}, "", "BYWARD_STDIO_ISOLATION_PATHS: want absolute paths, each with an optional :rw suffix, such as /ms-playwright,/dev/shm:rw; got entry 2 of 2"},
		"isolation path root":        {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION_PATHS=/:rw"}, "", "it is /, which would allow every path"},
		"isolation path unclean":     {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION_PATHS=/a/../etc"}, "", "it is not a clean path"},
		"isolation path other mode":  {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION_PATHS=/a:ro"}, "", "it has a : other than a :rw suffix"},
		"isolation paths while off":  {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_ISOLATION=off", "BYWARD_STDIO_ISOLATION_PATHS=/a"}, "", "BYWARD_STDIO_ISOLATION_PATHS is set, but BYWARD_STDIO_ISOLATION is off"},
		"stream idle no duration":    {[]string{"--", "/bin/x"}, []string{"BYWARD_STDIO_STREAM_IDLE_TIMEOUT=ten"}, "", "BYWARD_STDIO_STREAM_IDLE_TIMEOUT: want a duration of at least 1m such as 10m, or 0 to keep quiet streams; got a value (3 characters, not shown): it is not a duration"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(tc.args, stdioBase(tc.env...), stdioFiles(tc.envFile))
			if !isConfigError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want a config error containing %q", err, tc.want)
			}
		})
	}
}

// The process caps take their bounds, 1 and 10000.
func TestTheProcessCapsTakeTheirBounds(t *testing.T) {
	c, _, err := Load([]string{"--", "/bin/x"}, stdioBase("BYWARD_STDIO_MAX_PROCESSES=10000", "BYWARD_STDIO_MAX_PROCESSES_PER_USER=1"), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.StdioMaxProcesses != 10000 || c.StdioMaxPerUser != 1 {
		t.Fatalf("got %v; want the caps 10000 and 1", c)
	}
}

// A command after -- that is missing or has no program is refused in the command line's own terms: no
// setting was given, and no JSON typed.
func TestACommandAfterDoubleDashWithoutAProgramIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"nothing after --":          {[]string{"--"}, "no command after --"},
		"an empty program after --": {[]string{"--", "", "x"}, "the command after --: want the program first; got an empty program"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Load(tc.args, stdioBase(), baseFiles); !isConfigError(err) || err.Error() != tc.want {
				t.Fatalf("got %v, want the config error %q", err, tc.want)
			}
		})
	}
}

func TestStreamIdleTimeoutAcceptsZeroAndDurationsOfAMinuteOrMore(t *testing.T) {
	for raw, want := range map[string]time.Duration{"0": 0, "0s": 0, "1m": time.Minute, "2h": 2 * time.Hour} {
		t.Run(raw, func(t *testing.T) {
			c, _, err := Load([]string{"--", "/bin/x"}, stdioBase("BYWARD_STDIO_STREAM_IDLE_TIMEOUT="+raw), baseFiles)
			if err != nil {
				t.Fatal(err)
			}
			if c.Resources[0].Upstream.StdioStreamIdleTimeout != want {
				t.Fatalf("got %s, want %s", c.Resources[0].Upstream.StdioStreamIdleTimeout, want)
			}
		})
	}
}

func TestStdioUpstreamWithoutAuthenticationLoadsAndIsLoggedAsARelaxation(t *testing.T) {
	c, _, err := Load([]string{"--", "/bin/x"}, []string{"BYWARD_PUBLIC_URL=http://127.0.0.1:8080/mcp", "BYWARD_INSECURE_NO_AUTH=true"}, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(c.Relaxations, func(r string) bool {
		return strings.Contains(r, "anyone who can reach the proxy starts upstream processes")
	}) {
		t.Fatalf("relaxations %q lack the stdio warning", c.Relaxations)
	}
}

func TestEnvFileErrorsNeverShowItsContent(t *testing.T) {
	for name, envFile := range map[string]string{
		"line without =": "A=1\nsk-live-secret",
		"duplicate key":  "TOKEN=sk-live-secret\nTOKEN=sk-live-secret",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load([]string{"--", "/bin/x"}, stdioBase("BYWARD_UPSTREAM_ENV_FILE=/run/secrets/upstream-env"), stdioFiles(envFile))
			if !isConfigError(err) || !strings.Contains(err.Error(), "BYWARD_UPSTREAM_ENV_FILE: want KEY=VALUE lines, each key once; got line 2: ") {
				t.Fatalf("got %v, want a config error naming the setting and line 2", err)
			}
			if strings.Contains(err.Error(), "sk-live") {
				t.Fatalf("error %q shows the env file's content", err)
			}
		})
	}
}

// An isolated process may change file metadata only where the operator allows it, and the setting,
// like the extra paths, is refused with isolation off, where nothing would act on it (#1183).
func TestFileMetadataChangesAreRefusedUnlessAllowedAndAllowNeedsIsolation(t *testing.T) {
	for _, tc := range []struct {
		env     []string
		want    string
		refusal string // part of it; "" loads
	}{
		{nil, "refuse", ""},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=refuse"}, "refuse", ""},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=allow"}, "allow", ""},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=allow", "BYWARD_STDIO_ISOLATION=on"}, "allow", ""},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=refuse", "BYWARD_STDIO_ISOLATION=off"}, "refuse", ""},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=off"}, "", "BYWARD_STDIO_ISOLATION_FILE_METADATA"},
		{[]string{"BYWARD_STDIO_ISOLATION_FILE_METADATA=allow", "BYWARD_STDIO_ISOLATION=off"}, "",
			"BYWARD_STDIO_ISOLATION_FILE_METADATA is allow, but BYWARD_STDIO_ISOLATION is off, so nothing refuses file metadata changes: remove one of them"},
	} {
		c, _, err := Load([]string{"--", "/bin/x"}, stdioBase(tc.env...), baseFiles)
		if tc.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("%v: %v, want a refusal with %q", tc.env, err, tc.refusal)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", tc.env, err)
		} else if got := c.Resources[0].Upstream.StdioIsolationFileMetadata; got != tc.want {
			t.Errorf("%v: %q, want %q", tc.env, got, tc.want)
		}
	}
}

func TestIsolationDefaultsToAutoAndReadsEachPathWithItsWriteSuffix(t *testing.T) {
	c, _, err := Load([]string{"--", "/bin/x"}, stdioBase(), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	if c.Resources[0].Upstream.StdioIsolation != "auto" || c.Resources[0].Upstream.StdioIsolationPaths != nil {
		t.Fatalf("isolation %q, paths %v; want auto and none", c.Resources[0].Upstream.StdioIsolation, c.Resources[0].Upstream.StdioIsolationPaths)
	}
	if _, _, err = Load([]string{"--", "/bin/x"}, stdioBase("BYWARD_STDIO_ISOLATION_PATHS=/srv/a:rw/b"), baseFiles); err == nil {
		t.Fatal(":rw in the middle of a path was taken")
	}
	c, _, err = Load([]string{"--", "/bin/x"}, stdioBase("BYWARD_STDIO_ISOLATION=on", "BYWARD_STDIO_ISOLATION_PATHS=/ms-playwright, /dev/shm:rw"), baseFiles)
	if err != nil {
		t.Fatal(err)
	}
	want := []IsolationPath{{Path: "/ms-playwright"}, {Path: "/dev/shm", Write: true}}
	if c.Resources[0].Upstream.StdioIsolation != "on" || !slices.Equal(c.Resources[0].Upstream.StdioIsolationPaths, want) {
		t.Fatalf("isolation %q, paths %v; want on and %v", c.Resources[0].Upstream.StdioIsolation, c.Resources[0].Upstream.StdioIsolationPaths, want)
	}
}
