#!/bin/sh
# Table test for root-tests.sh with a fake go and a fake sudo (no network, no Docker, no root): the
# run passes only when the test passed, and fails on a skip, on a failure, on a test that did not
# run, on a refused sudo and on a failed build.
set -eu
unset CDPATH
here="$(cd "$(dirname "$0")" && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0
name=TestKeysOnAReadOnlyTmpfsWithMode1777Load

# The fake go "builds" the test binary: it copies $tmp/binary to the path after -o, or fails when
# there is none. The fake sudo records its arguments and runs them, or refuses when $tmp/nosudo exists.
mkdir "$tmp/bin"
cat > "$tmp/bin/go" <<'GO'
#!/bin/sh
[ "$1 $2 $3" = "test -c -o" ] || { echo "fake go: unexpected arguments: $*" >&2; exit 64; }
cp "$FAKE/binary" "$4"
GO
cat > "$tmp/bin/sudo" <<'SUDO'
#!/bin/sh
echo "$*" > "$FAKE/args"
[ ! -e "$FAKE/nosudo" ] || { echo "sudo: a password is required" >&2; exit 1; }
[ "$1" = -n ] || exit 64
shift
exec "$@"
SUDO
chmod +x "$tmp/bin/go" "$tmp/bin/sudo"

# binary OUTPUT EXIT: the test binary prints OUTPUT (printf %b), then exits EXIT.
binary() {
  printf '#!/bin/sh\nprintf "%%b" "%s"\nexit %s\n' "$1" "$2" > "$tmp/binary"
  chmod +x "$tmp/binary"
}

# check NAME WANT_EXIT WANT_OUTPUT
check() {
  code=0
  out=$(PATH="$tmp/bin:$PATH" FAKE="$tmp" sh "$here/root-tests.sh" 2>&1) || code=$?
  if [ "$code" -ne "$2" ] || ! printf '%s\n' "$out" | grep -Eq "$3"; then
    echo "FAIL $1: exit $code (want $2), output: $out"
    failures=$((failures + 1))
  fi
}

binary "--- PASS: $name (0.01s)\\\\nPASS\\\\n" 0
check "the test passed" 0 "$name passed as root"
grep -Eq -- "^-n .*/token\.test -test\.v .*-test\.run \^$name\\\$\$" "$tmp/args" || { echo "FAIL sudo's arguments: $(cat "$tmp/args")"; failures=$((failures + 1)); }
binary "--- SKIP: $name (0.00s)\\\\n    readonly_linux_test.go:21: mounting a tmpfs needs root\\\\nPASS\\\\n" 0
check "the test skipped" 1 "$name skipped"
binary "    --- SKIP: $name/check (0.00s)\\\\n--- PASS: $name (0.01s)\\\\nPASS\\\\n" 0
check "a subtest skipped" 1 "$name skipped"
binary "--- FAIL: $name (0.01s)\\\\nFAIL\\\\n" 1
check "the test failed" 1 'did not pass \(exit 1\)'
binary "--- PASS: $name (0.01s)\\\\npanic: in a cleanup\\\\n" 2
check "the binary failed after the test passed" 1 'did not pass \(exit 2\)'
binary "testing: warning: no tests to run\\\\nPASS\\\\n" 0
check "the test did not run" 1 'did not pass \(exit 0\)'
binary '' 0
check "the binary printed nothing" 1 'did not pass \(exit 0\)'
binary "--- PASS: ${name}Again (0.01s)\\\\nPASS\\\\n" 0
check "a longer name is not the test" 1 'did not pass \(exit 0\)'
binary "--- PASS: $name (0.01s)\\\\nPASS\\\\n" 0
: > "$tmp/nosudo"
check "sudo asks for a password" 1 'a password is required'
rm "$tmp/nosudo" "$tmp/binary"
check "the test does not build" 2 'did not build'

[ "$failures" -eq 0 ] || { echo "root-tests_test: $failures case(s) failed" >&2; exit 1; }
echo "root-tests_test: ok"
