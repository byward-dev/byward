#!/bin/sh
# Table test for bench.sh with stub `go` and `benchstat` first on PATH (no build, no benchmark run).
# The stub `go test -c` writes a stub test binary for a package whose directory holds a `benches`
# file, which lists its benchmarks; it fails for any other, and for `notests` exits 0 and writes
# none, as Go does for a package without test files. The binary records which tree it came from,
# and its arguments and directory, each time it runs. Each case runs in its own git repository: OLD
# is its first commit, NEW its working tree, or a second commit when the case names one.
set -eu
# shellcheck disable=SC1091 # clean-env.sh is linted on its own
. "$(dirname "$0")/clean-env.sh" # an empty environment and no git config (GIT_DIR, GIT_ATTR_SOURCE, CDPATH, ...)
script="$(cd "$(dirname "$0")" && pwd)/bench.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

mkdir -p "$tmp/bin"
cat >"$tmp/bin/go" <<EOF
#!/bin/sh
case "\$1" in
version) echo "go version stub"; exit 0 ;;
test) ;; # test -c -o OUT PKG
*) exit 1 ;;
esac
out=\$4
pkg=\$5
[ -f "\$pkg/benches" ] || { echo "no package \$pkg" >&2; exit 1; }
[ "\$(cat "\$pkg/benches")" != notests ] || { echo "?   \$pkg [no test files]"; exit 0; }
{
  echo '#!/bin/sh'
  echo "tree=\$(cat tree)"
  echo "benches='\$(cat "\$pkg/benches")'"
  cat "$tmp/binary"
} >"\$out"
chmod +x "\$out"
EOF
cat >"$tmp/binary" <<EOF
if [ "\$1" = -test.list ]; then
  for b in \$benches; do echo "\$b"; done
  exit 0
fi
echo "\$tree" >>"$tmp/ran"
echo "\$* in \$(pwd)" >>"$tmp/args"
for b in \$benches; do echo "\$b 1 5 ns/op"; done
EOF
printf '#!/bin/sh\necho "benchstat $*"\n' >"$tmp/bin/benchstat"
chmod +x "$tmp/bin/go" "$tmp/bin/benchstat"

# case name | OLD's benches ("-" for none) | NEW's benches ("-" for none) | args | want exit |
# want output (grep -E patterns, ;-separated, each required) | want runs (old/new, in order, ;-separated) |
# every binary run's arguments and directory must match (grep -E, optional)
# second_commit=1 commits NEW too and leaves a third tree, wt, in the working tree.
second_commit=
run() {
  repo="$tmp/repo-$1"
  mkdir -p "$repo/p"
  echo old >"$repo/tree"
  [ "$2" = - ] || echo "$2" >"$repo/p/benches"
  git -C "$repo" init -q && git -C "$repo" add -A && git -C "$repo" commit -qm old
  echo new >"$repo/tree"
  rm -f "$repo/p/benches"
  [ "$3" = - ] || echo "$3" >"$repo/p/benches"
  if [ -n "$second_commit" ]; then
    git -C "$repo" add -A && git -C "$repo" commit -qm new
    echo wt >"$repo/tree"
  fi
  : >"$tmp/ran"
  : >"$tmp/args"
  : >"$tmp/summary"
  set +e
  # shellcheck disable=SC2086 # $4 is the word list of arguments
  out=$(cd "$repo" && PATH="$tmp/bin:$PATH" BENCH_PKGS=./p/ BENCH_COUNT=3 GITHUB_STEP_SUMMARY="$tmp/summary" sh "$script" $4 2>&1)
  code=$?
  set -e
  ran=$(tr '\n' ';' <"$tmp/ran" | sed 's/;$//')
  missing=""
  old_ifs=$IFS
  IFS=';'
  for want in $6; do
    printf '%s\n' "$out" | grep -Eq "$want" || missing="$missing [$want]"
    [ "$code" -ne 0 ] || grep -Eq "$want" "$tmp/summary" || missing="$missing [summary: $want]"
  done
  IFS=$old_ifs
  if [ -n "${8:-}" ] && grep -Ev -- "$8" "$tmp/args" | grep -q .; then
    missing="$missing [every run: $8; got $(tr '\n' ';' <"$tmp/args")]"
  fi
  if [ "$code" -ne "$5" ] || [ -n "$missing" ] || [ "$ran" != "$7" ]; then
    echo "FAIL $1: exit $code (want $5), missing$missing, ran [$ran] (want [$7]), output: $out"
    failures=$((failures + 1))
  fi
}

alternating="old;new;new;old;old;new"
run both-build-and-run-in-turn "BenchmarkA" "BenchmarkA" "HEAD" 0 'old: HEAD \(;benchstat old=build/bench/old.txt new=build/bench/new.txt' "$alternating" \
  "^-test.run \\^\\\$ -test.bench \\. -test.benchmem -test.count 1 -test.timeout 10m in .*/p\$"
second_commit=1
run new-commit-is-measured-not-the-working-tree "BenchmarkA" "BenchmarkA" "HEAD~1 HEAD" 0 'new: HEAD \(' "$alternating"
second_commit=
run old-without-test-files-is-reported notests "BenchmarkA" "HEAD" 0 "old cannot build ./p/'s benchmarks" "new;new;new"
run new-without-test-files-fails "BenchmarkA" notests "HEAD" 1 "the new revision cannot build ./p/'s benchmarks" ""
run not-a-commit-as-new-is-refused "BenchmarkA" "BenchmarkA" "HEAD nosuch" 2 'nosuch is not a commit' ""
run old-lacks-a-benchmark-and-says-so "BenchmarkA" "BenchmarkA BenchmarkB" "HEAD" 0 'old lacks BenchmarkB in ./p/' "$alternating"
run old-cannot-build-and-only-new-runs - "BenchmarkA" "HEAD" 0 "old cannot build ./p/'s benchmarks;benchstat" "new;new;new"
run new-cannot-build-and-fails "BenchmarkA" - "HEAD" 1 "the new revision cannot build ./p/'s benchmarks" ""
run the-same-commit-compares-nothing "BenchmarkA" "BenchmarkA" "HEAD HEAD" 0 'No change since [0-9a-f]{40}: nothing to compare' ""
run not-a-commit-is-refused "BenchmarkA" "BenchmarkA" "nosuch" 2 'nosuch is not a commit' ""

clean_env_git_dir_row || failures=$((failures + 1))

if [ "$failures" -ne 0 ]; then
  echo "bench_test: $failures failed"
  exit 1
fi
echo "bench_test: ok"
