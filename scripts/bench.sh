#!/bin/sh
# Compares the hot-path benchmarks of two revisions (ADR-0024 §10; docs/maintainers/benchmarks.md).
#
#   mise run bench [OLD [NEW]]
#
# OLD defaults to origin/main; NEW to the working tree, uncommitted changes included. Each package's
# test binary is built once per revision, then the two run in turn, BENCH_COUNT rounds (default 10),
# so drift on the machine falls on both. benchstat compares them. The outputs and the table go to
# BENCH_OUT (default build/bench); the table, with the revisions and the Go version, also to
# $GITHUB_STEP_SUMMARY when set.
#
# Not a failure, reported and exit 0: OLD and NEW are the same commit, or OLD cannot build a
# package's benchmarks or lacks some of them (a revision before they were added).
set -eu

old_ref=${1:-origin/main}
new_ref=${2:-}
count=${BENCH_COUNT:-10}
pkgs=${BENCH_PKGS:-./internal/token/ ./internal/denylist/ ./internal/upstream/relay/ ./internal/assertion/ ./internal/ratelimit/ ./internal/logging/}
filter=${BENCH_FILTER:-.}

root=$(git rev-parse --show-toplevel)
cd "$root"
out=${BENCH_OUT:-build/bench}
mkdir -p "$out"
summary="$out/summary.md"
: >"$summary"

note() {
	printf '%s\n' "$*" | tee -a "$summary"
}

# As scripts/conformance/run.sh appends its summary.
finish() {
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
		cat "$summary" >>"$GITHUB_STEP_SUMMARY"
	fi
}

old=$(git rev-parse --verify --quiet "$old_ref^{commit}") || { echo "bench: $old_ref is not a commit" >&2; exit 2; }
if [ -n "$new_ref" ]; then
	new=$(git rev-parse --verify --quiet "$new_ref^{commit}") || { echo "bench: $new_ref is not a commit" >&2; exit 2; }
	new_label="$new_ref ($new)"
else
	new=""
	new_label="the working tree (HEAD $(git rev-parse HEAD), uncommitted changes included)"
fi

note "## Benchmarks: $old_ref against ${new_ref:-the working tree}"
note ""
if [ "$old" = "$new" ]; then
	note "No change since $old: nothing to compare."
	finish
	exit 0
fi
note "- old: $old_ref ($old)"
note "- new: $new_label"
note "- $(go version), $count rounds, packages: $pkgs"
note ""

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/old" "$tmp/bin"
git archive "$old" | tar -x -C "$tmp/old"
if [ -n "$new" ]; then
	mkdir "$tmp/new"
	git archive "$new" | tar -x -C "$tmp/new"
	new_dir="$tmp/new"
else
	new_dir="$root"
fi

# build SIDE DIR PKG N: the package's test binary at $tmp/bin/SIDE-N.test. A package without test
# files builds none, and go test -c still exits 0: that fails here.
build() {
	(cd "$2" && go test -c -o "$tmp/bin/$1-$4.test" "$3") >"$tmp/build-$1-$4.log" 2>&1 && [ -e "$tmp/bin/$1-$4.test" ]
}

# list BIN: the benchmarks the binary has that match the filter, one per line.
list() {
	"$1" -test.list "^Benchmark" | grep '^Benchmark' | grep -E -- "$filter" || true
}

n=0
runnable=""
for p in $pkgs; do
	n=$((n + 1))
	if ! build new "$new_dir" "$p" "$n"; then
		cat "$tmp/build-new-$n.log" >&2
		note "bench: the new revision cannot build $p's benchmarks" >&2
		finish
		exit 1
	fi
	if ! build old "$tmp/old" "$p" "$n"; then
		note "- old cannot build $p's benchmarks (it may predate them): only new is measured there."
		touch "$tmp/bin/old-$n.missing"
	else
		list "$tmp/bin/old-$n.test" | sort >"$tmp/old.list"
		list "$tmp/bin/new-$n.test" | sort >"$tmp/new.list"
		missing=$(comm -13 "$tmp/old.list" "$tmp/new.list")
		if [ -n "$missing" ]; then
			note "- old lacks $(echo "$missing" | tr '\n' ' ')in $p: only new is measured there."
		fi
	fi
	runnable="$runnable $n:$p"
done

# run SIDE DIR N PKG: one round of the package's benchmarks, appended to SIDE.txt. The binary runs
# in the package's directory, as go test runs it.
run() {
	[ -e "$tmp/bin/$1-$3.missing" ] && return 0
	(cd "$2/$4" && "$tmp/bin/$1-$3.test" -test.run '^$' -test.bench "$filter" -test.benchmem -test.count 1 -test.timeout 10m) >>"$out/$1.txt"
}

: >"$out/old.txt"
: >"$out/new.txt"
i=0
while [ "$i" -lt "$count" ]; do
	i=$((i + 1))
	for e in $runnable; do
		k=${e%%:*}
		p=${e#*:}
		# The order flips every round.
		if [ $((i % 2)) -eq 1 ]; then
			run old "$tmp/old" "$k" "$p"
			run new "$new_dir" "$k" "$p"
		else
			run new "$new_dir" "$k" "$p"
			run old "$tmp/old" "$k" "$p"
		fi
	done
	echo "bench: round $i of $count done" >&2
done

benchstat old="$out/old.txt" new="$out/new.txt" >"$out/benchstat.txt"
note ""
note '```text'
tee -a "$summary" <"$out/benchstat.txt"
note '```'
finish
