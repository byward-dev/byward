# shellcheck shell=sh
# clean-env.sh: sourced first by every shell test that builds git fixtures, as
#   . "$(dirname "$0")/clean-env.sh"
# It re-runs the test in an empty environment, PATH and TMPDIR only. git, the shell and grep
# read many variables a developer or a git hook may have set: GIT_DIR, GIT_WORK_TREE and
# GIT_INDEX_FILE from a hook would point the fixtures' git at the developer's own repository, to
# commit, tag or reset there (#717, #718); CDPATH makes cd print the directory, which
# $(cd ... && pwd) would capture. Nor may the fixtures' git read the developer's config files
# (hooks, excludes, signing, a default branch name).
#
# clean_env_git_dir_row is the row each such test runs once: it pins that the re-run holds.

[ "${CLEAN_ENV:-}" = 1 ] ||
  exec env -i CLEAN_ENV=1 ${CLEAN_ENV_NESTED+CLEAN_ENV_NESTED="$CLEAN_ENV_NESTED"} PATH="$PATH" ${TMPDIR+TMPDIR="$TMPDIR"} sh "$0" "$@"

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 HOME=/dev/null XDG_CONFIG_HOME=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

# clean_env_git_dir_row: the fixtures' git reads no config file, and the test, run again with GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE naming
# a throwaway repository, must pass and leave that repository unchanged. A hook in a linked
# worktree gets GIT_DIR and an absolute GIT_INDEX_FILE; a caller may add GIT_WORK_TREE. The
# repository tracks a file, so its index exists, as a hook's does: a leaked GIT_INDEX_FILE then
# feeds the fixtures' commits. It prints a FAIL line and returns 1 when either does not hold; the
# run it starts skips this row.
clean_env_git_dir_row() {
  [ -z "${CLEAN_ENV_NESTED:-}" ] || return 0
  clean_env_d=$(mktemp -d)
  # Outside any repository, git reads only the system and global config files: there must be none.
  # The ceiling keeps git from finding a repository the temp directory sits in (a TMPDIR inside a
  # checkout), whose own config is no fixture's concern.
  clean_env_cfg=$(cd "$clean_env_d" && GIT_CEILING_DIRECTORIES=$(dirname "$clean_env_d") git config --list --show-origin)
  if [ -n "$clean_env_cfg" ]; then
    echo "FAIL git-dir: the fixtures' git reads config files:"
    echo "$clean_env_cfg"
    rm -rf "$clean_env_d"
    return 1
  fi
  git init -q "$clean_env_d/hooked" && echo x >"$clean_env_d/hooked/f" &&
    git -C "$clean_env_d/hooked" add f && git -C "$clean_env_d/hooked" commit -q -m base
  clean_env_before=$(cd "$clean_env_d/hooked" && find . -type f -exec cksum {} + | sort)
  if ! clean_env_out=$(env -i CLEAN_ENV_NESTED=1 PATH="$PATH" ${TMPDIR+TMPDIR="$TMPDIR"} \
    GIT_DIR="$clean_env_d/hooked/.git" GIT_WORK_TREE="$clean_env_d/hooked" GIT_INDEX_FILE="$clean_env_d/hooked/.git/index" \
    sh "$0" 2>&1); then
    echo "FAIL git-dir: the test failed under a hook's GIT_DIR:"
    echo "$clean_env_out"
    rm -rf "$clean_env_d"
    return 1
  fi
  clean_env_after=$(cd "$clean_env_d/hooked" && find . -type f -exec cksum {} + | sort)
  if [ "$clean_env_before" != "$clean_env_after" ]; then
    echo "FAIL git-dir: the test changed the repository a hook's GIT_DIR names (cksum length path, before then after):"
    printf '%s\n' "$clean_env_before" >"$clean_env_d/before"
    printf '%s\n' "$clean_env_after" >"$clean_env_d/after"
    diff "$clean_env_d/before" "$clean_env_d/after" | grep '^[<>]' || true
    rm -rf "$clean_env_d"
    return 1
  fi
  rm -rf "$clean_env_d"
}
