#!/usr/bin/env bash
#
# mayhem/test.sh - run hstr's functional tests (built by mayhem/build.sh with normal flags):
#   1. upstream's Unity unit suite (test/src/test.c via test/src/test_runner.c) -> counts parsed
#      from Unity's "N Tests F Failures I Ignored" summary;
#   2. golden-output checks of the real `hstr` CLI in non-interactive mode over a fixed history,
#      favorites and blacklist: ranking, substring/keywords/regexp matching, raw view, favorites
#      view and blacklist dump. Each compares hstr's stdout with the expected text.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

OUT="$SRC/mayhem/out"
for b in hstr hstr-unit-tests; do
  if [ ! -x "$OUT/$b" ]; then
    echo "test.sh: $OUT/$b missing - run mayhem/build.sh first" >&2
    emit_ctrf "unity+hstr-cli" 0 1
    exit 1
  fi
done

work="$(mktemp -d "${TMPDIR:-/tmp}/hstr-test-XXXXXX")"
trap 'rm -rf "$work"' EXIT
passed=0; failed=0; skipped=0

# 1) Unity unit suite. It may write ~/.hstr_favorites etc., so it gets a private HOME.
mkdir -p "$work/unit"
unit_log="$(cd "$work/unit" && HOME="$work/unit" SHELL=/bin/bash "$OUT/hstr-unit-tests" 2>&1)"
echo "$unit_log" | grep -E ':(PASS|FAIL|IGNORE)' | sed 's/^/  unity: /'
summary="$(echo "$unit_log" | grep -E '^[0-9]+ Tests [0-9]+ Failures [0-9]+ Ignored' | tail -1)"
if [ -n "$summary" ]; then
  read -r ut _ uf _ ui _ <<<"$summary"
  passed=$(( passed + ut - uf - ui )); failed=$(( failed + uf )); skipped=$(( skipped + ui ))
  echo "unity: $summary"
else
  echo "unity: no summary line - suite did not run" >&2
  failed=$(( failed + 1 ))
fi

# 2) CLI golden tests.
home="$work/home"; mkdir -p "$home"
cat > "$work/history" <<'H'
#1700000000
ls -la
#1700000001
git status
cd /tmp
git log --oneline
ls -la
make -j8
git status
ls -la
Grep Foo bar.txt
H
printf 'ssh build-host\n# a comment\nmake -j8\n' > "$home/.hstr_favorites"
printf 'cd /tmp\n' > "$home/.hstr_blacklist"

# check <name> <expected stdout> <HSTR_CONFIG> <hstr args...>
check() {
  local name="$1" expected="$2" config="$3"; shift 3
  local got
  got="$(cd "$work" && env -u HISTFILE HOME="$home" HSTR_HISTFILE="$work/history" SHELL=/bin/bash \
         HSTR_TIOCSTI=n HSTR_CONFIG="$config" "$OUT/hstr" "$@" 2>/dev/null)"
  if [ "$got" == "$expected" ]; then
    echo "  PASS $name"; passed=$(( passed + 1 ))
  else
    echo "  FAIL $name"; echo "--- expected"; echo "$expected"; echo "--- got"; echo "$got"
    failed=$(( failed + 1 ))
  fi
}

check "ranking view" $'ls -la\ngit status\nGrep Foo bar.txt\ngit log --oneline\nmake -j8\ncd /tmp' "" -n
check "default pattern" $'git status\ngit log --oneline' "" -n git
check "keywords matching" 'ls -la' "keywords-matching" -n ls la
check "substring matching" 'ls -la' "substring-matching" -n "ls -"
check "regexp matching" 'git status' "regexp-matching" -n '^g.*s$'
check "regexp case-insensitive" 'Grep Foo bar.txt' "regexp-matching" -n grep
check "raw history view" $'Grep Foo bar.txt\nls -la\ngit status\nmake -j8\ngit log --oneline\ncd /tmp' "raw-history-view" -n
check "blacklist filters ranking" $'ls -la\ngit status\nGrep Foo bar.txt\ngit log --oneline\nmake -j8' "blacklist" -n
check "favorites view" $'ssh build-host\n# a comment\nmake -j8' "favorites-view" -n
check "favorites skip comments" $'ssh build-host\nmake -j8' "favorites-view,skip-favorites-comments" -n
check "blacklist dump" $'Command blacklist (1):\n  \'cd /tmp\'' "blacklist" -b
check "no match" '' "regexp-matching" -n 'zzz-no-such-command'

emit_ctrf "unity+hstr-cli" "$passed" "$failed" "$skipped"
