#!/usr/bin/env bash
#
# mayhem/build.sh - build hstr's fuzz targets and its unit-test suite.
#
# hstr is a single C program (src/*.c, linked against readline + ncursesw). Upstream's autotools
# build only compiles those sources (src/Makefile.am); we compile the same list directly so the
# sanitizer/debug flags reach every object without generating autotools files into the tree.
#
#   mayhem/out/fuzz/*.o        hstr sources with $SANITIZER_FLAGS $DEBUG_FLAGS
#   mayhem/out/hstr-*          file-input fuzz targets (mayhem/harnesses/hstr_cli_fuzz.c, one per mode)
#   mayhem/out/hstr            plain hstr CLI, normal flags      (for test.sh)
#   mayhem/out/hstr-unit-tests upstream's Unity suite, normal flags (test/hstr-unit-tests.pro)
#
# All outputs live in mayhem/out/ (gitignored by mayhem/.gitignore), so a re-run rebuilds in place.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT/fuzz" "$OUT/test"

SOURCES="hashset hstr_curses hstr_history hstr_utils hstr_favorites hstr_blacklist hstr_regexp hstr_selection radixsort hstr"
LIBS="-lreadline -lncursesw -ltinfo -lm -lpthread -lutil"
STD="-std=gnu99"

# history_ranking_function() (src/hstr_history.c:43) casts log(0) = -inf to long for the first
# occurrence of EVERY history line, so UBSan's float-cast-overflow check fires on any non-empty
# history and would turn every input into the same "crash". Likewise hstr_regexp_match()
# (src/hstr_regexp.c:41) reads HstrRegexp.caseSensitive, which nothing initializes (Hstr is malloc'ed
# and hstr_regexp_init() leaves the field alone), so UBSan's bool check fires on every regexp-mode
# search. Only these two checks are relaxed; ASan and the rest of UBSan stay on and halting.
# (Empty SANITIZER_FLAGS -> no sanitizers, nothing to relax.)
if [ -n "$SANITIZER_FLAGS" ]; then SANITIZER_FLAGS="$SANITIZER_FLAGS -fno-sanitize=float-cast-overflow,bool"; fi

# 1) hstr itself, sanitized + DWARF 3 (the fuzzed code).
pids=()
for s in $SOURCES; do
  $CC $STD $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -Isrc/include -c "src/$s.c" -o "$OUT/fuzz/$s.o" &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/fuzz/lsan_off.o"

# 2) One file-input target per harness mode (hstr_main() exit()s, so no libFuzzer in-process entry).
build_target() {
  local name="$1" mode="$2"
  $CC $STD $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -Isrc/include -DHSTR_FUZZ_MODE="$mode" \
    mayhem/harnesses/hstr_cli_fuzz.c "$OUT"/fuzz/*.o $LIBS -o "$OUT/$name"
}
build_target hstr-zsh-history 1
build_target hstr-bash-search 2
build_target hstr-favorites 3
build_target hstr-tui 4

# 3) Test oracle with the project's NORMAL flags: the plain CLI and upstream's Unity unit tests.
for s in $SOURCES main; do
  $CC $STD -O2 $COVERAGE_FLAGS -Isrc/include -c "src/$s.c" -o "$OUT/test/$s.o"
done
objs=""; for s in $SOURCES main; do objs="$objs $OUT/test/$s.o"; done
$CC $COVERAGE_FLAGS $objs $LIBS -o "$OUT/hstr"

# The unit build defines HSTR_TESTS_UNIT for every hstr source, as test/hstr-unit-tests.pro does.
uobjs=""
for s in $SOURCES; do
  $CC $STD -O2 $COVERAGE_FLAGS -DHSTR_TESTS_UNIT -Isrc/include -c "src/$s.c" -o "$OUT/test/unit_$s.o"
  uobjs="$uobjs $OUT/test/unit_$s.o"
done
$CC $STD -O2 $COVERAGE_FLAGS -DHSTR_TESTS_UNIT -Itest -Itest/unity/src/c -Isrc/include \
  test/src/test.c test/unity/src/c/unity.c test/src/test_runner.c $uobjs $LIBS -o "$OUT/hstr-unit-tests"

echo "build.sh: built $(ls "$OUT" | grep -c '^hstr') binaries in $OUT"
