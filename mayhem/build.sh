#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Out-of-tree CMake build dirs live under build/, which upstream's .gitignore already ignores, so
# `git clean -ffdX` removes their configure state (SPEC 6.2 item 16).
FUZZ_DIR="$SRC/build/mayhem-fuzz"
TEST_DIR="$SRC/build/mayhem-test"
OUT="$SRC/build/mayhem-out"
mkdir -p "$OUT"

# Common configure: GTK3 default, no VTE (terminal widget) and no translations, upstream's shared
# fmt/spdlog. Configure regenerates src/ct/icons.gresource.cc and the metainfo xml (both gitignored).
CT_CMAKE=(-GNinja -DCMAKE_BUILD_TYPE=Release -DUSE_VTE=OFF -DUSE_NLS=OFF -DUSE_SHARED_FMT_SPDLOG=ON)

# 1) The project itself, sanitized and SanCov-instrumented (fuzzer-no-link), DWARF 3.
FUZZ_CFLAGS="$SANITIZER_FLAGS ${SANITIZER_FLAGS:+-fsanitize=fuzzer-no-link} $DEBUG_FLAGS"
cmake -S "$SRC" -B "$FUZZ_DIR" "${CT_CMAKE[@]}" -DBUILD_TESTING=OFF \
      -DCMAKE_C_FLAGS="$FUZZ_CFLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_CFLAGS"
cmake --build "$FUZZ_DIR" -j"$MAYHEM_JOBS" --target cherrytree_shared 7za_static

# 2) The importer harnesses (fuzzer + standalone reproducer each).
PKGS="gtkmm-3.0 gtksourceview-4 glibmm-2.4 pangomm-1.4 gspell-1 libxml++-2.6 libxml-2.0 sqlite3 libcurl uchardet fribidi fmt spdlog"
read -r -a PKG_CFLAGS <<<"$(pkg-config --cflags $PKGS)"
read -r -a PKG_LIBS <<<"$(pkg-config --libs $PKGS)"
# Same definitions upstream's CMakeLists.txt adds for this configuration (they change class layouts).
DEFS=(-DSHARED_FMT_SPDLOG -DSPDLOG_FMT_EXTERNAL -DSPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_DEBUG -DHAVE_GSPELL)
INC=(-I"$SRC" -I"$SRC/src/ct" -I"$FUZZ_DIR" -I"$FUZZ_DIR/src/ct")
LIBS=("$FUZZ_DIR/src/ct/libcherrytree_shared.a" "$FUZZ_DIR/src/7za/lib7za_static.a" "${PKG_LIBS[@]}" -lpthread)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
i=0
for t in html md zim tomboy plaintext rednotebook notecase trees leo; do
  i=$((i + 1))
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -DCT_IMPORTER=$i "${DEFS[@]}" "${INC[@]}" "${PKG_CFLAGS[@]}" \
       -c "$SRC/mayhem/harnesses/fuzz_import.cc" -o "$OUT/fuzz_import_$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz_import_$t.o" "$OUT/lsan_off.o" \
       "${LIBS[@]}" -o "$SRC/build/fuzz_import_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz_import_$t.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" \
       "${LIBS[@]}" -o "$SRC/build/fuzz_import_$t-standalone"
done
# File-input variants (no LLVMFuzzerTestOneInput) for the importers whose parser crashes on so many
# trivial inputs that libFuzzer cannot complete Mayhem's 5-iteration sanity check (see the harness):
# rednotebook/notecase on an empty file, trees on any Mempad input with fewer than two NULs, leo on
# any <v> element without a t attribute.
for t in rednotebook notecase trees leo; do
  case $t in rednotebook) i=6 ;; notecase) i=7 ;; trees) i=8 ;; leo) i=9 ;; esac
  $CXX -std=c++17 $SANITIZER_FLAGS $DEBUG_FLAGS -DCT_IMPORTER=$i -DCT_FILE_MAIN "${DEFS[@]}" "${INC[@]}" \
       "${PKG_CFLAGS[@]}" -c "$SRC/mayhem/harnesses/fuzz_import.cc" -o "$OUT/import_${t}_file.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/import_${t}_file.o" "$OUT/lsan_off.o" "${LIBS[@]}" \
       -o "$SRC/build/import_${t}_file"
done

# 3) Upstream's own unit tests (run_tests_no_x), NORMAL flags, against Debian's googletest.
cmake -S "$SRC" -B "$TEST_DIR" "${CT_CMAKE[@]}" -DBUILD_TESTING=ON -DAUTO_RUN_TESTING=OFF \
      -DUSE_SHARED_GTEST_GMOCK=ON -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$TEST_DIR" -j"$MAYHEM_JOBS" --target run_tests_no_x
