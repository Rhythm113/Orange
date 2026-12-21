#!/usr/bin/env bash
# Orange - static analyser (Part 1): source code to a YAML test plan
# Author: Rhythm113
#
# CI stages. The same script runs locally (Git Bash on Windows, bash on
# Linux) and in any hosted CI later, so "it passed CI" means the same
# thing everywhere (PLAN 8, 9).
#
# usage: ci/ci.sh [STAGE...]
#   build   compile every crate and every test, with the locked versions
#   fmt     check formatting (cargo fmt --check)
#   lint    clippy on everything, warnings are errors
#   test    the whole test suite
#   text    every tracked or new file is ASCII and LF only (fixtures and
#           vendored files excepted)
#   all     build fmt lint test text (default)
#
# environment:
#   CARGO_HOME  used to find cargo when it is not on PATH
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v cargo >/dev/null 2>&1; then
  if [ -n "${CARGO_HOME:-}" ]; then
    if command -v cygpath >/dev/null 2>&1; then
      PATH="$(cygpath -u "$CARGO_HOME")/bin:$PATH"
    else
      PATH="$CARGO_HOME/bin:$PATH"
    fi
    export PATH
  fi
fi
command -v cargo >/dev/null 2>&1 || { echo "ci: cargo not found; set CARGO_HOME or PATH" >&2; exit 1; }

stage_build() { cargo build --workspace --all-targets --locked; }
stage_fmt() { cargo fmt --all -- --check; }
stage_lint() { cargo clippy --workspace --all-targets --locked -- -D warnings; }
stage_test() { cargo test --workspace --locked; }

# Fixtures are scanned byte for byte and vendored files are not ours to
# change, so both are left out of the text check.
stage_text() {
  local bad=0 file
  while IFS= read -r file; do
    case "$file" in
      fixtures/*|schemas/openapi-3.1-schema-*.json) continue ;;
    esac
    [ -f "$file" ] || continue
    if ! perl -ne 'exit 1 if /[^\x00-\x7F]/' "$file"; then
      echo "ci: non-ASCII character in $file" >&2
      bad=1
    fi
    if ! perl -ne 'exit 1 if /\r/' "$file"; then
      echo "ci: CRLF line ending in $file" >&2
      bad=1
    fi
  done < <(git ls-files --cached --others --exclude-standard)
  return "$bad"
}

run_stage() {
  echo "== ci: $1"
  case "$1" in
    build) stage_build ;;
    fmt) stage_fmt ;;
    lint) stage_lint ;;
    test) stage_test ;;
    text) stage_text ;;
    all) for s in build fmt lint test text; do run_stage "$s"; done ;;
    *) echo "ci: unknown stage '$1'" >&2; exit 1 ;;
  esac
}

[ "$#" -gt 0 ] || set -- all
for stage in "$@"; do run_stage "$stage"; done
echo "== ci: ok"
