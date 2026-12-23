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
#   names   no framework is named in Rust code (D68, D72): what Orange knows
#           about a framework belongs in files a person can edit
#   openapi scan the fixture apps and check each openapi.yaml with the
#           second validator, redocly lint (D17); needs node and npm, and
#           installs the pinned @redocly/cli into target/tools on first use
#   eval    score the fixture apps against their expected.yaml and fail
#           when a number is worse than eval/baseline.json (D57)
#   proofs  run the shop fixture in Docker and send one proof request per
#           seeded issue (D48); needs Docker Desktop running; not in all
#   all     build fmt lint test text names openapi eval (default)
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

stage_eval() {
  cargo run -q --locked -p orange-cli -- eval fixtures --baseline eval/baseline.json 2>&1 | grep -vE '^note: '
  [ "${PIPESTATUS[0]}" -eq 0 ] || return 1
  # Apps in classes, with the guide and the page list a local model wrote once.
  # No model is asked, so this measures the engine alone.
  cargo run -q --locked -p orange-cli -- eval fixtures --lists eval/lists --baseline eval/baseline-lists.json 2>&1 | grep -vE '^note: '
  return "${PIPESTATUS[0]}"
}

stage_proofs() {
  bash fixtures/php-plain/shop/docker/proofs.sh
}

# Fixture apps whose openapi.yaml must pass redocly lint (AC1.5).
OPENAPI_FIXTURES="fixtures/php-plain/shop fixtures/php-codeigniter3/campus"

stage_openapi() {
  local tools="target/tools/redocly" out="target/tools/openapi-check" cli fixture name
  cli="$tools/node_modules/@redocly/cli/bin/cli.js"
  command -v node >/dev/null 2>&1 || { echo "ci: node not found (needed by the openapi stage)" >&2; return 1; }
  # Reinstall only when the pinned lock file changed. No install scripts run.
  if [ ! -f "$cli" ] || ! cmp -s ci/redocly/package-lock.json "$tools/package-lock.json"; then
    mkdir -p "$tools"
    cp ci/redocly/package.json ci/redocly/package-lock.json "$tools/"
    npm ci --prefix "$tools" --ignore-scripts --no-audit --no-fund
  fi
  cargo build --locked -p orange-cli
  rm -rf "$out"
  for fixture in $OPENAPI_FIXTURES; do
    name="$(echo "$fixture" | tr '/' '_')"
    cargo run -q --locked -p orange-cli -- scan "$fixture" --out "$out/$name" --no-llm 2>/dev/null
  done
  # Pages from a page list, as a model or a person writes it; no model is asked.
  mkdir -p "$out/list"
  cp fixtures/php-slim/lists/pages.yaml "$out/list/"
  cargo run -q --locked -p orange-cli -- audit fixtures/php-slim/workshop --out "$out/list" >/dev/null 2>&1
  [ "$(grep -c '^  /' "$out/list/openapi.yaml")" -gt 0 ] || { echo "ci: no pages from the page list" >&2; return 1; }
  REDOCLY_TELEMETRY=off REDOCLY_SUPPRESS_NOTIFICATIONS=true REDOCLY_SUPPRESS_UPDATE_NOTICE=true DO_NOT_TRACK=1 NO_COLOR=1 \
    node "$cli" lint --config ci/redocly/redocly.yaml --format stylish "$out"/*/openapi.yaml
}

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

FRAMEWORKS='laravel|lumen|artisan|symfony|wordpress|codeigniter|ci3|drupal|joomla|yii2?|cakephp|zend|laminas|phalcon|fuelphp|magento|django|flask|fastapi|rails|sinatra|spring|struts|expressjs|express|nestjs|nextjs|aspnet|slim|flight|leaf|kohana'

# The names in one file, as "line: text". A name counts as a word of its own.
framework_names() {
  grep -niE "(^|[^a-z0-9])($FRAMEWORKS)([^a-z0-9]|\$)" "$1"
}

stage_names() {
  local bad=0 file probe
  # The check must be able to fail: a planted name has to be found.
  probe="$(mktemp)"
  printf 'fn read_%s_routes() {}\n' "djan""go" > "$probe"
  if ! framework_names "$probe" >/dev/null; then
    echo "ci: the framework name check finds nothing" >&2
    bad=1
  fi
  rm -f "$probe"
  while IFS= read -r file; do
    case "$file" in
      # Written before the change of plan and frozen; Phase 5 replaces them.
      crates/orange-lang/src/framework.rs|crates/orange-lang/src/php/mod.rs) continue ;;
      crates/orange-lang/src/php/mvc.rs|crates/orange-lang/src/php/facts/fw.rs) continue ;;
      crates/orange-cli/tests/audit.rs|crates/orange-cli/tests/codeigniter3.rs) continue ;;
    esac
    [ -f "$file" ] || continue
    if framework_names "$file"; then
      echo "ci: a framework is named in $file" >&2
      bad=1
    fi
  done < <(git ls-files --cached --others --exclude-standard -- '*.rs')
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
    names) stage_names ;;
    openapi) stage_openapi ;;
    eval) stage_eval ;;
    proofs) stage_proofs ;;
    all) for s in build fmt lint test text names openapi eval; do run_stage "$s"; done ;;
    *) echo "ci: unknown stage '$1'" >&2; exit 1 ;;
  esac
}

[ "$#" -gt 0 ] || set -- all
for stage in "$@"; do run_stage "$stage"; done
echo "== ci: ok"
