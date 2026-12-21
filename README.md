<!--
  Orange - static analyser (Part 1): source code to a YAML test plan
  Author: Rhythm113
-->
# Orange (Part 1)

Orange is an internal security testing tool. Part 1, this repository, reads a
project's source code and writes two files:

- `openapi.yaml` - every endpoint it found, as OpenAPI 3.1
- `orange-plan.yaml` - per endpoint: roles, candidate issues with evidence as
  `file:line`, confidence, origin, and typed checks for Part 2 to run

Part 2 (not here) runs against the server and verifies each candidate.

## State

Phase 0 of 10 is done: the workspace, the plan and OpenAPI types, the JSON Schema
of the plan, and `orange scan`, which today parses PHP files and writes both
files with no endpoints. Route extraction is Phase 1. The full plan, decisions
and results are in [docs/PLAN.md](docs/PLAN.md).

## Quick start

Needs the Rust toolchain named in `rust-toolchain.toml` and a C compiler.

```bash
cargo run -p orange-cli -- scan fixtures/php-smoke --out orange-out --no-llm
```

```bash
cargo run -p orange-cli -- schema
```

```bash
bash ci/ci.sh all
```

## Known limits today

- No endpoints, roles beyond the two built-in ones, or candidates are found yet.
- Only `.php` files are read.
- There is no LLM layer; every scan runs as `--no-llm`.

## Layout

| Path | What |
|------|------|
| `crates/orange-core` | plan and OpenAPI types, ids, YAML writer |
| `crates/orange-lang` | language packs behind one trait (tree-sitter) |
| `crates/orange-graph` | code graph and analysis (from Phase 2) |
| `crates/orange-llm` | LLM layer (from Phase 5) |
| `crates/orange-cli` | the `orange` command |
| `schemas/` | JSON Schema of the plan, vendored OpenAPI 3.1 schema |
| `fixtures/` | projects the tests scan |
| `ci/ci.sh` | the CI stages, also run locally |
