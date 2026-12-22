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

Phase 2 of 10 is done: for plain PHP projects (no framework), `orange scan`
finds every endpoint, its methods, parameters, login and role checks, and
writes them to both files. It follows includes and functions, understands
front controllers (`index.php?page=x`), and skips include-only files, guarded
files, folders a `.htaccess` denies, and `vendor/` and `node_modules/`. Each
endpoint says whether it needs a login, which roles pass, and through which
guards; five access-control rules (BAC-1 to BAC-5) report broken checks.
Injection findings come in Phase 3. The full plan, decisions and results are in
[docs/PLAN.md](docs/PLAN.md).

## Quick start

Needs the Rust toolchain named in `rust-toolchain.toml` and a C compiler. The
`openapi` CI stage also needs Node 22.13 or later and npm.

```bash
cargo run -p orange-cli -- scan fixtures/php-plain/shop --out orange-out --no-llm
```

```bash
cargo run -p orange-cli -- scan path/to/project --web-root public --out orange-out --no-llm
```

```bash
cargo run -p orange-cli -- graph fixtures/php-plain/shop --dump dot --out shop.dot
```

```bash
cargo run -p orange-cli -- schema
```

```bash
bash ci/ci.sh all
```

Without `--web-root`, the scan root is the web root, unless it has no PHP file
of its own and exactly one of `public/`, `public_html/`, `htdocs/`, `www/`
does. `--include-vendor` reads `vendor/` and `node_modules/` too. `--explain`
prints, for every source file, whether it is an endpoint and why not.

An optional `orange.toml` in the scan root names roles and guard functions
that the heuristics cannot read:

```toml
[[roles]]
name = "manager"
implies = ["staff"]

[[guards]]
function = "must_be_staff"
kind = "role"            # authn or role
roles = ["staff"]
```

## Known limits today

- Plain PHP only. Framework routing (CodeIgniter, Laravel) and Python and
  JavaScript come in later phases; on a framework app this pack finds only the
  standalone PHP files.
- Guards are read from session checks, credential checks, functions and
  includes. A check Orange cannot read gives `auth.required: unknown`; name it
  in `orange.toml`. Ownership checks are Phase 3.
- Only access-control candidates so far; injection classes are Phase 3.
- Class methods and method calls are not followed; `match` is not read as a
  front-controller dispatch.
- `.htaccess` deny rules are honoured as Apache would; on nginx those files are
  reachable.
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
