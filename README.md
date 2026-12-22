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

## Use it (no programming needed)

On Windows, in this folder:

1. Drag the project folder you want to check onto `orange.cmd`
   (or double-click `orange.cmd` and paste the folder path).
2. Wait a few seconds. The report opens in your browser.
3. Read it from the top: what was found, where, what it means, how to fix it.

The first run builds Orange, which takes a few minutes and needs Rust (see
"For developers"). Orange only reads the project: it changes nothing in it,
attacks nothing and sends nothing anywhere.

The report always counts every kind of problem, "Running code on the server
(RCE)" first, even when the count is zero. If it says **"What was not
checked"**, take that seriously: no findings there does not mean safe.

On Linux or macOS, or from a terminal:

```bash
cargo run --release -p orange-cli -- audit path/to/project --open
```

Results go to `orange-out/<project name>/`:

| File | For |
|------|-----|
| `report.html` | people: the findings in plain words |
| `orange-plan.yaml` | tools: every finding with its evidence and checks |
| `openapi.yaml` | tools: every page and parameter found |

### See what a language model would be asked, and the price

Later Orange will also ask a language model. You can already see every question
and what the answers would cost. This sends nothing and needs no key:

```bash
cargo run --release -p orange-cli -- audit path/to/project --dry-run
```

It writes these into the results folder. You may change the last two; Orange
uses your version and never writes over it:

| File | For |
|------|-----|
| `dry-run/` | one text file per question, exactly as it would be sent |
| `prompts/analyse.md` | the instructions for the model |
| `model.toml` | which model, the token budget, prices |

Passwords and keys in the code are replaced by `<REDACTED:...>`. That is best
effort: look into `dry-run/` before you let any code leave your machine.

To test your access to a model with one tiny question that holds no code of a
project (it costs about a cent or less):

```bash
cargo run --release -p orange-cli -- check-model
```

The default is Claude Opus 5.6 on Amazon Bedrock. It needs the environment
variables `AWS_REGION` and `AWS_BEARER_TOKEN_BEDROCK` (a Bedrock API key), or
your usual AWS sign-in. Never write a key into a file of Orange. `--provider
anthropic` uses `ANTHROPIC_API_KEY`; `--provider openai` works with any service
that speaks the OpenAI chat format, also a model on your own machine, whose
address you write into `model.toml`.

On Bedrock, AWS keeps questions and answers of Opus 5.6 for 30 days unless your
account is cleared; Claude Opus 5.5 can run without that.

## State

Phases 0 to 3 and 3b are done: for plain PHP projects (no framework) Orange
finds every page, its parameters, its login and role checks, and these
problems: code and command execution (RCE), SQL injection, script injection
(XSS), path traversal, unsafe deserialization, open redirects, access to other
users' records (IDOR) and broken access checks. On the test shop it finds all
23 seeded problems and flags none of the 30 safe look-alikes, and each of the
23 was confirmed with a live request in Docker.

For CodeIgniter 3, Orange also finds every page with its address, parameters
and login and role checks, and the broken access checks; the other problems are
not looked for there yet, and the report says so. Other frameworks are only
named.

The connection to language models is built (Amazon Bedrock, Anthropic,
OpenAI-style services and local models), but an audit does not use it yet, and
it has been tested only against a stand-in server.

Next, a language model will read the framework of a project and write down what
it learned in simple text files that you can change, so a new framework needs no
new version of Orange. The full plan, decisions and
results are in [docs/PLAN.md](docs/PLAN.md).

## For developers

Needs the Rust toolchain named in `rust-toolchain.toml` and a C compiler. The
`openapi` stage also needs Node 22.13 or later and npm; `proofs` needs Docker.
On Windows, one word does each job:

| Command | What it does |
|---------|--------------|
| `dev fix` | formats the code and rewrites the generated schema |
| `dev quick` | format check, lint and tests |
| `dev check` | every CI stage; run this before a commit |
| `dev proofs` | starts the test shop in Docker and proves every finding |
| `dev release` | builds the `orange.exe` that `orange.cmd` uses |

In PowerShell write `.\dev check`. On Linux and macOS use `bash ci/ci.sh` with
a stage name (`all` when none is given).

The other commands of `orange`:

| Command | What it does |
|---------|--------------|
| `orange scan DIR --out OUT` | only the two YAML files; `--explain` says for every file why it is a page or not |
| `orange graph DIR --dump dot` | the code graph, as DOT or JSON |
| `orange eval fixtures` | scores Orange against the known answers of the fixtures |
| `orange schema` | the JSON Schema of `orange-plan.yaml` |

Without `--web-root`, the scan root is the web root, unless it has no PHP file
of its own and exactly one of `public/`, `public_html/`, `htdocs/`, `www/`
does. `scan --include-vendor` reads `vendor/` and `node_modules/` too.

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

- Plain PHP and CodeIgniter 3 only, until the model step exists; on another app Orange finds only the standalone PHP
  files, and the report says so.
- CodeIgniter 3: SQL injection, command execution, script injection and the
  other data-flow problems are not looked for yet (Phase 6). When a settings
  file is missing from the copy, a warning says what Orange assumed.
- Guards are read from session checks, credential checks, functions and
  includes. A check Orange cannot read gives `auth.required: unknown`; name it
  in `orange.toml`.
- IDOR findings always need a person: without the LLM layer Orange cannot tell
  whether a record belongs to the user.
- Class methods and method calls are not followed; `match` is not read as a
  front-controller dispatch.
- `.htaccess` deny rules are honoured as Apache would; on nginx those files are
  reachable.
- No audit asks a model yet; every scan runs as `--no-llm`.

## Layout

| Path | What |
|------|------|
| `crates/orange-core` | plan and OpenAPI types, ids, YAML writer |
| `crates/orange-lang` | language packs behind one trait (tree-sitter) |
| `crates/orange-graph` | code graph, access rules and findings |
| `crates/orange-llm` | the connection to language models |
| `prompts/`, `model.toml` | what a model is told, and which one; made to be changed |
| `crates/orange-cli` | the `orange` command |
| `schemas/` | JSON Schema of the plan, vendored OpenAPI 3.1 schema |
| `fixtures/` | projects the tests scan |
| `ci/ci.sh` | the CI stages, also run locally |
| `orange.cmd`, `dev.cmd` | the Windows shortcuts for using and developing Orange |
