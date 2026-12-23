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
attacks nothing and sends nothing anywhere, unless you ask it to use a language
model (below).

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

### When Orange does not know the framework: let a model read it

If the report says that pages were not found, run it once with `--ask-model`:

```bash
cargo run --release -p orange-cli -- audit path/to/project --ask-model
```

**This sends code of the project to the model named in `model.toml`.** To keep
everything on your own machine, set up a local model first (below). The model
fills two plain text files in the results folder:

| File | For |
|------|-----|
| `guide.md` | how the project works: where its pages are, how addresses are built, what checks a login |
| `pages.yaml` | one entry per page: address, function, who may open it |

Read both, correct what is wrong (an AI can help you), and run Orange again.
Your version is always used and never written over. After a change in `guide.md`
run with `--ask-model` again, so that the pages are listed anew. After a change
in `pages.yaml` a plain audit is enough and asks no model.

The pages are then checked for problems twice. Orange follows the visitor's
values through the code by itself; `guide.md` tells it what the calls to the
framework do, in the part "What calls do". And the model reads the pages with the
highest risk, 200 in one run (`max_pages` in `model.toml`). A problem that only
the model names is never called "very likely real". The report lists the pages the
model did not read; answers are kept, so a second run goes on where the first one
stopped.

### See what a language model would be asked, and the price

This shows the questions and what the answers would cost. It sends nothing and
needs no key:

```bash
cargo run --release -p orange-cli -- audit path/to/project --dry-run
```

It writes these into the results folder. You may change the last two; Orange
uses your version and never writes over it:

| File | For |
|------|-----|
| `dry-run/` | one text file per question, exactly as it would be sent |
| `prompts/analyse.md` | what the model is told before it reads a page |
| `prompts/check.md` | what it is told when it looks at one of its claims again |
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

To keep all code on your own machine, install [Ollama](https://ollama.com) and
a model, and change these lines in the `model.toml` of the results folder:

```toml
use = "openai"
local_only = true      # Orange refuses everything that runs elsewhere
effort = "low"         # no long thinking; much faster

[openai]
model = "qwen3.5:9b"   # a name from `ollama list`
address = "http://localhost:11434/v1"
```

Ollama also offers models that run on its own servers (their names end in
`cloud`). With `local_only = true` Orange refuses those too.

On Bedrock, AWS keeps questions and answers of Opus 5.6 for 30 days unless your
account is cleared; Claude Opus 5.5 can run without that.

## Which projects can it check?

Orange is not built for one framework. The goal is any framework: a language
model reads how a project is put together and writes that into simple text files,
which you can correct. Orange's own engine then turns the code into the API spec
and looks for the problems. A new framework needs no new version of Orange.

With `--ask-model` Orange finds the pages, parameters and logins of PHP projects
in other frameworks, and looks for all these problems in them. This is what works
without a model:

| Project | Finds pages, parameters, login and roles | Looks for problems |
|---------|------------------------------------------|--------------------|
| PHP without a framework | yes | all: code and command execution (RCE), SQL injection, script injection (XSS), path traversal, unsafe deserialization, open redirects, other users' records (IDOR), broken access checks |
| CodeIgniter 3 | yes | broken access checks only |
| CodeIgniter 4, Laravel, Symfony, WordPress | only with `--ask-model` | only in PHP files that are pages of their own |
| Any other PHP framework | only with `--ask-model` | only in PHP files that are pages of their own |
| Other languages | not yet | no |

When Orange cannot read a project or a large part of it, the report says so under
**"What was not checked"**. The zeros in such a report do not mean safe.

CodeIgniter 3 was the first test case and gets no further special code. It now
serves to measure how well the model step reads a framework.

## State

- **Engine:** done for PHP without a framework. On the test shop it finds all 23
  seeded problems and flags none of the 30 safe look-alikes; each of the 23 was
  confirmed with a live request in Docker.
- **Connection to language models:** built for Amazon Bedrock, Anthropic,
  OpenAI-style services and models on your own machine. A local model has
  answered; the hosted services were tested only against a stand-in server.
- **A model reads the framework and the pages:** built, with `--ask-model`.
  Measured with a small free model (`qwen3.5:9b`) on one graphics card with 8 GB,
  comments taken out of the code first:

  | Sample app | Pages found | Of the pages listed, right | Parameters | Who may open |
  |------------|-------------|----------------------------|------------|--------------|
  | CodeIgniter 3, Orange's own reader switched off | 98% | 94% | 98% | 91% |
  | Slim 4, a framework Orange has no code for | 100% | 100% | 100% | 100% |

  Orange was improved with the help of both apps, so expect less on yours. The
  very first run on the Slim app gave 100%, 84%, 100% and 62%. Among the wrong
  answers are open pages that the model called protected: check `open_to` in
  `pages.yaml`.
  On two large real projects the same model found 97% of the page functions
  that Orange's own reader knows. Who may open a page was much weaker: in the
  larger comparison both gave the same answer for 73% of the pages.
- **Problems in those pages:** built. On two sample apps with 28 seeded problems,
  comments taken out of the code first:

  | | Found | Extra ones |
  |-|-------|------------|
  | Orange's engine alone | 27 of 28 | 0 |
  | Engine and a model on the same machine (`qwen3.5:35b`) | 28 of 28 | 8, of which 7 say only "possible" |

  Orange was improved with the help of these apps too, so expect less on yours.
  On a first large real project, engine and the same model named 607 likely
  problems, 487 of them script injection (XSS). Nobody has checked them by hand
  yet, so many may be false or the same place counted for several pages.
  The report names the model that was asked. Orange never shows the comments
  in the code to the model that looks for problems: a comment that said "this is
  safe" had made it keep quiet.

The full plan, decisions and results are in [docs/PLAN.md](docs/PLAN.md).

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
| `orange eval fixtures` | scores Orange against the known answers of the fixtures; with `--ask-model --settings FILE` it scores the pages a model finds |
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

- Frameworks: see "Which projects can it check?". Only PHP can be read.
- In pages found by a model, a call that `guide.md` does not explain, or explains
  wrongly, can hide a problem or invent one.
- CodeIgniter 3: when a settings file is missing from the copy, a warning says
  what Orange assumed.
- Guards are read from session checks, credential checks, functions and
  includes. A check Orange cannot read gives `auth.required: unknown`; name it
  in `orange.toml`.
- IDOR findings always need a person: without the LLM layer Orange cannot tell
  whether a record belongs to the user.
- Without a model, class methods and method calls are not followed; `match` is not
  read as a front-controller dispatch.
- `.htaccess` deny rules are honoured as Apache would; on nginx those files are
  reachable.
- A model is asked only with `--ask-model`; `orange scan` never asks one.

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
