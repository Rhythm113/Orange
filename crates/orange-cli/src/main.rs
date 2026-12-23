/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The `orange` command (PLAN 4.5). Exit codes: 0 done, 1 bad usage or
 * input, 2 the model gave no answer, 3 internal
 * error, 4 `orange eval` found a regression against its baseline.
 * Everything a person reads goes to stderr; stdout carries only what was
 * asked for (the schema, a graph dump, an eval report).
 */

mod audit;
mod dryrun;
mod eval;
mod githead;
mod judging;
mod modelpages;
mod scan;
mod userfiles;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use dryrun::ModelError;
use eval::EvalError;
use modelpages::{PagesError, Wish};
use orange_llm::settings::ProviderKind;

/// Formats of `orange graph --dump` (D40).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DumpFormat {
    Dot,
    Json,
}

const EXIT_USAGE: u8 = 1;
const EXIT_NO_ANSWER: u8 = 2;
const EXIT_INTERNAL: u8 = 3;
/// `orange eval --baseline`: a number is worse than the baseline (D57).
const EXIT_REGRESSION: u8 = 4;

#[derive(Debug, Parser)]
#[command(
    name = "orange",
    version,
    about = "Static analyser that turns source code into a security test plan"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Which model, when it is not the one in model.toml.
#[derive(Debug, Clone, Default, Args)]
pub struct ModelArgs {
    /// bedrock, anthropic, or openai (any OpenAI-style address)
    #[arg(long, value_parser = parse_provider)]
    provider: Option<ProviderKind>,
    /// Model id, as the service writes it
    #[arg(long, value_name = "ID")]
    model: Option<String>,
}

fn parse_provider(text: &str) -> Result<ProviderKind, String> {
    ProviderKind::parse(text).ok_or_else(|| "use bedrock, anthropic or openai".to_string())
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a project and write a report in plain words (start here)
    Audit {
        /// Folder of the project to check
        dir: PathBuf,
        /// Folder for the results (default: orange-out/<project name>)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Open the report in the browser when done
        #[arg(long)]
        open: bool,
        /// Folder inside DIR that URLs start from (default: found automatically)
        #[arg(long, value_name = "DIR")]
        web_root: Option<String>,
        /// Show what a model would be asked and what it would cost; sends nothing
        #[arg(long)]
        dry_run: bool,
        /// Let a model read the framework and list the pages. Sends code of the
        /// project to the model in model.toml
        #[arg(long, conflicts_with = "dry_run")]
        ask_model: bool,
        /// Use only the pages a model found, also for a framework Orange reads itself
        #[arg(long)]
        model_only: bool,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// Test your key and model with one tiny question (sends no project code)
    CheckModel {
        /// A model.toml to use (default: the one Orange ships with)
        #[arg(long, value_name = "FILE")]
        settings: Option<PathBuf>,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// Scan a project and write openapi.yaml and orange-plan.yaml
    Scan {
        /// Root folder of the project to scan
        dir: PathBuf,
        /// Folder the two files are written to
        #[arg(long, default_value = "orange-out")]
        out: PathBuf,
        /// Use the graph only; never call an LLM
        #[arg(long)]
        no_llm: bool,
        /// Folder inside DIR that URLs start from (default: found automatically)
        #[arg(long, value_name = "DIR")]
        web_root: Option<String>,
        /// Also read vendor/ and node_modules/
        #[arg(long)]
        include_vendor: bool,
        /// Print, for every source file, whether it is an endpoint and why not
        #[arg(long)]
        explain: bool,
    },
    /// Dump the code graph of a project (files, functions, routes, guards, roles, sinks)
    Graph {
        /// Root folder of the project
        dir: PathBuf,
        /// Output format
        #[arg(long, value_enum, default_value = "dot")]
        dump: DumpFormat,
        /// Write the dump to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        /// Folder inside DIR that URLs start from (default: found automatically)
        #[arg(long, value_name = "DIR")]
        web_root: Option<String>,
        /// Also read vendor/ and node_modules/
        #[arg(long)]
        include_vendor: bool,
    },
    /// Score the plans of fixture apps against their expected.yaml
    Eval {
        /// A fixture app, or a folder of them (each with an expected.yaml)
        dir: PathBuf,
        /// Fail with exit code 4 when a number is worse than this baseline
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write this run's numbers as the new baseline
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        /// Print the report as JSON instead of a table
        #[arg(long)]
        json: bool,
        /// Score the pages a model finds, without the framework packs. The
        /// comments in the code are not shown to it
        #[arg(long)]
        ask_model: bool,
        /// A model.toml for --ask-model
        #[arg(long, value_name = "FILE", requires = "ask_model")]
        settings: Option<PathBuf>,
        /// Folder for guide.md, pages.yaml and the answers of the model
        #[arg(long, default_value = "orange-out/eval")]
        out: PathBuf,
        /// Score with the guide.md and pages.yaml that are in this folder,
        /// one folder per app; no model is asked
        #[arg(long, value_name = "FOLDER", conflicts_with = "ask_model")]
        lists: Option<PathBuf>,
    },
    /// Print the JSON Schema of orange-plan.yaml
    Schema {
        /// Write the schema to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn pages_failed(error: &PagesError) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(match error {
        PagesError::Model(ModelError::NoAnswer(_)) => EXIT_NO_ANSWER,
        PagesError::Scan(e) if !e.is_usage() => EXIT_INTERNAL,
        _ => EXIT_USAGE,
    })
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            /* --help and --version arrive here too and are not errors. */
            let code = if error.use_stderr() { EXIT_USAGE } else { 0 };
            let _ = error.print();
            return ExitCode::from(code);
        }
    };

    match cli.command {
        Command::Audit {
            dir,
            out,
            open,
            web_root,
            dry_run,
            ask_model,
            model_only,
            model,
        } => {
            let mut options = scan::Options {
                out: out.unwrap_or_else(|| audit::default_out(&dir)),
                root: dir,
                web_root,
                include_vendor: false,
                explain: false,
                quiet: true,
                pages: None,
            };
            let wish = Wish {
                ask: ask_model,
                model_only,
                args: model,
                ..Wish::default()
            };
            options.pages = match modelpages::prepare(&options, &wish) {
                Ok(pages) => pages,
                Err(error) => return pages_failed(&error),
            };
            match audit::run(&options, &wish) {
                Ok(done) => {
                    eprintln!("{}", done.summary);
                    eprintln!("  report: {}", done.report.display());
                    if open && !audit::open(&done.report) {
                        eprintln!("  could not open a browser; open the report file yourself");
                    }
                    if dry_run {
                        match dryrun::run(&options, &done.outcome, &wish) {
                            Ok(text) => eprintln!("{text}"),
                            Err(error) => {
                                eprintln!("error: {error}");
                                return ExitCode::from(EXIT_USAGE);
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => pages_failed(&error),
            }
        }
        Command::CheckModel { settings, model } => match dryrun::check_model(settings, &model) {
            Ok(text) => {
                eprintln!("{text}");
                ExitCode::SUCCESS
            }
            Err(dryrun::ModelError::NoAnswer(text)) => {
                eprintln!("no answer: {text}");
                ExitCode::from(EXIT_NO_ANSWER)
            }
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::from(EXIT_USAGE)
            }
        },
        Command::Scan {
            dir,
            out,
            no_llm,
            web_root,
            include_vendor,
            explain,
        } => {
            if !no_llm {
                eprintln!("note: a scan does not ask a model yet; running as --no-llm");
            }
            let options = scan::Options {
                root: dir,
                out: out.clone(),
                web_root,
                include_vendor,
                explain,
                quiet: false,
                pages: None,
            };
            match scan::run(&options) {
                Ok(summary) => {
                    eprintln!(
                        "scanned {} file(s), {} warning(s), {} endpoint(s); wrote {}",
                        summary.files_scanned,
                        summary.warnings,
                        summary.endpoints,
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("error: {error}");
                    ExitCode::from(if error.is_usage() {
                        EXIT_USAGE
                    } else {
                        EXIT_INTERNAL
                    })
                }
            }
        }
        Command::Graph {
            dir,
            dump,
            out,
            web_root,
            include_vendor,
        } => {
            let options = scan::Options {
                root: dir,
                /* Nothing is written; the default output folder is only
                 * skipped by the walk, as in `orange scan`. */
                out: PathBuf::from("orange-out"),
                web_root,
                include_vendor,
                explain: false,
                quiet: false,
                pages: None,
            };
            let outcome = match scan::analyse(&options) {
                Ok(outcome) => outcome,
                Err(error) => {
                    eprintln!("error: {error}");
                    return ExitCode::from(if error.is_usage() {
                        EXIT_USAGE
                    } else {
                        EXIT_INTERNAL
                    });
                }
            };
            let text = match dump {
                DumpFormat::Dot => outcome.graph.to_dot(),
                DumpFormat::Json => outcome.graph.to_json(),
            };
            eprintln!(
                "graph: {} node(s), {} edge(s)",
                outcome.graph.node_count(),
                outcome.graph.edge_count()
            );
            match out {
                None => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Some(path) => match std::fs::write(&path, text) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("error: cannot write {}: {error}", path.display());
                        ExitCode::from(EXIT_USAGE)
                    }
                },
            }
        }
        Command::Eval {
            dir,
            baseline,
            write_baseline,
            json,
            ask_model,
            settings,
            out,
            lists,
        } => {
            let settings = match settings.map(std::fs::read_to_string).transpose() {
                Ok(settings) => settings,
                Err(error) => {
                    eprintln!("error: cannot read the settings: {error}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let model = ask_model.then(|| {
                let wish = Wish {
                    ask: true,
                    model_only: true,
                    settings,
                    hide_comments: true,
                    ..Wish::default()
                };
                (wish, out)
            });
            let model = model.or_else(|| {
                let wish = Wish {
                    model_only: true,
                    ..Wish::default()
                };
                lists.map(|lists| (wish, lists))
            });
            let report = match eval::run(&dir, model.as_ref()) {
                Ok(report) => report,
                Err(EvalError::Pages(error)) => return pages_failed(&error),
                Err(error) => {
                    eprintln!("error: {error}");
                    return ExitCode::from(if error.is_usage() {
                        EXIT_USAGE
                    } else {
                        EXIT_INTERNAL
                    });
                }
            };
            if json {
                print!("{}", eval::baseline_text(&report));
            } else {
                print!("{}", eval::render(&report));
            }
            if let Some(path) = write_baseline
                && let Err(error) = std::fs::write(&path, eval::baseline_text(&report))
            {
                eprintln!("error: cannot write {}: {error}", path.display());
                return ExitCode::from(EXIT_USAGE);
            }
            if let Some(path) = baseline {
                let base = match eval::read_baseline(&path) {
                    Ok(base) => base,
                    Err(error) => {
                        eprintln!("error: {error}");
                        return ExitCode::from(EXIT_USAGE);
                    }
                };
                let worse = eval::regressions(&report, &base);
                if !worse.is_empty() {
                    for line in &worse {
                        eprintln!("regression: {line}");
                    }
                    return ExitCode::from(EXIT_REGRESSION);
                }
                eprintln!("eval: no regression against {}", path.display());
            }
            ExitCode::SUCCESS
        }
        Command::Schema { out } => {
            let text = orange_core::emit::plan_json_schema_text();
            match out {
                None => {
                    print!("{text}");
                    ExitCode::SUCCESS
                }
                Some(path) => match std::fs::write(&path, text) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("error: cannot write {}: {error}", path.display());
                        ExitCode::from(EXIT_USAGE)
                    }
                },
            }
        }
    }
}
