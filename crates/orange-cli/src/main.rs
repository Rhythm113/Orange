/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The `orange` command (PLAN 4.5). Exit codes: 0 done, 1 bad usage or
 * input, 2 finished with unresolved items (from Phase 6), 3 internal
 * error. Everything a person reads goes to stderr; stdout carries only
 * what was asked for (the schema).
 */

mod githead;
mod scan;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

const EXIT_USAGE: u8 = 1;
const EXIT_INTERNAL: u8 = 3;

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

#[derive(Debug, Subcommand)]
enum Command {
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
    /// Print the JSON Schema of orange-plan.yaml
    Schema {
        /// Write the schema to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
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
        Command::Scan {
            dir,
            out,
            no_llm,
            web_root,
            include_vendor,
            explain,
        } => {
            if !no_llm && !orange_llm::is_built() {
                eprintln!(
                    "note: the LLM layer (prompts {}) is not built yet; running as --no-llm",
                    orange_llm::PROMPT_VERSION
                );
            }
            let options = scan::Options {
                root: dir,
                out: out.clone(),
                web_root,
                include_vendor,
                explain,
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
