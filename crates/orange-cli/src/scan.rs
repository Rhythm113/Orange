/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange scan`: walk the project, parse what the language packs read,
 * run the graph stage and write the two output files (PLAN 2, 4.5).
 *
 * The scanned project is untrusted input and is only read. The walk is
 * sorted and the outputs carry no timestamp and no absolute path, so two
 * runs on the same input give the same bytes. A file that cannot be read
 * or parsed fully is a warning and the scan goes on; a limit that is hit
 * is an error, never a silent cut.
 */

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use orange_core::emit::{self, EmitError};
use orange_core::ir::SourceFile;
use orange_core::openapi::{OpenApi, OpenApiError};
use orange_core::plan::{Generator, Plan, Run, RunMode};
use orange_lang::{LangError, LanguagePack};

/// More files than this in one scan is refused. The largest repositories
/// Orange is meant for are far below it.
const MAX_FILES: usize = 200_000;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("{0} is not a folder")]
    NotAFolder(PathBuf),
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the project has more than {MAX_FILES} files; scan a sub-folder")]
    TooManyFiles,
    #[error(transparent)]
    OpenApi(#[from] OpenApiError),
    #[error(transparent)]
    Emit(#[from] EmitError),
}

impl ScanError {
    /// True when the user can fix it by changing what they passed in.
    pub fn is_usage(&self) -> bool {
        matches!(
            self,
            ScanError::NotAFolder(_) | ScanError::Io { .. } | ScanError::TooManyFiles
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub files_scanned: u32,
    pub warnings: u32,
    pub endpoints: usize,
}

pub fn run(root: &Path, out: &Path) -> Result<Summary, ScanError> {
    if !root.is_dir() {
        return Err(ScanError::NotAFolder(root.to_path_buf()));
    }
    let packs = orange_lang::all_packs();
    let skip = fs::canonicalize(out).ok();
    let paths = walk(root, skip.as_deref())?;

    let mut files = Vec::new();
    let mut warnings: u32 = 0;
    let mut packs_used = BTreeSet::new();

    for relative in paths {
        let Some(pack) = pack_for(&packs, &relative) else {
            continue;
        };
        let full = root.join(&relative);
        let source = match fs::read(&full) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("warning: {relative}: cannot read: {error}");
                warnings += 1;
                continue;
            }
        };
        match pack.parse(&source) {
            Ok(parsed) => {
                if let Some(line) = parsed.error_line {
                    eprintln!(
                        "warning: {relative}:{line}: syntax error, the file was read in part"
                    );
                    warnings += 1;
                }
                packs_used.insert(pack.name().to_string());
                files.push(SourceFile {
                    path: relative,
                    pack: pack.name().to_string(),
                    error_line: parsed.error_line,
                });
            }
            Err(error @ (LangError::TooLarge(_) | LangError::ParseAborted)) => {
                eprintln!("warning: {relative}: skipped: {error}");
                warnings += 1;
            }
            Err(error @ LangError::Grammar(_)) => {
                /* A build problem, not a property of the scanned file. */
                eprintln!("warning: {relative}: skipped: {error}");
                warnings += 1;
            }
        }
    }

    let analysis = orange_graph::analyse(&files);
    let mut plan = Plan {
        schema_version: orange_core::SCHEMA_VERSION.to_string(),
        generator: Generator {
            name: orange_core::GENERATOR_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            prompt_version: None,
        },
        run: Run {
            mode: RunMode::NoLlm,
            root: ".".to_string(),
            commit: crate::githead::short_head(root),
            packs: packs_used.into_iter().collect(),
            files_scanned: u32::try_from(files.len()).unwrap_or(u32::MAX),
            warnings,
            llm: None,
        },
        roles: analysis.roles,
        endpoints: analysis.endpoints,
    };
    plan.normalize();

    let api = OpenApi::from_plan("Orange scan", &plan, None)?;
    emit::write_outputs(out, &plan, &api)?;

    Ok(Summary {
        files_scanned: plan.run.files_scanned,
        warnings,
        endpoints: plan.endpoints.len(),
    })
}

fn pack_for<'a>(
    packs: &'a [Box<dyn LanguagePack>],
    relative: &str,
) -> Option<&'a dyn LanguagePack> {
    let extension = Path::new(relative)
        .extension()?
        .to_str()?
        .to_ascii_lowercase();
    packs
        .iter()
        .find(|pack| pack.extensions().contains(&extension.as_str()))
        .map(|pack| pack.as_ref())
}

/// Every file under `root`, as paths relative to it with forward slashes,
/// in sorted order. Folders whose name starts with a dot are skipped (.git,
/// editor folders), and so is the output folder when it lies inside the
/// project. Links are not followed.
fn walk(root: &Path, skip: Option<&Path>) -> Result<Vec<String>, ScanError> {
    let mut found = Vec::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];

    while let Some((folder, prefix)) = pending.pop() {
        let entries = fs::read_dir(&folder).map_err(|source| ScanError::Io {
            path: folder.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| ScanError::Io {
                path: folder.clone(),
                source,
            })?;
            let Ok(name) = entry.file_name().into_string() else {
                eprintln!(
                    "warning: {}: skipped, the name is not valid Unicode",
                    entry.path().display()
                );
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };

            if kind.is_dir() {
                let is_output = skip
                    .is_some_and(|skip| fs::canonicalize(entry.path()).is_ok_and(|p| p == skip));
                if !name.starts_with('.') && !is_output {
                    pending.push((entry.path(), relative));
                }
            } else if kind.is_file() {
                found.push(relative);
                if found.len() > MAX_FILES {
                    return Err(ScanError::TooManyFiles);
                }
            }
        }
    }

    found.sort();
    Ok(found)
}
