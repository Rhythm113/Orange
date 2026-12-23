/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange scan`: walk the project, hand each language pack its files,
 * run the graph stage and write the two output files (PLAN 2, 4.5).
 *
 * The scanned project is untrusted input and is only read. The walk is
 * sorted and the outputs carry no timestamp and no absolute path, so two
 * runs on the same input give the same bytes. A file that cannot be read
 * or parsed fully is a warning and the scan goes on; a limit that is hit
 * is an error, never a silent cut.
 *
 * Folders skipped: names starting with a dot, the output folder, and
 * vendor/ and node_modules/ unless --include-vendor (D18). The web root
 * comes from --web-root or is found as D19 says.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use orange_core::config::{CONFIG_FILE, Config, ConfigError, MAX_CONFIG_BYTES};
use orange_core::emit::{self, EmitError};
use orange_core::ir::{CodeModel, Diagnostic, Route, Severity, SourceFile};
use orange_core::openapi::{OpenApi, OpenApiError};
use orange_core::outline::Outline;
use orange_core::plan::{Confidence, DecidedBy, Generator, Origin, Plan, Run, RunMode};
use orange_graph::bac::OTHER_ADDRESS;
use orange_graph::opinion::{self, MadeSafe};
use orange_lang::framework::{self, Detected};
use orange_lang::{MAX_SOURCE_BYTES, Project, ProjectFile};
use orange_llm::code::code_model;
use orange_llm::follow::Language;
use orange_llm::{discover, pagelist};

use crate::modelpages::ModelPages;

/// More files than this in one scan is refused. The largest repositories
/// Orange is meant for are far below it.
const MAX_FILES: usize = 200_000;

/// Folders of third-party code, skipped by default (D18).
const VENDOR_DIRS: [&str; 2] = ["vendor", "node_modules"];

/// Folders tried as the web root when the scan root has no PHP file of
/// its own (D19).
const WEB_ROOT_CANDIDATES: [&str; 4] = ["public", "public_html", "htdocs", "www"];

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("{0} is not a folder")]
    NotAFolder(PathBuf),
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("the project has more than {MAX_FILES} files; scan a sub-folder")]
    TooManyFiles,
    #[error("--web-root {0}: give a folder inside the scan root, as a relative path")]
    BadWebRoot(String),
    #[error(transparent)]
    Config(#[from] ConfigError),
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
            ScanError::NotAFolder(_)
                | ScanError::Io { .. }
                | ScanError::TooManyFiles
                | ScanError::BadWebRoot(_)
                | ScanError::Config(_)
        )
    }
}

/// A finished analysis, before anything is written.
#[derive(Debug)]
pub struct Outcome {
    pub plan: Plan,
    pub graph: orange_graph::CodeGraph,
    pub warnings: u32,
    /// Functions, calls and includes, for cutting out the code of a page.
    pub model: CodeModel,
    /// The `.env` files of the project. Their values are secrets (PLAN 7.9).
    pub env_files: Vec<String>,
    /// Files with code in a language Orange cannot read, by language.
    pub other_code: BTreeMap<&'static str, usize>,
    /// Values the engine followed to a dangerous call and found made safe.
    pub made_safe: Vec<MadeSafe>,
    /// Pages that came from pages.yaml.
    pub found_by_model: usize,
    /// The frameworks found (D62), read by a pack or not.
    pub frameworks: Vec<Framework>,
}

/// A framework found in the project, for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framework {
    pub title: String,
    /// A pack read it; otherwise it was only recognised (D64).
    pub read: bool,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub root: PathBuf,
    pub out: PathBuf,
    pub web_root: Option<String>,
    pub include_vendor: bool,
    /// Print one verdict line per parsed file on stderr.
    pub explain: bool,
    /// Leave out the notes and warnings; the plan still counts them.
    pub quiet: bool,
    /// Pages from pages.yaml, found with the help of a model (Phase 5).
    pub pages: Option<ModelPages>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub files_scanned: u32,
    pub warnings: u32,
    pub endpoints: usize,
}

/// The code no framework pack reads, for the model jobs.
#[derive(Debug)]
pub struct Sources {
    pub paths: BTreeSet<String>,
    pub outline: Outline,
    pub env_files: Vec<String>,
}

/// Tests are not pages, and a model takes their classes for pages.
fn is_test(path: &str) -> bool {
    let folders = path.rsplit_once('/').map_or("", |(f, _)| f);
    folders
        .split('/')
        .any(|f| f.eq_ignore_ascii_case("test") || f.eq_ignore_ascii_case("tests"))
}

/// `model_only` leaves the framework packs out.
pub fn sources(options: &Options, model_only: bool) -> Result<Sources, ScanError> {
    let root = options.root.as_path();
    if !root.is_dir() {
        return Err(ScanError::NotAFolder(root.to_path_buf()));
    }
    let skip = fs::canonicalize(&options.out).ok();
    let paths = walk(root, skip.as_deref(), options.include_vendor)?;
    let paths: BTreeSet<String> = paths.into_iter().collect();
    let apps = framework::detect(&paths);
    let free = |p: &str| model_only || !apps.iter().any(|a| a.claims(p));
    let mut outline = Outline::default();
    for pack in orange_lang::all_packs() {
        if pack.is_framework() {
            continue;
        }
        let own = paths
            .iter()
            .filter(|p| free(p) && !is_test(p) && has_extension(p, pack.extensions()));
        for file in read_files(root, own.map(String::as_str), &mut Vec::new()) {
            if let Some(part) = pack.outline(&file.path, &file.source) {
                outline.extend(part);
            }
        }
    }
    Ok(Sources {
        env_files: env_files(&paths),
        paths,
        outline,
    })
}

/// What the functions of the languages themselves do.
pub fn catalogue() -> Option<&'static dyn orange_lang::taint::Catalogue> {
    orange_lang::all_packs().iter().find_map(|p| p.catalogue())
}

/// The source without its comments (D82), or as it is when no pack reads
/// this kind of file.
pub fn without_comments(path: &str, source: Vec<u8>) -> Vec<u8> {
    orange_lang::all_packs()
        .iter()
        .filter(|p| has_extension(path, p.extensions()))
        .find_map(|p| p.without_comments(&source))
        .unwrap_or(source)
}

fn env_files<'p>(paths: impl IntoIterator<Item = &'p String>) -> Vec<String> {
    paths
        .into_iter()
        .filter(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with(".env")))
        .cloned()
        .collect()
}

/// `orange scan`: analyse and write both files.
pub fn run(options: &Options) -> Result<Summary, ScanError> {
    let outcome = analyse(options)?;
    let api = OpenApi::from_plan("Orange scan", &outcome.plan, None)?;
    emit::write_outputs(&options.out, &outcome.plan, &api)?;
    Ok(Summary {
        files_scanned: outcome.plan.run.files_scanned,
        warnings: outcome.warnings,
        endpoints: outcome.plan.endpoints.len(),
    })
}

/// Reads `orange.toml` from the scan root, if there is one (D46).
fn load_config(root: &Path) -> Result<Config, ScanError> {
    let path = root.join(CONFIG_FILE);
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_CONFIG_BYTES as u64 {
                return Err(ConfigError::TooLarge(
                    usize::try_from(meta.len()).unwrap_or(usize::MAX),
                )
                .into());
            }
            let text = fs::read_to_string(&path).map_err(|source| ScanError::Io {
                path: path.clone(),
                source,
            })?;
            Ok(Config::parse(&text)?)
        }
        _ => Ok(Config::default()),
    }
}

/// Walks, parses and analyses the project; writes nothing.
pub fn analyse(options: &Options) -> Result<Outcome, ScanError> {
    let root = options.root.as_path();
    if !root.is_dir() {
        return Err(ScanError::NotAFolder(root.to_path_buf()));
    }
    let config = load_config(root)?;
    let explicit_web_root = options
        .web_root
        .as_deref()
        .map(|w| check_web_root(root, w))
        .transpose()?;

    let skip = fs::canonicalize(&options.out).ok();
    let paths = walk(root, skip.as_deref(), options.include_vendor)?;
    let all_paths: BTreeSet<String> = paths.iter().cloned().collect();

    let mut warnings: u32 = 0;
    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut files: Vec<SourceFile> = Vec::new();
    let mut routes: Vec<Route> = Vec::new();
    let mut model = CodeModel::default();
    let mut packs_used = BTreeSet::new();
    let mut web_root_used: Option<String> = None;

    /* The harness: find the frameworks, then run each framework pack once
     * per app on that app's files, and the other packs on the rest. */
    let mut apps = framework::detect(&all_paths);
    if let Some(found) = &options.pages {
        /* What the model read, no framework pack reads again. */
        apps.retain(|a| a.profile.pack.is_some() && !found.model_only);
    }
    if !options.quiet {
        for app in &apps {
            let place = if app.base.is_empty() { "." } else { app.base };
            eprintln!("note: {place}: this is {}", app.profile.title);
        }
    }
    let packs = orange_lang::all_packs();
    let mut runs: Vec<(&dyn orange_lang::LanguagePack, Option<Detected<'_>>)> = Vec::new();
    for pack in &packs {
        if pack.is_framework() {
            runs.extend(
                apps.iter()
                    .filter(|a| a.profile.pack.as_deref() == Some(pack.name()))
                    .map(|a| (pack.as_ref(), Some(*a))),
            );
        } else {
            runs.push((pack.as_ref(), None));
        }
    }

    for (pack, app) in runs {
        let of_language: Vec<&String> = paths
            .iter()
            .filter(|p| has_extension(p, pack.extensions()))
            .collect();
        let own: Vec<&String> = of_language
            .iter()
            .copied()
            .filter(|p| match &app {
                Some(app) => app.reads(p),
                None => {
                    !apps.iter().any(|a| a.claims(p))
                        && !options.pages.as_ref().is_some_and(|m| m.takes(p))
                }
            })
            .collect();
        if own.is_empty() {
            continue;
        }
        let web_root = if pack.uses_web_root() {
            let chosen = match &explicit_web_root {
                Some(w) => w.clone(),
                None => detect_web_root(&of_language),
            };
            let first = web_root_used.is_none();
            if first && explicit_web_root.is_none() && !chosen.is_empty() && !options.quiet {
                eprintln!(
                    "note: using {chosen}/ as the web root (no PHP file in the scan root; pass --web-root to choose)"
                );
            }
            web_root_used = Some(if chosen.is_empty() {
                ".".to_string()
            } else {
                chosen.clone()
            });
            chosen
        } else {
            String::new()
        };

        let sources = read_files(root, own.iter().map(|p| p.as_str()), &mut diagnostics);
        let aux_paths = paths.iter().filter(|p| {
            let name = p.rsplit('/').next().unwrap_or(p);
            pack.aux_file_names().contains(&name)
        });
        let aux = read_files(root, aux_paths.map(|p| p.as_str()), &mut diagnostics);

        let project = Project {
            files: &sources,
            aux: &aux,
            all_paths: &all_paths,
            web_root: &web_root,
            config: &config,
            app,
        };
        let output = pack.analyse(&project);
        if !output.files.is_empty() {
            packs_used.insert(pack.name().to_string());
        }
        if options.explain {
            for (path, verdict) in &output.explain {
                eprintln!("explain: {path}: {verdict}");
            }
        }
        files.extend(output.files);
        routes.extend(output.routes);
        diagnostics.extend(output.diagnostics);
        /* Indexes are shifted past the functions already added. */
        let offset = model.functions.len();
        model.functions.extend(output.code_model.functions);
        model
            .calls
            .extend(output.code_model.calls.into_iter().map(|mut c| {
                c.from += offset;
                c.to += offset;
                c
            }));
        model.includes.extend(output.code_model.includes);
    }

    let mut found_by_model = 0;
    if let Some(found) = &options.pages {
        let checked = found.pages.check(&found.outline);
        for problem in &checked.problems {
            diagnostics.push(Diagnostic::warning(pagelist::FILE_NAME, problem.clone()));
        }
        /* A page a pack has read itself is known better. */
        let known: BTreeSet<_> = routes.iter().map(|r| (r.method, r.path.clone())).collect();
        let bodies = |path: &str| {
            let source = fs::read(root.join(path)).ok()?;
            packs
                .iter()
                .find(|p| !p.is_framework() && has_extension(path, p.extensions()))?
                .bodies(&source)
        };
        let language = catalogue().map(|catalogue| Language {
            catalogue,
            bodies: &bodies,
        });
        let new: Vec<Route> = discover::routes(&checked, &found.guide, &found.outline, language)
            .into_iter()
            .filter(|r| !known.contains(&(r.method, r.path.clone())))
            .collect();
        found_by_model = new.len();
        routes.extend(new);
        let read: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
        let own = code_model(&found.outline, &read);
        let new: BTreeSet<&str> = own.functions.iter().map(|f| f.file.as_str()).collect();
        let new: Vec<SourceFile> = new
            .into_iter()
            .map(|path| SourceFile {
                path: path.to_string(),
                pack: discover::PACK.to_string(),
                error_line: None,
            })
            .collect();
        files.extend(new);
        packs_used.insert(discover::PACK.to_string());
        let offset = model.functions.len();
        model.functions.extend(own.functions);
        model.includes.extend(own.includes);
        model.calls.extend(own.calls.into_iter().map(|mut c| {
            c.from += offset;
            c.to += offset;
            c
        }));
    }

    diagnostics.sort();
    diagnostics.dedup();
    for diagnostic in &diagnostics {
        if !options.quiet {
            eprintln!("{diagnostic}");
        }
        if diagnostic.severity == Severity::Warning {
            warnings += 1;
        }
    }

    let mut analysis = orange_graph::analyse(&files, &routes, &model, &config);
    /* Who gets in was said by a model here. Rules that compare such answers
     * would sound sure of something nobody has checked (D91). */
    for endpoint in &mut analysis.endpoints {
        if endpoint.pack == discover::PACK {
            endpoint.auth.decided_by = DecidedBy::Llm;
            endpoint.candidates.retain(|c| {
                let by = |name: &str| c.confidence_reasons.iter().any(|r| r == name);
                match &c.origin {
                    Origin::Graph { rule } if rule.starts_with("BAC-") => {
                        /* That a check goes on was read from the code. */
                        rule == "BAC-1" || by(OTHER_ADDRESS)
                    }
                    _ => true,
                }
            });
            for c in &mut endpoint.candidates {
                if c.confidence_reasons.iter().any(|r| r == OTHER_ADDRESS) {
                    c.confidence = Confidence::Low;
                }
            }
        }
    }
    let asked = options.pages.as_ref().and_then(|m| m.asked.clone());
    let mut plan = Plan {
        schema_version: orange_core::SCHEMA_VERSION.to_string(),
        generator: Generator {
            name: orange_core::GENERATOR_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            prompt_version: asked.as_ref().map(|a| a.prompts.clone()),
        },
        run: Run {
            mode: if asked.is_some() {
                RunMode::Llm
            } else {
                RunMode::NoLlm
            },
            root: ".".to_string(),
            commit: crate::githead::short_head(root),
            packs: packs_used.into_iter().collect(),
            web_root: web_root_used,
            files_scanned: u32::try_from(files.len()).unwrap_or(u32::MAX),
            warnings,
            llm: asked.map(|a| a.run),
        },
        roles: analysis.roles,
        endpoints: analysis.endpoints,
    };
    plan.normalize();

    Ok(Outcome {
        plan,
        graph: analysis.graph,
        warnings,
        model,
        other_code: other_code(&paths),
        env_files: env_files(&paths),
        made_safe: opinion::made_safe(&routes),
        found_by_model,
        frameworks: apps
            .iter()
            .map(|a| Framework {
                title: a.profile.title.clone(),
                read: a.profile.pack.is_some(),
            })
            .collect(),
    })
}

fn has_extension(path: &str, extensions: &[&str]) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty() && extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
    })
}

/// Reads the files; one that cannot be read or is over the size limit is
/// a warning and is left out.
fn read_files<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a str>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<ProjectFile> {
    let mut out = Vec::new();
    for path in paths {
        let full = root.join(path);
        match fs::metadata(&full) {
            Ok(meta) if meta.len() > MAX_SOURCE_BYTES as u64 => {
                diagnostics.push(Diagnostic::warning(
                    path,
                    format!(
                        "skipped: the file is {} bytes, over the limit of {MAX_SOURCE_BYTES}",
                        meta.len()
                    ),
                ));
                continue;
            }
            _ => {}
        }
        match fs::read(&full) {
            Ok(source) => out.push(ProjectFile {
                path: path.to_string(),
                source,
            }),
            Err(error) => {
                diagnostics.push(Diagnostic::warning(path, format!("cannot read: {error}")))
            }
        }
    }
    out
}

/// `--web-root` as a project path: relative, inside the root, a folder.
/// `.` and an empty value mean the scan root.
fn check_web_root(root: &Path, given: &str) -> Result<String, ScanError> {
    let bad = || ScanError::BadWebRoot(given.to_string());
    let normal = given.replace('\\', "/");
    let normal = normal.trim_matches('/');
    if given.starts_with('/') || given.starts_with('\\') || normal.contains(':') {
        return Err(bad());
    }
    let parts: Vec<&str> = normal
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(bad());
    }
    let relative = parts.join("/");
    if !root.join(&relative).is_dir() {
        return Err(bad());
    }
    Ok(relative)
}

/// D19: the scan root, unless it has no PHP file of its own and exactly
/// one of the usual web root folders has some.
fn detect_web_root(php_files: &[&String]) -> String {
    if php_files.iter().any(|p| !p.contains('/') && is_php(p)) {
        return String::new();
    }
    let found: Vec<&str> = WEB_ROOT_CANDIDATES
        .iter()
        .copied()
        .filter(|dir| {
            php_files
                .iter()
                .any(|p| p.starts_with(&format!("{dir}/")) && is_php(p))
        })
        .collect();
    match found.as_slice() {
        [only] => only.to_string(),
        _ => String::new(),
    }
}

/// Counts the files in languages that no pack reads.
fn other_code(paths: &[String]) -> BTreeMap<&'static str, usize> {
    let mut out = BTreeMap::new();
    for path in paths {
        let Some((_, ending)) = path.rsplit_once('.') else {
            continue;
        };
        let language = match ending.to_ascii_lowercase().as_str() {
            "py" => "Python",
            "js" | "mjs" | "cjs" | "ts" | "jsx" | "tsx" => "JavaScript",
            "java" | "jsp" | "kt" | "scala" => "Java",
            "cs" | "cshtml" | "aspx" | "vb" => ".NET",
            "rb" | "erb" => "Ruby",
            "go" => "Go",
            "pl" | "pm" | "cgi" => "Perl",
            "ex" | "exs" => "Elixir",
            "rs" => "Rust",
            _ => continue,
        };
        *out.entry(language).or_insert(0) += 1;
    }
    out
}

fn is_php(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("php"))
}

/// Every file under `root`, as paths relative to it with forward slashes,
/// in sorted order. Links are not followed.
fn walk(root: &Path, skip: Option<&Path>, include_vendor: bool) -> Result<Vec<String>, ScanError> {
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
                let is_vendor = !include_vendor && VENDOR_DIRS.contains(&name.as_str());
                if !name.starts_with('.') && !is_output && !is_vendor {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folders_make_a_test() {
        assert!(is_test("tests/unit/Page.php") && is_test("app/Test/Page.php"));
        assert!(!is_test("app/tests.php") && !is_test("app/contest/Page.php"));
    }
}
