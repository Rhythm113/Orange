/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The LanguagePack trait and the packs behind it (PLAN 4.2). One pack per
 * language and framework, each behind a cargo feature, so the rest of
 * Orange never names a grammar (D5, D6).
 *
 * A pack gets the whole project at once, because routes depend on more
 * than one file: includes, functions defined elsewhere, a .htaccess two
 * folders up. It returns the files it parsed, the routes it found and
 * messages about the code. Frameworks are described by profiles and found
 * by the scan itself (framework.rs, D62).
 */

use std::collections::BTreeSet;

use orange_core::config::Config;
use orange_core::ir::{CodeModel, Diagnostic, Route, SourceFile};
use orange_core::outline::Outline;

use framework::Detected;

pub mod framework;
#[cfg(feature = "php")]
pub mod php;
pub mod taint;

/// Files larger than this are not parsed; the scan reports them instead.
pub const MAX_SOURCE_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LangError {
    #[error("the {0} grammar does not match this tree-sitter version")]
    Grammar(&'static str),
    #[error("the parser gave up on this file")]
    ParseAborted,
    #[error("the file is {0} bytes, over the limit of {MAX_SOURCE_BYTES}")]
    TooLarge(usize),
}

/// A parsed source file. tree-sitter always returns a tree, even for broken
/// input, so a syntax error is a fact about the file and not a failure.
#[derive(Debug)]
pub struct ParsedFile {
    pub tree: tree_sitter::Tree,
    /// First line (from 1) with a syntax error, if any.
    pub error_line: Option<u32>,
}

/// One file handed to a pack: its path relative to the scan root, with
/// forward slashes, and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectFile {
    pub path: String,
    pub source: Vec<u8>,
}

/// What a pack sees of the project.
#[derive(Debug, Clone, Copy)]
pub struct Project<'a> {
    /// The files with this pack's extensions, sorted by path.
    pub files: &'a [ProjectFile],
    /// The files whose names the pack asked for (`aux_file_names`), sorted.
    pub aux: &'a [ProjectFile],
    /// Every file the scan walked, so an include can be checked against
    /// files the pack does not parse.
    pub all_paths: &'a BTreeSet<String>,
    /// Folder URL paths start from, relative to the scan root, without a
    /// trailing slash; empty when it is the scan root (D19).
    pub web_root: &'a str,
    /// `orange.toml`, or the default when there is none (D46).
    pub config: &'a Config,
    /// The app a framework pack reads (D62); none for the other packs.
    pub app: Option<Detected<'a>>,
}

/// What a pack found.
#[derive(Debug, Default)]
pub struct PackOutput {
    pub files: Vec<SourceFile>,
    pub routes: Vec<Route>,
    pub diagnostics: Vec<Diagnostic>,
    /// For every file the pack parsed: its path and, in words, whether it
    /// is an endpoint and why not. Printed by `orange scan --explain`.
    pub explain: Vec<(String, String)>,
    /// Functions, calls and includes, for `orange graph`.
    pub code_model: CodeModel,
}

/// One language or framework that Orange can read.
pub trait LanguagePack: Send + Sync {
    /// Pack name as written in the plan, for example `php-plain`.
    fn name(&self) -> &'static str;

    /// File extensions this pack parses, lower case, without the dot.
    fn extensions(&self) -> &'static [&'static str];

    /// A framework pack runs once per app of its framework that the scan
    /// detects, on that app's files; other packs get the files no app
    /// claims (D62).
    fn is_framework(&self) -> bool {
        false
    }

    /// Exact file names (not parsed) the pack also wants to read, such as
    /// `.htaccess`.
    fn aux_file_names(&self) -> &'static [&'static str] {
        &[]
    }

    /// Whether the pack uses a web root (D19). Only then does the scan
    /// look for one and write `run.web_root`.
    fn uses_web_root(&self) -> bool {
        false
    }

    fn parse(&self, source: &[u8]) -> Result<ParsedFile, LangError>;

    /// Parses every file and finds the routes.
    fn analyse(&self, project: &Project<'_>) -> PackOutput;

    /// Classes, functions and calls of one file, for the pages a model
    /// finds. None from a pack that has none to give.
    fn outline(&self, _path: &str, _source: &[u8]) -> Option<Outline> {
        None
    }

    /// The code of one file for the taint engine: its functions are those
    /// of its outline.
    fn bodies(&self, _source: &[u8]) -> Option<taint::ir::Bodies> {
        None
    }

    /// What the functions and methods of the language itself do.
    fn catalogue(&self) -> Option<&'static dyn taint::Catalogue> {
        None
    }

    /// The source with its comments blanked and its lines kept (D82).
    fn without_comments(&self, _source: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Every pack compiled into this build, in a fixed order.
pub fn all_packs() -> Vec<Box<dyn LanguagePack>> {
    vec![
        #[cfg(feature = "php")]
        Box::new(php::PhpPlain),
        #[cfg(feature = "php")]
        Box::new(php::PhpCodeIgniter),
    ]
}

/// Shared by the packs: parse with one grammar and find the first error.
pub(crate) fn parse_with(
    language: &tree_sitter::Language,
    grammar: &'static str,
    source: &[u8],
) -> Result<ParsedFile, LangError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(LangError::TooLarge(source.len()));
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(language)
        .map_err(|_| LangError::Grammar(grammar))?;
    let tree = parser.parse(source, None).ok_or(LangError::ParseAborted)?;
    let error_line = first_error_line(&tree);
    Ok(ParsedFile { tree, error_line })
}

/* Walks only into subtrees that contain an error, so a clean file costs
 * one check and a broken one a single path down the tree. It keeps going
 * inside ERROR nodes: tree-sitter can wrap a whole file in an ERROR that
 * starts at line 1 while the real fault sits much further down. */
fn first_error_line(tree: &tree_sitter::Tree) -> Option<u32> {
    let mut node = tree.root_node();
    if !node.has_error() {
        return None;
    }
    loop {
        if node.is_missing() {
            break;
        }
        let mut cursor = node.walk();
        let next = node
            .children(&mut cursor)
            .find(|child| child.is_error() || child.is_missing() || child.has_error());
        match next {
            Some(child) => node = child,
            None => break,
        }
    }
    let row = u32::try_from(node.start_position().row).unwrap_or(u32::MAX - 1);
    Some(row + 1)
}

/// The folder part of a project path: `a/b/c.php` -> `a/b`, `c.php` -> ``.
pub(crate) fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

/// Joins a project folder and a relative path and removes `.` and `..`.
/// None when the result would leave the scan root or is absolute.
pub(crate) fn join_normalize(dir: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') || relative.contains(':') || relative.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_normalize_handles_dots_and_refuses_escapes() {
        assert_eq!(
            join_normalize("public/pages", "../../inc/db.php").as_deref(),
            Some("inc/db.php")
        );
        assert_eq!(
            join_normalize("", "./a/./b.php").as_deref(),
            Some("a/b.php")
        );
        assert_eq!(
            join_normalize("public", "x.php").as_deref(),
            Some("public/x.php")
        );
        assert_eq!(join_normalize("public", "../../etc/passwd"), None);
        assert_eq!(join_normalize("public", "/etc/passwd"), None);
        assert_eq!(join_normalize("public", "C:/x.php"), None);
        assert_eq!(parent_dir("a/b/c.php"), "a/b");
        assert_eq!(parent_dir("c.php"), "");
    }
}
