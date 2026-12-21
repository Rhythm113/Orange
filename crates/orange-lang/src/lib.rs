/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The LanguagePack trait and the packs behind it (PLAN 4.2). One pack per
 * language and framework, each behind a cargo feature, so the rest of
 * Orange never names a grammar (D5, D6).
 *
 * Phase 0 covers parsing only. Lowering to the IR, route extraction and
 * the catalogues are added to this trait in Phases 1 to 3.
 */

#[cfg(feature = "php")]
pub mod php;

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

/// One language or framework that Orange can read.
pub trait LanguagePack: Send + Sync {
    /// Pack name as written in the plan, for example `php-plain`.
    fn name(&self) -> &'static str;

    /// File extensions this pack reads, lower case, without the dot.
    fn extensions(&self) -> &'static [&'static str];

    fn parse(&self, source: &[u8]) -> Result<ParsedFile, LangError>;
}

/// Every pack compiled into this build, in a fixed order.
pub fn all_packs() -> Vec<Box<dyn LanguagePack>> {
    vec![
        #[cfg(feature = "php")]
        Box::new(php::PhpPlain),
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
 * one check and a broken one a single path down the tree. */
fn first_error_line(tree: &tree_sitter::Tree) -> Option<u32> {
    let mut node = tree.root_node();
    if !node.has_error() {
        return None;
    }
    loop {
        if node.is_error() || node.is_missing() {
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
