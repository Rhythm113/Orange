/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The language-neutral records a language pack hands to the graph crate
 * (PLAN 5.1). Phase 0 only needs to say which files were read and by which
 * pack; functions, statements and routes join this module in Phases 1 and 2.
 */

/// One source file that a language pack accepted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceFile {
    /// Path relative to the scan root, forward slashes.
    pub path: String,
    /// Name of the pack that parsed it, for example `php-plain`.
    pub pack: String,
    /// First line with a syntax error, when the file did not parse fully.
    pub error_line: Option<u32>,
}
