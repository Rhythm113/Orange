/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The language-neutral records a language pack hands to the rest of
 * Orange (PLAN 5.1). Phase 1 adds routes: one per method and URL path,
 * with the parameters the pack found. A pack keeps its own internal facts
 * (statements, includes, calls) to itself; the function-level IR that the
 * graph needs joins this module in Phase 2.
 */

use crate::plan::{Body, Handler, HttpMethod, Parameter};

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

/// One endpoint as a pack sees it: a method on a URL path, its handler
/// and its parameters. The graph stage turns it into a plan endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub method: HttpMethod,
    /// URL path from the web root, starting with `/`.
    pub path: String,
    pub pack: String,
    pub handler: Handler,
    pub params: Vec<Parameter>,
    pub body: Option<Body>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Counted in `run.warnings`: the scan may be missing something.
    Warning,
    /// Printed only: worth knowing, nothing is missing because of it.
    Note,
}

/// A message about the scanned code, printed on stderr.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Diagnostic {
    pub severity: Severity,
    /// `file` or `file:line`, relative to the scan root.
    pub at: String,
    pub message: String,
}

impl Diagnostic {
    pub fn warning(at: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            at: at.into(),
            message: message.into(),
        }
    }

    pub fn note(at: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Note,
            at: at.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let level = match self.severity {
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        write!(f, "{level}: {}: {}", self.at, self.message)
    }
}
