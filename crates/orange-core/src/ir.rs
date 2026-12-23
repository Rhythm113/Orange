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

use crate::evidence::Loc;
use crate::plan::{Body, GuardKind, GuardScope, Handler, HttpMethod, ParamIn, Parameter, SinkKind};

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
    /// Every guard that runs for this method, once per guard and way of
    /// reaching it (Phase 2).
    pub guards: Vec<RouteGuard>,
    /// Sinks of the first catalogue (D45) reached for this method.
    pub sinks: Vec<RouteSink>,
    /// Set when this route is also a page a front controller includes
    /// behind a guard, and can be requested directly (D39).
    pub bypass: Option<Bypass>,
    /// Request values that reach sinks for this method (Phase 3, D52).
    pub flows: Vec<Flow>,
    /// The file whose pages belong together (a controller); none when the
    /// folder of the path says it.
    pub group: Option<String>,
}

/// One flow from a request value to a sink, as seen from one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub sink: SinkKind,
    pub callee: String,
    pub at: Loc,
    /// The function the sink is in, `<file>` for top-level code.
    pub function: String,
    /// Where the value lands (D54).
    pub context: String,
    /// `*` when the name is unknown (D50).
    pub param: String,
    pub location: ParamIn,
    pub source_at: Loc,
    /// Names of the sanitizers the value went through.
    pub sanitizers: Vec<String>,
    /// A sanitizer covers this sink in this context.
    pub covered: bool,
    /// A function on the path Orange cannot see into (PLAN 5.7).
    pub unresolved: Option<String>,
    /// The path, for the evidence: location and note.
    pub hops: Vec<(Loc, String)>,
    /// A real sink; false for a lookup only (bound statement parameters).
    pub injectable: bool,
    /// An object lookup (D56).
    pub lookup: bool,
    /// A session value reaches the same call (D56).
    pub owner_filter: bool,
    /// What the sink does is known from guide.md only.
    pub guided: bool,
}

/// One guard as seen from one route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteGuard {
    pub kind: GuardKind,
    /// The roles the guard lets through as written: role names for a role
    /// guard, `api_key:<name>` for a credential, empty for authn.
    pub roles: Vec<String>,
    /// Where the test is.
    pub at: Loc,
    /// How the route reaches it, in words.
    pub via: String,
    pub enforced: bool,
    pub scope: GuardScope,
}

/// One sink as seen from one route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteSink {
    pub kind: SinkKind,
    pub callee: String,
    pub at: Loc,
    /// Name of the function the sink is in, `<file>` for top-level code.
    pub function: String,
    /// Changes state (D45): a write query, a file write, a command.
    pub state_changing: bool,
    /// Indexes into the route's `guards` of the guards that run before it
    /// on every path to it (D41).
    pub guarded_by: Vec<usize>,
}

/// A page that a front controller reaches through a guard (D39).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bypass {
    /// URL path of the front controller.
    pub front_controller: String,
    /// The include in the front controller.
    pub include_at: Loc,
    /// The guards the front controller runs before that include.
    pub guards: Vec<RouteGuard>,
}

/// What the graph dump shows besides routes (PLAN 5.2, 5.3): functions,
/// calls and includes, as the pack resolved them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeModel {
    pub functions: Vec<FunctionInfo>,
    pub calls: Vec<CallEdge>,
    pub includes: Vec<IncludeEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FunctionInfo {
    pub file: String,
    /// `<file>` for a file's top-level code.
    pub name: String,
    pub line: u32,
    /// Last line; `u32::MAX` for top-level code (the whole file).
    pub end: u32,
}

/// A call from one function to another, by index into `functions`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallEdge {
    pub from: usize,
    pub to: usize,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IncludeEdge {
    pub from_file: String,
    /// None when the include could not be resolved.
    pub to_file: Option<String>,
    pub line: u32,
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
