/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The language-neutral structured IR the taint engine runs on (D52). Each
 * pack lowers its code to it: one statement list for a file's top-level
 * code and one per function. Only what taint needs is kept: where values
 * come from, how they are combined, which calls they pass through, what
 * is written out, and the shape of the control flow.
 */

use orange_core::plan::HttpMethod;

pub type Line = u32;

/// Where a request value comes from (D25); mapped to a parameter location
/// per method by the route builder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Container {
    Query,
    Form,
    Cookie,
    File,
    Header,
    Json,
    /// Query on GET, form on methods with a body.
    Request,
    /// An argument of a page function (D65).
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    /// `$x = value`: replaces what `$x` held.
    Assign {
        target: String,
        value: Expr,
        line: Line,
    },
    /// The variable is a number from here on.
    AssignNumber(String),
    /// `$x[] = value`, `$x .= value`, `$x->p = value`: adds to it.
    AssignAdd {
        target: String,
        /// The part that is written: `p` of `$x->p`; `*` when unknown.
        path: Vec<String>,
        /// The part gets a new value; false for `.=`.
        replace: bool,
        value: Expr,
        line: Line,
    },
    /// An expression evaluated for its effects (calls).
    Eval {
        expr: Expr,
        line: Line,
    },
    /// Output written to the response, in order.
    Echo {
        parts: Vec<Expr>,
        line: Line,
    },
    /// Literal output outside the code (inline HTML).
    Text(String),
    Return {
        value: Option<Expr>,
        line: Line,
    },
    If {
        cond: Expr,
        then: Vec<Stmt>,
        els: Vec<Stmt>,
        /// The then-branch runs only for these methods (D23).
        methods: Option<Vec<HttpMethod>>,
        /// Variables the condition validates for the code after the `if`
        /// when the then-branch ends the request (`if (!is_numeric($x))
        /// exit;`), with what the validation proves (D53).
        validates: Vec<(String, Sanitizer)>,
    },
    /// A loop; `bind` assigns loop variables from the iterated value.
    Loop {
        bind: Vec<(String, Expr)>,
        body: Vec<Stmt>,
    },
    /// Branches of which one runs; each may be limited to some methods.
    /// `exhaustive` is true when one case always runs (a default).
    Switch {
        subject: Expr,
        cases: Vec<Case>,
        exhaustive: bool,
    },
    /// Runs the included file's top-level code here, in this scope.
    Include {
        line: Line,
        nth: u32,
    },
    /// Ends the request.
    Exit {
        line: Line,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub methods: Option<Vec<HttpMethod>>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// A request value. `key` is `*` when the name is unknown (D50).
    Source {
        container: Container,
        key: String,
        line: Line,
    },
    /// A session value.
    Session,
    Var(String),
    /// A literal string, kept for query and output text.
    Lit(String),
    /// A value that carries no input: numbers, constants, booleans.
    Clean,
    /// String concatenation or interpolation, in order.
    Concat(Vec<Expr>),
    /// `base[key]`; `key` is the literal key when there is one.
    Index {
        base: Box<Expr>,
        key: Option<String>,
    },
    Call {
        callee: Callee,
        args: Vec<Expr>,
        line: Line,
    },
    /// A cast; `numeric` casts remove all taint (D53).
    Cast {
        numeric: bool,
        inner: Box<Expr>,
    },
    /// Any other combination: the taint of all parts, no text.
    Union(Vec<Expr>),
    /// An array with its literal keys; `*` when a key is unknown.
    Array(Vec<(String, Expr)>),
    /// `(... = value)` inside another expression.
    Let {
        target: String,
        path: Vec<String>,
        value: Box<Expr>,
        line: Line,
    },
    /// Parts looked at for a yes or no; the result carries no input. Two
    /// parts of a comparison that meet the session and a record are a
    /// check of who owns it (D56).
    Test(Vec<Expr>),
    /// A function without a name handed to a call; its body may run.
    Closure(Vec<Stmt>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Callee {
    /// A function by name, lower case.
    Function(String),
    /// A method by name, lower case, with its receiver.
    Method {
        name: String,
        receiver: Box<Expr>,
        /// What it is called on, as written, without arguments:
        /// `$this->db`, `Name` for `Name::f()`.
        on: String,
        /// The name as written.
        written: String,
    },
    /// A call Orange cannot name.
    Dynamic,
}

/// What a sanitizer or a validation neutralises (D53).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Sanitizer {
    /// HTML encoding: html body and quoted attribute.
    Html,
    /// A number or an allowlisted literal: nothing can be injected.
    All,
    /// SQL string escaping: only inside quotes.
    SqlEscape,
    /// Escaping that puts the quotes around the text itself.
    SqlQuote,
    /// Shell argument quoting.
    Shell,
    /// File name only, no directories.
    Path,
    /// URL encoding of a part.
    Url,
    /// Deserialisation without objects.
    NoObjects,
}

impl Sanitizer {
    pub fn as_str(self) -> &'static str {
        match self {
            Sanitizer::Html => "html_encode",
            Sanitizer::All => "numeric_or_allowlist",
            Sanitizer::SqlEscape => "sql_escape",
            Sanitizer::SqlQuote => "sql_quote",
            Sanitizer::Shell => "shell_quote",
            Sanitizer::Path => "basename",
            Sanitizer::Url => "url_encode",
            Sanitizer::NoObjects => "no_objects",
        }
    }
}

/// One function's lowered body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionIr {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
}

/// The bodies of one file. The functions are those of its outline, of
/// classes and without a name as well, each with the line it starts on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bodies {
    pub top: Vec<Stmt>,
    pub functions: Vec<(Line, FunctionIr)>,
}
