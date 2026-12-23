/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Lowers one PHP file to the facts Phase 1 needs (PLAN 8.1, D22 to D26):
 * request inputs read, includes, calls by plain name, method checks,
 * front-controller dispatches, whether the code produces output, and a
 * direct-access guard at the top. Each fact keeps its line and the
 * context it sits in: inside a REQUEST_METHOD branch, or inside one
 * branch of a dispatch.
 *
 * This is deliberately not the full IR of PLAN 5.1. It is flow-insensitive
 * inside a body (a variable is an alias of an input from the assignment
 * on), it does not look into class methods, and it knows only the
 * patterns listed in D16 and D25. Phase 2 replaces it with the
 * statement-level IR the graph needs.
 */

use std::collections::HashMap;

use std::collections::BTreeSet;

mod fw;
mod ir_lower;

pub(crate) use fw::{Address, ClassDef, FwCx, NameCond, Setting, Value, class_heads};

use orange_core::plan::{HttpMethod, SinkKind};
use tree_sitter::Node;

use crate::taint::ir::{Bodies, FunctionIr};

/// Where a request value comes from, before it is mapped to a parameter
/// location for one method (D25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Container {
    Query,
    Form,
    Cookie,
    File,
    Header,
    Json,
    /// `$_REQUEST`: query on GET, form on methods with a body.
    Request,
    /// An argument of a page function, or `#3` for address part 3 (D65).
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct InputRef {
    pub container: Container,
    pub key: String,
}

/// One branch of one dispatch: the file and index identify the dispatch,
/// the value is the case it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct DispatchTag {
    pub file: String,
    pub index: usize,
    pub value: String,
}

/// The context a fact sits in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct Ctx {
    /// Inside a branch that runs only for these methods.
    pub methods: Option<Vec<HttpMethod>>,
    /// Inside one branch of a front-controller dispatch.
    pub dispatch: Option<DispatchTag>,
    /// Guard sites of the same body that run before this fact on every
    /// path to it (D41). Set by the lowering; local to one body.
    pub after: Vec<Active>,
    /// Inside code that runs only for some pages, by name (D63).
    pub when: Vec<NameCond>,
    /// After a `return` under a condition Orange cannot read: what comes
    /// later may not run.
    pub maybe: bool,
    /// Guard sites of other bodies that run before this fact, found while
    /// following includes and calls. Set by the route builder.
    pub guards: BTreeSet<GuardRef>,
}

impl Ctx {
    /// The inner context wins where it says something; guards add up.
    /// `after` stays the inner one: it names sites of the inner body.
    pub fn within(&self, inner: &Ctx) -> Ctx {
        let mut guards = self.guards.clone();
        guards.extend(inner.guards.iter().cloned());
        Ctx {
            methods: inner.methods.clone().or_else(|| self.methods.clone()),
            dispatch: inner.dispatch.clone().or_else(|| self.dispatch.clone()),
            after: inner.after.clone(),
            when: Vec::new(),
            maybe: false,
            guards,
        }
    }
}

/// A guard site that is in force, for every method or only for some.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Active {
    pub site: u32,
    pub methods: Option<Vec<HttpMethod>>,
    /// Limited to some pages, by name (D63).
    pub when: Vec<NameCond>,
    /// The failing branch only returns: it protects the rest of this body,
    /// not the caller.
    pub local: bool,
    /// The body may return before it gets there, so a caller cannot rely
    /// on it.
    pub maybe: bool,
}

impl Active {
    fn plain(site: u32, methods: Option<Vec<HttpMethod>>) -> Active {
        Active {
            site,
            methods,
            when: Vec::new(),
            local: false,
            maybe: false,
        }
    }
}

/// A guard site in some body of the project: file index, function index
/// (None for top-level code), site index, and the methods it is limited
/// to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct GuardRef {
    pub file: u32,
    pub function: Option<u32>,
    pub site: u32,
    pub methods: Option<Vec<HttpMethod>>,
    pub when: Vec<NameCond>,
}

/// A statement that may establish a guard. Whether it does is decided
/// across files by the route builder: a call is a guard when the function
/// is one, an include when the included file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SiteKind {
    Guard(GuardSyntax),
    /// A call statement, function name in lower case.
    Call(String),
    /// A call the framework makes before the page function (D63).
    Before(String),
    /// An include statement, by index into the body's includes.
    Include(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Site {
    pub kind: SiteKind,
    pub line: u32,
    pub ctx: Ctx,
}

/// An `if` that may be a guard (D42).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardSyntax {
    pub tests: Vec<GuardTest>,
    /// The branch ends the request.
    pub ends: bool,
    /// The branch answers 401 or 403, or redirects to a login page.
    pub denies: bool,
    /// The condition, as written, shortened.
    pub predicate: String,
}

/// What a condition tests, read so that the guard's branch runs when the
/// test fails.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum GuardTest {
    Authn,
    Role(Vec<String>),
    ApiKey(InputRef),
    /// `!f()`: what f returns decides.
    Predicate(String),
    Unknown,
}

/// A call of the first sink catalogue (D45).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sink {
    pub kind: SinkKind,
    pub callee: String,
    pub line: u32,
    pub state_changing: bool,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Read {
    pub input: InputRef,
    pub line: u32,
    /// Cast with `(int)`, `intval` or filtered as an integer.
    pub integer: bool,
    /// Inside `isset`, `empty`, `array_key_exists`, left of `??`, or
    /// read through `filter_input`.
    pub optional: bool,
    /// A validation rule says it must be there (D65).
    pub must: bool,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IncludeTarget {
    /// Built from `__DIR__` or `dirname(__FILE__)`: already a project path.
    Project(String),
    /// A plain relative literal, resolved like PHP's include_path (D24).
    Relative(String),
    /// One target per dispatch value: an array map or an allowlist (D16).
    Dispatch {
        index: usize,
        targets: Vec<(String, IncludeTarget)>,
    },
    /// Built from a request parameter with no allowlist.
    FromInput(InputRef),
    /// Anything else: constants, function results, other variables.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Include {
    pub target: IncludeTarget,
    pub line: u32,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    /// Lower case, namespace removed: PHP function names ignore case.
    pub name: String,
    pub line: u32,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MethodCheck {
    /// `=== 'POST'`, `in_array(...)`: the branch runs for these methods.
    Positive(Vec<HttpMethod>),
    /// `!== 'POST'` whose branch ends the request.
    Negative(Vec<HttpMethod>),
    /// The `case` labels of a `switch` on the method.
    Switch(Vec<HttpMethod>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dispatch {
    pub index: usize,
    pub input: InputRef,
    pub values: Vec<String>,
    pub line: u32,
}

/// The facts of one body: a file's top-level code or one function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Body {
    pub reads: Vec<Read>,
    pub includes: Vec<Include>,
    pub calls: Vec<Call>,
    pub method_checks: Vec<MethodCheck>,
    pub dispatches: Vec<Dispatch>,
    /// Echo, print, inline HTML, header() and similar.
    pub output: bool,
    /// Contexts in which `php://input` is read.
    pub raw_body: Vec<Ctx>,
    /// Reads of a whole request array (`foreach ($_POST ...)`) or with a
    /// key that is not a literal. They are request input (D22, D23) but
    /// name no parameter.
    pub dynamic_reads: Vec<DynamicRead>,
    /// Statements that may establish a guard, in source order.
    pub sites: Vec<Site>,
    /// The sites in force when the body runs to its end (D41).
    pub end_active: Vec<Active>,
    pub sinks: Vec<Sink>,
    /// What the body's return statements test, for predicate functions
    /// such as `is_logged_in()` (D42).
    pub returns: Vec<GuardTest>,
    /// Calls a function whose name is a value (`$this->$name()`).
    pub dynamic_call: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DynamicRead {
    pub container: Container,
    pub line: u32,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FunctionDef {
    /// Lower case; `class::method` for a method (frameworks only).
    pub name: String,
    /// The name as written, for people.
    pub shown: String,
    /// Set on a pseudo entry (D63): the function it is a copy of.
    pub entry_of: Option<usize>,
    pub line: u32,
    pub end: u32,
    pub body: Body,
    /// Parameter names, in order, for the taint summary (D52).
    pub params: Vec<String>,
    /// The body in the taint IR.
    pub ir: Vec<crate::taint::ir::Stmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileFacts {
    pub path: String,
    pub top: Body,
    pub functions: Vec<FunctionDef>,
    /// The top of the file refuses to run when requested directly (D22).
    pub direct_access_guard: bool,
    /// The top-level code in the taint IR (D52).
    pub top_ir: Vec<crate::taint::ir::Stmt>,
    /// The next three are read only when a framework profile is in force.
    pub classes: Vec<ClassDef>,
    /// Property name and class of every object the file loads.
    pub loads: Vec<(String, String)>,
    pub settings: Vec<Setting>,
}

/// The method checks of a condition, each `(positive, methods)`, and the
/// methods its true branch is limited to, if any.
type ConditionMethods = (Vec<(bool, Vec<HttpMethod>)>, Option<Vec<HttpMethod>>);

/// Statements at the top that are looked at for a direct-access guard.
const GUARD_WINDOW: usize = 5;

/* Calls that write to the response. die() and exit() count when they
 * carry a message; the call form always does in practice. */
const OUTPUT_FUNCTIONS: [&str; 15] = [
    "printf",
    "vprintf",
    "print_r",
    "var_dump",
    "var_export",
    "readfile",
    "fpassthru",
    "header",
    "http_response_code",
    "setcookie",
    "die",
    "exit",
    "passthru",
    "system",
    "ob_end_flush",
];

pub(crate) fn lower(
    path: &str,
    source: &[u8],
    tree: &tree_sitter::Tree,
    fw: Option<&FwCx<'_>>,
) -> FileFacts {
    let root = tree.root_node();
    let mut lower = Lower {
        src: source,
        path,
        dir: crate::parent_dir(path),
        next_dispatch: 0,
        fw,
        class: None,
        loads: Vec::new(),
        leaves: Vec::new(),
        may_leave: false,
    };

    let mut top = Body::default();
    let mut scope = Scope::default();
    top.end_active = lower.walk(
        root,
        &Ctx::default(),
        Flags::default(),
        &mut scope,
        &mut top,
    );

    let mut functions = Vec::new();
    lower.collect_functions(root, &mut functions);
    let classes = lower.collect_classes(root, &mut functions);
    let settings = lower.settings(root);

    FileFacts {
        path: path.to_string(),
        top,
        functions,
        direct_access_guard: lower.has_direct_access_guard(root),
        top_ir: lower.lower_body(root),
        classes,
        settings,
        loads: std::mem::take(&mut lower.loads),
    }
}

/// The bodies of a file for the taint engine, without any framework.
pub fn bodies(source: &[u8], root: Node<'_>) -> Bodies {
    let lower = Lower {
        src: source,
        path: "",
        dir: "",
        next_dispatch: 0,
        fw: None,
        class: None,
        loads: Vec::new(),
        leaves: Vec::new(),
        may_leave: false,
    };
    let mut functions = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
        ) {
            functions.push((
                line_of(node),
                FunctionIr {
                    name: node
                        .child_by_field_name("name")
                        .map_or(orange_core::outline::CLOSURE, |n| lower.text(n))
                        .to_string(),
                    params: lower.param_names(node),
                    body: lower.function_with_types(node),
                },
            ));
        }
        let mut cursor = node.walk();
        let mut children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        children.reverse();
        stack.extend(children);
    }
    Bodies {
        top: lower.lower_body(root),
        functions,
    }
}

/// How a read is used, passed down to the read itself.
#[derive(Debug, Clone, Copy, Default)]
struct Flags {
    integer: bool,
    optional: bool,
}

#[derive(Debug, Clone)]
enum Alias {
    Input(InputRef),
    Json,
    RawBody,
    Method,
    /// `$user = $_SESSION['user']`: a session value, by key (None for the
    /// whole session).
    Session(Option<String>),
    /// A whole request array: `$post = $this->input->post()`.
    Whole(Container),
    /// An object of the framework, as fw.rs names it: `this` for `$CI =&
    /// get_instance()`, `this.db` for `$db = $this->db`.
    Place(String),
    /// `$x = new Name()`, class name in lower case.
    Object(String),
    /// The name of the page asked for (D63).
    Address(Address),
}

/// Variables of one body. PHP functions have their own scope.
#[derive(Debug, Default)]
struct Scope {
    aliases: HashMap<String, Alias>,
    /// `$sql = "DELETE ..."`: the literal start of a string, to tell a
    /// write query from a read (D45).
    strings: HashMap<String, String>,
    /// `$routes = ['a' => 'pages/a.php', ...]`
    arrays: HashMap<String, Vec<(String, String)>>,
    /// `in_array($page, ['a', 'b'])`
    allowlists: HashMap<String, Vec<String>>,
    /// `$open = ['login', 'home']`
    lists: HashMap<String, Vec<String>>,
}

/// A piece of an include path expression.
#[derive(Debug, Clone)]
enum Part {
    Dir(String),
    Lit(String),
    Input {
        input: InputRef,
        var: Option<String>,
    },
    Other,
}

struct Lower<'a> {
    src: &'a [u8],
    path: &'a str,
    dir: &'a str,
    /// Dispatch indexes are unique per file, across all its bodies.
    next_dispatch: usize,
    /// The framework in force, if any (D63).
    fw: Option<&'a FwCx<'a>>,
    class: Option<fw::ClassCx>,
    loads: Vec<(String, String)>,
    /// Pages for which the statement just read left the body.
    leaves: Vec<NameCond>,
    may_leave: bool,
}

impl<'a> Lower<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.src).unwrap_or("")
    }

    /// Lowers one node. Returns the guard sites the node establishes for
    /// the statements after it in the same list (D41): a call or include
    /// statement, a guard `if`, or what a method branch establishes.
    fn walk(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        match node.kind() {
            /* Statement lists: what one statement establishes is in force
             * for the next. A bare block does not scope in PHP. */
            "program" | "compound_statement" | "colon_block" | "declare_statement" => {
                return self.walk_list(node, ctx, scope, body);
            }
            "expression_statement" => {
                let mut cursor = node.walk();
                let expr = node
                    .named_children(&mut cursor)
                    .find(|c| c.kind() != "comment");
                if let Some(expr) = expr {
                    self.walk(expr, ctx, Flags::default(), scope, body);
                    if self.fw.is_some() {
                        return self.fw_statement_sites(expr, ctx, scope, body);
                    }
                    if let Some(site) = self.statement_site(expr, ctx, body) {
                        return vec![Active::plain(site, None)];
                    }
                }
            }
            "return_statement" => {
                if let Some(expr) = node.named_child(0) {
                    self.walk(expr, ctx, Flags::default(), scope, body);
                    let tests = if self.fw.is_some() {
                        self.fw_return_tests(expr, ctx, scope, body)
                    } else {
                        self.classify(expr, false, scope)
                    };
                    for test in tests {
                        if !body.returns.contains(&test) {
                            body.returns.push(test);
                        }
                    }
                }
            }
            "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression"
                if self.fw.is_some() =>
            {
                self.fw_member_call(node, ctx, flags, scope, body)
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                self.member_sink(node, ctx, scope, body);
                self.walk_children(node, ctx, scope, body);
            }
            "if_statement" if self.fw.is_some() => return self.fw_if(node, ctx, scope, body),
            "if_statement" => return self.if_statement(node, ctx, scope, body),
            "switch_statement" => return self.switch_statement(node, ctx, scope, body),
            /* Collected on their own; class methods wait for Phase 2. */
            "function_definition"
            | "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "comment" => {}
            "text" => {
                if !self.text(node).trim().is_empty() {
                    body.output = true;
                }
            }
            "php_tag" => {
                if self.text(node) == "<?=" {
                    body.output = true;
                }
            }
            "echo_statement" | "print_intrinsic" => {
                body.output = true;
                self.walk_children(node, ctx, scope, body);
            }
            "exit_statement" => {
                if node.named_child_count() > 0 {
                    body.output = true;
                }
                self.walk_children(node, ctx, scope, body);
            }
            "subscript_expression" => self.subscript(node, ctx, flags, scope, body),
            "variable_name" => {
                if let Some(container) = self.superglobal(node).and_then(whole_array_container) {
                    body.dynamic_reads.push(DynamicRead {
                        container,
                        line: line_of(node),
                        ctx: ctx.clone(),
                    });
                }
                /* `(int) $id` types an argument of a page function. */
                if flags.integer
                    && let Some(Alias::Input(input)) = self.alias(node, scope)
                    && input.container == Container::Path
                {
                    body.reads.push(Read {
                        input: input.clone(),
                        line: line_of(node),
                        integer: true,
                        optional: true,
                        must: false,
                        ctx: ctx.clone(),
                    });
                }
            }
            "member_access_expression" | "nullsafe_member_access_expression"
                if self.fw_property(node, ctx, scope, body) => {}
            "member_access_expression" | "nullsafe_member_access_expression" => {
                let object = node.child_by_field_name("object");
                let name = node.child_by_field_name("name");
                match (object, name) {
                    (Some(object), Some(name))
                        if name.kind() == "name"
                            && matches!(self.alias(object, scope), Some(Alias::Json)) =>
                    {
                        body.reads.push(Read {
                            input: InputRef {
                                container: Container::Json,
                                key: self.text(name).to_string(),
                            },
                            line: line_of(node),
                            integer: flags.integer,
                            optional: flags.optional,
                            must: false,
                            ctx: ctx.clone(),
                        });
                    }
                    _ => self.walk_children(node, ctx, scope, body),
                }
            }
            "function_call_expression" => self.call(node, ctx, flags, scope, body),
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => self.include(node, ctx, scope, body),
            "assignment_expression" | "reference_assignment_expression" => {
                self.assign(node, ctx, scope, body)
            }
            "binary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let left = node.child_by_field_name("left");
                let right = node.child_by_field_name("right");
                if let Some(left) = left {
                    let left_flags = if op == "??" {
                        Flags {
                            optional: true,
                            ..flags
                        }
                    } else {
                        Flags::default()
                    };
                    self.walk(left, ctx, left_flags, scope, body);
                }
                if let Some(right) = right {
                    self.walk(right, ctx, Flags::default(), scope, body);
                }
            }
            "cast_expression" => {
                let integer = node.child_by_field_name("type").is_some_and(|t| {
                    matches!(
                        self.text(t).to_ascii_lowercase().as_str(),
                        "int" | "integer"
                    )
                });
                if let Some(value) = node.child_by_field_name("value") {
                    self.walk(value, ctx, Flags { integer, ..flags }, scope, body);
                }
            }
            "parenthesized_expression" => {
                if let Some(inner) = node.named_child(0) {
                    self.walk(inner, ctx, flags, scope, body);
                }
            }
            _ => self.walk_children(node, ctx, scope, body),
        }
        Vec::new()
    }

    /// Children that are not statements of a list: nothing they establish
    /// outlives them (loop bodies, try blocks, arguments).
    fn walk_children(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            self.walk(child, ctx, Flags::default(), scope, body);
        }
    }

    /// A statement list: each statement sees the sites the earlier ones
    /// established. Returns everything the list established.
    fn walk_list(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        scope: &mut Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        let mut local = ctx.clone();
        let mut established = Vec::new();
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            let new = self.walk(child, &local, Flags::default(), scope, body);
            local.after.extend(new.iter().cloned());
            established.extend(new);
            local.when.append(&mut self.leaves);
            local.maybe |= std::mem::take(&mut self.may_leave) || self.fw_loop_leaves(child);
        }
        established
    }

    /// The site a statement establishes, if it may be a guard: a call to a
    /// named function (also as `$x = f()` or `f() or die`), or an include.
    fn statement_site(&mut self, expr: Node<'_>, ctx: &Ctx, body: &mut Body) -> Option<u32> {
        let expr = unwrap_parens(expr);
        let kind = match expr.kind() {
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => SiteKind::Include(body.includes.len().checked_sub(1)?),
            "function_call_expression" => SiteKind::Call(self.call_name(expr)?),
            "assignment_expression" => {
                let right = unwrap_parens(expr.child_by_field_name("right")?);
                if right.kind() != "function_call_expression" {
                    return None;
                }
                SiteKind::Call(self.call_name(right)?)
            }
            "binary_expression" => {
                let left = unwrap_parens(expr.child_by_field_name("left")?);
                if left.kind() != "function_call_expression" {
                    return None;
                }
                SiteKind::Call(self.call_name(left)?)
            }
            _ => return None,
        };
        Some(self.push_site(kind, line_of(expr), ctx, body))
    }

    fn push_site(&mut self, kind: SiteKind, line: u32, ctx: &Ctx, body: &mut Body) -> u32 {
        body.sites.push(Site {
            kind,
            line,
            ctx: ctx.clone(),
        });
        u32::try_from(body.sites.len() - 1).unwrap_or(u32::MAX)
    }

    /// `_GET` for `$_GET`, for the request superglobals only.
    fn superglobal(&self, node: Node<'_>) -> Option<&'a str> {
        if node.kind() != "variable_name" {
            return None;
        }
        let name = self.text(node).trim_start_matches('$');
        matches!(
            name,
            "_GET" | "_POST" | "_COOKIE" | "_FILES" | "_REQUEST" | "_SERVER"
        )
        .then_some(name)
    }

    fn alias<'s>(&self, node: Node<'_>, scope: &'s Scope) -> Option<&'s Alias> {
        let node = unwrap_parens(node);
        if node.kind() != "variable_name" || self.superglobal(node).is_some() {
            return None;
        }
        scope.aliases.get(self.text(node).trim_start_matches('$'))
    }

    fn subscript(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) {
        let Some(object) = node.named_child(0) else {
            return;
        };
        let index = node.named_child(1);
        let key = index.and_then(|i| self.string_literal(i));

        if let Some(global) = self.superglobal(object) {
            match key {
                Some(key) => {
                    if let Some(input) = input_for(global, &key) {
                        body.reads.push(Read {
                            input,
                            line: line_of(node),
                            integer: flags.integer,
                            optional: flags.optional,
                            must: false,
                            ctx: ctx.clone(),
                        });
                    }
                }
                None => {
                    if let Some(container) = whole_array_container(global) {
                        body.dynamic_reads.push(DynamicRead {
                            container,
                            line: line_of(node),
                            ctx: ctx.clone(),
                        });
                    }
                    if let Some(index) = index {
                        self.walk(index, ctx, Flags::default(), scope, body);
                    }
                }
            }
            return;
        }

        if let (Some(key), Some(Alias::Json)) = (&key, self.alias(object, scope)) {
            body.reads.push(Read {
                input: InputRef {
                    container: Container::Json,
                    key: key.clone(),
                },
                line: line_of(node),
                integer: flags.integer,
                optional: flags.optional,
                must: false,
                ctx: ctx.clone(),
            });
            return;
        }

        if let (Some(key), Some(Alias::Whole(container))) = (&key, self.alias(object, scope)) {
            body.reads.push(Read {
                input: InputRef {
                    container: *container,
                    key: key.clone(),
                },
                line: line_of(node),
                integer: flags.integer,
                optional: true,
                must: false,
                ctx: ctx.clone(),
            });
            return;
        }

        /* $_FILES['f']['name']: the outer key is not the parameter, the
         * inner read gets the flags. */
        self.walk(object, ctx, flags, scope, body);
        if let Some(index) = index {
            self.walk(index, ctx, Flags::default(), scope, body);
        }
    }

    fn call(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) {
        let name = self.call_name(node);
        let args = self.arguments(node);
        let optional = Flags {
            optional: true,
            integer: false,
        };

        match name.as_deref() {
            Some("isset" | "empty") => {
                for arg in args {
                    self.walk(arg, ctx, optional, scope, body);
                }
            }
            Some("intval") => {
                for (i, arg) in args.into_iter().enumerate() {
                    let f = if i == 0 {
                        Flags {
                            integer: true,
                            ..flags
                        }
                    } else {
                        Flags::default()
                    };
                    self.walk(arg, ctx, f, scope, body);
                }
            }
            Some("array_key_exists" | "key_exists") => {
                let key = args.first().and_then(|a| self.string_literal(*a));
                let global = args
                    .get(1)
                    .and_then(|a| self.superglobal(unwrap_parens(*a)));
                match (key, global) {
                    (Some(key), Some(global)) => {
                        if let Some(input) = input_for(global, &key) {
                            body.reads.push(Read {
                                input,
                                line: line_of(node),
                                integer: false,
                                optional: true,
                                must: false,
                                ctx: ctx.clone(),
                            });
                        }
                    }
                    _ => {
                        for arg in args {
                            self.walk(arg, ctx, Flags::default(), scope, body);
                        }
                    }
                }
            }
            Some("filter_input") => {
                if let Some(input) = self.filter_input(&args) {
                    let integer = args
                        .get(2)
                        .is_some_and(|a| self.text(*a).contains("FILTER_VALIDATE_INT"));
                    body.reads.push(Read {
                        input,
                        line: line_of(node),
                        integer,
                        optional: true,
                        must: false,
                        ctx: ctx.clone(),
                    });
                }
            }
            Some("file_get_contents") if self.is_php_input(&args) => {
                body.raw_body.push(ctx.clone());
            }
            Some(other) => {
                if other == "in_array" {
                    self.note_allowlist(&args, scope);
                }
                if OUTPUT_FUNCTIONS.contains(&other) {
                    body.output = true;
                }
                if let Some((kind, query_arg)) = function_sink(other) {
                    let state_changing = match kind {
                        SinkKind::Sql => query_arg
                            .and_then(|i| args.get(i))
                            .and_then(|a| self.sql_text(*a, scope))
                            .is_some_and(|text| is_write_query(&text)),
                        _ => true,
                    };
                    body.sinks.push(Sink {
                        kind,
                        callee: other.to_string(),
                        line: line_of(node),
                        state_changing,
                        ctx: ctx.clone(),
                    });
                }
                body.calls.push(Call {
                    name: other.to_string(),
                    line: line_of(node),
                    ctx: ctx.clone(),
                });
                for arg in args {
                    self.walk(arg, ctx, Flags::default(), scope, body);
                }
            }
            None => self.walk_children(node, ctx, scope, body),
        }
    }

    /// `$pdo->exec(...)`, `$db->query(...)`: sql sinks by method name.
    fn member_sink(&mut self, node: Node<'_>, ctx: &Ctx, scope: &Scope, body: &mut Body) {
        let Some(name) = node.child_by_field_name("name") else {
            return;
        };
        let method = self.text(name).to_ascii_lowercase();
        if !SQL_METHODS.contains(&method.as_str()) {
            return;
        }
        let args = self.arguments(node);
        let state_changing = args
            .first()
            .and_then(|a| self.sql_text(*a, scope))
            .is_some_and(|text| is_write_query(&text));
        body.sinks.push(Sink {
            kind: SinkKind::Sql,
            callee: format!("->{method}"),
            line: line_of(node),
            state_changing,
            ctx: ctx.clone(),
        });
    }

    /// The literal start of a query string: a literal, the left end of a
    /// concatenation, or a variable assigned one earlier in the body.
    fn sql_text(&self, node: Node<'_>, scope: &Scope) -> Option<String> {
        let node = unwrap_parens(node);
        match node.kind() {
            "string" | "encapsed_string" => {
                let mut out = String::new();
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    match child.kind() {
                        "string_content" => out.push_str(self.text(child)),
                        "escape_sequence" => out.push(' '),
                        _ => break,
                    }
                }
                (!out.trim().is_empty()).then_some(out)
            }
            "binary_expression" => self.sql_text(node.child_by_field_name("left")?, scope),
            "variable_name" => scope
                .strings
                .get(self.text(node).trim_start_matches('$'))
                .cloned(),
            _ => None,
        }
    }

    fn call_name(&self, node: Node<'_>) -> Option<String> {
        let function = node.child_by_field_name("function")?;
        let text = match function.kind() {
            "name" | "qualified_name" => self.text(function),
            _ => return None,
        };
        let last = text.rsplit('\\').next().unwrap_or(text);
        Some(last.to_ascii_lowercase())
    }

    /// The expression of each argument, in order.
    fn arguments<'t>(&self, node: Node<'t>) -> Vec<Node<'t>> {
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return Vec::new();
        };
        let mut cursor = arguments.walk();
        let list: Vec<Node<'t>> = arguments
            .named_children(&mut cursor)
            .filter(|a| a.kind() == "argument")
            .collect();
        list.into_iter()
            .filter_map(|argument| {
                let count = argument.named_child_count();
                /* A named argument (`name: value`) has the value last. */
                argument.named_child(u32::try_from(count.checked_sub(1)?).ok()?)
            })
            .collect()
    }

    fn filter_input(&self, args: &[Node<'_>]) -> Option<InputRef> {
        let kind = self.text(*args.first()?);
        let key = self.string_literal(*args.get(1)?)?;
        let container = match kind {
            "INPUT_GET" => Container::Query,
            "INPUT_POST" => Container::Form,
            "INPUT_COOKIE" => Container::Cookie,
            "INPUT_SERVER" => return input_for("_SERVER", &key),
            _ => return None,
        };
        Some(InputRef { container, key })
    }

    fn is_php_input(&self, args: &[Node<'_>]) -> bool {
        args.first()
            .and_then(|a| self.string_literal(*a))
            .is_some_and(|s| s.eq_ignore_ascii_case("php://input"))
    }

    fn note_allowlist(&self, args: &[Node<'_>], scope: &mut Scope) {
        let (Some(needle), Some(haystack)) = (args.first(), args.get(1)) else {
            return;
        };
        let needle = unwrap_parens(*needle);
        if needle.kind() != "variable_name" || self.superglobal(needle).is_some() {
            return;
        }
        if let Some(values) = self.string_array(*haystack) {
            let var = self.text(needle).trim_start_matches('$').to_string();
            scope.allowlists.insert(var, values);
        }
    }

    /// `['a', 'b']` -> the strings; None when any element is not a literal.
    fn string_array(&self, node: Node<'_>) -> Option<Vec<String>> {
        let node = unwrap_parens(node);
        if node.kind() != "array_creation_expression" {
            return None;
        }
        let mut cursor = node.walk();
        let elements: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        let mut out = Vec::new();
        for element in elements {
            if element.kind() != "array_element_initializer" || element.named_child_count() != 1 {
                return None;
            }
            out.push(self.string_literal(element.named_child(0)?)?);
        }
        Some(out)
    }

    /// `['a' => 'x.php', ...]` -> the pairs; None unless every element is
    /// a literal key and a literal value.
    fn string_map(&self, node: Node<'_>) -> Option<Vec<(String, String)>> {
        let mut cursor = node.walk();
        let elements: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        if elements.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for element in elements {
            if element.kind() != "array_element_initializer" || element.named_child_count() != 2 {
                return None;
            }
            let key = self.string_literal(element.named_child(0)?)?;
            let value = self.string_literal(element.named_child(1)?)?;
            out.push((key, value));
        }
        Some(out)
    }

    fn include(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        let Some(expr) = node.named_child(0) else {
            return;
        };
        self.walk(expr, ctx, Flags::default(), scope, body);
        let line = line_of(node);
        let target = self.include_target(expr, scope, body, line);
        body.includes.push(Include {
            target,
            line,
            ctx: ctx.clone(),
        });
    }

    fn include_target(
        &mut self,
        expr: Node<'_>,
        scope: &Scope,
        body: &mut Body,
        line: u32,
    ) -> IncludeTarget {
        let expr = unwrap_parens(expr);

        /* include $routes[$page]; */
        if expr.kind() == "subscript_expression"
            && let (Some(object), Some(index)) = (expr.named_child(0), expr.named_child(1))
            && object.kind() == "variable_name"
            && self.superglobal(object).is_none()
            && let Some(map) = scope.arrays.get(self.text(object).trim_start_matches('$'))
            && let Some(input) = self.input_of(index, scope)
        {
            let index = self.new_dispatch(
                body,
                input,
                map.iter().map(|(k, _)| k.clone()).collect(),
                line,
            );
            let targets = map
                .iter()
                .map(|(value, path)| (value.clone(), literal_target(path)))
                .collect();
            return IncludeTarget::Dispatch { index, targets };
        }

        let Some(parts) = self.path_parts(expr, scope) else {
            return IncludeTarget::Unknown;
        };
        let inputs: Vec<(InputRef, Option<String>)> = parts
            .iter()
            .filter_map(|p| match p {
                Part::Input { input, var } => Some((input.clone(), var.clone())),
                _ => None,
            })
            .collect();
        if parts.iter().any(|p| matches!(p, Part::Other)) {
            return IncludeTarget::Unknown;
        }
        match inputs.as_slice() {
            [] => fold_parts(&parts),
            [(input, var)] => {
                let allowed = var.as_ref().and_then(|v| scope.allowlists.get(v)).cloned();
                match allowed {
                    Some(values) => {
                        let index = self.new_dispatch(body, input.clone(), values.clone(), line);
                        let targets = values
                            .iter()
                            .map(|value| {
                                let filled: Vec<Part> = parts
                                    .iter()
                                    .map(|p| match p {
                                        Part::Input { .. } => Part::Lit(value.clone()),
                                        other => other.clone(),
                                    })
                                    .collect();
                                (value.clone(), fold_parts(&filled))
                            })
                            .collect();
                        IncludeTarget::Dispatch { index, targets }
                    }
                    None => IncludeTarget::FromInput(input.clone()),
                }
            }
            _ => IncludeTarget::Unknown,
        }
    }

    fn new_dispatch(
        &mut self,
        body: &mut Body,
        input: InputRef,
        values: Vec<String>,
        line: u32,
    ) -> usize {
        let index = self.next_dispatch;
        self.next_dispatch += 1;
        body.dispatches.push(Dispatch {
            index,
            input,
            values,
            line,
        });
        index
    }

    fn path_parts(&self, node: Node<'_>, scope: &Scope) -> Option<Vec<Part>> {
        let node = unwrap_parens(node);
        let part = match node.kind() {
            "string" | "encapsed_string" => {
                let mut parts = Vec::new();
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    match child.kind() {
                        "string_content" | "escape_sequence" => {
                            parts.push(Part::Lit(self.text(child).to_string()))
                        }
                        "variable_name" => parts.push(self.variable_part(child, scope)),
                        _ => parts.push(Part::Other),
                    }
                }
                return Some(parts);
            }
            "binary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                if op != "." {
                    return Some(vec![Part::Other]);
                }
                let mut left = self.path_parts(node.child_by_field_name("left")?, scope)?;
                left.extend(self.path_parts(node.child_by_field_name("right")?, scope)?);
                return Some(left);
            }
            "name" => match self.text(node) {
                "__DIR__" => Part::Dir(self.dir.to_string()),
                name => match self.fw.and_then(|fw| fw.constant(name)) {
                    Some(dir) => Part::Dir(dir),
                    None => Part::Other,
                },
            },
            "function_call_expression" => self.dirname_part(node, scope),
            "variable_name" => self.variable_part(node, scope),
            "subscript_expression" => match self.input_of(node, scope) {
                Some(input) => Part::Input { input, var: None },
                None => Part::Other,
            },
            _ => Part::Other,
        };
        Some(vec![part])
    }

    fn variable_part(&self, node: Node<'_>, scope: &Scope) -> Part {
        match self.alias(node, scope) {
            Some(Alias::Input(input)) => Part::Input {
                input: input.clone(),
                var: Some(self.text(node).trim_start_matches('$').to_string()),
            },
            _ => Part::Other,
        }
    }

    /// `dirname(__FILE__)`, `dirname(__DIR__)`, `dirname(__DIR__, 2)`,
    /// `dirname(dirname(__FILE__))`.
    fn dirname_part(&self, node: Node<'_>, scope: &Scope) -> Part {
        if self.call_name(node).as_deref() != Some("dirname") {
            return Part::Other;
        }
        let args = self.arguments(node);
        let Some(first) = args.first() else {
            return Part::Other;
        };
        let levels: usize = match args.get(1) {
            None => 1,
            Some(n) => match self.text(*n).parse() {
                Ok(n) => n,
                Err(_) => return Part::Other,
            },
        };
        let mut dir = match unwrap_parens(*first) {
            n if n.kind() == "name" && self.text(n) == "__FILE__" => {
                /* dirname(__FILE__) is the file's own folder: one level is
                 * used up by removing the file name. */
                let mut d = self.dir.to_string();
                for _ in 1..levels {
                    match parent(&d) {
                        Some(p) => d = p,
                        None => return Part::Other,
                    }
                }
                return Part::Dir(d);
            }
            n => match self.path_parts(n, scope).as_deref() {
                Some([Part::Dir(d)]) => d.clone(),
                _ => return Part::Other,
            },
        };
        for _ in 0..levels {
            match parent(&dir) {
                Some(p) => dir = p,
                None => return Part::Other,
            }
        }
        Part::Dir(dir)
    }

    /// The request input an expression stands for, looking through `??`,
    /// a ternary's middle, casts and aliases.
    fn input_of(&self, node: Node<'_>, scope: &Scope) -> Option<InputRef> {
        let node = unwrap_parens(node);
        match node.kind() {
            "subscript_expression" => {
                let object = node.named_child(0)?;
                let key = self.string_literal(node.named_child(1)?)?;
                if let Some(Alias::Whole(container)) = self.alias(object, scope) {
                    return Some(InputRef {
                        container: *container,
                        key,
                    });
                }
                input_for(self.superglobal(object)?, &key)
            }
            "member_call_expression" => self.fw_input(node, scope),
            "variable_name" => match self.alias(node, scope)? {
                Alias::Input(input) => Some(input.clone()),
                _ => None,
            },
            "binary_expression" => {
                let op = node.child_by_field_name("operator").map(|o| self.text(o))?;
                (op == "??").then(|| self.input_of(node.child_by_field_name("left")?, scope))?
            }
            "conditional_expression" => self.input_of(node.child_by_field_name("body")?, scope),
            "cast_expression" => self.input_of(node.child_by_field_name("value")?, scope),
            "function_call_expression" => match self.call_name(node)?.as_str() {
                "filter_input" => self.filter_input(&self.arguments(node)),
                "trim" | "strtolower" | "basename" => {
                    self.input_of(*self.arguments(node).first()?, scope)
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn is_method_expr(&self, node: Node<'_>, scope: &Scope) -> bool {
        let node = unwrap_parens(node);
        match node.kind() {
            "subscript_expression" => {
                node.named_child(0).and_then(|o| self.superglobal(o)) == Some("_SERVER")
                    && node
                        .named_child(1)
                        .and_then(|i| self.string_literal(i))
                        .as_deref()
                        == Some("REQUEST_METHOD")
            }
            "member_call_expression" => self.fw_is_method(node, scope),
            "variable_name" => matches!(self.alias(node, scope), Some(Alias::Method)),
            "function_call_expression" => match self.call_name(node).as_deref() {
                Some("strtoupper" | "strtolower") => self
                    .arguments(node)
                    .first()
                    .is_some_and(|a| self.is_method_expr(*a, scope)),
                Some("getenv") => {
                    self.arguments(node)
                        .first()
                        .and_then(|a| self.string_literal(*a))
                        .as_deref()
                        == Some("REQUEST_METHOD")
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn method_literal(&self, node: Node<'_>) -> Option<HttpMethod> {
        let text = self.string_literal(node)?.to_ascii_uppercase();
        HttpMethod::ALL.into_iter().find(|m| m.as_str() == text)
    }

    fn assign(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            self.walk_children(node, ctx, scope, body);
            return;
        };
        if left.kind() == "variable_name" && self.superglobal(left).is_none() {
            let var = self.text(left).trim_start_matches('$').to_string();
            let value = unwrap_parens(right);
            let alias = if self.is_json_decode_of_input(value, scope) {
                Some(Alias::Json)
            } else if value.kind() == "function_call_expression"
                && self.call_name(value).as_deref() == Some("file_get_contents")
                && self.is_php_input(&self.arguments(value))
            {
                Some(Alias::RawBody)
            } else if self.is_method_expr(value, scope) {
                Some(Alias::Method)
            } else if let Some(input) = self.input_of(value, scope) {
                Some(Alias::Input(input))
            } else {
                self.session_key(value, scope)
                    .map(Alias::Session)
                    .or_else(|| self.fw_alias(value, scope))
            };
            match self
                .string_array(value)
                .or_else(|| self.fw_list(value, scope))
            {
                Some(list) if self.fw.is_some() => {
                    scope.lists.insert(var.clone(), list);
                }
                _ => {
                    scope.lists.remove(&var);
                }
            }
            match self.sql_text(value, scope) {
                Some(text) => {
                    scope.strings.insert(var.clone(), text);
                }
                None => {
                    scope.strings.remove(&var);
                }
            }
            match alias {
                Some(alias) => {
                    scope.aliases.insert(var.clone(), alias);
                }
                None => {
                    scope.aliases.remove(&var);
                }
            }
            match (value.kind() == "array_creation_expression")
                .then(|| self.string_map(value))
                .flatten()
            {
                Some(map) => {
                    scope.arrays.insert(var, map);
                }
                None => {
                    scope.arrays.remove(&var);
                }
            }
        } else {
            self.fw_property_object(left, right);
            self.walk(left, ctx, Flags::default(), scope, body);
        }
        self.walk(right, ctx, Flags::default(), scope, body);
    }

    fn is_json_decode_of_input(&self, node: Node<'_>, scope: &Scope) -> bool {
        if node.kind() != "function_call_expression"
            || self.call_name(node).as_deref() != Some("json_decode")
        {
            return false;
        }
        let args = self.arguments(node);
        let Some(first) = args.first().map(|a| unwrap_parens(*a)) else {
            return false;
        };
        (first.kind() == "function_call_expression"
            && self.call_name(first).as_deref() == Some("file_get_contents")
            && self.is_php_input(&self.arguments(first)))
            || matches!(self.alias(first, scope), Some(Alias::RawBody))
            || self.fw_is_raw_body(first, scope)
    }

    /// Returns the sites the `if` establishes for what follows it: itself
    /// when it is a guard (D42), and what a method branch establishes,
    /// limited to those methods (D41).
    fn if_statement(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        scope: &mut Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        let mut out = Vec::new();
        if let Some(condition) = node.child_by_field_name("condition") {
            self.walk(condition, ctx, Flags::default(), scope, body);
            let (checks, positive) = self.condition_methods(condition, scope);
            let branch = node.child_by_field_name("body");
            let is_method_check = !checks.is_empty();
            for (is_positive, methods) in checks {
                if is_positive {
                    body.method_checks.push(MethodCheck::Positive(methods));
                } else if branch.is_some_and(|b| self.ends_request(b)) {
                    body.method_checks.push(MethodCheck::Negative(methods));
                }
            }
            let guard_site = match branch {
                Some(branch) if !is_method_check => self
                    .guard_syntax(condition, branch, scope)
                    .map(|g| self.push_site(SiteKind::Guard(g), line_of(condition), ctx, body)),
                _ => None,
            };
            if let Some(branch) = branch {
                let inner = match &positive {
                    Some(methods) => Ctx {
                        methods: Some(methods.clone()),
                        ..ctx.clone()
                    },
                    None => ctx.clone(),
                };
                let established = self.walk(branch, &inner, Flags::default(), scope, body);
                if let Some(methods) = positive {
                    out.extend(
                        established
                            .into_iter()
                            .map(|a| Active::plain(a.site, Some(methods.clone()))),
                    );
                }
            }
            if let Some(site) = guard_site {
                out.push(Active::plain(site, None));
            }
        }
        let mut cursor = node.walk();
        let alternatives: Vec<Node<'_>> = node
            .children_by_field_name("alternative", &mut cursor)
            .collect();
        for alternative in alternatives {
            match alternative.kind() {
                "else_if_clause" => {
                    self.if_statement(alternative, ctx, scope, body);
                }
                _ => self.walk_children(alternative, ctx, scope, body),
            }
        }
        out
    }

    /// D42: the `if` is a guard when its condition tests session state or
    /// a credential and its branch ends the request, denies or redirects;
    /// or when its branch ends the request with a denial under a condition
    /// Orange cannot read (unknown).
    fn guard_syntax(
        &self,
        condition: Node<'_>,
        branch: Node<'_>,
        scope: &Scope,
    ) -> Option<GuardSyntax> {
        let ends = self.ends_request(branch);
        let (redirects, denies) = self.branch_signals(branch);
        if !(ends || redirects || denies) {
            return None;
        }
        let mut tests = self.classify(condition, true, scope);
        /* A credential check that only redirects is too weak a signal. */
        if !(ends || denies) {
            tests.retain(|t| !matches!(t, GuardTest::ApiKey(_)));
        }
        if tests.is_empty() {
            if ends && denies {
                tests.push(GuardTest::Unknown);
            } else {
                return None;
            }
        }
        let text: String = self
            .text(condition)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let predicate = if text.len() > 120 {
            let cut = (0..=117)
                .rev()
                .find(|i| text.is_char_boundary(*i))
                .unwrap_or(0);
            format!("{}...", &text[..cut])
        } else {
            text
        };
        Some(GuardSyntax {
            tests,
            ends,
            denies,
            predicate,
        })
    }

    /// Whether a branch redirects, and whether it denies: answers 401 or
    /// 403, or redirects to a login page. Nested functions are skipped.
    fn branch_signals(&self, node: Node<'_>) -> (bool, bool) {
        let mut redirects = false;
        let mut denies = false;
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if matches!(
                n.kind(),
                "function_definition" | "anonymous_function" | "arrow_function"
            ) {
                continue;
            }
            let (fw_redirects, fw_denies) = self.fw_signals(n);
            redirects |= fw_redirects;
            denies |= fw_denies;
            if n.kind() == "function_call_expression" {
                let args = self.arguments(n);
                match self.call_name(n).as_deref() {
                    Some("header") => {
                        let text = args
                            .first()
                            .and_then(|a| self.sql_text(*a, &Scope::default()))
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        if text.trim_start().starts_with("location") {
                            redirects = true;
                            if text.contains("login")
                                || text.contains("signin")
                                || text.contains("auth")
                            {
                                denies = true;
                            }
                        }
                        if text.starts_with("http/")
                            && (text.contains(" 401") || text.contains(" 403"))
                        {
                            denies = true;
                        }
                    }
                    Some("http_response_code")
                        if args
                            .first()
                            .is_some_and(|a| matches!(self.text(*a), "401" | "403")) =>
                    {
                        denies = true;
                    }
                    _ => {}
                }
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        (redirects, denies)
    }

    /// What a condition tests (D42), read so that the guard branch runs
    /// when the condition evaluates to `fails_when`. Empty when the
    /// condition tests nothing Orange knows as a guard.
    fn classify(&self, node: Node<'_>, fails_when: bool, scope: &Scope) -> Vec<GuardTest> {
        let node = unwrap_parens(node);
        match node.kind() {
            "unary_op_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                match (op, node.child_by_field_name("argument")) {
                    ("!", Some(argument)) => self.classify(argument, !fails_when, scope),
                    _ => Vec::new(),
                }
            }
            "binary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return Vec::new();
                };
                match op {
                    "||" | "or" | "&&" | "and" => {
                        let mut tests = self.classify(left, fails_when, scope);
                        for t in self.classify(right, fails_when, scope) {
                            if !tests.contains(&t) {
                                tests.push(t);
                            }
                        }
                        tests
                    }
                    "==" | "===" => self.classify_compare(left, right, fails_when, scope),
                    "!=" | "!==" | "<>" => self.classify_compare(left, right, !fails_when, scope),
                    _ => Vec::new(),
                }
            }
            "function_call_expression" => {
                let args = self.arguments(node);
                match self.call_name(node).as_deref() {
                    Some("empty" | "is_null") if fails_when => args
                        .first()
                        .and_then(|a| self.session_key(*a, scope))
                        .map(|key| self.truthy(key.as_deref()))
                        .unwrap_or_default(),
                    Some("isset") if !fails_when => args
                        .first()
                        .and_then(|a| self.session_key(*a, scope))
                        .map(|key| self.truthy(key.as_deref()))
                        .unwrap_or_default(),
                    Some("in_array") if !fails_when => match (args.first(), args.get(1)) {
                        (Some(needle), Some(haystack))
                            if self.session_key(*needle, scope).is_some() =>
                        {
                            let key = self.session_key(*needle, scope).flatten();
                            self.string_array(*haystack)
                                .or_else(|| self.fw_list(*haystack, scope))
                                .map(|roles| self.role_tests(key.as_deref(), roles))
                                .unwrap_or_default()
                        }
                        _ => Vec::new(),
                    },
                    Some("hash_equals") if !fails_when => {
                        let input = args.iter().find_map(|a| self.input_of(*a, scope));
                        let secret = args.iter().any(|a| self.input_of(*a, scope).is_none());
                        match input {
                            Some(input) if secret && args.len() == 2 => {
                                vec![GuardTest::ApiKey(input)]
                            }
                            _ => Vec::new(),
                        }
                    }
                    Some(_)
                        if self.fw.is_some() && args.iter().any(|a| self.is_input(*a, scope)) =>
                    {
                        Vec::new()
                    }
                    Some(name) if !fails_when && !is_known_builtin(name) => {
                        vec![GuardTest::Predicate(name.to_string())]
                    }
                    _ => Vec::new(),
                }
            }
            _ if !fails_when => match self.session_key(node, scope) {
                Some(key) => self.truthy(key.as_deref()),
                None => self.fw_classify(node, scope),
            },
            _ => Vec::new(),
        }
    }

    /// `a == b` that fails (branch runs) when the values are equal
    /// (`fails_when` true) or differ (false).
    fn classify_compare(
        &self,
        left: Node<'_>,
        right: Node<'_>,
        fails_when: bool,
        scope: &Scope,
    ) -> Vec<GuardTest> {
        for (one, other) in [(left, right), (right, left)] {
            let other = unwrap_parens(other);
            if let Some(key) = self.session_key(one, scope) {
                let other_text = self.text(other).to_ascii_lowercase();
                /* $_SESSION['uid'] === null: fails when unset. */
                if fails_when
                    && matches!(other_text.as_str(), "null" | "false" | "''" | "\"\"" | "0")
                {
                    return self.truthy(key.as_deref());
                }
                if !fails_when && other_text == "true" {
                    return self.truthy(key.as_deref());
                }
                if !fails_when {
                    let literal = self.string_literal(other).filter(|r| !r.is_empty());
                    let number = (other.kind() == "integer").then(|| self.text(other).to_string());
                    if let Some(value) = number.or_else(|| literal.clone().filter(|v| is_flag(v))) {
                        return value_test(key.as_deref(), &value).into_iter().collect();
                    }
                    if let Some(role) = literal {
                        return self.role_tests(key.as_deref(), vec![role]);
                    }
                    if other.kind() == "name" && is_constant_name(self.text(other)) {
                        return vec![GuardTest::Role(vec![self.text(other).to_ascii_lowercase()])];
                    }
                }
                return Vec::new();
            }
            if !fails_when
                && let Some(input) = self.input_of(one, scope)
                && self.input_of(other, scope).is_none()
                && self.is_secret(other, &input)
            {
                return vec![GuardTest::ApiKey(input)];
            }
        }
        Vec::new()
    }

    /// The value of a session key is one of these. Framework code keeps
    /// more than roles in the session (`status`, `department`): there only
    /// a key that speaks of roles names one, the others prove a login.
    fn role_tests(&self, key: Option<&str>, values: Vec<String>) -> Vec<GuardTest> {
        if self.fw.is_none() {
            return vec![GuardTest::Role(values)];
        }
        if !speaks_of_roles(key.unwrap_or("")) {
            return self.truthy(key);
        }
        let name = key.unwrap_or("").to_ascii_lowercase();
        let named = |v: String| {
            if v.bytes().all(|b| b.is_ascii_digit()) {
                format!("{name}={v}")
            } else {
                v
            }
        };
        vec![GuardTest::Role(values.into_iter().map(named).collect())]
    }

    /// A session value that is set. In framework code a captcha or a
    /// message kept in the session says nothing about who is asking.
    fn truthy(&self, key: Option<&str>) -> Vec<GuardTest> {
        const NOT_A_LOGIN: [&str; 14] = [
            "captcha", "error", "message", "msg", "lang", "csrf", "cart", "flash", "attempt",
            "otp", "2fa", "forget", "tmp", "redirect",
        ];
        let name = key.unwrap_or("").to_ascii_lowercase();
        if self.fw.is_some() && NOT_A_LOGIN.iter().any(|w| name.contains(w)) {
            return Vec::new();
        }
        vec![truthy_test(key)]
    }

    /// The other side of a credential comparison (D38): an environment
    /// variable, a constant, a config value, or a literal when the
    /// parameter is named like a credential.
    fn is_secret(&self, node: Node<'_>, input: &InputRef) -> bool {
        let node = unwrap_parens(node);
        let key = input.key.to_ascii_lowercase();
        /* `$_GET['id'] != $row['id']` is an ownership test, not a key:
         * a variable or a literal counts only for a credential-like name. */
        let credential_like = [
            "key",
            "token",
            "secret",
            "password",
            "auth",
            "signature",
            "hash",
        ]
        .iter()
        .any(|w| key.contains(w));
        match node.kind() {
            "function_call_expression" => matches!(
                self.call_name(node).as_deref(),
                Some("getenv" | "env" | "config" | "constant" | "get_option")
            ),
            "name" => is_constant_name(self.text(node)),
            "class_constant_access_expression" => true,
            "subscript_expression" | "variable_name" | "member_access_expression" => {
                credential_like
            }
            "string" | "encapsed_string" => {
                credential_like && self.string_literal(node).is_some_and(|s| !s.is_empty())
            }
            _ => false,
        }
    }

    /// The session key an expression reads: Some(None) for `$_SESSION`
    /// itself, Some(Some(key)) for `$_SESSION['key']` (the innermost
    /// literal key for nested reads), also through `??` and aliases.
    fn session_key(&self, node: Node<'_>, scope: &Scope) -> Option<Option<String>> {
        let node = unwrap_parens(node);
        match node.kind() {
            "variable_name" => {
                let name = self.text(node).trim_start_matches('$');
                if name == "_SESSION" {
                    return Some(None);
                }
                match scope.aliases.get(name) {
                    Some(Alias::Session(key)) => Some(key.clone()),
                    _ => None,
                }
            }
            "subscript_expression" => {
                let object = node.named_child(0)?;
                let outer = self.session_key(object, scope)?;
                let key = node.named_child(1).and_then(|i| self.string_literal(i));
                Some(key.or(outer))
            }
            "member_call_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression" => self.fw_session_key(node, scope),
            "binary_expression" => {
                let op = node.child_by_field_name("operator").map(|o| self.text(o))?;
                (op == "??").then(|| self.session_key(node.child_by_field_name("left")?, scope))?
            }
            "cast_expression" => self.session_key(node.child_by_field_name("value")?, scope),
            "function_call_expression" => self.fw_wrapped_session(node, scope),
            _ => None,
        }
    }

    /// The method checks in a condition, and the methods its true branch
    /// is limited to, if any. `(true, ..)` is a positive check.
    fn condition_methods(&self, node: Node<'_>, scope: &Scope) -> ConditionMethods {
        let node = unwrap_parens(node);
        match node.kind() {
            "binary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return (Vec::new(), None);
                };
                match op {
                    "&&" | "and" => {
                        let (mut checks, lp) = self.condition_methods(left, scope);
                        let (rc, rp) = self.condition_methods(right, scope);
                        checks.extend(rc);
                        (checks, lp.or(rp))
                    }
                    "||" | "or" => {
                        let (mut checks, lp) = self.condition_methods(left, scope);
                        let (rc, rp) = self.condition_methods(right, scope);
                        checks.extend(rc);
                        let positive = match (lp, rp) {
                            (Some(mut a), Some(b)) => {
                                for m in b {
                                    if !a.contains(&m) {
                                        a.push(m);
                                    }
                                }
                                Some(a)
                            }
                            _ => None,
                        };
                        (checks, positive)
                    }
                    "==" | "===" | "!=" | "!==" | "<>" => {
                        let method = if self.is_method_expr(left, scope) {
                            self.method_literal(right)
                        } else if self.is_method_expr(right, scope) {
                            self.method_literal(left)
                        } else {
                            None
                        };
                        match method {
                            Some(m) if op == "==" || op == "===" => {
                                (vec![(true, vec![m])], Some(vec![m]))
                            }
                            Some(m) => (vec![(false, vec![m])], None),
                            None => (Vec::new(), None),
                        }
                    }
                    _ => (Vec::new(), None),
                }
            }
            "unary_op_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                match (op, node.child_by_field_name("argument")) {
                    ("!", Some(argument)) => {
                        let (checks, _) = self.condition_methods(argument, scope);
                        (checks.into_iter().map(|(p, m)| (!p, m)).collect(), None)
                    }
                    _ => (Vec::new(), None),
                }
            }
            "function_call_expression" if self.call_name(node).as_deref() == Some("in_array") => {
                let args = self.arguments(node);
                let methods: Option<Vec<HttpMethod>> = match (args.first(), args.get(1)) {
                    (Some(needle), Some(haystack)) if self.is_method_expr(*needle, scope) => {
                        self.string_array(*haystack).map(|values| {
                            values
                                .iter()
                                .filter_map(|v| {
                                    let v = v.to_ascii_uppercase();
                                    HttpMethod::ALL.into_iter().find(|m| m.as_str() == v)
                                })
                                .collect()
                        })
                    }
                    _ => None,
                };
                match methods {
                    Some(m) if !m.is_empty() => (vec![(true, m.clone())], Some(m)),
                    _ => (Vec::new(), None),
                }
            }
            _ => (Vec::new(), None),
        }
    }

    /// The branch stops the request: `exit`, `die`.
    fn ends_request(&self, node: Node<'_>) -> bool {
        let statements: Vec<Node<'_>> =
            if matches!(node.kind(), "compound_statement" | "colon_block") {
                let mut cursor = node.walk();
                node.named_children(&mut cursor).collect()
            } else {
                vec![node]
            };
        statements.iter().any(|s| match s.kind() {
            "exit_statement" => true,
            "expression_statement" => s.named_child(0).is_some_and(|e| match e.kind() {
                _ if self.fw_ends(e) => true,
                "name" => matches!(self.text(e).to_ascii_lowercase().as_str(), "die" | "exit"),
                "function_call_expression" => {
                    matches!(self.call_name(e).as_deref(), Some("die" | "exit"))
                }
                _ => false,
            }),
            _ => false,
        })
    }

    /// A `switch` on the method returns what each case establishes,
    /// limited to that case's methods (D41); other switches return none.
    fn switch_statement(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        scope: &mut Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        let mut out = Vec::new();
        let Some(condition) = node.child_by_field_name("condition") else {
            return out;
        };
        self.walk(condition, ctx, Flags::default(), scope, body);
        let Some(block) = node.child_by_field_name("body") else {
            return out;
        };
        let mut cursor = block.walk();
        let arms: Vec<Node<'_>> = block.named_children(&mut cursor).collect();

        if self.is_method_expr(condition, scope) {
            let mut all = Vec::new();
            let mut pending = Vec::new();
            for arm in &arms {
                match arm.kind() {
                    "case_statement" => {
                        if let Some(m) = arm
                            .child_by_field_name("value")
                            .and_then(|v| self.method_literal(v))
                        {
                            pending.push(m);
                            if !all.contains(&m) {
                                all.push(m);
                            }
                        }
                        let statements = case_statements(*arm);
                        if !statements.is_empty() {
                            let methods = (!pending.is_empty()).then(|| pending.clone());
                            let mut inner = Ctx {
                                methods: methods.clone(),
                                ..ctx.clone()
                            };
                            for statement in statements {
                                let new =
                                    self.walk(statement, &inner, Flags::default(), scope, body);
                                inner.after.extend(new.iter().cloned());
                                if let Some(methods) = &methods {
                                    out.extend(new.into_iter().map(|a| Active {
                                        methods: Some(methods.clone()),
                                        ..a
                                    }));
                                }
                            }
                            pending.clear();
                        }
                    }
                    _ => {
                        pending.clear();
                        self.walk_children(*arm, ctx, scope, body);
                    }
                }
            }
            if !all.is_empty() {
                body.method_checks.push(MethodCheck::Switch(all));
            }
            return out;
        }

        if let Some(input) = self.input_of(condition, scope) {
            let values: Vec<String> = arms
                .iter()
                .filter(|a| a.kind() == "case_statement")
                .filter_map(|a| a.child_by_field_name("value"))
                .filter_map(|v| {
                    self.string_literal(v)
                        .or_else(|| (v.kind() == "integer").then(|| self.text(v).to_string()))
                })
                .collect();
            let index = self.new_dispatch(body, input, values, line_of(node));
            let mut first_pending: Option<String> = None;
            for arm in &arms {
                match arm.kind() {
                    "case_statement" => {
                        let value = arm.child_by_field_name("value").and_then(|v| {
                            self.string_literal(v)
                                .or_else(|| Some(self.text(v).to_string()))
                        });
                        if first_pending.is_none() {
                            first_pending = value;
                        }
                        let statements = case_statements(*arm);
                        if !statements.is_empty() {
                            let mut inner = Ctx {
                                dispatch: first_pending.take().map(|value| DispatchTag {
                                    file: self.path.to_string(),
                                    index,
                                    value,
                                }),
                                ..ctx.clone()
                            };
                            for statement in statements {
                                let new =
                                    self.walk(statement, &inner, Flags::default(), scope, body);
                                inner.after.extend(new);
                            }
                        }
                    }
                    _ => {
                        first_pending = None;
                        self.walk_children(*arm, ctx, scope, body);
                    }
                }
            }
            return out;
        }

        /* Other switches: each case is its own list. */
        for arm in &arms {
            let mut inner = ctx.clone();
            let mut cursor = arm.walk();
            let children: Vec<Node<'_>> = arm.named_children(&mut cursor).collect();
            for child in children {
                let new = self.walk(child, &inner, Flags::default(), scope, body);
                inner.after.extend(new);
            }
        }
        out
    }

    fn collect_functions(&mut self, node: Node<'_>, out: &mut Vec<FunctionDef>) {
        if node.kind() == "function_definition"
            && let (Some(name), Some(body_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            )
        {
            let mut body = Body::default();
            let mut scope = Scope::default();
            body.end_active = self.walk_list(body_node, &Ctx::default(), &mut scope, &mut body);
            let params = self.param_names(node);
            out.push(FunctionDef {
                name: self.text(name).to_ascii_lowercase(),
                shown: self.text(name).to_ascii_lowercase(),
                entry_of: None,
                line: line_of(node),
                end: end_line_of(node),
                body,
                params,
                ir: self.lower_body(body_node),
            });
        }
        /* Class bodies hold methods, which Phase 2 reads. */
        if node.kind() == "class_declaration" || node.kind() == "trait_declaration" {
            return;
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            self.collect_functions(child, out);
        }
    }

    fn param_names(&self, node: Node<'_>) -> Vec<String> {
        node.child_by_field_name("parameters")
            .map(|list| {
                let mut cursor = list.walk();
                list.named_children(&mut cursor)
                    .filter_map(|p| p.child_by_field_name("name"))
                    .map(|n| self.text(n).trim_start_matches('$').to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn has_direct_access_guard(&self, root: Node<'_>) -> bool {
        let mut cursor = root.walk();
        let statements: Vec<Node<'_>> = root
            .named_children(&mut cursor)
            .filter(|n| {
                !matches!(
                    n.kind(),
                    "php_tag"
                        | "comment"
                        | "namespace_definition"
                        | "namespace_use_declaration"
                        | "declare_statement"
                ) && !(n.kind() == "text_interpolation"
                    && self
                        .text(*n)
                        .trim()
                        .trim_start_matches("?>")
                        .trim()
                        .is_empty())
            })
            .take(GUARD_WINDOW)
            .collect();
        statements.iter().any(|s| self.is_guard_statement(*s))
    }

    fn is_guard_statement(&self, node: Node<'_>) -> bool {
        match node.kind() {
            /* defined('X') or die(); */
            "expression_statement" => {
                let Some(expr) = node.named_child(0) else {
                    return false;
                };
                if expr.kind() != "binary_expression" {
                    return false;
                }
                let op = expr
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let left = expr.child_by_field_name("left");
                let right = expr.child_by_field_name("right");
                matches!(op, "or" | "||")
                    && left.is_some_and(|l| self.is_defined_call(l))
                    && right.is_some_and(|r| self.is_exit_expr(r))
            }
            /* if (!defined('X')) exit; and the __FILE__ / PHP_SELF check */
            "if_statement" => {
                let (Some(condition), Some(branch)) = (
                    node.child_by_field_name("condition"),
                    node.child_by_field_name("body"),
                ) else {
                    return false;
                };
                if !self.ends_request(branch) {
                    return false;
                }
                let condition = unwrap_parens(condition);
                let not_defined = condition.kind() == "unary_op_expression"
                    && condition
                        .child_by_field_name("argument")
                        .is_some_and(|a| self.is_defined_call(a));
                let text = self.text(condition);
                let self_check = text.contains("__FILE__")
                    && ["PHP_SELF", "SCRIPT_NAME", "SCRIPT_FILENAME", "REQUEST_URI"]
                        .iter()
                        .any(|k| text.contains(k));
                not_defined || self_check
            }
            _ => false,
        }
    }

    fn is_defined_call(&self, node: Node<'_>) -> bool {
        let node = unwrap_parens(node);
        node.kind() == "function_call_expression"
            && self.call_name(node).as_deref() == Some("defined")
    }

    fn is_exit_expr(&self, node: Node<'_>) -> bool {
        let node = unwrap_parens(node);
        match node.kind() {
            "exit_statement" => true,
            "name" => matches!(
                self.text(node).to_ascii_lowercase().as_str(),
                "die" | "exit"
            ),
            "function_call_expression" => {
                matches!(self.call_name(node).as_deref(), Some("die" | "exit"))
            }
            _ => false,
        }
    }

    /// The value of a string literal with no interpolation.
    fn string_literal(&self, node: Node<'_>) -> Option<String> {
        let node = unwrap_parens(node);
        if !matches!(node.kind(), "string" | "encapsed_string") {
            return None;
        }
        let mut out = String::new();
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            match child.kind() {
                "string_content" => out.push_str(self.text(child)),
                "escape_sequence" => out.push_str(unescape(self.text(child))),
                _ => return None,
            }
        }
        Some(out)
    }
}

fn line_of(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

fn end_line_of(node: Node<'_>) -> u32 {
    u32::try_from(node.end_position().row)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

fn case_statements(arm: Node<'_>) -> Vec<Node<'_>> {
    let value_id = arm.child_by_field_name("value").map(|v| v.id());
    let mut cursor = arm.walk();
    arm.named_children(&mut cursor)
        .filter(|c| Some(c.id()) != value_id)
        .collect()
}

fn unescape(sequence: &str) -> &str {
    match sequence {
        "\\'" => "'",
        "\\\"" => "\"",
        "\\\\" => "\\",
        "\\$" => "$",
        other => other,
    }
}

fn parent(dir: &str) -> Option<String> {
    if dir.is_empty() {
        None
    } else {
        Some(crate::parent_dir(dir).to_string())
    }
}

/// A literal path from an array map or an allowlist.
fn literal_target(path: &str) -> IncludeTarget {
    if path.starts_with('/') || path.contains(':') {
        IncludeTarget::Unknown
    } else {
        IncludeTarget::Relative(path.to_string())
    }
}

/// Parts that hold no input: a directory and literals, or literals only.
fn fold_parts(parts: &[Part]) -> IncludeTarget {
    let mut dir: Option<&str> = None;
    let mut text = String::new();
    for (i, part) in parts.iter().enumerate() {
        match part {
            Part::Dir(d) if i == 0 => dir = Some(d),
            Part::Lit(s) => text.push_str(s),
            _ => return IncludeTarget::Unknown,
        }
    }
    match dir {
        Some(d) => match crate::join_normalize(d, text.trim_start_matches('/')) {
            Some(path) => IncludeTarget::Project(path),
            None => IncludeTarget::Unknown,
        },
        None if text.is_empty() => IncludeTarget::Unknown,
        None => literal_target(&text),
    }
}

/// Methods that run sql on a PDO or mysqli object (D45).
const SQL_METHODS: [&str; 5] = ["query", "exec", "prepare", "multi_query", "real_query"];

/// The first sink catalogue (D45): sink kind and, for sql, which argument
/// holds the query.
fn function_sink(name: &str) -> Option<(SinkKind, Option<usize>)> {
    let entry = match name {
        "mysqli_query" | "mysqli_real_query" | "mysqli_multi_query" | "mysqli_prepare"
        | "pg_query" | "pg_prepare" | "pg_send_query" => (SinkKind::Sql, Some(1)),
        "mysql_query" | "sqlite_query" | "sqlite_exec" | "odbc_exec" | "mssql_query" => {
            (SinkKind::Sql, Some(0))
        }
        "file_put_contents" | "fwrite" | "fputs" | "move_uploaded_file" | "unlink" | "rename"
        | "copy" | "mkdir" | "rmdir" | "touch" | "chmod" => (SinkKind::FileWrite, None),
        "exec" | "system" | "passthru" | "shell_exec" | "popen" | "proc_open" | "pcntl_exec" => {
            (SinkKind::Command, None)
        }
        "eval" | "assert" | "create_function" => (SinkKind::CodeEval, None),
        _ => return None,
    };
    Some(entry)
}

/// A query that changes data (D45), by its first word.
fn is_write_query(text: &str) -> bool {
    let first = text
        .trim_start_matches(|c: char| c.is_whitespace() || c == '(')
        .split(|c: char| !c.is_ascii_alphabetic())
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(
        first.as_str(),
        "INSERT" | "UPDATE" | "DELETE" | "REPLACE" | "CREATE" | "DROP" | "ALTER" | "TRUNCATE"
    )
}

/// A truth test of a session value (D42): a role for a key named like
/// `is_admin` or `admin`, otherwise any logged-in user.
fn truthy_test(key: Option<&str>) -> GuardTest {
    let Some(key) = key else {
        return GuardTest::Authn;
    };
    let lower = key.to_ascii_lowercase();
    let name = lower.strip_prefix("is_").unwrap_or(&lower);
    match name {
        "admin" | "administrator" | "superuser" | "superadmin" | "staff" | "manager"
        | "moderator" => GuardTest::Role(vec![name.to_string()]),
        _ => GuardTest::Authn,
    }
}

/// Values that say yes or no rather than name a role.
fn is_flag(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            value.to_ascii_lowercase().as_str(),
            "yes" | "true" | "on" | "y"
        )
}

/// `$_SESSION['level'] == 3`: a role named after key and value when the
/// key speaks of roles, otherwise a login flag.
fn value_test(key: Option<&str>, value: &str) -> Option<GuardTest> {
    let name = key.unwrap_or("");
    if speaks_of_roles(name) {
        let name = name.to_ascii_lowercase();
        return Some(GuardTest::Role(vec![format!("{name}={value}")]));
    }
    /* Being 0 is what a visitor who is not logged in passes. */
    (value != "0").then(|| truthy_test(key))
}

fn speaks_of_roles(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    !key.starts_with("is_")
        && [
            "role", "type", "level", "group", "rank", "access", "priv", "admin",
        ]
        .iter()
        .any(|w| key.contains(w))
}

/// PHP functions that never answer a guard question; `!f()` on them is
/// input validation, not a predicate function.
fn is_known_builtin(name: &str) -> bool {
    /* Not every is_* name: is_logged_in() is a project's own predicate. */
    const IS_BUILTINS: [&str; 21] = [
        "is_numeric",
        "is_int",
        "is_integer",
        "is_string",
        "is_array",
        "is_null",
        "is_bool",
        "is_float",
        "is_object",
        "is_callable",
        "is_file",
        "is_dir",
        "is_readable",
        "is_writable",
        "is_uploaded_file",
        "is_resource",
        "is_scalar",
        "is_iterable",
        "is_countable",
        "is_a",
        "is_subclass_of",
    ];
    IS_BUILTINS.contains(&name)
        || name.starts_with("ctype_")
        || name.starts_with("preg_")
        || name.starts_with("str")
        || name.starts_with("array_")
        || name.starts_with("mysqli_")
        || name.starts_with("file")
        || matches!(
            name,
            "defined"
                | "function_exists"
                | "class_exists"
                | "method_exists"
                | "in_array"
                | "count"
                | "filter_var"
                | "filter_input"
                | "password_verify"
                | "session_start"
                | "headers_sent"
                | "checkdate"
                | "json_decode"
                | "trim"
                | "intval"
        )
}

/// `ROLE_ADMIN`, `ADMIN`: an upper-case constant name.
fn is_constant_name(text: &str) -> bool {
    !text.is_empty()
        && !matches!(
            text.to_ascii_lowercase().as_str(),
            "true" | "false" | "null"
        )
        && text
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && text.chars().any(|c| c.is_ascii_uppercase())
}

/// The container of a request array read as a whole. `$_SERVER` holds far
/// more than request headers, so a whole-array read of it is not counted.
fn whole_array_container(global: &str) -> Option<Container> {
    match global {
        "_GET" => Some(Container::Query),
        "_POST" => Some(Container::Form),
        "_COOKIE" => Some(Container::Cookie),
        "_FILES" => Some(Container::File),
        "_REQUEST" => Some(Container::Request),
        _ => None,
    }
}

/// Maps a superglobal and key to an input (D25). `$_SERVER` counts only
/// for request headers.
fn input_for(global: &str, key: &str) -> Option<InputRef> {
    let container = match global {
        "_GET" => Container::Query,
        "_POST" => Container::Form,
        "_COOKIE" => Container::Cookie,
        "_FILES" => Container::File,
        "_REQUEST" => Container::Request,
        "_SERVER" => {
            let header = key.strip_prefix("HTTP_")?;
            return Some(InputRef {
                container: Container::Header,
                key: header_name(header),
            });
        }
        _ => return None,
    };
    Some(InputRef {
        container,
        key: key.to_string(),
    })
}

/// `X_API_KEY` -> `X-Api-Key`.
fn header_name(raw: &str) -> String {
    raw.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let lower = part.to_ascii_lowercase();
            let mut chars = lower.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_names_are_http_style() {
        assert_eq!(header_name("X_API_KEY"), "X-Api-Key");
        assert_eq!(header_name("USER_AGENT"), "User-Agent");
        assert_eq!(header_name("AUTHORIZATION"), "Authorization");
    }
}
