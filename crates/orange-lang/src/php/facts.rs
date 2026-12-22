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

use orange_core::plan::HttpMethod;
use tree_sitter::Node;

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
}

impl Ctx {
    /// The inner context wins where it says something.
    pub fn within(&self, inner: &Ctx) -> Ctx {
        Ctx {
            methods: inner.methods.clone().or_else(|| self.methods.clone()),
            dispatch: inner.dispatch.clone().or_else(|| self.dispatch.clone()),
        }
    }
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DynamicRead {
    pub container: Container,
    pub line: u32,
    pub ctx: Ctx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FunctionDef {
    pub name: String,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileFacts {
    pub path: String,
    pub top: Body,
    pub functions: Vec<FunctionDef>,
    /// The top of the file refuses to run when requested directly (D22).
    pub direct_access_guard: bool,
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

pub(crate) fn lower(path: &str, source: &[u8], tree: &tree_sitter::Tree) -> FileFacts {
    let root = tree.root_node();
    let mut lower = Lower {
        src: source,
        path,
        dir: crate::parent_dir(path),
        next_dispatch: 0,
    };

    let mut top = Body::default();
    let mut scope = Scope::default();
    lower.walk(
        root,
        &Ctx::default(),
        Flags::default(),
        &mut scope,
        &mut top,
    );

    let mut functions = Vec::new();
    lower.collect_functions(root, &mut functions);

    FileFacts {
        path: path.to_string(),
        top,
        functions,
        direct_access_guard: lower.has_direct_access_guard(root),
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
}

/// Variables of one body. PHP functions have their own scope.
#[derive(Debug, Default)]
struct Scope {
    aliases: HashMap<String, Alias>,
    /// `$routes = ['a' => 'pages/a.php', ...]`
    arrays: HashMap<String, Vec<(String, String)>>,
    /// `in_array($page, ['a', 'b'])`
    allowlists: HashMap<String, Vec<String>>,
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
}

impl<'a> Lower<'a> {
    fn text(&self, node: Node<'_>) -> &'a str {
        node.utf8_text(self.src).unwrap_or("")
    }

    fn walk(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) {
        match node.kind() {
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
            }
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
            "if_statement" => self.if_statement(node, ctx, scope, body),
            "switch_statement" => self.switch_statement(node, ctx, scope, body),
            _ => self.walk_children(node, ctx, scope, body),
        }
    }

    fn walk_children(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            self.walk(child, ctx, Flags::default(), scope, body);
        }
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
                _ => Part::Other,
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
                input_for(self.superglobal(object)?, &key)
            }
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
            } else {
                self.input_of(value, scope).map(Alias::Input)
            };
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
    }

    fn if_statement(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        if let Some(condition) = node.child_by_field_name("condition") {
            self.walk(condition, ctx, Flags::default(), scope, body);
            let (checks, positive) = self.condition_methods(condition, scope);
            let branch = node.child_by_field_name("body");
            for (is_positive, methods) in checks {
                if is_positive {
                    body.method_checks.push(MethodCheck::Positive(methods));
                } else if branch.is_some_and(|b| self.ends_request(b)) {
                    body.method_checks.push(MethodCheck::Negative(methods));
                }
            }
            if let Some(branch) = branch {
                let inner = match positive {
                    Some(methods) => Ctx {
                        methods: Some(methods),
                        dispatch: ctx.dispatch.clone(),
                    },
                    None => ctx.clone(),
                };
                self.walk(branch, &inner, Flags::default(), scope, body);
            }
        }
        let mut cursor = node.walk();
        let alternatives: Vec<Node<'_>> = node
            .children_by_field_name("alternative", &mut cursor)
            .collect();
        for alternative in alternatives {
            match alternative.kind() {
                "else_if_clause" => self.if_statement(alternative, ctx, scope, body),
                _ => self.walk_children(alternative, ctx, scope, body),
            }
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
                "name" => matches!(self.text(e).to_ascii_lowercase().as_str(), "die" | "exit"),
                "function_call_expression" => {
                    matches!(self.call_name(e).as_deref(), Some("die" | "exit"))
                }
                _ => false,
            }),
            _ => false,
        })
    }

    fn switch_statement(&mut self, node: Node<'_>, ctx: &Ctx, scope: &mut Scope, body: &mut Body) {
        let Some(condition) = node.child_by_field_name("condition") else {
            return;
        };
        self.walk(condition, ctx, Flags::default(), scope, body);
        let Some(block) = node.child_by_field_name("body") else {
            return;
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
                            let inner = Ctx {
                                methods: (!pending.is_empty()).then(|| pending.clone()),
                                dispatch: ctx.dispatch.clone(),
                            };
                            for statement in statements {
                                self.walk(statement, &inner, Flags::default(), scope, body);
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
            return;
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
                            let inner = Ctx {
                                methods: ctx.methods.clone(),
                                dispatch: first_pending.take().map(|value| DispatchTag {
                                    file: self.path.to_string(),
                                    index,
                                    value,
                                }),
                            };
                            for statement in statements {
                                self.walk(statement, &inner, Flags::default(), scope, body);
                            }
                        }
                    }
                    _ => {
                        first_pending = None;
                        self.walk_children(*arm, ctx, scope, body);
                    }
                }
            }
            return;
        }

        self.walk_children(block, ctx, scope, body);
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
            self.walk_children(body_node, &Ctx::default(), &mut scope, &mut body);
            out.push(FunctionDef {
                name: self.text(name).to_ascii_lowercase(),
                body,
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
