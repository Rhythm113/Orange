/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Lowers PHP to the taint IR (D52). A second walk over the same tree as
 * the facts lowering, sharing its helpers: request reads become sources
 * with the keys of D25, `$_SESSION` becomes the session label, string
 * building keeps its literal parts (for the sink context, D54), and the
 * control flow keeps its shape. Method branches and validations that end
 * the request (D53) are worked out here, where the syntax is.
 */

use std::collections::HashMap;

use tree_sitter::Node;

use super::{Alias, Lower, Scope, case_statements, input_for, line_of, unwrap_parens};
use crate::php::outline::{flat, last_part};
use crate::taint::ir::{Callee, Case, Container, Expr, Sanitizer, Stmt};

/// Per-body state of the lowering.
#[derive(Debug, Default)]
pub(super) struct IrCtx {
    scope: Scope,
    /// Includes seen so far per line, to number them like the facts do.
    includes_on_line: HashMap<u32, u32>,
    pending_echo: bool,
}

impl<'a> Lower<'a> {
    /// The statements of a body: a file's top level or a function body.
    pub(super) fn lower_body(&self, node: Node<'_>) -> Vec<Stmt> {
        let mut cx = IrCtx::default();
        let mut out = Vec::new();
        self.lower_stmt(node, &mut cx, &mut out);
        out
    }

    /// The statements of a function. PHP makes a number of what is given
    /// for a parameter with a number type, or stops.
    pub(super) fn function_with_types(&self, node: Node<'_>) -> Vec<Stmt> {
        let mut out = Vec::new();
        if let Some(list) = node.child_by_field_name("parameters") {
            let mut cursor = list.walk();
            let params: Vec<Node<'_>> = list.named_children(&mut cursor).collect();
            for p in params {
                let number = p.child_by_field_name("type").is_some_and(|t| {
                    matches!(
                        self.text(t).trim_start_matches('?'),
                        "int" | "float" | "bool"
                    )
                });
                if let Some(name) = p.child_by_field_name("name").filter(|_| number) {
                    let target = self.text(name).trim_start_matches('$').to_string();
                    out.push(Stmt::AssignNumber(target));
                }
            }
        }
        out.extend(self.function_body(node));
        out
    }

    /// The statements of a function of any kind; an arrow function returns
    /// its expression.
    pub(super) fn function_body(&self, node: Node<'_>) -> Vec<Stmt> {
        let Some(body) = node.child_by_field_name("body") else {
            return Vec::new();
        };
        if node.kind() == "arrow_function" {
            return vec![Stmt::Return {
                value: Some(self.lower_expr(body, &mut IrCtx::default())),
                line: line_of(body),
            }];
        }
        self.lower_body(body)
    }

    fn lower_stmt(&self, node: Node<'_>, cx: &mut IrCtx, out: &mut Vec<Stmt>) {
        match node.kind() {
            "program"
            | "compound_statement"
            | "colon_block"
            | "declare_statement"
            | "namespace_definition" => {
                self.lower_children(node, cx, out);
            }
            "text_interpolation" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    match child.kind() {
                        "text" => out.push(Stmt::Text(self.text(child).to_string())),
                        "php_tag" if self.text(child) == "<?=" => cx.pending_echo = true,
                        _ => {}
                    }
                }
            }
            "text" => out.push(Stmt::Text(self.text(node).to_string())),
            "php_tag" => {
                if self.text(node) == "<?=" {
                    cx.pending_echo = true;
                }
            }
            "expression_statement" => {
                let mut cursor = node.walk();
                let expr = node
                    .named_children(&mut cursor)
                    .find(|c| c.kind() != "comment");
                let Some(expr) = expr else { return };
                if cx.pending_echo {
                    cx.pending_echo = false;
                    out.push(Stmt::Echo {
                        parts: self.echo_parts(expr, cx),
                        line: line_of(expr),
                    });
                    return;
                }
                self.lower_expression_statement(expr, cx, out);
            }
            "echo_statement" => {
                let mut parts = Vec::new();
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    if child.kind() == "sequence_expression" {
                        let mut c2 = child.walk();
                        let items: Vec<Node<'_>> = child.named_children(&mut c2).collect();
                        for item in items {
                            parts.extend(self.echo_parts(item, cx));
                        }
                    } else if child.kind() != "comment" {
                        parts.extend(self.echo_parts(child, cx));
                    }
                }
                out.push(Stmt::Echo {
                    parts,
                    line: line_of(node),
                });
            }
            "return_statement" => out.push(Stmt::Return {
                value: node.named_child(0).map(|e| self.lower_expr(e, cx)),
                line: line_of(node),
            }),
            "if_statement" => out.push(self.lower_if(node, cx)),
            "switch_statement" => out.push(self.lower_switch(node, cx)),
            "foreach_statement" => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                let body_id = node.child_by_field_name("body").map(|b| b.id());
                let mut bind = Vec::new();
                if let Some(iterated) = children.first() {
                    let value = self.lower_expr(*iterated, cx);
                    for target in children.iter().skip(1).filter(|c| Some(c.id()) != body_id) {
                        for var in self.bound_vars(*target) {
                            bind.push((var, value.clone()));
                        }
                    }
                }
                let mut body = Vec::new();
                if let Some(b) = node.child_by_field_name("body") {
                    self.lower_stmt(b, cx, &mut body);
                }
                out.push(Stmt::Loop { bind, body });
            }
            "for_statement" | "while_statement" | "do_statement" => {
                let body_node = node.child_by_field_name("body");
                let mut cursor = node.walk();
                let parts: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for part in &parts {
                    if Some(part.id()) != body_node.map(|b| b.id()) && part.kind() != "comment" {
                        out.push(Stmt::Eval {
                            expr: self.lower_expr(*part, cx),
                            line: line_of(*part),
                        });
                    }
                }
                let mut body = Vec::new();
                if let Some(b) = body_node {
                    self.lower_stmt(b, cx, &mut body);
                }
                out.push(Stmt::Loop {
                    bind: Vec::new(),
                    body,
                });
            }
            "try_statement" => {
                let mut then = Vec::new();
                let mut els = Vec::new();
                if let Some(b) = node.child_by_field_name("body") {
                    self.lower_stmt(b, cx, &mut then);
                }
                let mut cursor = node.walk();
                let clauses: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for clause in clauses {
                    if matches!(clause.kind(), "catch_clause" | "finally_clause")
                        && let Some(b) = clause.child_by_field_name("body")
                    {
                        self.lower_stmt(b, cx, &mut els);
                    }
                }
                out.push(Stmt::If {
                    cond: Expr::Clean,
                    then,
                    els,
                    methods: None,
                    validates: Vec::new(),
                });
            }
            "exit_statement" => {
                if let Some(message) = node.named_child(0) {
                    out.push(Stmt::Echo {
                        parts: self.echo_parts(message, cx),
                        line: line_of(node),
                    });
                }
                out.push(Stmt::Exit {
                    line: line_of(node),
                });
            }
            "function_definition"
            | "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "comment"
            | "global_declaration"
            | "function_static_declaration"
            | "unset_statement"
            | "namespace_use_declaration"
            | "const_declaration" => {}
            _ => self.lower_children(node, cx, out),
        }
    }

    fn lower_children(&self, node: Node<'_>, cx: &mut IrCtx, out: &mut Vec<Stmt>) {
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for child in children {
            self.lower_stmt(child, cx, out);
        }
    }

    /// The variables a foreach binds (`$k => $v`, `$v`, `[$a, $b]`).
    fn bound_vars(&self, node: Node<'_>) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if n.kind() == "variable_name" {
                out.push(self.text(n).trim_start_matches('$').to_string());
                continue;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        out
    }

    fn lower_expression_statement(&self, expr: Node<'_>, cx: &mut IrCtx, out: &mut Vec<Stmt>) {
        let expr = unwrap_parens(expr);
        let line = line_of(expr);
        match expr.kind() {
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => {
                let nth = cx.includes_on_line.entry(line).or_insert(0);
                let this = *nth;
                *nth += 1;
                if let Some(path) = expr.named_child(0) {
                    let path = self.lower_expr(path, cx);
                    out.push(Stmt::Eval {
                        expr: Expr::Call {
                            callee: Callee::Function("<include>".to_string()),
                            args: vec![path],
                            line,
                        },
                        line,
                    });
                }
                out.push(Stmt::Include { line, nth: this });
            }
            "assignment_expression" | "reference_assignment_expression" => {
                let (Some(left), Some(right)) = (
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                ) else {
                    return;
                };
                if self.is_method_expr(right, &cx.scope) && left.kind() == "variable_name" {
                    cx.scope.aliases.insert(
                        self.text(left).trim_start_matches('$').to_string(),
                        Alias::Method,
                    );
                }
                let value = self.lower_expr(right, cx);
                match self.assign_target(left) {
                    Some((target, path)) if path.is_empty() => out.push(Stmt::Assign {
                        target,
                        value,
                        line,
                    }),
                    Some((target, path)) => out.push(Stmt::AssignAdd {
                        target,
                        path,
                        replace: true,
                        value,
                        line,
                    }),
                    None if left.kind() == "list_literal" => {
                        for target in self.bound_vars(left) {
                            out.push(Stmt::Assign {
                                target,
                                value: Expr::Index {
                                    base: Box::new(value.clone()),
                                    key: None,
                                },
                                line,
                            });
                        }
                    }
                    None => out.push(Stmt::Eval { expr: value, line }),
                }
            }
            "augmented_assignment_expression" => {
                let op = expr
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let (Some(left), Some(right)) = (
                    expr.child_by_field_name("left"),
                    expr.child_by_field_name("right"),
                ) else {
                    return;
                };
                let value = self.lower_expr(right, cx);
                let Some((target, path)) = self.assign_target(left) else {
                    out.push(Stmt::Eval { expr: value, line });
                    return;
                };
                match op {
                    ".=" | "??=" => out.push(Stmt::AssignAdd {
                        target,
                        path,
                        replace: false,
                        value,
                        line,
                    }),
                    _ => out.push(Stmt::Eval { expr: value, line }),
                }
            }
            /* What comes after it in this function is not reached. */
            "throw_expression" => out.push(Stmt::Return {
                value: expr
                    .named_child(0)
                    .map(|e| Expr::Test(vec![self.lower_expr(e, cx)])),
                line,
            }),
            "print_intrinsic" => out.push(Stmt::Echo {
                parts: expr
                    .named_child(0)
                    .map(|e| self.echo_parts(e, cx))
                    .unwrap_or_default(),
                line,
            }),
            "function_call_expression"
                if matches!(self.call_name(expr).as_deref(), Some("die" | "exit")) =>
            {
                let args = self.arguments(expr);
                if let Some(message) = args.first() {
                    out.push(Stmt::Echo {
                        parts: self.echo_parts(*message, cx),
                        line,
                    });
                }
                out.push(Stmt::Exit { line });
            }
            "name"
                if matches!(
                    self.text(expr).to_ascii_lowercase().as_str(),
                    "die" | "exit"
                ) =>
            {
                out.push(Stmt::Exit { line });
            }
            _ => out.push(Stmt::Eval {
                expr: self.lower_expr(expr, cx),
                line,
            }),
        }
    }

    /// The variable an assignment writes, and the keys of the part of it
    /// that is written: `k` for `$x['k']`, none for `$x`.
    fn assign_target(&self, left: Node<'_>) -> Option<(String, Vec<String>)> {
        let left = unwrap_parens(left);
        match left.kind() {
            "variable_name" if self.superglobal(left).is_none() => Some((
                self.text(left).trim_start_matches('$').to_string(),
                Vec::new(),
            )),
            "subscript_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression" => {
                let base = left.named_child(0)?;
                let (name, mut path) = self.assign_target(base)?;
                let key = left.named_child(1).and_then(|k| {
                    if left.kind() == "subscript_expression" {
                        self.string_literal(k)
                    } else {
                        (k.kind() == "name").then(|| self.text(k).to_string())
                    }
                });
                path.push(key.unwrap_or_else(|| "*".to_string()));
                Some((name, path))
            }
            _ => None,
        }
    }

    /// Echo arguments split at concatenations, so literal output keeps its
    /// place for the html context (D54).
    fn echo_parts(&self, node: Node<'_>, cx: &mut IrCtx) -> Vec<Expr> {
        match self.lower_expr(node, cx) {
            Expr::Concat(parts) => parts,
            other => vec![other],
        }
    }

    fn lower_if(&self, node: Node<'_>, cx: &mut IrCtx) -> Stmt {
        let condition = node.child_by_field_name("condition");
        let cond = condition
            .map(|c| self.lower_expr(c, cx))
            .unwrap_or(Expr::Clean);
        let methods = condition.and_then(|c| self.condition_methods(c, &cx.scope).1);
        let body = node.child_by_field_name("body");
        /* The engine checks that the branch ends or sets the value anew. */
        let validates = match (condition, body) {
            (Some(c), Some(_)) => self.validated_vars(c),
            _ => Vec::new(),
        };
        let mut then = Vec::new();
        if let Some(b) = body {
            self.lower_stmt(b, cx, &mut then);
        }
        let mut els = Vec::new();
        let mut cursor = node.walk();
        let alternatives: Vec<Node<'_>> = node
            .children_by_field_name("alternative", &mut cursor)
            .collect();
        if let Some(alternative) = alternatives.first() {
            match alternative.kind() {
                "else_if_clause" => {
                    /* The rest of the chain is the else branch. */
                    let nested = self.lower_else_if(&alternatives, cx);
                    els.push(nested);
                }
                _ => {
                    if let Some(b) = alternative.child_by_field_name("body") {
                        self.lower_stmt(b, cx, &mut els);
                    } else {
                        self.lower_children(*alternative, cx, &mut els);
                    }
                }
            }
        }
        Stmt::If {
            cond,
            then,
            els,
            methods,
            validates,
        }
    }

    fn lower_else_if(&self, chain: &[Node<'_>], cx: &mut IrCtx) -> Stmt {
        let first = chain[0];
        let condition = first.child_by_field_name("condition");
        let cond = condition
            .map(|c| self.lower_expr(c, cx))
            .unwrap_or(Expr::Clean);
        let methods = condition.and_then(|c| self.condition_methods(c, &cx.scope).1);
        let mut then = Vec::new();
        if let Some(b) = first.child_by_field_name("body") {
            self.lower_stmt(b, cx, &mut then);
        }
        let mut els = Vec::new();
        if let Some(next) = chain.get(1) {
            if next.kind() == "else_if_clause" {
                els.push(self.lower_else_if(&chain[1..], cx));
            } else if let Some(b) = next.child_by_field_name("body") {
                self.lower_stmt(b, cx, &mut els);
            } else {
                self.lower_children(*next, cx, &mut els);
            }
        }
        Stmt::If {
            cond,
            then,
            els,
            methods,
            validates: Vec::new(),
        }
    }

    /// Variables a failing condition proves safe when its branch ends the
    /// request: `!is_numeric($x)`, `!ctype_digit($x)`, `!in_array($x,
    /// [literals])`, `!filter_var($x, FILTER_VALIDATE_INT)` (D53).
    fn validated_vars(&self, cond: Node<'_>) -> Vec<(String, Sanitizer)> {
        let cond = unwrap_parens(cond);
        match cond.kind() {
            "binary_expression" => {
                let op = cond
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                if !matches!(op, "||" | "or") {
                    return Vec::new();
                }
                let mut out = Vec::new();
                for side in [
                    cond.child_by_field_name("left"),
                    cond.child_by_field_name("right"),
                ]
                .into_iter()
                .flatten()
                {
                    out.extend(self.validated_vars(side));
                }
                out
            }
            "unary_op_expression" => {
                let op = cond
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let Some(arg) = cond.child_by_field_name("argument").map(unwrap_parens) else {
                    return Vec::new();
                };
                if op != "!" || arg.kind() != "function_call_expression" {
                    return Vec::new();
                }
                let args = self.arguments(arg);
                let name = self.call_name(arg).unwrap_or_default();
                let proves = match name.as_str() {
                    "is_numeric" | "ctype_digit" | "is_int" | "is_integer" | "ctype_alnum" => true,
                    "in_array" => args.get(1).is_some_and(|h| self.string_array(*h).is_some()),
                    "filter_var" => args.get(1).is_some_and(|f| {
                        let t = self.text(*f);
                        t.contains("FILTER_VALIDATE_INT") || t.contains("FILTER_VALIDATE_FLOAT")
                    }),
                    _ => false,
                };
                match args.first().map(|a| unwrap_parens(*a)) {
                    Some(var)
                        if proves
                            && var.kind() == "variable_name"
                            && self.superglobal(var).is_none() =>
                    {
                        vec![(
                            self.text(var).trim_start_matches('$').to_string(),
                            Sanitizer::All,
                        )]
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    fn lower_switch(&self, node: Node<'_>, cx: &mut IrCtx) -> Stmt {
        let condition = node.child_by_field_name("condition");
        let subject = condition
            .map(|c| self.lower_expr(c, cx))
            .unwrap_or(Expr::Clean);
        let on_method = condition.is_some_and(|c| self.is_method_expr(c, &cx.scope));
        let mut cases = Vec::new();
        let mut exhaustive = false;
        let mut pending = Vec::new();
        if let Some(block) = node.child_by_field_name("body") {
            let mut cursor = block.walk();
            let arms: Vec<Node<'_>> = block.named_children(&mut cursor).collect();
            for arm in arms {
                let statements: Vec<Node<'_>> = match arm.kind() {
                    "case_statement" => {
                        if on_method
                            && let Some(m) = arm
                                .child_by_field_name("value")
                                .and_then(|v| self.method_literal(v))
                        {
                            pending.push(m);
                        }
                        case_statements(arm)
                    }
                    "default_statement" => {
                        exhaustive = true;
                        let mut c2 = arm.walk();
                        arm.named_children(&mut c2).collect()
                    }
                    _ => continue,
                };
                if statements.is_empty() {
                    continue;
                }
                let mut body = Vec::new();
                for statement in statements {
                    self.lower_stmt(statement, cx, &mut body);
                }
                let methods = (on_method && !pending.is_empty() && arm.kind() == "case_statement")
                    .then(|| pending.clone());
                pending.clear();
                cases.push(Case { methods, body });
            }
        }
        Stmt::Switch {
            subject,
            cases,
            exhaustive,
        }
    }

    pub(super) fn lower_expr(&self, node: Node<'_>, cx: &mut IrCtx) -> Expr {
        let node = unwrap_parens(node);
        let line = line_of(node);
        match node.kind() {
            "string" => Expr::Lit(self.string_literal(node).unwrap_or_default()),
            "encapsed_string" | "heredoc" | "heredoc_body" => {
                let mut parts = Vec::new();
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    match child.kind() {
                        "string_content" | "string_value" => {
                            parts.push(Expr::Lit(self.text(child).to_string()))
                        }
                        "escape_sequence" => parts.push(Expr::Lit(" ".to_string())),
                        "heredoc_start" | "heredoc_end" => {}
                        "heredoc_body" => {
                            if let Expr::Concat(inner) = self.lower_expr(child, cx) {
                                parts.extend(inner);
                            }
                        }
                        _ => parts.push(self.lower_expr(child, cx)),
                    }
                }
                Expr::Concat(parts)
            }
            "nowdoc" => Expr::Lit(self.text(node).to_string()),
            "integer"
            | "float"
            | "boolean"
            | "null"
            | "name"
            | "qualified_name"
            | "class_constant_access_expression"
            | "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => Expr::Clean,
            "variable_name" => {
                let name = self.text(node).trim_start_matches('$');
                match name {
                    "_GET" | "_POST" | "_COOKIE" | "_FILES" | "_REQUEST" => Expr::Source {
                        container: whole_container(name),
                        key: "*".to_string(),
                        line,
                    },
                    "_SESSION" => Expr::Session,
                    "_SERVER" | "GLOBALS" | "_ENV" => Expr::Clean,
                    other => Expr::Var(other.to_string()),
                }
            }
            "subscript_expression" => self.lower_subscript(node, cx),
            "member_access_expression" | "nullsafe_member_access_expression" => {
                let base = node
                    .child_by_field_name("object")
                    .map(|o| self.lower_expr(o, cx))
                    .unwrap_or(Expr::Clean);
                let key = node
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")
                    .map(|n| self.text(n).to_string());
                Expr::Index {
                    base: Box::new(base),
                    key,
                }
            }
            "function_call_expression" => self.lower_call(node, cx),
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let receiver = node
                    .child_by_field_name("object")
                    .map(|o| self.lower_expr(o, cx))
                    .unwrap_or(Expr::Clean);
                let name = node
                    .child_by_field_name("name")
                    .map(|n| self.text(n).to_ascii_lowercase())
                    .unwrap_or_default();
                let args = self
                    .arguments(node)
                    .into_iter()
                    .map(|a| self.lower_expr(a, cx))
                    .collect();
                let on = node
                    .child_by_field_name("object")
                    .map(|o| flat(self.text(o)))
                    .unwrap_or_default();
                Expr::Call {
                    callee: Callee::Method {
                        name,
                        receiver: Box::new(receiver),
                        on,
                        written: self.written_name(node),
                    },
                    args,
                    line,
                }
            }
            "scoped_call_expression" => {
                let name = node
                    .child_by_field_name("name")
                    .map(|n| self.text(n).to_ascii_lowercase())
                    .unwrap_or_default();
                let args = self
                    .arguments(node)
                    .into_iter()
                    .map(|a| self.lower_expr(a, cx))
                    .collect();
                let on = node
                    .child_by_field_name("scope")
                    .map(|s| last_part(self.text(s)))
                    .unwrap_or_default();
                /* `parent::f()` is a call on the same object. */
                let same = matches!(on.as_str(), "parent" | "self" | "static");
                Expr::Call {
                    callee: Callee::Method {
                        name,
                        receiver: Box::new(if same {
                            Expr::Var("this".to_string())
                        } else {
                            Expr::Clean
                        }),
                        on,
                        written: self.written_name(node),
                    },
                    args,
                    line,
                }
            }
            "binary_expression" => {
                let op = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o))
                    .unwrap_or("");
                let left = node
                    .child_by_field_name("left")
                    .map(|l| self.lower_expr(l, cx))
                    .unwrap_or(Expr::Clean);
                let right = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r, cx))
                    .unwrap_or(Expr::Clean);
                match op {
                    "." => {
                        let mut parts = Vec::new();
                        for side in [left, right] {
                            match side {
                                Expr::Concat(inner) => parts.extend(inner),
                                other => parts.push(other),
                            }
                        }
                        Expr::Concat(parts)
                    }
                    "??" | "|>" => Expr::Union(vec![left, right]),
                    "==" | "===" | "!=" | "!==" | "<>" => Expr::Test(vec![left, right]),
                    _ => Expr::Test(vec![Expr::Union(vec![left, right])]),
                }
            }
            "unary_op_expression" => Expr::Test(
                node.child_by_field_name("argument")
                    .map(|a| self.lower_expr(a, cx))
                    .into_iter()
                    .collect(),
            ),
            "anonymous_function" | "arrow_function" => {
                /* Its parameters hide variables of the same name. */
                let mut body: Vec<Stmt> = self
                    .param_names(node)
                    .into_iter()
                    .map(|target| Stmt::Assign {
                        target,
                        value: Expr::Clean,
                        line,
                    })
                    .collect();
                body.extend(self.function_body(node));
                Expr::Closure(body)
            }
            "array_creation_expression" => {
                let mut items = Vec::new();
                let mut cursor = node.walk();
                let elements: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for element in elements {
                    if element.kind() != "array_element_initializer" {
                        continue;
                    }
                    let mut cursor = element.walk();
                    let parts: Vec<Node<'_>> = element
                        .named_children(&mut cursor)
                        .filter(|c| c.kind() != "comment")
                        .collect();
                    let (key, value) = match parts.as_slice() {
                        [key, value] => (self.string_literal(*key), *value),
                        [value] => (None, *value),
                        _ => continue,
                    };
                    items.push((
                        key.unwrap_or_else(|| "*".to_string()),
                        self.lower_expr(value, cx),
                    ));
                }
                Expr::Array(items)
            }
            "cast_expression" => {
                let numeric = node.child_by_field_name("type").is_some_and(|t| {
                    matches!(
                        self.text(t).to_ascii_lowercase().as_str(),
                        "int" | "integer" | "float" | "double" | "bool" | "boolean"
                    )
                });
                let inner = node
                    .child_by_field_name("value")
                    .map(|v| self.lower_expr(v, cx))
                    .unwrap_or(Expr::Clean);
                Expr::Cast {
                    numeric,
                    inner: Box::new(inner),
                }
            }
            "conditional_expression" => {
                let condition = node.child_by_field_name("condition");
                let proven = match (condition, node.child_by_field_name("body")) {
                    (Some(c), Some(b)) => self.proves(c, b),
                    _ => false,
                };
                let test = condition
                    .filter(|_| node.child_by_field_name("body").is_some())
                    .map(|c| Expr::Test(vec![self.lower_expr(c, cx)]))
                    .unwrap_or(Expr::Clean);
                let body = node
                    .child_by_field_name("body")
                    .or_else(|| node.child_by_field_name("condition"))
                    .map(|b| self.lower_expr(b, cx))
                    .unwrap_or(Expr::Clean);
                let alternative = node
                    .child_by_field_name("alternative")
                    .map(|a| self.lower_expr(a, cx))
                    .unwrap_or(Expr::Clean);
                let body = if proven {
                    Expr::Cast {
                        numeric: true,
                        inner: Box::new(body),
                    }
                } else {
                    body
                };
                Expr::Union(vec![test, body, alternative])
            }
            "assignment_expression" | "reference_assignment_expression" => {
                let value = node
                    .child_by_field_name("right")
                    .map(|r| self.lower_expr(r, cx))
                    .unwrap_or(Expr::Clean);
                let target = node
                    .child_by_field_name("left")
                    .and_then(|l| self.assign_target(l));
                match target {
                    Some((target, path)) => Expr::Let {
                        target,
                        path,
                        value: Box::new(value),
                        line,
                    },
                    None => value,
                }
            }
            "shell_command_expression" => {
                let mut parts = Vec::new();
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                for child in children {
                    match child.kind() {
                        "string_content" => parts.push(Expr::Lit(self.text(child).to_string())),
                        _ => parts.push(self.lower_expr(child, cx)),
                    }
                }
                Expr::Call {
                    callee: Callee::Function("shell_exec".to_string()),
                    args: vec![Expr::Concat(parts)],
                    line,
                }
            }
            "error_suppression_expression" => node
                .named_child(0)
                .map(|e| self.lower_expr(e, cx))
                .unwrap_or(Expr::Clean),
            _ => {
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
                Expr::Union(
                    children
                        .into_iter()
                        .filter(|c| c.kind() != "comment")
                        .map(|c| self.lower_expr(c, cx))
                        .collect(),
                )
            }
        }
    }

    fn written_name(&self, call: Node<'_>) -> String {
        call.child_by_field_name("name")
            .map(|n| self.text(n).to_string())
            .unwrap_or_default()
    }

    /// `in_array($x, [literals]) ? $x : ..` and its relatives.
    fn proves(&self, condition: Node<'_>, value: Node<'_>) -> bool {
        let condition = unwrap_parens(condition);
        if condition.kind() != "function_call_expression" {
            return false;
        }
        let args = self.arguments(condition);
        let same = args
            .first()
            .is_some_and(|a| self.text(*a) == self.text(unwrap_parens(value)));
        same && match self.call_name(condition).as_deref() {
            Some("is_numeric" | "ctype_digit" | "is_int" | "ctype_alnum") => true,
            Some("in_array") => args.get(1).is_some_and(|h| self.string_array(*h).is_some()),
            _ => false,
        }
    }

    fn lower_subscript(&self, node: Node<'_>, cx: &mut IrCtx) -> Expr {
        let line = line_of(node);
        let Some(object) = node.named_child(0) else {
            return Expr::Clean;
        };
        let index = node.named_child(1);
        let key = index.and_then(|i| self.string_literal(i));
        if let Some(global) = self.superglobal(object) {
            return match &key {
                Some(k) => match input_for(global, k) {
                    /* PHP strips directories from uploaded file names
                     * itself, so `$_FILES[..]['name']` cannot climb out of
                     * a folder: it arrives already basename'd. */
                    Some(input) if global == "_FILES" => Expr::Call {
                        callee: Callee::Function("basename".to_string()),
                        args: vec![Expr::Source {
                            container: convert(input.container),
                            key: input.key,
                            line,
                        }],
                        line,
                    },
                    Some(input) => Expr::Source {
                        container: convert(input.container),
                        key: input.key,
                        line,
                    },
                    None => Expr::Clean,
                },
                None if global == "_SERVER" => Expr::Clean,
                None => Expr::Source {
                    container: whole_container(global),
                    key: "*".to_string(),
                    line,
                },
            };
        }
        if self.session_key(object, &Scope::default()).is_some() {
            return Expr::Session;
        }
        Expr::Index {
            base: Box::new(self.lower_expr(object, cx)),
            key,
        }
    }

    fn lower_call(&self, node: Node<'_>, cx: &mut IrCtx) -> Expr {
        let line = line_of(node);
        let args_nodes = self.arguments(node);
        let Some(name) = self.call_name(node) else {
            let args = args_nodes
                .into_iter()
                .map(|a| self.lower_expr(a, cx))
                .collect();
            return Expr::Call {
                callee: Callee::Dynamic,
                args,
                line,
            };
        };
        match name.as_str() {
            "file_get_contents" if self.is_php_input(&args_nodes) => {
                return Expr::Source {
                    container: Container::Json,
                    key: "*".to_string(),
                    line,
                };
            }
            "filter_input" => {
                if let Some(input) = self.filter_input(&args_nodes) {
                    let numeric = args_nodes.get(2).is_some_and(|a| {
                        let t = self.text(*a);
                        t.contains("FILTER_VALIDATE_INT")
                            || t.contains("FILTER_VALIDATE_FLOAT")
                            || t.contains("NUMBER_INT")
                    });
                    let source = Expr::Source {
                        container: convert(input.container),
                        key: input.key,
                        line,
                    };
                    return if numeric {
                        Expr::Cast {
                            numeric: true,
                            inner: Box::new(source),
                        }
                    } else {
                        source
                    };
                }
                return Expr::Clean;
            }
            "filter_var" => {
                let value = args_nodes
                    .first()
                    .map(|a| self.lower_expr(*a, cx))
                    .unwrap_or(Expr::Clean);
                let filter = args_nodes.get(1).map(|f| self.text(*f)).unwrap_or("");
                if filter.contains("FILTER_VALIDATE_INT")
                    || filter.contains("FILTER_VALIDATE_FLOAT")
                    || filter.contains("NUMBER_INT")
                {
                    return Expr::Cast {
                        numeric: true,
                        inner: Box::new(value),
                    };
                }
                if filter.contains("SPECIAL_CHARS") {
                    return Expr::Call {
                        callee: Callee::Function("htmlspecialchars".to_string()),
                        args: vec![value],
                        line,
                    };
                }
                return value;
            }
            "unserialize" if args_nodes.len() >= 2 => {
                let options = self.text(args_nodes[1]).to_ascii_lowercase();
                let value = self.lower_expr(args_nodes[0], cx);
                let value = if options.contains("allowed_classes") && options.contains("false") {
                    Expr::Call {
                        callee: Callee::Function("<no_objects>".to_string()),
                        args: vec![value],
                        line,
                    }
                } else {
                    value
                };
                return Expr::Call {
                    callee: Callee::Function("unserialize".to_string()),
                    args: vec![value],
                    line,
                };
            }
            "compact" => {
                return Expr::Array(
                    args_nodes
                        .iter()
                        .filter_map(|a| self.string_literal(*a))
                        .map(|name| (name.clone(), Expr::Var(name)))
                        .collect(),
                );
            }
            "call_user_func" | "call_user_func_array" => {
                let target = args_nodes.first().and_then(|a| self.string_literal(*a));
                let args = args_nodes
                    .iter()
                    .skip(1)
                    .map(|a| self.lower_expr(*a, cx))
                    .collect();
                return Expr::Call {
                    callee: match target {
                        Some(t) => Callee::Function(t.to_ascii_lowercase()),
                        None => Callee::Dynamic,
                    },
                    args,
                    line,
                };
            }
            _ => {}
        }
        let args = args_nodes
            .into_iter()
            .map(|a| self.lower_expr(a, cx))
            .collect();
        Expr::Call {
            callee: Callee::Function(name),
            args,
            line,
        }
    }
}

fn convert(container: super::Container) -> Container {
    match container {
        super::Container::Query => Container::Query,
        super::Container::Form => Container::Form,
        super::Container::Cookie => Container::Cookie,
        super::Container::File => Container::File,
        super::Container::Header => Container::Header,
        super::Container::Json => Container::Json,
        super::Container::Request => Container::Request,
        super::Container::Path => Container::Path,
    }
}

fn whole_container(global: &str) -> Container {
    match global {
        "_GET" => Container::Query,
        "_POST" => Container::Form,
        "_COOKIE" => Container::Cookie,
        "_FILES" => Container::File,
        _ => Container::Request,
    }
}
