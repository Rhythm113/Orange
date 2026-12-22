/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Reads framework code through a profile (D62, D63): `$this->input->
 * post('x')` becomes a form read, `$this->session->userdata('id')` a
 * session test, `$this->load->view('a/b')` an include, `redirect()` the
 * end of the request. What comes out are the same facts plain PHP gives,
 * so the route builder and the rules stay as they are. Only with a profile
 * in force are class methods read; plain PHP keeps D24.
 *
 * Calls that depend on the class at run time are named so the route
 * builder can resolve them: `^c::m` is `$this->m()` written in class c,
 * `@p::m` is a call on the property p, `c::m` names the class itself.
 */

use std::collections::{BTreeSet, HashMap};

use orange_core::plan::SinkKind;
use tree_sitter::Node;

use super::{
    Active, Alias, Body, Call, Container, Ctx, DynamicRead, Flags, FunctionDef, GuardSyntax,
    GuardTest, Include, IncludeTarget, InputRef, Lower, MethodCheck, Read, Scope, Sink, SiteKind,
    end_line_of, input_for, is_write_query, line_of, unwrap_parens,
};
use crate::framework::{CallRule, Denies, Detected, InputFrom, Meaning, Profile};

/// The framework in force for a project.
#[derive(Debug)]
pub(crate) struct FwCx<'a> {
    pub app: Detected<'a>,
    /// What the app folder adds in front of its addresses.
    pub address: String,
    /// Project classes that extend a REST base class, lower case.
    pub rest_classes: BTreeSet<String>,
}

impl FwCx<'_> {
    pub fn profile(&self) -> &'static Profile {
        self.app.profile
    }

    /// The folder a path constant such as APPPATH stands for.
    pub(super) fn constant(&self, name: &str) -> Option<String> {
        self.profile()
            .structure
            .constants
            .get(name)
            .map(|dir| self.app.path(dir))
    }
}

/// A part of the address of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Address {
    Controller,
    Action,
    /// By number, from 1.
    Segment(u32),
}

/// `in_array($this->router->fetch_class(), ['login'])` and the like: code
/// that runs only for the pages it names, or for all others.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct NameCond {
    pub what: Address,
    /// Lower case.
    pub values: Vec<String>,
    pub negate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClassDef {
    pub name: String,
    /// Lower case.
    pub parent: Option<String>,
    /// In a namespace: the router, which knows plain names, cannot load it.
    pub namespaced: bool,
    pub methods: Vec<MethodDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MethodDef {
    pub name: String,
    /// Index into the file's functions.
    pub function: usize,
    pub public: bool,
    pub params: Vec<ParamDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParamDef {
    pub name: String,
    pub integer: bool,
    pub variadic: bool,
}

/// One assignment of a settings file: `$route['a']['post'] = 'b'`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Setting {
    pub variable: String,
    /// None for `[]`.
    pub keys: Vec<Option<String>>,
    pub value: Value,
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Text(String),
    Bool(bool),
    List(Vec<(Option<String>, Value)>),
    Other,
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    /// Neither false, null nor empty.
    pub fn is_on(&self) -> bool {
        match self {
            Value::Bool(b) => *b,
            Value::Text(t) => !t.is_empty(),
            Value::List(l) => !l.is_empty(),
            Value::Other => false,
        }
    }
}

/// The class whose body is being read.
#[derive(Debug, Default)]
pub(super) struct ClassCx {
    name: String,
    parent: Option<String>,
    methods: BTreeSet<String>,
    /// `$this->uid = $this->session->userdata('uid')`,
    /// `$this->CI =& get_instance()`.
    props: HashMap<String, Alias>,
    is_controller: bool,
}

/// One `if` or `elseif` of a chain, or the final `else`.
struct Arm<'t> {
    condition: Option<Node<'t>>,
    body: Option<Node<'t>>,
}

/// Class names and parents of a file, lower case, before lowering: the
/// REST classes of a project are known only when all files were seen.
pub(crate) fn class_heads(source: &[u8], tree: &tree_sitter::Tree) -> Vec<(String, String)> {
    let text = |n: Node<'_>| n.utf8_text(source).unwrap_or("").to_ascii_lowercase();
    let mut out = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "class_declaration" {
            let mut cursor = node.walk();
            let parent = node
                .named_children(&mut cursor)
                .find(|c| c.kind() == "base_clause")
                .and_then(|b| b.named_child(0));
            if let (Some(name), Some(parent)) = (node.child_by_field_name("name"), parent) {
                out.push((text(name), last_part(&text(parent)).to_string()));
            }
            continue;
        }
        if matches!(node.kind(), "function_definition" | "expression_statement") {
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    out
}

fn last_part(name: &str) -> &str {
    name.rsplit('\\').next().unwrap_or(name)
}

impl<'a> Lower<'a> {
    /* ---- objects and calls ---- */

    /// The object an expression stands for, seen from the controller:
    /// `this`, `this.input`, `this.db` (also through its fluent calls).
    fn chain(&self, node: Node<'_>, scope: &Scope) -> Option<String> {
        let fw = self.fw?;
        let node = unwrap_parens(node);
        match node.kind() {
            "variable_name" => {
                let name = self.text(node);
                if name == "$this" {
                    return Some("this".to_string());
                }
                match scope.aliases.get(name.trim_start_matches('$')) {
                    Some(Alias::Place(place)) => Some(place.clone()),
                    _ => None,
                }
            }
            "function_call_expression" => {
                let name = self.call_name(node)?;
                let life = &fw.profile().lifecycle;
                if life.instance.contains(&name) {
                    return Some("this".to_string());
                }
                if !life.parts.contains(&name) {
                    return None;
                }
                let part = self.string_literal(*self.arguments(node).first()?)?;
                Some(format!("this.{}", part.to_ascii_lowercase()))
            }
            "member_access_expression" | "nullsafe_member_access_expression" => {
                let base = self.chain(node.child_by_field_name("object")?, scope)?;
                let name = node
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")?;
                let name = self.text(name).to_ascii_lowercase();
                if base == "this"
                    && let Some(Alias::Place(place)) =
                        self.class.as_ref().and_then(|c| c.props.get(&name))
                {
                    return Some(place.clone());
                }
                Some(format!("{base}.{name}"))
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let base = self.chain(node.child_by_field_name("object")?, scope)?;
                let name = node
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")?;
                let name = self.text(name).to_ascii_lowercase();
                let rule = fw.profile().meaning(&base, &name, false)?;
                matches!(rule.is, Meaning::DbRead | Meaning::DbWrite).then_some(base)
            }
            _ => None,
        }
    }

    /// The profile's rule for a call or a property, and its name.
    fn rule_of(&self, node: Node<'_>, scope: &Scope) -> Option<(&'static CallRule, &'a str)> {
        let fw = self.fw?;
        let node = unwrap_parens(node);
        let is_call = match node.kind() {
            "member_call_expression" | "nullsafe_member_call_expression" => true,
            "member_access_expression" | "nullsafe_member_access_expression" => false,
            _ => return None,
        };
        let base = self.chain(node.child_by_field_name("object")?, scope)?;
        let name = node
            .child_by_field_name("name")
            .filter(|n| n.kind() == "name")?;
        let name = self.text(name);
        let lower = name.to_ascii_lowercase();
        let class = self.class.as_ref();
        if base == "this" && class.is_some_and(|c| c.methods.contains(&lower)) {
            return None;
        }
        let rest = class.is_some_and(|c| {
            fw.rest_classes.contains(&c.name)
                || c.parent
                    .as_ref()
                    .is_some_and(|p| fw.rest_classes.contains(p))
        });
        let rule = fw.profile().meaning(&base, &lower, rest)?;
        let as_property = matches!(
            rule.is,
            Meaning::RawBody
                | Meaning::ControllerName
                | Meaning::ActionName
                | Meaning::Session
                | Meaning::SessionProperty
        );
        let fits = if is_call {
            rule.is != Meaning::SessionProperty
        } else {
            as_property
        };
        fits.then_some((rule, name))
    }

    /// The project function a call names, if it names one.
    fn method_target(&self, node: Node<'_>, scope: &Scope) -> Option<String> {
        let node = unwrap_parens(node);
        let class = self.class.as_ref();
        match node.kind() {
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let object = unwrap_parens(node.child_by_field_name("object")?);
                let name = node
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")?;
                let name = self.text(name).to_ascii_lowercase();
                if let Some(Alias::Object(c)) = self.alias(object, scope) {
                    return Some(format!("{c}::{name}"));
                }
                if object.kind() == "object_creation_expression" {
                    return Some(format!("{}::{name}", self.created(object)?));
                }
                let base = self.chain(object, scope)?;
                if base == "this" {
                    let own = self.text(object) == "$this";
                    let holder = match class {
                        Some(c) if own => c.name.as_str(),
                        /* `$CI->m()`: a function of the running controller. */
                        _ => "",
                    };
                    return Some(format!("^{holder}::{name}"));
                }
                let property = base.strip_prefix("this.").filter(|p| !p.contains('.'))?;
                Some(format!("@{property}::{name}"))
            }
            "scoped_call_expression" => {
                let of = self
                    .text(node.child_by_field_name("scope")?)
                    .to_ascii_lowercase();
                let name = node
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "name")?;
                let name = self.text(name).to_ascii_lowercase();
                match last_part(&of) {
                    "parent" => Some(format!("{}::{name}", class?.parent.as_ref()?)),
                    "self" | "static" => Some(format!("^{}::{name}", class?.name)),
                    other => Some(format!("{other}::{name}")),
                }
            }
            "object_creation_expression" => Some(format!("{}::__construct", self.created(node)?)),
            _ => None,
        }
    }

    /// The class `new Name()` creates, lower case.
    fn created(&self, node: Node<'_>) -> Option<String> {
        let mut cursor = node.walk();
        let name = node
            .named_children(&mut cursor)
            .find(|c| matches!(c.kind(), "name" | "qualified_name"))?;
        Some(last_part(&self.text(name).to_ascii_lowercase()).to_string())
    }

    /// The strings of an argument: one literal, or a list of them.
    fn strings(&self, node: Node<'_>) -> Option<Vec<String>> {
        self.string_literal(node)
            .map(|s| vec![s])
            .or_else(|| self.string_array(node))
    }

    /* ---- facts ---- */

    pub(super) fn fw_member_call(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) {
        let args = self.arguments(node);
        if let Some(object) = node.child_by_field_name("object") {
            /* `$this->db->where('id', $this->input->post('id'))->...` */
            if unwrap_parens(object).kind() != "variable_name" {
                self.walk(object, ctx, Flags::default(), scope, body);
            }
        }
        if let Some((rule, name)) = self.rule_of(node, scope) {
            self.apply(rule, name, &args, node, ctx, flags, scope, body);
            return;
        }
        if node
            .child_by_field_name("name")
            .is_some_and(|n| n.kind() != "name")
        {
            body.dynamic_call = true;
        }
        if let Some(target) = self.method_target(node, scope) {
            body.calls.push(Call {
                name: target,
                line: line_of(node),
                ctx: ctx.clone(),
            });
        }
        self.member_sink(node, ctx, scope, body);
        for arg in args {
            self.walk(arg, ctx, Flags::default(), scope, body);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        rule: &CallRule,
        name: &str,
        args: &[Node<'_>],
        node: Node<'_>,
        ctx: &Ctx,
        flags: Flags,
        scope: &mut Scope,
        body: &mut Body,
    ) {
        let line = line_of(node);
        let mut sink = |kind: SinkKind, state_changing: bool| {
            body.sinks.push(Sink {
                kind,
                callee: format!("->{}", name.to_ascii_lowercase()),
                line,
                state_changing,
                ctx: ctx.clone(),
            });
        };
        let mut walk_from = 0;
        match rule.is {
            Meaning::Input => {
                let keys = args.first().and_then(|a| self.strings(*a));
                match keys {
                    Some(keys) => {
                        for key in keys {
                            if let Some(input) = input_ref(rule.from, &key) {
                                body.reads.push(Read {
                                    input,
                                    line,
                                    integer: flags.integer,
                                    optional: true,
                                    must: false,
                                    ctx: ctx.clone(),
                                });
                            }
                        }
                    }
                    None => {
                        if let Some(container) = whole(rule.from) {
                            body.dynamic_reads.push(DynamicRead {
                                container,
                                line,
                                ctx: ctx.clone(),
                            });
                        }
                    }
                }
            }
            Meaning::RawBody => body.raw_body.push(ctx.clone()),
            Meaning::Segment => {
                if let Some(n) = args.first().and_then(|a| self.text(*a).parse::<u32>().ok()) {
                    body.reads.push(Read {
                        input: InputRef {
                            container: Container::Path,
                            key: format!("#{n}"),
                        },
                        line,
                        integer: flags.integer,
                        optional: true,
                        must: false,
                        ctx: ctx.clone(),
                    });
                }
            }
            Meaning::View => {
                body.output = true;
                walk_from = 1;
                if let Some(view) = args.first() {
                    let target = self.include_target(*view, scope, body, line);
                    let target = self.view_target(target);
                    body.includes.push(Include {
                        target,
                        line,
                        ctx: ctx.clone(),
                    });
                }
            }
            Meaning::Load => {
                for (property, class) in self.loaded(rule, args) {
                    body.calls.push(Call {
                        name: format!("{class}::__construct"),
                        line,
                        ctx: ctx.clone(),
                    });
                    self.loads.push((property, class));
                }
            }
            Meaning::Rules => self.rules(args, line, ctx, body),
            Meaning::Upload => {
                sink(SinkKind::FileWrite, true);
                let key = args
                    .first()
                    .map_or_else(|| rule.default.clone(), |a| self.string_literal(*a));
                if let Some(key) = key {
                    body.reads.push(Read {
                        input: InputRef {
                            container: Container::File,
                            key,
                        },
                        line,
                        integer: false,
                        optional: true,
                        must: false,
                        ctx: ctx.clone(),
                    });
                }
            }
            Meaning::DbWrite => sink(SinkKind::Sql, true),
            Meaning::DbQuery => {
                let writes = args
                    .first()
                    .and_then(|a| self.sql_text(*a, scope))
                    .is_some_and(|text| is_write_query(&text));
                sink(SinkKind::Sql, writes);
            }
            Meaning::Output | Meaning::Respond => body.output = true,
            _ => {}
        }
        for arg in args.iter().skip(walk_from) {
            self.walk(*arg, ctx, Flags::default(), scope, body);
        }
    }

    /// Property name and class of each object a load call makes.
    fn loaded(&self, rule: &CallRule, args: &[Node<'_>]) -> Vec<(String, String)> {
        let Some(first) = args.first() else {
            return Vec::new();
        };
        let class_of = |path: &str| {
            path.rsplit('/')
                .next()
                .unwrap_or(path)
                .trim_end_matches(".php")
                .to_ascii_lowercase()
        };
        if let Some(path) = self.string_literal(*first) {
            let class = class_of(&path);
            let alias = rule
                .alias
                .and_then(|i| args.get(i))
                .and_then(|a| self.string_literal(*a))
                .filter(|a| !a.is_empty())
                .map(|a| a.to_ascii_lowercase());
            return vec![(alias.unwrap_or_else(|| class.clone()), class)];
        }
        let first = unwrap_parens(*first);
        if first.kind() != "array_creation_expression" {
            return Vec::new();
        }
        if let Some(map) = self.string_map(first) {
            return map
                .into_iter()
                .map(|(path, alias)| (alias.to_ascii_lowercase(), class_of(&path)))
                .collect();
        }
        self.string_array(first)
            .unwrap_or_default()
            .iter()
            .map(|path| (class_of(path), class_of(path)))
            .collect()
    }

    /// `set_rules('email', 'Email', 'required|integer')`, or a list of
    /// `['field' => ..., 'rules' => ...]`.
    fn rules(&self, args: &[Node<'_>], line: u32, ctx: &Ctx, body: &mut Body) {
        let mut add = |field: String, rules: &str| {
            let has = |names: &[&str]| {
                rules
                    .split('|')
                    .map(|r| r.trim().split('[').next().unwrap_or("").to_string())
                    .any(|r| names.contains(&r.as_str()))
            };
            let must = has(&["required"]);
            body.reads.push(Read {
                input: InputRef {
                    container: Container::Form,
                    key: field.trim_end_matches("[]").to_string(),
                },
                line,
                integer: has(&["integer", "is_natural", "is_natural_no_zero"]),
                optional: !must,
                must,
                ctx: ctx.clone(),
            });
        };
        let Some(first) = args.first() else { return };
        if let Some(field) = self.string_literal(*first) {
            let rules = match args.get(2) {
                Some(r) => self
                    .string_literal(*r)
                    .or_else(|| self.string_array(*r).map(|l| l.join("|")))
                    .unwrap_or_default(),
                None => String::new(),
            };
            add(field, &rules);
            return;
        }
        if let Value::List(items) = self.value(*first) {
            for (_, item) in items {
                let Value::List(entry) = item else { continue };
                let get = |name: &str| {
                    entry
                        .iter()
                        .find(|(k, _)| k.as_deref() == Some(name))
                        .and_then(|(_, v)| v.text())
                };
                if let Some(field) = get("field") {
                    add(field.to_string(), get("rules").unwrap_or(""));
                }
            }
        }
    }

    /// A view name as a file below the views folder.
    fn view_target(&self, target: IncludeTarget) -> IncludeTarget {
        let Some(fw) = self.fw else {
            return target;
        };
        match target {
            IncludeTarget::Relative(name) => {
                let last = name.rsplit('/').next().unwrap_or(&name);
                let extension = if last.contains('.') { "" } else { ".php" };
                let views = fw.app.path(&fw.profile().structure.views);
                match crate::join_normalize(&views, &format!("{name}{extension}")) {
                    Some(path) => IncludeTarget::Project(path),
                    None => IncludeTarget::Unknown,
                }
            }
            IncludeTarget::Dispatch { index, targets } => IncludeTarget::Dispatch {
                index,
                targets: targets
                    .into_iter()
                    .map(|(value, t)| (value, self.view_target(t)))
                    .collect(),
            },
            other => other,
        }
    }

    /// A framework property read (`$this->input->raw_input_stream`).
    pub(super) fn fw_property(
        &self,
        node: Node<'_>,
        ctx: &Ctx,
        scope: &Scope,
        body: &mut Body,
    ) -> bool {
        match self.rule_of(node, scope) {
            Some((rule, _)) => {
                if rule.is == Meaning::RawBody {
                    body.raw_body.push(ctx.clone());
                }
                true
            }
            None => false,
        }
    }

    /// `$this->mailer = new Mailer()`: the property holds a Mailer.
    pub(super) fn fw_property_object(&mut self, left: Node<'_>, right: Node<'_>) {
        let right = unwrap_parens(right);
        if self.fw.is_none() || right.kind() != "object_creation_expression" {
            return;
        }
        if let (Some(property), Some(class)) = (self.own_property(left), self.created(right)) {
            self.loads.push((property, class));
        }
    }

    /// `$this->name` -> `name`, lower case.
    fn own_property(&self, node: Node<'_>) -> Option<String> {
        let node = unwrap_parens(node);
        if node.kind() != "member_access_expression"
            || self.text(node.child_by_field_name("object")?) != "$this"
        {
            return None;
        }
        let name = node
            .child_by_field_name("name")
            .filter(|n| n.kind() == "name")?;
        Some(self.text(name).to_ascii_lowercase())
    }

    /* ---- values ---- */

    /// The request value a framework call reads.
    pub(super) fn fw_input(&self, node: Node<'_>, scope: &Scope) -> Option<InputRef> {
        let (rule, _) = self.rule_of(node, scope)?;
        if rule.is != Meaning::Input {
            return None;
        }
        let key = self.string_literal(*self.arguments(node).first()?)?;
        input_ref(rule.from, &key)
    }

    pub(super) fn is_input(&self, node: Node<'_>, scope: &Scope) -> bool {
        self.input_of(node, scope).is_some()
            || matches!(self.alias(node, scope), Some(Alias::Whole(_) | Alias::Json))
    }

    pub(super) fn fw_is_method(&self, node: Node<'_>, scope: &Scope) -> bool {
        self.rule_of(node, scope).is_some_and(|(rule, _)| {
            rule.is == Meaning::RequestMethod
                || (rule.is == Meaning::Input
                    && rule.from == Some(InputFrom::Server)
                    && self
                        .arguments(node)
                        .first()
                        .and_then(|a| self.string_literal(*a))
                        .is_some_and(|k| k.eq_ignore_ascii_case("REQUEST_METHOD")))
        })
    }

    pub(super) fn fw_is_raw_body(&self, node: Node<'_>, scope: &Scope) -> bool {
        self.rule_of(node, scope)
            .is_some_and(|(rule, _)| rule.is == Meaning::RawBody)
    }

    pub(super) fn fw_session_key(&self, node: Node<'_>, scope: &Scope) -> Option<Option<String>> {
        self.fw?;
        if let Some((rule, name)) = self.rule_of(node, scope) {
            return match rule.is {
                Meaning::SessionProperty => Some(Some(name.to_string())),
                Meaning::Session if node.kind().contains("call") => Some(
                    self.arguments(node)
                        .first()
                        .and_then(|a| self.string_literal(*a)),
                ),
                Meaning::Session => Some(None),
                _ => None,
            };
        }
        if node.kind().contains("call") {
            return None;
        }
        if let Some(Alias::Session(key)) = self
            .own_property(node)
            .and_then(|p| self.class.as_ref()?.props.get(&p))
        {
            return Some(key.clone());
        }
        /* `$user = $this->session->userdata('user'); $user->role` */
        let outer = self.session_key(node.child_by_field_name("object")?, scope)?;
        let name = node
            .child_by_field_name("name")
            .filter(|n| n.kind() == "name");
        Some(name.map(|n| self.text(n).to_string()).or(outer))
    }

    /// `intval($_SESSION['type'])`, or a helper of the project around one
    /// session value: still that value.
    pub(super) fn fw_wrapped_session(
        &self,
        node: Node<'_>,
        scope: &Scope,
    ) -> Option<Option<String>> {
        self.fw?;
        let name = self.call_name(node)?;
        let args = self.arguments(node);
        let answers = name.starts_with("is_")
            || matches!(
                name.as_str(),
                "isset" | "empty" | "count" | "strlen" | "md5" | "session_id"
            );
        if args.len() != 1 || answers {
            return None;
        }
        self.session_key(args[0], scope)
    }

    /// `[1, 5, 18]` or `['admin', 'staff']`, also through a variable.
    pub(super) fn fw_list(&self, node: Node<'_>, scope: &Scope) -> Option<Vec<String>> {
        self.fw?;
        let node = unwrap_parens(node);
        if node.kind() == "variable_name" {
            return scope
                .lists
                .get(self.text(node).trim_start_matches('$'))
                .cloned();
        }
        if node.kind() != "array_creation_expression" {
            return None;
        }
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .filter(|e| e.kind() == "array_element_initializer")
            .map(|e| {
                let value = e.named_child(0).filter(|_| e.named_child_count() == 1)?;
                self.string_literal(value)
                    .or_else(|| (value.kind() == "integer").then(|| self.text(value).to_string()))
            })
            .collect::<Option<Vec<String>>>()
            .filter(|l| !l.is_empty())
    }

    /// What a variable stands for when it is assigned a framework value.
    pub(super) fn fw_alias(&self, value: Node<'_>, scope: &Scope) -> Option<Alias> {
        self.fw?;
        if value.kind() == "object_creation_expression" {
            return self.created(value).map(Alias::Object);
        }
        if let Some((rule, _)) = self.rule_of(value, scope)
            && rule.is == Meaning::Input
            && self.arguments(value).is_empty()
        {
            return whole(rule.from).map(Alias::Whole);
        }
        self.address_of(value, scope)
            .map(Alias::Address)
            .or_else(|| self.chain(value, scope).map(Alias::Place))
    }

    /* ---- page names ---- */

    fn address_of(&self, node: Node<'_>, scope: &Scope) -> Option<Address> {
        let node = unwrap_parens(node);
        if let Some(Alias::Address(a)) = self.alias(node, scope) {
            return Some(*a);
        }
        if node.kind() == "function_call_expression" {
            return match self.call_name(node)?.as_str() {
                "strtolower" | "ucfirst" | "trim" | "lcfirst" => {
                    self.address_of(*self.arguments(node).first()?, scope)
                }
                _ => None,
            };
        }
        let (rule, _) = self.rule_of(node, scope)?;
        match rule.is {
            Meaning::ControllerName => Some(Address::Controller),
            Meaning::ActionName => Some(Address::Action),
            Meaning::Segment => {
                let n = self.text(*self.arguments(node).first()?).parse().ok()?;
                Some(Address::Segment(n))
            }
            _ => None,
        }
    }

    /// The pages for which `node` evaluates to `value`, and whether the
    /// page name alone decides it.
    fn names(&self, node: Node<'_>, value: bool, scope: &Scope) -> (Vec<NameCond>, bool) {
        let none = (Vec::new(), false);
        let node = unwrap_parens(node);
        match node.kind() {
            "unary_op_expression" => {
                match (
                    node.child_by_field_name("operator").map(|o| self.text(o)),
                    node.child_by_field_name("argument"),
                ) {
                    (Some("!"), Some(argument)) => self.names(argument, !value, scope),
                    _ => none,
                }
            }
            "binary_expression" => {
                let (Some(op), Some(left), Some(right)) = (
                    node.child_by_field_name("operator").map(|o| self.text(o)),
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return none;
                };
                match op {
                    "&&" | "and" | "||" | "or" => {
                        let both = matches!(op, "&&" | "and") == value;
                        let (mut l, lp) = self.names(left, value, scope);
                        let (r, rp) = self.names(right, value, scope);
                        if both {
                            l.extend(r);
                            return (l, lp && rp);
                        }
                        /* Either side: `$c == 'a' || $c == 'b'`. */
                        match (l.as_mut_slice(), r.as_slice()) {
                            ([a], [b])
                                if lp && rp && a.what == b.what && !a.negate && !b.negate =>
                            {
                                a.values.extend(b.values.iter().cloned());
                                (l, true)
                            }
                            _ => none,
                        }
                    }
                    "==" | "===" | "!=" | "!==" | "<>" => {
                        let equal = op.starts_with('=');
                        for (one, other) in [(left, right), (right, left)] {
                            if let (Some(what), Some(name)) =
                                (self.address_of(one, scope), self.string_literal(other))
                            {
                                let cond = NameCond {
                                    what,
                                    values: vec![name.to_ascii_lowercase()],
                                    negate: equal != value,
                                };
                                return (vec![cond], true);
                            }
                        }
                        none
                    }
                    _ => none,
                }
            }
            "function_call_expression" if self.call_name(node).as_deref() == Some("in_array") => {
                let args = self.arguments(node);
                let (Some(needle), Some(list)) = (args.first(), args.get(1)) else {
                    return none;
                };
                let values = self.fw_list(*list, scope);
                match (self.address_of(*needle, scope), values) {
                    (Some(what), Some(values)) => {
                        let cond = NameCond {
                            what,
                            values: values.iter().map(|v| v.to_ascii_lowercase()).collect(),
                            negate: !value,
                        };
                        (vec![cond], true)
                    }
                    _ => none,
                }
            }
            _ => none,
        }
    }

    /* ---- guards ---- */

    /// The tests a request has passed when `node` evaluated to `value`.
    fn implied(&self, node: Node<'_>, value: bool, scope: &Scope) -> Vec<GuardTest> {
        let node = unwrap_parens(node);
        match node.kind() {
            "unary_op_expression"
                if node.child_by_field_name("operator").map(|o| self.text(o)) == Some("!") =>
            {
                match node.child_by_field_name("argument") {
                    Some(argument) => self.implied(argument, !value, scope),
                    None => Vec::new(),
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
                let and = matches!(op, "&&" | "and");
                if !and && !matches!(op, "||" | "or") {
                    return self.classify(node, !value, scope);
                }
                let l = self.implied(left, value, scope);
                let r = self.implied(right, value, scope);
                if and == value {
                    let mut all = l;
                    for test in r {
                        if !all.contains(&test) {
                            all.push(test);
                        }
                    }
                    return all;
                }
                /* One of two: a side that only names pages leaves the
                 * other one standing for the pages it names. */
                if self.names(left, value, scope).1 {
                    return r;
                }
                if self.names(right, value, scope).1 {
                    return l;
                }
                weakest(&[l, r])
            }
            "conditional_expression" => {
                /* `x ? true : false` */
                let is = |field: &str, text: &str| {
                    node.child_by_field_name(field)
                        .is_some_and(|n| self.text(n).eq_ignore_ascii_case(text))
                };
                match node.child_by_field_name("condition") {
                    Some(c) if is("body", "true") && is("alternative", "false") => {
                        self.implied(c, value, scope)
                    }
                    Some(c) if is("body", "false") && is("alternative", "true") => {
                        self.implied(c, !value, scope)
                    }
                    _ => Vec::new(),
                }
            }
            _ => self.classify(node, !value, scope),
        }
    }

    /// A call that answers whether the visitor may go on.
    pub(super) fn fw_classify(&self, node: Node<'_>, scope: &Scope) -> Vec<GuardTest> {
        if self.fw.is_none() {
            return Vec::new();
        }
        if let Some((rule, _)) = self.rule_of(node, scope) {
            return match (rule.is, &rule.role) {
                (Meaning::Guard, Some(role)) => vec![GuardTest::Role(vec![role.clone()])],
                (Meaning::Guard, None) => vec![GuardTest::Authn],
                _ => Vec::new(),
            };
        }
        /* A check of what the visitor typed is not a check of who they
         * are: `!$this->users->check($email, $password)`. */
        if self
            .arguments(node)
            .iter()
            .any(|a| self.is_input(*a, scope))
        {
            return Vec::new();
        }
        self.method_target(node, scope)
            .map(|name| vec![GuardTest::Predicate(name)])
            .unwrap_or_default()
    }

    /// What a predicate function's `return` proves when it says yes.
    pub(super) fn fw_return_tests(
        &self,
        expr: Node<'_>,
        ctx: &Ctx,
        scope: &Scope,
        body: &Body,
    ) -> Vec<GuardTest> {
        if !self.text(expr).eq_ignore_ascii_case("true") {
            return self.implied(expr, true, scope);
        }
        ctx.after
            .iter()
            .filter_map(|a| body.sites.get(a.site as usize))
            .filter_map(|site| match &site.kind {
                SiteKind::Guard(g) => Some(g.tests.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The guard sites of a statement that is a call.
    pub(super) fn fw_statement_sites(
        &mut self,
        expr: Node<'_>,
        ctx: &Ctx,
        scope: &Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        let call = |n: Node<'_>| {
            matches!(
                unwrap_parens(n).kind(),
                "member_call_expression"
                    | "nullsafe_member_call_expression"
                    | "scoped_call_expression"
                    | "object_creation_expression"
            )
        };
        let expr = unwrap_parens(expr);
        let inner = match expr.kind() {
            "assignment_expression" | "reference_assignment_expression" => {
                expr.child_by_field_name("right").filter(|r| call(*r))
            }
            "binary_expression" => expr.child_by_field_name("left").filter(|l| call(*l)),
            _ => Some(expr).filter(|e| call(*e)),
        };
        let mut names: Vec<String> = Vec::new();
        if let Some(inner) = inner.map(unwrap_parens) {
            match self.rule_of(inner, scope) {
                Some((rule, _)) if rule.is == Meaning::Load => {
                    let loaded = self.loaded(rule, &self.arguments(inner));
                    names.extend(loaded.iter().map(|(_, c)| format!("{c}::__construct")));
                }
                Some(_) => {}
                None => names.extend(self.method_target(inner, scope)),
            }
        }
        let mut sites: Vec<u32> = names
            .into_iter()
            .map(|n| self.push_site(SiteKind::Call(n), line_of(expr), ctx, body))
            .collect();
        if sites.is_empty() {
            sites.extend(self.statement_site(expr, ctx, body));
        }
        sites
            .into_iter()
            .map(|site| Active {
                when: ctx.when.clone(),
                maybe: ctx.maybe,
                ..Active::plain(site, None)
            })
            .collect()
    }

    /// Framework functions and calls that end the request.
    pub(super) fn fw_ends(&self, expr: Node<'_>) -> bool {
        let Some(fw) = self.fw else {
            return false;
        };
        let expr = unwrap_parens(expr);
        if expr.kind() == "function_call_expression" {
            let name = self.call_name(expr);
            return fw
                .profile()
                .ends
                .iter()
                .any(|e| Some(e.function.as_str()) == name.as_deref());
        }
        self.rule_of(expr, &Scope::default())
            .is_some_and(|(rule, name)| rule.is == Meaning::Respond && name != "set_response")
    }

    /// Whether a node redirects, and whether it denies (D42).
    pub(super) fn fw_signals(&self, node: Node<'_>) -> (bool, bool) {
        let Some(fw) = self.fw else {
            return (false, false);
        };
        let args = || {
            self.arguments(node)
                .iter()
                .map(|a| self.text(*a).to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(",")
        };
        let status = |text: &str| {
            ["401", "403", "unauthorized", "forbidden"]
                .iter()
                .any(|s| text.contains(s))
        };
        if node.kind() == "function_call_expression" {
            let name = self.call_name(node);
            let ends = fw
                .profile()
                .ends
                .iter()
                .find(|e| Some(e.function.as_str()) == name.as_deref());
            return match ends.map(|e| e.denies) {
                Some(Denies::LoginAddress) => {
                    let to = args();
                    (
                        true,
                        ["login", "signin", "auth"].iter().any(|w| to.contains(w)),
                    )
                }
                Some(Denies::Status) => (false, status(&args())),
                _ => (false, false),
            };
        }
        match self.rule_of(node, &Scope::default()) {
            Some((rule, _)) if matches!(rule.is, Meaning::Respond | Meaning::Output) => {
                (false, status(&args()))
            }
            _ => (false, false),
        }
    }

    /// The branch leaves this body but not the request.
    fn returns(&self, node: Node<'_>) -> bool {
        if matches!(node.kind(), "compound_statement" | "colon_block") {
            let mut cursor = node.walk();
            return node
                .named_children(&mut cursor)
                .any(|s| s.kind() == "return_statement");
        }
        node.kind() == "return_statement"
    }

    /// An `if` chain in framework code. Beside the guard whose branch
    /// denies (D42) it reads the forms these projects use: the page inside
    /// the check with the denial in `else`, a chain with one branch per
    /// role, an early `return`, and checks limited to some pages.
    pub(super) fn fw_if(
        &mut self,
        node: Node<'_>,
        ctx: &Ctx,
        scope: &mut Scope,
        body: &mut Body,
    ) -> Vec<Active> {
        let mut arms = vec![Arm {
            condition: node.child_by_field_name("condition"),
            body: node.child_by_field_name("body"),
        }];
        let mut cursor = node.walk();
        for alternative in node.children_by_field_name("alternative", &mut cursor) {
            arms.push(Arm {
                condition: alternative.child_by_field_name("condition"),
                body: alternative
                    .child_by_field_name("body")
                    .or_else(|| alternative.named_child(0)),
            });
        }

        let mut out: Vec<Active> = Vec::new();
        /* True for the arms after this one: every condition so far failed. */
        let mut rest = ctx.clone();
        /* What each arm that goes on has proved. */
        let mut passed: Vec<Vec<GuardTest>> = Vec::new();
        let mut leaves = Vec::new();
        let mut may_leave = false;
        let has_else = arms.last().is_some_and(|a| a.condition.is_none());
        let mut only_way = true;
        /* What each arm proves for the code in it. */
        let mut inside: Vec<Vec<GuardTest>> = Vec::new();

        for arm in arms {
            let Some(branch) = arm.body else { continue };
            let ends = self.ends_request(branch);
            let stops = ends || self.returns(branch);
            let Some(condition) = arm.condition else {
                let established = self.walk(branch, &rest, Flags::default(), scope, body);
                /* Every other way out of the chain left the body. */
                if only_way {
                    out.extend(established);
                }
                if stops && !passed.is_empty() && passed.iter().all(|p| !p.is_empty()) {
                    let tests = weakest(&passed);
                    if !tests.is_empty() {
                        let at = line_of(node);
                        let site = self.guard_site(tests, true, true, node, at, ctx, body);
                        out.push(Active {
                            site,
                            methods: None,
                            when: ctx.when.clone(),
                            local: !ends,
                            maybe: ctx.maybe,
                        });
                    }
                }
                continue;
            };

            self.walk(condition, &rest, Flags::default(), scope, body);
            let (checks, limited) = self.condition_methods(condition, scope);
            let on_method = !checks.is_empty();
            for (positive, methods) in checks {
                if positive {
                    body.method_checks.push(MethodCheck::Positive(methods));
                } else if ends {
                    body.method_checks.push(MethodCheck::Negative(methods));
                }
            }
            let (when_true, only_names) = self.names(condition, true, scope);
            let (when_false, _) = self.names(condition, false, scope);
            let line = line_of(condition);

            /* Inside the branch the condition holds. */
            let mut inner = rest.clone();
            inner.when.extend(when_true.iter().cloned());
            if limited.is_some() {
                inner.methods = limited.clone();
            }
            let holds = self.implied(condition, true, scope);
            if !holds.is_empty() {
                let site =
                    self.guard_site(holds.clone(), true, false, condition, line, &rest, body);
                inner.after.push(Active::plain(site, None));
            }
            let established = self.walk(branch, &inner, Flags::default(), scope, body);
            if let Some(methods) = &limited {
                out.extend(established.into_iter().map(|a| Active {
                    methods: Some(methods.clone()),
                    ..a
                }));
            } else if only_names && !when_true.is_empty() {
                out.extend(established);
            }
            /* What the branch left behind concerns the branch only. */
            self.leaves.clear();
            let unproved = holds.is_empty();
            inside.push(holds.clone());
            self.may_leave = false;
            if !stops {
                passed.push(holds);
            }

            /* After it, or in the next arm, the condition is false. */
            let (redirects, denies) = self.branch_signals(branch);
            if !on_method && !only_names {
                let fails = self.implied(condition, false, scope);
                let mut when = ctx.when.clone();
                when.extend(when_true.iter().cloned());
                if fails.is_empty() {
                    if ends && self.denies_by_status(branch) {
                        let site = self.guard_site(
                            vec![GuardTest::Unknown],
                            true,
                            true,
                            condition,
                            line,
                            &rest,
                            body,
                        );
                        out.push(Active {
                            when,
                            maybe: rest.maybe,
                            ..Active::plain(site, None)
                        });
                    }
                } else {
                    let guards = stops || redirects || denies;
                    if guards {
                        let site = self.guard_site(
                            fails.clone(),
                            stops,
                            denies,
                            condition,
                            line,
                            &rest,
                            body,
                        );
                        out.push(Active {
                            site,
                            methods: None,
                            when,
                            local: stops && !ends,
                            maybe: rest.maybe,
                        });
                        if stops {
                            rest.after.push(Active::plain(site, None));
                        }
                    }
                    if !stops {
                        /* The next arm runs only when the check passed. */
                        let site =
                            self.guard_site(fails, true, false, condition, line, &rest, body);
                        rest.after.push(Active::plain(site, None));
                    }
                }
            }
            if stops {
                leaves.extend(when_false.iter().cloned());
            } else {
                only_way = false;
            }
            let returns = !ends && self.has_return(branch);
            if returns && !only_names && unproved {
                may_leave = true;
                rest.maybe = true;
            }
            rest.when.extend(when_false);
        }
        /* `if (logged in) { the whole page }`: nothing happens otherwise. */
        if !has_else && self.is_last_statement(node) {
            let tests = weakest(&inside);
            if !tests.is_empty() {
                let site = self.guard_site(tests, true, false, node, line_of(node), ctx, body);
                out.push(Active {
                    site,
                    methods: None,
                    when: ctx.when.clone(),
                    local: true,
                    maybe: ctx.maybe,
                });
            }
        }
        self.leaves = leaves;
        self.may_leave = may_leave;
        out
    }

    /// A `return` anywhere in the node, functions inside it aside.
    fn has_return(&self, node: Node<'_>) -> bool {
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "return_statement" => return true,
                "function_definition" | "anonymous_function" | "arrow_function" => continue,
                _ => {}
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        false
    }

    /// A loop, switch or try that may return: like a `return` under a
    /// condition nobody can read. An `if` is judged by its condition.
    pub(super) fn fw_loop_leaves(&self, node: Node<'_>) -> bool {
        self.fw.is_some()
            && matches!(
                node.kind(),
                "for_statement"
                    | "foreach_statement"
                    | "while_statement"
                    | "do_statement"
                    | "switch_statement"
                    | "try_statement"
            )
            && self.has_return(node)
    }

    /// Nothing follows the statement in its function.
    fn is_last_statement(&self, node: Node<'_>) -> bool {
        let in_function = node
            .parent()
            .and_then(|block| block.parent())
            .is_some_and(|f| matches!(f.kind(), "method_declaration" | "function_definition"));
        let mut next = node.next_named_sibling();
        while let Some(n) = next {
            if n.kind() != "comment" {
                return false;
            }
            next = n.next_named_sibling();
        }
        in_function
    }

    /// 401 or 403 somewhere in the branch: a denial whatever was tested.
    fn denies_by_status(&self, branch: Node<'_>) -> bool {
        let mut stack = vec![branch];
        while let Some(n) = stack.pop() {
            let login = n.kind() == "function_call_expression"
                && self.call_name(n).as_deref() == Some("redirect");
            if !login && self.fw_signals(n).1 {
                return true;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn guard_site(
        &mut self,
        tests: Vec<GuardTest>,
        ends: bool,
        denies: bool,
        condition: Node<'_>,
        line: u32,
        ctx: &Ctx,
        body: &mut Body,
    ) -> u32 {
        let text: String = self
            .text(condition)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let predicate = text.chars().take(120).collect();
        self.push_site(
            SiteKind::Guard(GuardSyntax {
                tests,
                ends,
                denies,
                predicate,
            }),
            line,
            ctx,
            body,
        )
    }

    /* ---- classes and settings ---- */

    /// The classes of a file; their methods join `functions` as
    /// `class::method`. Nothing without a profile (D24).
    pub(super) fn collect_classes(
        &mut self,
        root: Node<'_>,
        functions: &mut Vec<FunctionDef>,
    ) -> Vec<ClassDef> {
        let mut out = Vec::new();
        let Some(fw) = self.fw else {
            return out;
        };
        let controllers = format!("{}/", fw.app.path(&fw.profile().structure.controllers));
        let is_controller = self.path.starts_with(&controllers);
        let mut stack = vec![root];
        let mut classes = Vec::new();
        let mut namespaced = false;
        while let Some(node) = stack.pop() {
            namespaced |= node.kind() == "namespace_definition";
            if matches!(node.kind(), "class_declaration" | "trait_declaration") {
                classes.push(node);
                continue;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        classes.sort_by_key(|c| c.start_byte());

        for node in classes {
            let (Some(name), Some(list)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("body"),
            ) else {
                continue;
            };
            let shown = self.text(name).to_string();
            let mut cursor = node.walk();
            let parent = node
                .named_children(&mut cursor)
                .find(|c| c.kind() == "base_clause")
                .and_then(|b| b.named_child(0))
                .map(|p| last_part(&self.text(p).to_ascii_lowercase()).to_string());
            let mut cursor = list.walk();
            let members: Vec<Node<'_>> = list
                .named_children(&mut cursor)
                .filter(|m| m.kind() == "method_declaration")
                .collect();
            self.class = Some(ClassCx {
                name: shown.to_ascii_lowercase(),
                parent: parent.clone(),
                methods: members
                    .iter()
                    .filter_map(|m| m.child_by_field_name("name"))
                    .map(|n| self.text(n).to_ascii_lowercase())
                    .collect(),
                props: HashMap::new(),
                is_controller,
            });
            let props = self.class_props(list);
            if let Some(class) = self.class.as_mut() {
                class.props = props;
            }
            let mut methods = Vec::new();
            for member in members {
                if let Some(method) = self.method(member, &shown, functions) {
                    methods.push(method);
                }
            }
            self.class = None;
            out.push(ClassDef {
                namespaced,
                name: shown,
                parent,
                methods,
            });
        }
        out
    }

    fn method(
        &mut self,
        node: Node<'_>,
        class: &str,
        functions: &mut Vec<FunctionDef>,
    ) -> Option<MethodDef> {
        let fw = self.fw?;
        let name = self.text(node.child_by_field_name("name")?).to_string();
        let block = node.child_by_field_name("body")?;
        let mut cursor = node.walk();
        let public = !node.named_children(&mut cursor).any(|c| {
            c.kind() == "visibility_modifier"
                && matches!(
                    self.text(c).to_ascii_lowercase().as_str(),
                    "private" | "protected"
                )
        });
        let params: Vec<ParamDef> = node
            .child_by_field_name("parameters")
            .map(|list| {
                let mut cursor = list.walk();
                list.named_children(&mut cursor)
                    .filter_map(|p| {
                        let n = p.child_by_field_name("name")?;
                        Some(ParamDef {
                            name: self.text(n).trim_start_matches('$').to_string(),
                            integer: p
                                .child_by_field_name("type")
                                .is_some_and(|t| self.text(t).trim_start_matches('?') == "int"),
                            variadic: p.kind() == "variadic_parameter",
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut scope = Scope::default();
        let page = public
            && self.class.as_ref().is_some_and(|c| c.is_controller)
            && (name == fw.profile().routing.remap
                || !name.starts_with(&fw.profile().routing.hidden_prefix));
        if page {
            for p in &params {
                let input = InputRef {
                    container: Container::Path,
                    key: p.name.clone(),
                };
                scope.aliases.insert(p.name.clone(), Alias::Input(input));
            }
        }
        let mut body = Body::default();
        body.end_active = self.walk_list(block, &Ctx::default(), &mut scope, &mut body);
        self.leaves.clear();
        self.may_leave = false;
        functions.push(FunctionDef {
            name: format!("{class}::{name}").to_ascii_lowercase(),
            shown: format!("{class}::{name}"),
            entry_of: None,
            line: line_of(node),
            end: end_line_of(node),
            body,
            params: params.iter().map(|p| p.name.clone()).collect(),
            ir: self.lower_body(block),
        });
        Some(MethodDef {
            name,
            function: functions.len() - 1,
            public,
            params,
        })
    }

    /// Properties the class sets to the controller or to a session value.
    fn class_props(&self, list: Node<'_>) -> HashMap<String, Alias> {
        let mut out = HashMap::new();
        let scope = Scope::default();
        let mut stack = vec![list];
        while let Some(node) = stack.pop() {
            if matches!(
                node.kind(),
                "assignment_expression" | "reference_assignment_expression"
            ) && let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) && let Some(property) = self.own_property(left)
            {
                let right = unwrap_parens(right);
                if right.kind() != "variable_name"
                    && let Some(place) = self.chain(right, &scope)
                    && !out.contains_key(&property)
                {
                    out.insert(property, Alias::Place(place));
                } else if let Some(key) = self.session_key(right, &scope) {
                    out.insert(property, Alias::Session(key));
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        out
    }

    /// The assignments of a settings file, in order.
    pub(super) fn settings(&self, root: Node<'_>) -> Vec<Setting> {
        let mut out = Vec::new();
        let Some(fw) = self.fw else {
            return out;
        };
        let folder = format!("{}/", fw.app.path(&fw.profile().structure.config));
        if !self.path.starts_with(&folder) {
            return out;
        }
        let mut nodes = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if node.kind() == "assignment_expression" {
                nodes.push(node);
                continue;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        nodes.sort_by_key(|n| n.start_byte());
        for node in nodes {
            let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                continue;
            };
            let mut keys = Vec::new();
            let mut target = left;
            while target.kind() == "subscript_expression" {
                keys.push(target.named_child(1).and_then(|k| self.string_literal(k)));
                let Some(object) = target.named_child(0) else {
                    break;
                };
                target = object;
            }
            if target.kind() != "variable_name" || keys.is_empty() {
                continue;
            }
            keys.reverse();
            out.push(Setting {
                variable: self.text(target).trim_start_matches('$').to_string(),
                keys,
                value: self.value(right),
                line: line_of(node),
            });
        }
        out
    }

    fn value(&self, node: Node<'_>) -> Value {
        let node = unwrap_parens(node);
        if let Some(text) = self.string_literal(node) {
            return Value::Text(text);
        }
        match node.kind() {
            "boolean" => Value::Bool(self.text(node).eq_ignore_ascii_case("true")),
            "null" => Value::Bool(false),
            "array_creation_expression" => {
                let mut cursor = node.walk();
                Value::List(
                    node.named_children(&mut cursor)
                        .filter(|e| e.kind() == "array_element_initializer")
                        .filter_map(|e| match (e.named_child(0), e.named_child(1)) {
                            (Some(k), Some(v)) => Some((self.string_literal(k), self.value(v))),
                            (Some(v), None) => Some((None, self.value(v))),
                            _ => None,
                        })
                        .collect(),
                )
            }
            _ => Value::Other,
        }
    }
}

/// What is proved when only one of several sets of tests is known to have
/// passed: a login when one of them is only a login, else any of the roles.
fn weakest(sets: &[Vec<GuardTest>]) -> Vec<GuardTest> {
    /* No set at all proves nothing either. */
    if sets.is_empty() || sets.iter().any(Vec::is_empty) {
        return Vec::new();
    }
    let mut roles: Vec<String> = Vec::new();
    for set in sets {
        let of_set: Vec<&String> = set
            .iter()
            .filter_map(|t| match t {
                GuardTest::Role(r) => Some(r),
                _ => None,
            })
            .flatten()
            .collect();
        if of_set.is_empty() {
            return if set.contains(&GuardTest::Authn) {
                vec![GuardTest::Authn]
            } else {
                set.clone()
            };
        }
        roles.extend(of_set.into_iter().cloned());
    }
    roles.sort();
    roles.dedup();
    vec![GuardTest::Role(roles)]
}

fn input_ref(from: Option<InputFrom>, key: &str) -> Option<InputRef> {
    let container = match from? {
        InputFrom::Server => return input_for("_SERVER", key),
        InputFrom::Header => Container::Header,
        other => whole(Some(other))?,
    };
    Some(InputRef {
        container,
        key: key.trim_end_matches("[]").to_string(),
    })
}

fn whole(from: Option<InputFrom>) -> Option<Container> {
    Some(match from? {
        InputFrom::Query => Container::Query,
        InputFrom::Form => Container::Form,
        InputFrom::Request => Container::Request,
        InputFrom::Cookie => Container::Cookie,
        InputFrom::Header | InputFrom::Server => return None,
    })
}
