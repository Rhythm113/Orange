/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The outline of PHP files (orange_core::outline): classes, functions,
 * calls, request values. Language only; what a call means in a framework
 * is in the project's guide.md.
 */

use std::collections::{BTreeMap, HashMap};

use orange_core::outline::{Arg, CLOSURE, Call, Class, Function, Outline, Read, TOP_LEVEL};
use orange_core::plan::ParamIn;
use tree_sitter::Node;

/// A longer text names no file and no class.
const MAX_TEXT: usize = 160;
/// A longer call chain is cut; it cannot be an input call then.
const MAX_WRITTEN: usize = 120;

pub(super) fn outline(path: &str, source: &[u8], root: Node<'_>) -> Outline {
    let mut reader = Reader {
        path,
        source,
        out: Outline::default(),
        held: HashMap::new(),
    };
    let mut top = Function {
        file: path.to_string(),
        name: TOP_LEVEL.to_string(),
        line: 1,
        end: u32::MAX,
        public: true,
        ..Function::default()
    };
    reader.children(root, &mut top, true, None);
    reader.out.functions.push(top);
    reader.out.functions.sort_by_key(|f| (f.line, f.end));
    reader.out
}

/// The source with every comment turned into spaces; lines stay the same.
pub(super) fn without_comments(source: &[u8], root: Node<'_>) -> Vec<u8> {
    let mut out = source.to_vec();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "comment" {
            for byte in &mut out[node.byte_range()] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    out
}

struct Reader<'a> {
    path: &'a str,
    source: &'a [u8],
    out: Outline,
    /// Variables of the current function that hold the result of a call
    /// without arguments: `$form = $request->getForm()`.
    held: HashMap<String, String>,
}

fn line_of(node: Node<'_>) -> u32 {
    u32::try_from(node.start_position().row).map_or(u32::MAX, |r| r.saturating_add(1))
}

fn end_of(node: Node<'_>) -> u32 {
    u32::try_from(node.end_position().row).map_or(u32::MAX, |r| r.saturating_add(1))
}

/// The text of an object without spaces, as calls on it are written.
pub(super) fn flat(text: &str) -> String {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    match text.char_indices().nth(MAX_WRITTEN) {
        Some((at, _)) => text[..at].to_string(),
        None => text,
    }
}

pub(super) fn last_part(name: &str) -> String {
    name.rsplit('\\').next().unwrap_or(name).trim().to_string()
}

impl Reader<'_> {
    fn text(&self, node: Node<'_>) -> &str {
        std::str::from_utf8(&self.source[node.byte_range()]).unwrap_or("")
    }

    /// Reads the parts of a node into `f`. `top` is true in code outside
    /// functions, where functions without a name are kept apart.
    fn children(&mut self, node: Node<'_>, f: &mut Function, top: bool, class: Option<usize>) {
        let mut cursor = node.walk();
        let parts: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
        for part in parts {
            self.node(part, f, top, class);
        }
    }

    fn node(&mut self, node: Node<'_>, f: &mut Function, top: bool, class: Option<usize>) {
        match node.kind() {
            "class_declaration" | "trait_declaration" => return self.class(node),
            "function_definition" => return self.function(node, None),
            "anonymous_function" | "arrow_function" => {
                self.function(node, class);
                if top {
                    return;
                }
            }
            "function_call_expression" => {
                if let Some(name) = node.child_by_field_name("function") {
                    let written = self.text(name).trim_start_matches('\\').to_string();
                    self.call(node, written, f);
                }
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                if let (Some(object), Some(name)) = (
                    node.child_by_field_name("object"),
                    node.child_by_field_name("name"),
                ) {
                    let written = format!("{}->{}", self.flat(object), self.text(name));
                    self.call(node, written, f);
                }
            }
            "scoped_call_expression" => {
                if let (Some(scope), Some(name)) = (
                    node.child_by_field_name("scope"),
                    node.child_by_field_name("name"),
                ) {
                    let scope = last_part(self.text(scope));
                    let written = format!("{scope}::{}", self.text(name));
                    self.call(node, written, f);
                    f.names.push(scope);
                }
            }
            "object_creation_expression" | "class_constant_access_expression" => {
                if let Some(name) = node
                    .named_child(0)
                    .filter(|n| matches!(n.kind(), "name" | "qualified_name"))
                {
                    f.names.push(last_part(self.text(name)));
                }
            }
            "if_statement"
            | "switch_statement"
            | "match_expression"
            | "conditional_expression"
            | "while_statement"
            | "exit_statement"
            | "throw_expression" => f.decides = true,
            "binary_expression" => {
                let operator = node
                    .child_by_field_name("operator")
                    .map(|o| self.text(o).to_ascii_lowercase());
                f.decides |= operator
                    .is_some_and(|o| matches!(o.as_str(), "&&" | "||" | "and" | "or" | "xor"));
            }
            "subscript_expression" => self.read(node, f),
            "assignment_expression" => self.assigned(node),
            "string" | "encapsed_string" => {
                if let Some(text) = self.literal(node) {
                    f.texts.push(text);
                }
            }
            _ => {}
        }
        self.children(node, f, top, class);
    }

    fn flat(&self, node: Node<'_>) -> String {
        flat(self.text(node))
    }

    fn call(&self, node: Node<'_>, written: String, f: &mut Function) {
        let name = written
            .rsplit(['>', ':'])
            .next()
            .unwrap_or(&written)
            .to_string();
        let first = node
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .and_then(|a| a.named_child(0));
        f.calls.push(Call {
            written,
            name,
            line: line_of(node),
            text: first.and_then(|n| self.literal(n)),
            key: false,
            used: node
                .parent()
                .is_none_or(|p| p.kind() != "expression_statement"),
            integer: self.as_number(node),
        });
    }

    /// The call without arguments whose result this is, through casts and
    /// `?? []`, or a variable that holds it.
    fn whole_result(&self, node: Node<'_>) -> Option<String> {
        let no_arguments = |node: Node<'_>| {
            node.child_by_field_name("arguments")
                .is_some_and(|a| a.named_child_count() == 0)
        };
        match node.kind() {
            "variable_name" => self.held.get(self.text(node)).cloned(),
            "parenthesized_expression" => self.whole_result(node.named_child(0)?),
            "cast_expression" => self.whole_result(node.child_by_field_name("value")?),
            "binary_expression" => self.whole_result(node.child_by_field_name("left")?),
            "member_call_expression" | "nullsafe_member_call_expression" if no_arguments(node) => {
                Some(format!(
                    "{}->{}",
                    self.flat(node.child_by_field_name("object")?),
                    self.text(node.child_by_field_name("name")?)
                ))
            }
            "scoped_call_expression" if no_arguments(node) => Some(format!(
                "{}::{}",
                last_part(self.text(node.child_by_field_name("scope")?)),
                self.text(node.child_by_field_name("name")?)
            )),
            _ => None,
        }
    }

    fn assigned(&mut self, node: Node<'_>) {
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return;
        };
        if left.kind() == "variable_name" {
            let name = self.text(left).to_string();
            match self.whole_result(right) {
                Some(call) => self.held.insert(name, call),
                None => self.held.remove(&name),
            };
        }
    }

    /// A text without variables in it.
    fn literal(&self, node: Node<'_>) -> Option<String> {
        if !matches!(node.kind(), "string" | "encapsed_string") {
            return None;
        }
        let mut cursor = node.walk();
        if node
            .named_children(&mut cursor)
            .any(|c| !matches!(c.kind(), "string_content" | "escape_sequence"))
        {
            return None;
        }
        let text = self.text(node);
        let inner = text.get(1..text.len().checked_sub(1)?)?;
        (!inner.is_empty() && inner.len() <= MAX_TEXT).then(|| inner.to_string())
    }

    /// `(int) x` or `intval(x)`.
    fn as_number(&self, node: Node<'_>) -> bool {
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.kind() {
            "cast_expression" => parent.child_by_field_name("type").is_some_and(|t| {
                matches!(
                    self.text(t).trim().to_ascii_lowercase().as_str(),
                    "int" | "integer"
                )
            }),
            "argument" => parent
                .parent()
                .and_then(|list| list.parent())
                .and_then(|call| call.child_by_field_name("function"))
                .is_some_and(|name| self.text(name).eq_ignore_ascii_case("intval")),
            "parenthesized_expression" | "binary_expression" => self.as_number(parent),
            _ => false,
        }
    }

    /// `$_GET['x']` and its relatives.
    fn read(&self, node: Node<'_>, f: &mut Function) {
        let (Some(array), Some(key)) = (node.named_child(0), node.named_child(1)) else {
            return;
        };
        let Some(key) = self.literal(key) else {
            return;
        };
        if let Some(written) = self.whole_result(array) {
            f.calls.push(Call {
                name: written.rsplit(['>', ':']).next().unwrap_or("").to_string(),
                written,
                line: line_of(node),
                text: Some(key),
                key: true,
                used: true,
                integer: self.as_number(node),
            });
            return;
        }
        let (name, location, any) = match self.text(array) {
            "$_GET" => (key, ParamIn::Query, false),
            "$_POST" => (key, ParamIn::Form, false),
            "$_REQUEST" => (key, ParamIn::Form, true),
            "$_COOKIE" => (key, ParamIn::Cookie, false),
            "$_FILES" => (key, ParamIn::File, false),
            "$_SERVER" => match key.strip_prefix("HTTP_") {
                Some(header) => (header.replace('_', "-"), ParamIn::Header, false),
                None => return,
            },
            _ => return,
        };
        f.reads.push(Read {
            name,
            location,
            any,
            line: line_of(node),
            integer: self.as_number(node),
        });
    }

    fn class(&mut self, node: Node<'_>) {
        let (Some(name), Some(body)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("body"),
        ) else {
            return;
        };
        let mut cursor = node.walk();
        let parent = node
            .named_children(&mut cursor)
            .find(|c| c.kind() == "base_clause")
            .and_then(|b| b.named_child(0))
            .map(|p| last_part(self.text(p)));
        let index = self.out.classes.len();
        self.out.classes.push(Class {
            file: self.path.to_string(),
            name: self.text(name).to_string(),
            parent,
            line: line_of(node),
            types: BTreeMap::new(),
        });
        let mut cursor = body.walk();
        let members: Vec<Node<'_>> = body.named_children(&mut cursor).collect();
        for member in members {
            match member.kind() {
                "method_declaration" => self.function(member, Some(index)),
                "property_declaration" => {
                    let class = member
                        .child_by_field_name("type")
                        .and_then(|t| self.class_type(t));
                    let mut cursor = member.walk();
                    let names: Vec<String> = member
                        .named_children(&mut cursor)
                        .filter(|c| c.kind() == "property_element")
                        .filter_map(|c| c.child_by_field_name("name"))
                        .map(|n| self.text(n).trim_start_matches('$').to_string())
                        .collect();
                    if let Some(class) = class {
                        let types = &mut self.out.classes[index].types;
                        types.extend(names.into_iter().map(|n| (n, class.clone())));
                    }
                }
                _ => {}
            }
        }
    }

    /// The class name of a type such as `?App\Gate`; none for `int`.
    fn class_type(&self, node: Node<'_>) -> Option<String> {
        let name = last_part(self.text(node).trim_start_matches('?'));
        let plain = matches!(
            name.to_ascii_lowercase().as_str(),
            "int" | "string" | "bool" | "float" | "array" | "mixed" | "self" | "static" | "object"
        );
        (!plain && !name.contains('|')).then_some(name)
    }

    fn function(&mut self, node: Node<'_>, class: Option<usize>) {
        let outer = std::mem::take(&mut self.held);
        self.function_parts(node, class);
        self.held = outer;
    }

    fn function_parts(&mut self, node: Node<'_>, class: Option<usize>) {
        let method = node.kind() == "method_declaration";
        let mut cursor = node.walk();
        let hidden = node.named_children(&mut cursor).any(|c| {
            c.kind() == "visibility_modifier" && !self.text(c).trim().eq_ignore_ascii_case("public")
        });
        let name = match node.child_by_field_name("name") {
            Some(name) => self.text(name).to_string(),
            None => CLOSURE.to_string(),
        };
        let mut f = Function {
            file: self.path.to_string(),
            class,
            name,
            line: line_of(node),
            end: end_of(node),
            public: !hidden,
            ..Function::default()
        };
        if let Some(list) = node.child_by_field_name("parameters") {
            let mut cursor = list.walk();
            let params: Vec<Node<'_>> = list.named_children(&mut cursor).collect();
            for p in params {
                let Some(name) = p.child_by_field_name("name") else {
                    continue;
                };
                let ty = p.child_by_field_name("type");
                let arg = Arg {
                    name: self.text(name).trim_start_matches(['$', '&']).to_string(),
                    integer: ty.is_some_and(|t| self.text(t).trim_start_matches('?') == "int"),
                    optional: p.child_by_field_name("default_value").is_some()
                        || p.kind() == "variadic_parameter",
                    class: ty.and_then(|t| self.class_type(t)),
                };
                /* A constructor's typed arguments are what its properties
                 * hold: `$this->gate = $gate`. */
                if method
                    && f.name.eq_ignore_ascii_case("__construct")
                    && let (Some(c), Some(ty)) = (class, &arg.class)
                {
                    let types = &mut self.out.classes[c].types;
                    types.entry(arg.name.clone()).or_insert(ty.clone());
                }
                f.args.push(arg);
            }
        }
        if let Some(body) = node.child_by_field_name("body") {
            self.node_or_children(body, &mut f, class);
        }
        self.out.functions.push(f);
    }

    /// The body of an arrow function is the expression itself.
    fn node_or_children(&mut self, body: Node<'_>, f: &mut Function, class: Option<usize>) {
        if body.kind() == "compound_statement" {
            self.children(body, f, false, class);
        } else {
            self.node(body, f, false, class);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LanguagePack as _;

    const CODE: &str = r#"<?php
namespace App;
// a comment about $_GET['secret']
class Users extends \Base\Page {
    private ?Db\Store $store;
    public function __construct(Gate $gate) { $gate->check(); }
    public function show(int $id, $tab = 'all') {
        $n = (int) $this->input->get('page');
        $this->store->find($id); /* gone */
        $this->load->view('users/show');
        return $_POST['name'] . intval($_REQUEST['age']) . $_SERVER['HTTP_X_CLIENT'];
    }
    protected function secret() {}
}
$app->get('/x', function ($request) { return Other::make('a'); });
"#;

    fn read() -> Outline {
        let parsed = super::super::PhpPlain
            .parse(CODE.as_bytes())
            .expect("parses");
        outline("a/Users.php", CODE.as_bytes(), parsed.tree.root_node())
    }

    #[test]
    fn a_condition_or_an_end_decides() {
        let code = r#"<?php
function a() { load('session'); $x = 1 + 2; return $x ?? 3; }
function b() { if (!ok()) { leave(); } }
function c() { ok() or leave(); }
function d() { exit; }
function e() { return ok() ? 1 : 2; }
function f() { throw new Gone(); }
"#;
        let parsed = super::super::PhpPlain
            .parse(code.as_bytes())
            .expect("parses");
        let o = outline("x.php", code.as_bytes(), parsed.tree.root_node());
        let decides: Vec<bool> = o.functions[1..].iter().map(|f| f.decides).collect();
        assert_eq!(decides, [false, true, true, true, true, true]);
    }

    #[test]
    fn classes_functions_and_visibility() {
        let o = read();
        assert_eq!(o.classes.len(), 1);
        assert_eq!(o.classes[0].parent.as_deref(), Some("Page"));
        assert_eq!(o.classes[0].types["store"], "Store");
        assert_eq!(o.classes[0].types["gate"], "Gate");
        let labels: Vec<String> = (0..o.functions.len()).map(|i| o.label(i)).collect();
        assert_eq!(
            labels,
            [
                "<file>",
                "Users::__construct",
                "Users::show",
                "Users::secret",
                "{closure}"
            ]
        );
        let show = &o.functions[2];
        assert!(show.public && show.args[0].integer && show.args[1].optional);
        assert!(!o.functions[3].public);
    }

    #[test]
    fn calls_and_request_values() {
        let o = read();
        let show = &o.functions[2];
        let get = &show.calls[0];
        assert_eq!(
            (get.written.as_str(), get.text.as_deref(), get.integer),
            ("$this->input->get", Some("page"), true)
        );
        assert!(show.texts.contains(&"users/show".to_string()));
        let reads: Vec<(&str, ParamIn, bool)> = show
            .reads
            .iter()
            .map(|r| (r.name.as_str(), r.location, r.integer))
            .collect();
        assert_eq!(
            reads,
            [
                ("name", ParamIn::Form, false),
                ("age", ParamIn::Form, true),
                ("X-CLIENT", ParamIn::Header, false)
            ]
        );
        /* The function without a name is not part of the top-level code. */
        assert_eq!(o.functions[0].calls.len(), 1);
        assert_eq!(o.functions[4].names, ["Other"]);
    }

    #[test]
    fn values_taken_from_the_result_of_a_call() {
        let code = r#"<?php
function a($r) {
  $q = (array) $r->values();
  $r->save('x');
  $a = $q['one'] ?? '';
  $b = (int) $r->values()['two'];
  $q = other();
  $c = $q['three'];
  $q = 5;
  $d = $q['four'];
}
function b($q) { return $q['five']; }
"#;
        let parsed = super::super::PhpPlain
            .parse(code.as_bytes())
            .expect("parses");
        let o = outline("a.php", code.as_bytes(), parsed.tree.root_node());
        let of = |i: usize| -> Vec<(&str, &str, bool, bool)> {
            let calls = o.functions[i].calls.iter();
            calls
                .filter_map(|c| Some((c.written.as_str(), c.text.as_deref()?, c.used, c.integer)))
                .collect()
        };
        assert_eq!(
            of(1),
            [
                ("$r->save", "x", false, false),
                ("$r->values", "one", true, false),
                ("$r->values", "two", true, true),
            ]
        );
        assert!(of(2).is_empty());
    }

    #[test]
    fn comments_become_spaces_and_lines_stay() {
        let parsed = super::super::PhpPlain
            .parse(CODE.as_bytes())
            .expect("parses");
        let clean = without_comments(CODE.as_bytes(), parsed.tree.root_node());
        let clean = String::from_utf8(clean).expect("text");
        assert!(!clean.contains("secret']") && !clean.contains("gone"));
        assert_eq!(clean.lines().count(), CODE.lines().count());
        assert_eq!(clean.len(), CODE.len());
    }
}
