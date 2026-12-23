/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Follows the values of the visitor through the code of a page that a
 * model found (PLAN 8.14): from the constructors of its class through the
 * page function, the classes it calls and its template to a query, a
 * command, a file or the page itself. The engine does the work; the guide
 * says what calls to the framework do. No model is asked here.
 */

use std::collections::{BTreeSet, HashMap};

use orange_core::outline::{Outline, TOP_LEVEL};
use orange_core::plan::SinkKind;
use orange_lang::taint::engine::{FileId, FlowHit, FnId};
use orange_lang::taint::ir::{Bodies, Callee, Container, Expr, FunctionIr, Line, Sanitizer, Stmt};
use orange_lang::taint::{CallKind, Caller, Catalogue, Engine, Program, SinkArg};

use crate::code::Index;
use crate::guide::{Does, From, Guide};

struct File<'a> {
    path: &'a str,
    top: Vec<Stmt>,
    functions: Vec<(Line, FunctionIr)>,
    /// The outline's number of each function, and of the code outside.
    outline: Vec<Option<usize>>,
    outline_top: Option<usize>,
}

struct Code<'a> {
    index: &'a Index<'a>,
    catalogue: &'a dyn Catalogue,
    files: Vec<File<'a>>,
    /// Where a function of the outline is.
    place: HashMap<usize, FnId>,
    by_path: HashMap<&'a str, FileId>,
    inputs: HashMap<String, Container>,
    calls: HashMap<&'a str, CallKind>,
}

fn container(from: From) -> Container {
    match from {
        From::Query => Container::Query,
        From::Form => Container::Form,
        From::Path => Container::Path,
        From::Cookie => Container::Cookie,
        From::Header => Container::Header,
        From::File => Container::File,
        From::Any => Container::Request,
    }
}

fn kind(does: Does) -> CallKind {
    let first = SinkArg::Index(0);
    match does {
        Does::Query => CallKind::Query,
        Does::Picks => CallKind::Records,
        Does::Saves => CallKind::Save,
        Does::Template => CallKind::Template,
        Does::Prints => CallKind::Output(SinkArg::From(0)),
        Does::RedirectStops => CallKind::RedirectStop,
        Does::Redirect => CallKind::Redirect,
        Does::Stops => CallKind::Stop,
        Does::OpensFile => CallKind::Sink(SinkKind::FileRead, first),
        Does::WritesFile => CallKind::Sink(SinkKind::FileWrite, first),
        Does::Runs => CallKind::Sink(SinkKind::Command, first),
        Does::SafeHtml => CallKind::Sanitize(Sanitizer::Html, 0),
        Does::SafeQuery => CallKind::Sanitize(Sanitizer::SqlQuote, 0),
        Does::WhoIsLoggedIn => CallKind::Session,
    }
}

fn plain(call: &str) -> String {
    call.replace("?->", "->")
}

impl<'a> Code<'a> {
    fn new(
        index: &'a Index<'a>,
        guide: &'a Guide,
        catalogue: &'a dyn Catalogue,
        read: &dyn Fn(&str) -> Option<Bodies>,
    ) -> Self {
        let mut of_file: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in index.outline.functions.iter().enumerate() {
            of_file.entry(&f.file).or_default().push(i);
        }
        let mut paths: Vec<&str> = of_file.keys().copied().collect();
        paths.sort_unstable();
        let mut place = HashMap::new();
        let mut files = Vec::new();
        for path in paths {
            let bodies = read(path).unwrap_or_default();
            let mut left = of_file.remove(path).unwrap_or_default();
            let mut take = |line: Option<Line>, name: &str| {
                let found = left.iter().position(|&i| {
                    let f = &index.outline.functions[i];
                    f.name == name && line.is_none_or(|l| l == f.line)
                })?;
                Some(left.remove(found))
            };
            let outline_top = take(None, TOP_LEVEL);
            let outline: Vec<Option<usize>> = bodies
                .functions
                .iter()
                .map(|(line, f)| take(Some(*line), &f.name))
                .collect();
            for (i, of_outline) in outline.iter().enumerate() {
                if let Some(o) = of_outline {
                    place.insert(*o, (files.len(), i));
                }
            }
            files.push(File {
                path,
                top: bodies.top,
                functions: bodies.functions,
                outline,
                outline_top,
            });
        }
        Code {
            index,
            catalogue,
            place,
            by_path: files.iter().enumerate().map(|(i, f)| (f.path, i)).collect(),
            files,
            inputs: guide
                .inputs
                .iter()
                .map(|i| (plain(&i.call), container(i.from)))
                .collect(),
            calls: guide
                .calls
                .iter()
                .map(|k| (k.call.as_str(), kind(k.does)))
                .collect(),
        }
    }

    fn outline_of(&self, caller: Caller) -> Option<usize> {
        let file = &self.files[caller.file];
        match caller.function {
            Some(f) => file.outline[f],
            None => file.outline_top,
        }
    }
}

impl Program for Code<'_> {
    fn catalogue(&self) -> &dyn Catalogue {
        self.catalogue
    }

    fn file_path(&self, file: FileId) -> &str {
        self.files[file].path
    }

    fn file_top(&self, file: FileId) -> &[Stmt] {
        &self.files[file].top
    }

    fn function(&self, id: FnId) -> &FunctionIr {
        &self.files[id.0].functions[id.1].1
    }

    fn function_line(&self, id: FnId) -> Line {
        self.files[id.0].functions[id.1].0
    }

    fn resolve_call(&self, name: &str) -> Vec<FnId> {
        let found = self.index.plain_functions(name).into_iter();
        found.filter_map(|f| self.place.get(&f).copied()).collect()
    }

    /// Includes load classes in such projects; templates have their call.
    fn resolve_include(&self, _: FileId, _: Option<usize>, _: Line, _: u32) -> Vec<FileId> {
        Vec::new()
    }

    fn described(&self, caller: Caller, on: &str, name: &str) -> Option<CallKind> {
        let on = plain(on);
        let input = [format!("{on}->{name}"), format!("{on}::{name}")]
            .iter()
            .find_map(|call| self.inputs.get(call));
        if let Some(from) = input.or_else(|| self.inputs.get(name).filter(|_| on.is_empty())) {
            return Some(CallKind::Source(*from));
        }
        let from = self.outline_of(caller)?;
        let key = self.index.call_key(from, &on, name);
        self.calls.get(key.as_str()).copied()
    }

    fn resolve_method(
        &self,
        caller: Caller,
        on: &str,
        name: &str,
    ) -> Option<(FnId, Option<usize>)> {
        let from = self.outline_of(caller)?;
        let (f, class) = self.index.resolve(from, caller.this, on, name)?;
        Some((*self.place.get(&f)?, class))
    }

    fn template(&self, text: &str) -> Option<FileId> {
        let top = self.index.template_named(text)?;
        let file = self.index.outline.functions[top].file.as_str();
        self.by_path.get(file).copied()
    }
}

/// A page to follow: its function in the outline, its class, the names in
/// its address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Start {
    pub function: usize,
    pub class: Option<usize>,
    pub in_path: Vec<String>,
}

/// What the language gives to follow a page.
#[derive(Clone, Copy)]
pub struct Language<'a> {
    pub catalogue: &'a dyn Catalogue,
    /// The bodies of the functions in a file.
    pub bodies: &'a dyn Fn(&str) -> Option<Bodies>,
}

impl std::fmt::Debug for Language<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Language")
    }
}

/// The constructors that send the visitor away and then go on, so that the
/// page runs all the same: by function in the outline, with the line.
///
/// Only the language's own header call counts. What a framework's redirect
/// does was said by a model, and a constructor is the one place where a
/// `return` cannot stop the page either.
pub(crate) fn checks_that_go_on(
    index: &Index<'_>,
    language: Language<'_>,
    checks: &BTreeSet<usize>,
) -> HashMap<usize, Line> {
    let mut out = HashMap::new();
    for &check in checks {
        let f = &index.outline.functions[check];
        if !f.name.eq_ignore_ascii_case("__construct") {
            continue;
        }
        let bodies = (language.bodies)(&f.file).unwrap_or_default();
        let body = bodies.functions.iter().find(|(line, _)| *line == f.line);
        if let Some(line) = body.and_then(|(_, ir)| goes_on(&ir.body, language.catalogue)) {
            out.insert(check, line);
        }
    }
    out
}

/// The line of a redirect in one branch, when nothing after it in that
/// branch can end the request. A call Orange does not know might.
fn goes_on(body: &[Stmt], catalogue: &dyn Catalogue) -> Option<Line> {
    for stmt in body {
        let Stmt::If { then, els, .. } = stmt else {
            continue;
        };
        for branch in [then, els] {
            let sends = branch.iter().enumerate().find_map(|(i, s)| match s {
                Stmt::Eval { expr, line } if is_location(expr, catalogue) => Some((i, *line)),
                _ => None,
            });
            match sends {
                Some((i, line)) => {
                    let harmless = |s: &Stmt| {
                        matches!(s, Stmt::Return { value: None, .. })
                            || matches!(s, Stmt::Eval { expr, .. } if is_header(expr, catalogue))
                    };
                    if branch[i + 1..].iter().all(harmless) {
                        return Some(line);
                    }
                }
                None => {
                    if let Some(line) = goes_on(branch, catalogue) {
                        return Some(line);
                    }
                }
            }
        }
    }
    None
}

fn is_header(expr: &Expr, catalogue: &dyn Catalogue) -> bool {
    matches!(expr, Expr::Call { callee: Callee::Function(name), .. }
        if catalogue.function(name) == CallKind::Header)
}

fn is_location(expr: &Expr, catalogue: &dyn Catalogue) -> bool {
    let Expr::Call { args, .. } = expr else {
        return false;
    };
    let text = match args.first() {
        Some(Expr::Lit(text)) => text,
        Some(Expr::Concat(parts)) => match parts.first() {
            Some(Expr::Lit(text)) => text,
            _ => return false,
        },
        _ => return false,
    };
    is_header(expr, catalogue) && text.to_ascii_lowercase().starts_with("location:")
}

/// The findings of each page, in the order of `pages`.
pub(crate) fn follow(
    index: &Index<'_>,
    guide: &Guide,
    language: Language<'_>,
    pages: &[Start],
) -> Vec<Vec<FlowHit>> {
    let code = Code::new(index, guide, language.catalogue, language.bodies);
    let mut engine = Engine::new(&code);
    let mut known: HashMap<&Start, Vec<FlowHit>> = HashMap::new();
    pages
        .iter()
        .map(|page| {
            known
                .entry(page)
                .or_insert_with(|| one_page(index, &code, &mut engine, page))
                .clone()
        })
        .collect()
}

fn one_page(
    index: &Index<'_>,
    code: &Code<'_>,
    engine: &mut Engine<'_>,
    page: &Start,
) -> Vec<FlowHit> {
    let outline: &Outline = index.outline;
    let function = &outline.functions[page.function];
    if function.name == TOP_LEVEL {
        let file = code.by_path.get(function.file.as_str());
        return file.map(|f| engine.run(*f)).unwrap_or_default();
    }
    /* The constructor calls that of its parent itself. */
    let functions: Vec<FnId> = page
        .class
        .and_then(|c| index.method(c, "__construct"))
        .into_iter()
        .chain([page.function])
        .filter_map(|f| code.place.get(&f).copied())
        .collect();
    let named = |name: &str| page.in_path.iter().any(|p| p == name);
    let all_named = page
        .in_path
        .iter()
        .all(|p| function.args.iter().any(|a| &a.name == p));
    let values: Vec<Option<(Container, String)>> = function
        .args
        .iter()
        .map(|a| {
            if named(&a.name) {
                Some((Container::Path, a.name.clone()))
            } else if !all_named && a.class.is_none() && !a.integer {
                /* All parts of the address in one array. */
                Some((Container::Path, "*".to_string()))
            } else {
                None
            }
        })
        .collect();
    engine.run_page(&functions, page.class, &values)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "<?php
class Base extends Web {
    function __construct() { $this->text = $this->in->get('w'); }
}
class Notes extends Base {
    function __construct() { parent::__construct(); $this->load('note_store'); }
    function find() { $this->note_store->search($this->in->get('q')); }
    function bound() { $this->note_store->one($this->in->get('id')); }
    function held() { $this->db->run('SELECT ' . $this->text); }
    function shown() {
        $data['title'] = 'Notes';
        $data['q'] = $this->in->get('q');
        $data['safe'] = htmlspecialchars($this->in->get('s'));
        $this->show('notes/list', $data);
    }
    function mine($id) {
        $this->db->only('id', $id);
        $this->db->only('owner', $this->me->get('id'));
        return $this->db->rows('notes');
    }
    function any($id) { return $this->db->only('id', $id)->rows('notes'); }
    function checked($id) {
        $note = $this->db->only('id', $id)->rows('notes');
        if ($note->owner != $this->me->get('id')) { $this->stop(404); }
        $this->db->remove('notes');
    }
    function word() {
        $sort = $this->in->get('sort');
        if (!in_array($sort, ['a', 'b'], true)) { $sort = 'a'; }
        $this->db->run('SELECT * FROM notes ORDER BY ' . $sort);
    }
    function json($answer) {
        $answer->write(json_encode($this->in->get('q')));
        return $answer->withHeader('Content-Type', 'application/json');
    }
    function away($answer) { return $answer->withHeader('Location', $this->in->get('to')); }
}
";
    const STORE: &str = "<?php
class Note_store {
    function search($text) { return $this->db->run(\"SELECT * FROM notes WHERE t = '\" . $text . \"'\"); }
    function one($id) { return $this->db->run('SELECT * FROM notes WHERE id = ?', [$id]); }
}
";
    const LIST: &str = "<h1><?= $title ?></h1><p><?= $q ?></p><p><?= $safe ?></p>";

    fn run(function: &str, in_path: &[&str]) -> Vec<FlowHit> {
        let files = [
            ("app/Notes.php", PAGE),
            ("lib/Note_store.php", STORE),
            ("views/notes/list.php", LIST),
        ];
        let packs = orange_lang::all_packs();
        let pack = packs
            .iter()
            .find(|p| p.catalogue().is_some())
            .expect("a pack that follows values");
        let mut outline = Outline::default();
        for (path, text) in files {
            outline.extend(pack.outline(path, text.as_bytes()).expect("an outline"));
        }
        let calls = [
            ("$this->db->run", Does::Query),
            ("$this->db->only", Does::Picks),
            ("$this->db->rows", Does::Picks),
            ("$this->db->remove", Does::Saves),
            ("$this->me->get", Does::WhoIsLoggedIn),
            ("$this->show", Does::Template),
            ("$this->stop", Does::Stops),
            ("$answer->write", Does::Prints),
        ];
        let guide = Guide {
            inputs: vec![crate::guide::Input {
                call: "$this->in->get".into(),
                from: From::Query,
            }],
            calls: calls
                .map(|(call, does)| crate::guide::Known {
                    call: call.into(),
                    does,
                })
                .to_vec(),
            ..Guide::default()
        };
        let index = Index::new(&outline);
        let class = index.class("Notes");
        let page = Start {
            function: index.named(&format!("Notes::{function}")).expect(function),
            class,
            in_path: in_path.iter().map(ToString::to_string).collect(),
        };
        let bodies = |path: &str| {
            let (_, text) = files.iter().find(|(p, _)| *p == path)?;
            pack.bodies(text.as_bytes())
        };
        let language = Language {
            catalogue: pack.catalogue().expect("a catalogue"),
            bodies: &bodies,
        };
        follow(&index, &guide, language, &[page]).remove(0)
    }

    /// Sink, parameter and file of what can be injected.
    fn open(hits: &[FlowHit]) -> Vec<(SinkKind, &str, &str)> {
        hits.iter()
            .filter(|h| h.injectable && !h.covered)
            .map(|h| (h.sink, h.key.as_str(), h.file.as_str()))
            .collect()
    }

    #[test]
    fn values_are_followed_through_classes_and_templates() {
        assert_eq!(
            open(&run("find", &[])),
            [(SinkKind::Sql, "q", "lib/Note_store.php")]
        );
        assert_eq!(open(&run("bound", &[])), []);
        assert_eq!(
            open(&run("held", &[])),
            [(SinkKind::Sql, "w", "app/Notes.php")],
            "kept in the object by the constructor of the parent"
        );
        assert_eq!(
            open(&run("shown", &[])),
            [(SinkKind::HtmlOutput, "q", "views/notes/list.php")],
            "only the variable that holds the value"
        );
    }

    #[test]
    fn a_check_that_only_redirects_does_not_stop() {
        let goes = |body: &str| {
            use orange_lang::LanguagePack;
            let pack = orange_lang::php::PhpPlain;
            let text = format!("<?php\nclass A {{\nfunction __construct() {{\n{body}\n}}\n}}\n");
            let bodies = pack.bodies(text.as_bytes()).expect("PHP");
            goes_on(&bodies.functions[0].1.body, pack.catalogue().expect("one"))
        };
        assert_eq!(goes("if (!$x) { header('Location: /in'); }"), Some(4));
        assert_eq!(
            goes("if (!$x) { header('Location: /in'); return; }"),
            Some(4)
        );
        assert_eq!(goes("if (!$x) { header('Location: /in'); exit; }"), None);
        assert_eq!(
            goes("if (!$x) { header('Location: /in'); $this->end(); }"),
            None
        );
        assert_eq!(goes("if (!$x) { header('X-A: b'); }"), None);
    }
    #[test]
    fn who_owns_a_record_is_seen() {
        let owner = |f: &str| {
            let hits = run(f, &["id"]);
            let lookups: Vec<bool> = hits
                .iter()
                .filter(|h| h.lookup && h.key == "id")
                .map(|h| h.owner_filter)
                .collect();
            assert!(!lookups.is_empty(), "{f}: {hits:?}");
            lookups.iter().all(|o| *o)
        };
        assert!(owner("mine"), "in the same query");
        assert!(!owner("any"));
        assert!(owner("checked"), "compared afterwards");
    }

    #[test]
    fn look_alikes_are_left_alone() {
        assert_eq!(open(&run("word", &[])), []);
        assert_eq!(open(&run("json", &[])), []);
        assert_eq!(
            open(&run("away", &[])),
            [(SinkKind::Redirect, "to", "app/Notes.php")]
        );
    }
}
