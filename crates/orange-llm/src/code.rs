/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Finds the code that belongs to a page, with nothing but the language's
 * outline: which project function a call means, which files a text names,
 * and the pieces of code to show a model.
 */

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use orange_core::ir::{CallEdge, CodeModel, FunctionInfo, IncludeEdge};
use orange_core::outline::{CLOSURE, Call, Outline, TOP_LEVEL};
use orange_lang::taint::Catalogue;

use crate::guide::one_line;

/// A longer line is packed data; its rest is not shown.
const MAX_LINE: usize = 300;

/// The project as the model jobs see it.
pub struct Project<'a> {
    /// Every file, also those of other languages.
    pub paths: &'a BTreeSet<String>,
    pub outline: &'a Outline,
    /// The text of a file, secrets not yet taken out.
    pub read: &'a dyn Fn(&str) -> Option<String>,
    /// What the functions of the language itself do.
    pub catalogue: Option<&'a dyn Catalogue>,
}

impl std::fmt::Debug for Project<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Project({} files)", self.paths.len())
    }
}

pub(crate) struct Index<'a> {
    pub outline: &'a Outline,
    methods: HashMap<(usize, String), usize>,
    of_class: Vec<Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    classes: HashMap<String, Vec<usize>>,
    /// Class line, own class first.
    lines: Vec<Vec<usize>>,
    top: HashMap<&'a str, usize>,
    /// Files by their name without folder and ending.
    stems: HashMap<String, Vec<&'a str>>,
    /// What functions are called on that the project does not have: an
    /// object of the framework or of a library, such as the database.
    outside: HashSet<&'a str>,
    /// Files that define a class.
    with_class: HashSet<&'a str>,
}

/// Small letters, no underscores: `user_model`, `UserModel`, `userModel`.
fn plain(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

fn stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.split('.').next().unwrap_or(name)
}

/// `$this->db` of `$this->db->get`.
fn called_on(call: &Call) -> &str {
    call.written[..call.written.len().saturating_sub(call.name.len())]
        .trim_end_matches("->")
        .trim_end_matches('?')
        .trim_end_matches("::")
}

impl<'a> Index<'a> {
    pub fn new(outline: &'a Outline) -> Self {
        let mut methods = HashMap::new();
        let mut of_class = vec![Vec::new(); outline.classes.len()];
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut top = HashMap::new();
        let mut stems: HashMap<String, Vec<&str>> = HashMap::new();
        for (i, f) in outline.functions.iter().enumerate() {
            match f.name.as_str() {
                TOP_LEVEL => {
                    top.insert(f.file.as_str(), i);
                    stems
                        .entry(stem(&f.file).to_lowercase())
                        .or_default()
                        .push(&f.file);
                }
                CLOSURE => {}
                name => {
                    by_name.entry(name.to_lowercase()).or_default().push(i);
                    if let Some(class) = f.class {
                        methods.entry((class, name.to_lowercase())).or_insert(i);
                        of_class[class].push(i);
                    }
                }
            }
        }
        let mut classes: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, class) in outline.classes.iter().enumerate() {
            classes.entry(plain(&class.name)).or_default().push(i);
        }
        for list in classes.values_mut() {
            list.sort_by_key(|&c| !outline.in_own_file(c));
        }
        let outside = outline
            .functions
            .iter()
            .flat_map(|f| &f.calls)
            .filter(|c| !by_name.contains_key(&c.name.to_lowercase()))
            .map(called_on)
            .collect();
        let mut index = Self {
            outline,
            outside,
            with_class: outline.classes.iter().map(|c| c.file.as_str()).collect(),
            methods,
            of_class,
            by_name,
            classes,
            lines: Vec::new(),
            top,
            stems,
        };
        index.lines = (0..outline.classes.len())
            .map(|c| index.class_line(c))
            .collect();
        index
    }

    fn class_line(&self, class: usize) -> Vec<usize> {
        let mut out = vec![class];
        while let Some(parent) = out
            .last()
            .and_then(|&c| self.outline.classes[c].parent.as_deref())
            .and_then(|p| self.classes.get(&plain(p))?.first().copied())
        {
            if out.contains(&parent) {
                break;
            }
            out.push(parent);
        }
        out
    }

    /// The line names a public function together with its class.
    pub fn names_a_function(&self, line: &str) -> bool {
        let words: BTreeSet<String> = line
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|w| w.len() > 2)
            .map(str::to_lowercase)
            .collect();
        words
            .iter()
            .filter_map(|w| self.classes.get(w))
            .flatten()
            .flat_map(|&c| &self.of_class[c])
            .map(|&f| &self.outline.functions[f])
            .any(|f| f.public && words.contains(&f.name.to_lowercase()))
    }

    /// The class and its parents in the project, nearest first.
    pub fn line_of(&self, class: usize) -> &[usize] {
        &self.lines[class]
    }

    /// The functions a class itself has.
    pub fn functions_in(&self, class: usize) -> &[usize] {
        &self.of_class[class]
    }

    /// The parent outside the project that a class is built on.
    pub fn outside_parent(&self, class: usize) -> Option<&'a str> {
        let last = *self.lines[class].last()?;
        let parent = self.outline.classes[last].parent.as_deref()?;
        (!self.classes.contains_key(&plain(parent))).then_some(parent)
    }

    pub fn class(&self, name: &str) -> Option<usize> {
        self.classes.get(&plain(name))?.first().copied()
    }

    pub fn method(&self, class: usize, name: &str) -> Option<usize> {
        let name = name.to_lowercase();
        self.lines[class]
            .iter()
            .find_map(|&c| self.methods.get(&(c, name.clone())).copied())
    }

    /// `Class::function` or `function` as a model or a person writes it.
    pub fn named(&self, text: &str) -> Option<usize> {
        let text = text.trim().trim_end_matches("()");
        let parts: Vec<&str> = text
            .split([':', '>', '-', '\\'])
            .filter(|p| !p.is_empty())
            .collect();
        match parts.as_slice() {
            [.., class, function] => self
                .class(class.trim_start_matches('$'))
                .and_then(|c| self.method(c, function))
                .or_else(|| self.only(function)),
            [name] => self.only(name),
            [] => None,
        }
    }

    /// The one function with this name.
    fn only(&self, name: &str) -> Option<usize> {
        match self.by_name.get(&name.to_lowercase())?.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }

    pub fn exists(&self, text: &str) -> bool {
        let last = text
            .trim()
            .trim_end_matches("()")
            .rsplit([':', '>', '\\'])
            .next()
            .unwrap_or("")
            .trim_start_matches('$');
        !last.is_empty()
            && (self.by_name.contains_key(&last.to_lowercase())
                || self.classes.contains_key(&plain(last)))
    }

    /// The project function a call means; None when it is not clear.
    pub fn callee(&self, from: usize, class: Option<usize>, call: &Call) -> Option<usize> {
        self.resolve(from, class, called_on(call), &call.name)
            .map(|(f, _)| f)
    }

    /// The function `name` called on `on`, and the class of the object it
    /// works on. `class` is the class of `$this` where that is known.
    pub fn resolve(
        &self,
        from: usize,
        class: Option<usize>,
        on: &str,
        name: &str,
    ) -> Option<(usize, Option<usize>)> {
        let owner = class.or(self.outline.functions[from].class);
        match on {
            "" => self
                .by_name
                .get(&name.to_lowercase())?
                .iter()
                .copied()
                .find(|&i| self.outline.functions[i].class.is_none())
                .map(|i| (i, None)),
            "$this" | "self" | "static" => Some((self.method(owner?, name)?, owner)),
            "parent" => {
                let own = self.outline.functions[from].class?;
                let parent = *self.lines[own].get(1)?;
                Some((self.method(parent, name)?, owner))
            }
            _ => {
                let last = on.rsplit(['>', ':']).next().unwrap_or(on);
                let last = last.trim_start_matches('$');
                let declared = owner
                    .and_then(|c| {
                        self.lines[c]
                            .iter()
                            .find_map(|&c| self.outline.classes[c].types.get(last))
                    })
                    .or_else(|| {
                        let args = &self.outline.functions[from].args;
                        args.iter().find(|a| a.name == last)?.class.as_ref()
                    });
                declared
                    .and_then(|name| self.class(name))
                    .or_else(|| self.class(last))
                    .and_then(|c| Some((self.method(c, name)?, Some(c))))
                    .or_else(|| {
                        /* The result of another call can be anything. */
                        let unknown = on.ends_with(')') || self.outside.contains(on);
                        let f = self.only(name).filter(|_| !unknown)?;
                        Some((f, self.outline.functions[f].class))
                    })
            }
        }
    }

    /// One name for a call that leads out of the project, wherever it is
    /// written: `$this->db->where('a', 1)->get()` is `$this->db->get`.
    pub fn call_key(&self, from: usize, on: &str, name: &str) -> String {
        let on = on.replace("?->", "->");
        let (first, chained) = match on.split_once('(') {
            Some((first, _)) => (first.to_string(), true),
            None => (on, false),
        };
        if first.is_empty() {
            /* `(new Answer())->send`, or a function without an object. */
            return if chained {
                format!("->{name}")
            } else {
                name.to_string()
            };
        }
        if !first.starts_with('$') {
            if chained {
                /* `DB::table('x')->where`, `view('x')->with` */
                return format!("{first}()->{name}");
            }
            /* A class of the project stands for what it is built on. */
            let outside = self.class(&first).and_then(|c| self.outside_parent(c));
            return format!("{}::{name}", outside.unwrap_or(&first));
        }
        let root = match first.rsplit_once("->") {
            Some((root, _)) if chained => root,
            _ => first.as_str(),
        };
        let variable = root
            .split("->")
            .next()
            .unwrap_or(root)
            .trim_start_matches('$');
        let args = &self.outline.functions[from].args;
        /* The name of a local variable says nothing. */
        if variable == "this" || args.iter().any(|a| a.name == variable) {
            format!("{root}->{name}")
        } else {
            format!("->{name}")
        }
    }

    /// The name of an outside call in the outline.
    pub fn key_of(&self, from: usize, call: &Call) -> String {
        self.call_key(from, called_on(call), &call.name)
    }

    /// The template a text names. A file with a class is none.
    pub fn template_named(&self, text: &str) -> Option<usize> {
        self.file_where(text, |p| !self.with_class.contains(p))
    }

    /// Functions outside classes with this name.
    pub fn plain_functions(&self, name: &str) -> Vec<usize> {
        self.by_name
            .get(&name.to_lowercase())
            .into_iter()
            .flatten()
            .copied()
            .filter(|&i| self.outline.functions[i].class.is_none())
            .collect()
    }

    /// Files a text names: `users/show` is `views/users/show.php`. Only
    /// when there is exactly one.
    pub fn file_named(&self, text: &str) -> Option<usize> {
        self.file_where(text, |_| true)
    }

    fn file_where(&self, text: &str, fits: impl Fn(&str) -> bool) -> Option<usize> {
        let text = text.trim_matches('/');
        if text.contains(char::is_whitespace) {
            return None;
        }
        let without = |p: &str| -> String {
            let folder = p.rsplit_once('/').map_or("", |(f, _)| f);
            format!("/{folder}/{}", stem(p)).replace("//", "/")
        };
        let end = without(text);
        let mut found = self
            .stems
            .get(&stem(text).to_lowercase())?
            .iter()
            .filter(|p| fits(p) && without(p).ends_with(&end));
        match (found.next(), found.next()) {
            (Some(one), None) => self.top.get(one).copied(),
            _ => None,
        }
    }

    pub fn top_of(&self, file: &str) -> Option<usize> {
        self.top.get(file).copied()
    }

    /// Everything a function runs, itself first, nearest first.
    pub fn reached(&self, start: &[usize], class: Option<usize>, depth: u32) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let mut seen = BTreeSet::new();
        let mut level: Vec<usize> = start.to_vec();
        for _ in 0..=depth {
            let mut next = Vec::new();
            for f in level {
                if !seen.insert(f) {
                    continue;
                }
                out.push(f);
                let function = &self.outline.functions[f];
                /* `$this` stays the page's object in its own class line. */
                let here = class.filter(|&c| {
                    function
                        .class
                        .is_some_and(|own| self.lines[c].contains(&own))
                });
                next.extend(
                    function
                        .calls
                        .iter()
                        .filter_map(|c| self.callee(f, here, c)),
                );
                next.extend(function.texts.iter().filter_map(|t| self.file_named(t)));
            }
            level = next;
        }
        out
    }
}

/// The lines of a file from `from` to `to` with their numbers; empty lines
/// are left out.
pub(crate) fn numbered(text: &str, from: u32, to: u32) -> String {
    let mut out = String::new();
    for (number, line) in (1u32..).zip(text.lines()) {
        if number < from || number > to || line.trim().is_empty() {
            continue;
        }
        let line = line.trim_end();
        let shown = match line.char_indices().nth(MAX_LINE) {
            Some((at, _)) => &line[..at],
            None => line,
        };
        let _ = writeln!(out, "{number:>4}| {shown}");
    }
    out
}

/// A piece of code under its name.
pub(crate) fn piece(title: &str, code: &str) -> String {
    format!("--- {}\n{code}", one_line(title))
}

/// The constructors that run before the functions of a class, for the code
/// shown to a model.
pub fn before(outline: &Outline) -> crate::pages::Before {
    let index = Index::new(outline);
    let mut out = crate::pages::Before::new();
    for f in outline.functions.iter() {
        let Some(class) = f.class else { continue };
        let first: Vec<(String, u32)> = index
            .line_of(class)
            .iter()
            .flat_map(|&c| index.functions_in(c))
            .map(|&i| &outline.functions[i])
            .filter(|c| c.name.eq_ignore_ascii_case("__construct") && c.line != f.line)
            .map(|c| (c.file.clone(), c.line))
            .collect();
        if !first.is_empty() {
            out.insert((f.file.clone(), f.line), first);
        }
    }
    out
}

/// Functions and calls for the plan's code graph, as far as a call is
/// clear. Files in `skip` are described by a pack already.
pub fn code_model(outline: &Outline, skip: &BTreeSet<&str>) -> CodeModel {
    let index = Index::new(outline);
    let mut place: HashMap<usize, usize> = HashMap::new();
    let mut out = CodeModel::default();
    for (i, f) in outline.functions.iter().enumerate() {
        if skip.contains(f.file.as_str()) {
            continue;
        }
        place.insert(i, out.functions.len());
        out.functions.push(FunctionInfo {
            file: f.file.clone(),
            name: outline.label(i),
            line: f.line,
            end: f.end,
        });
    }
    for (i, f) in outline.functions.iter().enumerate() {
        let Some(&from) = place.get(&i) else { continue };
        for call in &f.calls {
            if let Some(&to) = index.callee(i, None, call).and_then(|t| place.get(&t)) {
                out.calls.push(CallEdge {
                    from,
                    to,
                    line: call.line,
                });
            }
        }
    }
    /* A template is loaded where its name is. */
    for (i, f) in outline.functions.iter().enumerate() {
        if !place.contains_key(&i) {
            continue;
        }
        let named: BTreeSet<usize> = f
            .texts
            .iter()
            .filter_map(|t| index.template_named(t))
            .filter(|t| *t != i)
            .collect();
        out.includes.extend(named.into_iter().map(|t| IncludeEdge {
            from_file: f.file.clone(),
            line: f.line,
            to_file: Some(outline.functions[t].file.clone()),
        }));
    }
    out.calls.sort();
    out.calls.dedup();
    out
}
