/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The job "pages" (PLAN 7.0, D88). The model reads the tables of addresses
 * and says who gets into each page. Everything that follows from a rule is
 * done here: the address of a function without an entry, the code that
 * runs for a page, the request values it reads. So the model can neither
 * invent a page nor keep one quiet: what is in no entry is counted.
 */

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use orange_core::evidence::Loc;
use orange_core::ir::{Route, RouteGuard};
use orange_core::outline::{CLOSURE, Function, Outline, TOP_LEVEL};
use orange_core::plan::{Body, GuardKind, GuardScope, Handler, HttpMethod, ParamIn, Parameter};
use orange_lang::taint::flows::route_flows;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::code::{Index, Project, numbered, piece};
use crate::follow::{Language, Start, checks_that_go_on, follow};
use crate::guide::{From, Guide, one_line};
use crate::learn::{Job, http_ending, list, object, one_of, short, text};
use crate::pagelist::{Checked, OpenTo, Page, PageList, name_of};
use crate::request::estimate;

/// The pack name of a page that a model found.
pub const PACK: &str = "model";

/// Pages in one question about who gets in.
const PAGES_AT_ONCE: usize = 6;
/// Calls followed for the code shown, and for request values.
const SHOWN_DEPTH: u32 = 2;
const VALUE_DEPTH: u32 = 4;
/// Function names offered for one piece of a table.
const MAX_NAMES: usize = 150;
const IN_THIS_FILE: &str = "code in this file";
const ANY: &str = "ANY";
/// Answers to which code stops a visitor, besides the functions shown.
const NOTHING: &str = "nothing stops the visitor";
const ITSELF: &str = "the code of the page itself";
/// A page of this kind looks at the password that was sent, which is no
/// check of who may open it.
const SIGN_IN: &str = "login, logout or sign-up";
const OTHER_KIND: &str = "another page";

/// A page before it is known who gets in.
struct Draft {
    /// None: every method works. Then it is GET, and POST too when the code
    /// reads values of a form.
    method: Option<HttpMethod>,
    path: String,
    function: usize,
    /// The class the page belongs to; the function can be a parent's.
    class: Option<usize>,
    /// The entry in a table of addresses.
    entry: Option<(String, u32)>,
}

#[derive(Debug)]
pub struct Found {
    pub list: PageList,
    /// Functions in page folders that are no page of the list.
    pub not_listed: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entries {
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    line: u32,
    method: String,
    path: String,
    function: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Who {
    kind: String,
    why: String,
    check: String,
    access: String,
    roles: Vec<String>,
}

/// Lists the pages: tables first, then the address rule, then who gets in.
pub fn discover(project: &Project<'_>, guide: &Guide, job: &mut Job<'_>) -> Found {
    let index = Index::new(project.outline);
    let mut drafts: Vec<Draft> = Vec::new();
    if !guide.no_framework() {
        for file in &guide.routes {
            table(project, &index, guide, file, job, &mut drafts);
        }
        by_rule(&index, guide, &mut drafts);
    }
    /* One method and address is one page; the first one counts, because a
     * table wins over the rule. */
    let mut seen: BTreeSet<(Option<HttpMethod>, String)> = BTreeSet::new();
    let before = drafts.len();
    drafts.retain(|d| {
        let path = d.path.to_lowercase();
        !seen.contains(&(None, path.clone())) && seen.insert((d.method, path))
    });
    if drafts.len() < before {
        job.notes.push(format!(
            "{} page(s) had the address of another page and were left out",
            before - drafts.len()
        ));
    }
    let not_listed = not_listed(&index, guide, &drafts);
    let pages = who_gets_in(project, &index, guide, job, &drafts);
    Found {
        list: PageList { pages },
        not_listed,
    }
}

/* ---- tables of addresses ---- */

fn table(
    project: &Project<'_>,
    index: &Index<'_>,
    guide: &Guide,
    file: &str,
    job: &mut Job<'_>,
    drafts: &mut Vec<Draft>,
) {
    let Some(source) = (project.read)(file) else {
        return;
    };
    let room = usize::try_from(job.room() / 2).unwrap_or(usize::MAX);
    let mut parts: Vec<(u32, u32)> = Vec::new();
    let (mut from, mut size) = (1u32, 0usize);
    let mut last = 0u32;
    for (number, line) in (1u32..).zip(source.lines()) {
        size += line.len().div_ceil(3) + 3;
        last = number;
        if size > room {
            parts.push((from, number));
            (from, size) = (number + 1, 0);
        }
    }
    if from <= last {
        parts.push((from, last));
    }
    let count = parts.len();
    for (n, (from, to)) in parts.into_iter().enumerate() {
        (job.say)(&format!(
            "reading the addresses in {} ({} of {count})",
            one_line(file),
            n + 1
        ));
        let code = numbered(&source, from, to);
        let names = names_in(index, guide, &code);
        let mut choices: Vec<String> = names.keys().cloned().collect();
        choices.push(IN_THIS_FILE.to_string());
        let methods: Vec<&str> = HttpMethod::ALL
            .iter()
            .map(|m| m.as_str())
            .chain([ANY])
            .collect();
        let item = object(&[
            ("line", json!({ "type": "integer" })),
            ("method", one_of(&methods)),
            ("path", text()),
            (
                "function",
                if names.len() < MAX_NAMES {
                    one_of(&choices)
                } else {
                    text()
                },
            ),
        ]);
        let facts = format!(
            "FRAMEWORK: {}. {}\n\nTHE TABLE:\n{}",
            guide.framework,
            one_line(&guide.about),
            piece(file, &code)
        );
        let schema = object(&[("entries", list(item, 400))]);
        let answer = job.ask::<Entries>("routes", &facts, schema, |a| {
            let good = |e: &Entry| (from..=to).contains(&e.line) && e.path.starts_with('/');
            match a.entries.is_empty() || a.entries.iter().any(good) {
                true => Ok(()),
                false => Err("no entry has a line of this table and a path with /".to_string()),
            }
        });
        let entries = match answer {
            Ok(answer) => answer.entries,
            Err(problem) => {
                job.notes.push(format!(
                    "the addresses in {} (lines {from} to {to}) were not read: {problem}",
                    one_line(file)
                ));
                continue;
            }
        };
        let mut refused = 0;
        for entry in entries {
            let function = if entry.function == IN_THIS_FILE {
                closure_at(index.outline, file, entry.line).map(|f| (f, None))
            } else {
                named(index, &names, &entry.function)
            };
            let text = entry_text(&source, entry.line);
            let good = (from..=to).contains(&entry.line)
                && entry.path.starts_with('/')
                && holds_address(&text, &entry.path);
            let Some((function, class)) = function.filter(|_| good) else {
                refused += 1;
                continue;
            };
            drafts.push(Draft {
                method: HttpMethod::ALL
                    .into_iter()
                    .find(|m| m.as_str() == entry.method)
                    .filter(|m| names_method(&text, *m)),
                path: clean_path(&entry.path, &index.outline.functions[function], &text),
                function,
                class,
                entry: Some((file.to_string(), entry.line)),
            });
        }
        if refused > 0 {
            job.notes.push(format!(
                "{refused} address(es) in {} name a function or line that does not exist and were left out",
                one_line(file)
            ));
        }
    }
}

/// The lines of an entry: the first one, and up to two more while the
/// statement goes on.
fn entry_text(source: &str, line: u32) -> String {
    let at = usize::try_from(line.saturating_sub(1)).unwrap_or(usize::MAX);
    let mut out = String::new();
    for l in source.lines().skip(at).take(3) {
        let l = l.trim();
        if l == "{" {
            break;
        }
        out.push_str(l);
        out.push('\n');
        if l.ends_with([';', '{', '}']) {
            break;
        }
    }
    out
}

/// The entry itself says this method. Otherwise it is a guess.
fn names_method(entry: &str, method: HttpMethod) -> bool {
    entry
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w.eq_ignore_ascii_case(method.as_str()))
}

/// The entry has a text with a part of this address, or an empty one, as
/// in a group. A line that only defines the function has none.
fn holds_address(entry: &str, path: &str) -> bool {
    if path == "/" {
        return true;
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && !p.starts_with(['{', ':']))
        .collect();
    ['"', '\''].iter().any(|quote| {
        let texts = entry.split(*quote).skip(1).step_by(2);
        texts.into_iter().any(|text| {
            let value = |p: &str| path.contains('{') && p.contains(['{', '(', ':', '<', '*']);
            text.trim_matches('/').is_empty()
                || text.split('/').any(|p| parts.contains(&p) || value(p))
        })
    })
}

type Names = BTreeMap<String, (usize, Option<usize>)>;

/// Page functions whose class and name both stand in this piece of code.
fn names_in(index: &Index<'_>, guide: &Guide, code: &str) -> Names {
    let words: BTreeSet<String> = code
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let outline = index.outline;
    let mut out = Names::new();
    for (c, class) in outline.classes.iter().enumerate() {
        if !words.contains(&class.name.to_lowercase()) || !counts(index, c) {
            continue;
        }
        for f in functions_of(index, c) {
            let function = &outline.functions[f];
            let left_out = guide
                .left_out
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(&function.name));
            /* A class with one function that is called like a function. */
            let whole = function.name.eq_ignore_ascii_case("__invoke");
            if function.public
                && (left_out || whole || words.contains(&function.name.to_lowercase()))
            {
                out.entry(format!("{}::{}", class.name, function.name))
                    .or_insert((f, Some(c)));
            }
        }
    }
    for (i, f) in outline.functions.iter().enumerate() {
        if f.class.is_none()
            && !matches!(f.name.as_str(), CLOSURE | TOP_LEVEL)
            && words.contains(&f.name.to_lowercase())
        {
            out.entry(f.name.clone()).or_insert((i, None));
        }
    }
    out
}

fn named(index: &Index<'_>, names: &Names, text: &str) -> Option<(usize, Option<usize>)> {
    names.get(text).copied().or_else(|| {
        let (class, _) = text.split_once("::")?;
        let class = index.class(class)?;
        let function = index.named(text)?;
        index.outline.functions[function]
            .public
            .then_some((function, Some(class)))
    })
}

/// The function without a name that starts at an entry.
fn closure_at(outline: &Outline, file: &str, line: u32) -> Option<usize> {
    (0..outline.functions.len())
        .filter(|&i| {
            let f = &outline.functions[i];
            f.file == file && f.name == CLOSURE && (line..=line.saturating_add(3)).contains(&f.line)
        })
        .min_by_key(|&i| (outline.functions[i].line, outline.functions[i].end))
}

/// Every value in an address is written `{name}`, whatever the table uses. A
/// name the table does not give is that of the argument in this place.
fn clean_path(path: &str, function: &Function, entry: &str) -> String {
    let args = address_args(function);
    let mut holes = 0;
    let mut parts: Vec<String> = Vec::new();
    let path = path.split(['?', '#']).next().unwrap_or(path);
    for part in path.split('/').filter(|p| !p.trim().is_empty()) {
        let part = one_line(part.trim());
        let name = match part.strip_prefix(':') {
            Some(name) => Some(name.to_string()),
            None => part
                .strip_prefix('{')
                .and_then(|p| p.strip_suffix('}'))
                .map(|p| p.split(':').next().unwrap_or(p).to_string()),
        };
        parts.push(match name {
            Some(name) => {
                let name = name.trim_matches(['?', '*', ' ']);
                let place = name.parse::<usize>().ok().and_then(|n| n.checked_sub(1));
                let place = place.unwrap_or(holes);
                holes += 1;
                let given = [format!("{{{name}"), format!("/:{name}")]
                    .iter()
                    .any(|n| entry.contains(n));
                let own = args.get(place).copied().filter(|_| !given);
                format!("{{{}}}", own.unwrap_or(name))
            }
            None => part,
        });
    }
    format!("/{}", parts.join("/"))
}

/// Arguments that come from the address: not the objects a framework hands
/// in.
pub(crate) fn address_args(function: &Function) -> Vec<&str> {
    function
        .args
        .iter()
        .filter(|a| a.class.is_none())
        .map(|a| a.name.as_str())
        .collect()
}

/* ---- the address rule ---- */

/// The class under this name: one in a file of its own name wins, so that
/// a copy such as `Users_old.php` adds nothing.
fn counts(index: &Index<'_>, class: usize) -> bool {
    index.class(&index.outline.classes[class].name) == Some(class)
}

/// The functions of a class and its parents in the project; the nearest one
/// of a name counts.
fn functions_of(index: &Index<'_>, class: usize) -> Vec<usize> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for &c in index.line_of(class) {
        /* The class at the root of a line of classes, in another file, is
         * the framework's own: what it has is no page. */
        if c != class && index.line_of(class).last() == Some(&c) && is_root(index, c) {
            break;
        }
        for &f in index.functions_in(c) {
            if seen.insert(index.outline.functions[f].name.to_lowercase()) {
                out.push(f);
            }
        }
    }
    out
}

fn is_root(index: &Index<'_>, class: usize) -> bool {
    index.outline.classes[class].parent.is_none()
}

/// Functions the language calls by itself, such as a constructor.
fn is_special(name: &str) -> bool {
    name.starts_with("__") || matches!(name, CLOSURE | TOP_LEVEL)
}

fn by_rule(index: &Index<'_>, guide: &Guide, drafts: &mut Vec<Draft>) {
    let outline = index.outline;
    let in_table: BTreeSet<(Option<usize>, usize)> =
        drafts.iter().map(|d| (d.class, d.function)).collect();
    if let Some(start) = &guide.start
        && let Some((class, _)) = start.split_once("::")
        && let Some(class) = index.class(class)
        && let Some(function) = index.named(start)
        && !drafts.iter().any(|d| d.path == "/")
    {
        drafts.push(Draft {
            method: None,
            path: "/".to_string(),
            function,
            class: Some(class),
            entry: None,
        });
    }
    let start = drafts
        .last()
        .filter(|d| d.path == "/")
        .map(|d| (d.class, d.function));
    let Some(rule) = &guide.rule else {
        return;
    };
    for (c, class) in outline.classes.iter().enumerate() {
        let Some(folder) = guide.folder_in_pages(&class.file) else {
            continue;
        };
        if !counts(index, c) {
            continue;
        }
        let functions = functions_of(index, c);
        let is = |f: usize, name: &Option<String>| {
            name.as_deref()
                .is_some_and(|n| outline.functions[f].name.eq_ignore_ascii_case(n))
        };
        /* One function that takes every address of its class. */
        if let Some(&f) = functions.iter().find(|&&f| is(f, &guide.catch_all)) {
            let first = functions
                .iter()
                .find_map(|&f| address_args(&outline.functions[f]).first().copied());
            let own = address_args(&outline.functions[f]);
            let name = own.first().copied().or(first).unwrap_or("rest");
            drafts.push(Draft {
                method: None,
                path: rule.address(folder, &class.name, "", &[name]),
                function: f,
                class: Some(c),
                entry: None,
            });
            continue;
        }
        let endings = guide.method_ending
            && functions
                .iter()
                .any(|&f| http_ending(&outline.functions[f].name).is_some())
            && index.outside_parent(c).is_some();
        for f in functions {
            let function = &outline.functions[f];
            let hidden = guide
                .hidden
                .iter()
                .any(|h| function.name.starts_with(h.as_str()));
            if !function.public
                || hidden
                || is_special(&function.name)
                || in_table.contains(&(Some(c), f))
                || start == Some((Some(c), f))
            {
                continue;
            }
            let (name, method) = match http_ending(&function.name).filter(|_| endings) {
                Some((name, method)) => (name, Some(method)),
                None => (function.name.as_str(), None),
            };
            let left_out = guide
                .left_out
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(name));
            drafts.push(Draft {
                method,
                path: rule.address(
                    folder,
                    &class.name,
                    if left_out { "" } else { name },
                    &address_args(function),
                ),
                function: f,
                class: Some(c),
                entry: None,
            });
        }
    }
}

/// Functions in page folders that could be pages and are in no entry. What
/// the guide calls hidden is told by the guide.
fn not_listed(index: &Index<'_>, guide: &Guide, drafts: &[Draft]) -> Vec<String> {
    let used: BTreeSet<usize> = drafts.iter().map(|d| d.function).collect();
    let outline = index.outline;
    let caught: BTreeSet<usize> = drafts
        .iter()
        .filter(|d| {
            guide
                .catch_all
                .as_deref()
                .is_some_and(|c| outline.functions[d.function].name.eq_ignore_ascii_case(c))
        })
        .filter_map(|d| d.class)
        .collect();
    (0..outline.functions.len())
        .filter(|i| !used.contains(i))
        .filter(|&i| {
            let f = &outline.functions[i];
            f.public
                && !is_special(&f.name)
                && f.class.is_some_and(|c| !caught.contains(&c))
                && !guide.hidden.iter().any(|h| f.name.starts_with(h.as_str()))
                && guide.folder_in_pages(&f.file).is_some()
        })
        .map(|i| format!("{} in {}", outline.label(i), outline.functions[i].file))
        .collect()
}

/// The same for a list from a file.
pub fn not_in_list(outline: &Outline, guide: &Guide, list: &PageList) -> Vec<String> {
    let index = Index::new(outline);
    let drafts: Vec<Draft> = list
        .check(outline)
        .pages
        .into_iter()
        .map(|(page, function)| Draft {
            method: Some(page.method),
            class: page
                .function
                .split_once("::")
                .and_then(|(name, _)| index.class(name)),
            path: page.path,
            function,
            entry: None,
        })
        .collect();
    not_listed(&index, guide, &drafts)
}

/* ---- request values ---- */

#[derive(Debug, Clone, PartialEq, Eq)]
struct Visited {
    name: String,
    from: From,
    file: String,
    line: u32,
    integer: bool,
}

/// The constructors that run before a function of a class, outermost first.
fn constructors(index: &Index<'_>, class: Option<usize>) -> Vec<usize> {
    let mut out = Vec::new();
    for &c in class.map_or(&[][..], |c| index.line_of(c)) {
        let Some(&f) = index.functions_in(c).iter().find(|&&f| {
            index.outline.functions[f]
                .name
                .eq_ignore_ascii_case("__construct")
        }) else {
            continue;
        };
        out.push(f);
        let calls = &index.outline.functions[f].calls;
        if !calls.iter().any(|c| c.written.starts_with("parent::")) {
            break;
        }
    }
    out.reverse();
    out
}

/// The values of the visitor that a page reads, in its own code and in
/// what it calls.
fn visited(
    index: &Index<'_>,
    calls: &HashMap<&str, From>,
    function: usize,
    class: Option<usize>,
) -> Vec<Visited> {
    let mut start = constructors(index, class);
    start.push(function);
    let mut out = Vec::new();
    for f in index.reached(&start, class, VALUE_DEPTH) {
        let f = &index.outline.functions[f];
        for call in &f.calls {
            if let (Some(from), Some(name)) = (calls.get(call.written.as_str()), &call.text) {
                out.push(Visited {
                    name: name.clone(),
                    from: *from,
                    file: f.file.clone(),
                    line: call.line,
                    integer: call.integer,
                });
            }
        }
        for read in &f.reads {
            let from = match read.location {
                _ if read.any => From::Any,
                ParamIn::Query => From::Query,
                ParamIn::Path => From::Path,
                ParamIn::Header => From::Header,
                ParamIn::Cookie => From::Cookie,
                ParamIn::File => From::File,
                ParamIn::Form | ParamIn::Json => From::Form,
            };
            out.push(Visited {
                name: read.name.clone(),
                from,
                file: f.file.clone(),
                line: read.line,
                integer: read.integer,
            });
        }
    }
    out
}

fn input_calls(guide: &Guide) -> HashMap<&str, From> {
    guide
        .inputs
        .iter()
        .map(|i| (i.call.as_str(), i.from))
        .collect()
}

/* ---- who gets in ---- */

fn who_gets_in(
    project: &Project<'_>,
    index: &Index<'_>,
    guide: &Guide,
    job: &mut Job<'_>,
    drafts: &[Draft],
) -> Vec<Page> {
    let outline = index.outline;
    let calls = input_calls(guide);
    let mut groups: BTreeMap<(&str, Option<usize>), Vec<usize>> = BTreeMap::new();
    for (i, d) in drafts.iter().enumerate() {
        let file = match d.class {
            Some(c) => outline.classes[c].file.as_str(),
            None => outline.functions[d.function].file.as_str(),
        };
        groups.entry((file, d.class)).or_default().push(i);
    }
    let pages_of_table: BTreeSet<usize> = drafts.iter().filter_map(|d| d.class).collect();
    let mut questions: Vec<(Option<usize>, Vec<Unit>)> = Vec::new();
    for ((_, class), of_group) in groups {
        let units = units(project, index, drafts, &pages_of_table, &of_group);
        for part in units.chunks(PAGES_AT_ONCE) {
            questions.push((class, part.to_vec()));
        }
    }
    let count = questions.len();
    let mut answers: HashMap<usize, Who> = HashMap::new();
    let mut unanswered = 0;
    let mut unknown_checks = 0;
    let mut reason = String::new();
    for (n, (class, units)) in questions.into_iter().enumerate() {
        (job.say)(&format!("who may open the pages: {} of {count}", n + 1));
        let (mut facts, shown) = access_facts(
            project,
            index,
            guide,
            job.room(),
            &About {
                drafts,
                class,
                units: &units,
            },
        );
        /* A page can only be stopped by code that runs for it. */
        let checks: Vec<Vec<String>> = units
            .iter()
            .map(|u| checks_of(index, guide, class, u.function, &shown, &u.named))
            .collect();
        for (Unit { key, .. }, checks) in units.iter().zip(&checks) {
            let own = checks.get(2..).unwrap_or_default();
            let runs = match own.is_empty() {
                true => "no other function of the project".to_string(),
                false => own.join(", "),
            };
            let _ = writeln!(facts, "  {}: runs {}", one_line(key), one_line(&runs));
        }
        let fields: Vec<(&str, Value)> = units
            .iter()
            .zip(&checks)
            .map(|(unit, checks)| (unit.key.as_str(), who_schema(checks)))
            .collect();
        match job.ask::<BTreeMap<String, Who>>("access", &facts, object(&fields), |a| {
            match units.iter().find(|u| !a.contains_key(&u.key)) {
                Some(u) => Err(format!("the page \"{}\" is missing", u.key)),
                None => Ok(()),
            }
        }) {
            Ok(mut answer) => {
                for (unit, checks) in units.into_iter().zip(checks) {
                    if let Some(mut who) = answer.remove(&unit.key) {
                        if who.access != "public" && leans_on_other(outline, &who, &shown, &checks)
                        {
                            unknown_checks += 1;
                            who.access.clear();
                        } else if who.check == NOTHING
                            || (who.check == ITSELF && who.kind == SIGN_IN)
                        {
                            who.access = "public".to_string();
                        } else if who.check == ITSELF {
                            who.check = outline.label(unit.function);
                        } else if !checks.contains(&who.check) && who.access != "public" {
                            unknown_checks += 1;
                            who.access.clear();
                        }
                        answers.extend(unit.drafts.iter().map(|&d| (d, who.clone())));
                    }
                }
            }
            Err(problem) => {
                unanswered += units.len();
                reason = problem.to_string();
            }
        }
    }
    if unanswered > 0 {
        job.notes.push(format!(
            "who may open {unanswered} page function(s) is not known: {reason}"
        ));
    }

    let mut pages = Vec::new();
    for (i, d) in drafts.iter().enumerate() {
        let who = answers.get(&i);
        let (open_to, check) = match who {
            None => (OpenTo::Unknown, String::new()),
            Some(who) => {
                let open_to = open_to(who);
                let check = match open_to {
                    OpenTo::Everybody | OpenTo::Unknown => String::new(),
                    _ => who.check.clone(),
                };
                let open_to = match open_to {
                    OpenTo::Key(name) if name.is_empty() => {
                        OpenTo::Key(key_name(index, &calls, &check).unwrap_or_default())
                    }
                    other => other,
                };
                (open_to, check)
            }
        };
        let methods: Vec<HttpMethod> = match d.method {
            Some(method) => vec![method],
            None => {
                let form = visited(index, &calls, d.function, d.class)
                    .iter()
                    .any(|v| matches!(v.from, From::Form | From::File | From::Any));
                match form {
                    true => vec![HttpMethod::Get, HttpMethod::Post],
                    false => vec![HttpMethod::Get],
                }
            }
        };
        let file = match d.class {
            Some(c) => &outline.classes[c].file,
            None => &outline.functions[d.function].file,
        };
        let function = match d.class {
            Some(c) => format!(
                "{}::{}",
                outline.classes[c].name, outline.functions[d.function].name
            ),
            None => name_of(outline, d.function),
        };
        for method in methods {
            pages.push(Page {
                method,
                path: d.path.clone(),
                file: file.clone(),
                function: function.clone(),
                open_to: open_to.clone(),
                check: check.clone(),
            });
        }
    }
    if unknown_checks > 0 {
        job.notes.push(format!(
            "for {unknown_checks} page(s) the model named a check that does not exist or does not run for them; who may open them is not known"
        ));
    }
    pages.sort_by(|a, b| (&a.path, a.method).cmp(&(&b.path, b.method)));
    pages.dedup_by(|a, b| a.path == b.path && a.method == b.method);
    pages
}

/// The value of the visitor that a check for a key reads.
fn key_name(index: &Index<'_>, calls: &HashMap<&str, From>, check: &str) -> Option<String> {
    let function = index.named(check)?;
    let class = index.outline.functions[function].class;
    let read = visited(index, calls, function, class);
    let of = |from: From| read.iter().find(|v| v.from == from);
    let key = of(From::Header)
        .or_else(|| of(From::Query))
        .or_else(|| of(From::Any))?;
    Some(key.name.clone())
}

fn key_of(outline: &Outline, function: usize) -> String {
    let f = &outline.functions[function];
    match f.name.as_str() {
        CLOSURE => format!("line {}", f.line),
        TOP_LEVEL => "the file".to_string(),
        name => name.to_string(),
    }
}

/// Pages of one class or file, for one question.
struct About<'a> {
    drafts: &'a [Draft],
    class: Option<usize>,
    units: &'a [Unit],
}

/// The addresses of one function that share an answer.
#[derive(Debug, Clone)]
struct Unit {
    /// The name in the question.
    key: String,
    function: usize,
    drafts: Vec<usize>,
    /// Functions of the classes named at the entries of these addresses.
    named: BTreeSet<usize>,
}

/// Addresses of one function get one answer, unless the entries in a table
/// name different checks: the same function may be guarded at one address
/// and open at another.
fn units(
    project: &Project<'_>,
    index: &Index<'_>,
    drafts: &[Draft],
    pages_of_table: &BTreeSet<usize>,
    of_group: &[usize],
) -> Vec<Unit> {
    let outline = index.outline;
    let mut out: Vec<Unit> = Vec::new();
    for &i in of_group {
        let d = &drafts[i];
        let named = d.entry.as_ref().map_or(BTreeSet::new(), |(file, line)| {
            let source = (project.read)(file).unwrap_or_default();
            let lines = around(outline, file, *line);
            let text: String = lines.into_iter().map(|l| numbered(&source, l, l)).collect();
            named_checks(index, file, &text, pages_of_table)
        });
        match out
            .iter_mut()
            .find(|u| u.function == d.function && u.named == named)
        {
            Some(unit) => unit.drafts.push(i),
            None => out.push(Unit {
                key: key_of(outline, d.function),
                function: d.function,
                drafts: vec![i],
                named,
            }),
        }
    }
    let twice: Vec<bool> = out
        .iter()
        .map(|u| out.iter().filter(|o| o.function == u.function).count() > 1)
        .collect();
    for (unit, twice) in out.iter_mut().zip(twice) {
        if twice {
            let path = one_line(&drafts[unit.drafts[0]].path);
            unit.key = format!("{} at {path}", unit.key);
        }
    }
    out
}

/// The line of an entry, and the first and last line of every function
/// without a name around it: a group with what applies to all of it.
fn around(outline: &Outline, file: &str, line: u32) -> BTreeSet<u32> {
    let mut out = BTreeSet::from([line]);
    for f in outline.functions.iter().filter(|f| f.file == file) {
        if f.name == CLOSURE && f.line < line && line <= f.end {
            out.extend([f.line, f.end]);
        }
    }
    out
}

/// The functions of the classes that these lines of a table name, without
/// the classes that have pages.
fn named_checks(
    index: &Index<'_>,
    file: &str,
    lines: &str,
    pages: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    let words: BTreeSet<&str> = lines
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect();
    let functions = &index.outline.functions;
    let of_file = functions.iter().filter(|f| f.file == file);
    of_file
        .flat_map(|f| &f.names)
        .filter(|name| words.contains(name.as_str()))
        .filter_map(|name| index.class(name))
        .filter(|c| !pages.contains(c))
        .flat_map(|c| index.functions_in(c).to_vec())
        .collect()
}

/// The answers to which code stops a visitor of one page: what runs before
/// it, and what it calls. `shown` is the code of the whole question.
fn checks_of(
    index: &Index<'_>,
    guide: &Guide,
    class: Option<usize>,
    page: usize,
    shown: &BTreeSet<usize>,
    of_entry: &BTreeSet<usize>,
) -> Vec<String> {
    let outline = index.outline;
    let mut start = constructors(index, class);
    start.push(page);
    let runs: BTreeSet<usize> = index
        .reached(&start, class, SHOWN_DEPTH)
        .into_iter()
        .chain(of_entry.iter().copied())
        .collect();
    let names: BTreeSet<String> = shown
        .iter()
        .filter(|f| **f != page)
        .filter(|f| runs.contains(f) || guide.always.contains(&outline.functions[**f].file))
        .filter(|f| can_stop(outline, **f))
        .map(|&f| match outline.functions[f].name.as_str() {
            TOP_LEVEL => outline.functions[f].file.clone(),
            _ => outline.label(f),
        })
        .collect();
    [NOTHING.to_string(), ITSELF.to_string()]
        .into_iter()
        .chain(names.into_iter().take(MAX_NAMES))
        .collect()
}

/// A function without a condition that calls nothing stops nobody. What one
/// that calls something does is said by `no_condition`.
fn can_stop(outline: &Outline, function: usize) -> bool {
    let f = &outline.functions[function];
    f.decides || !f.calls.is_empty()
}

/// A fact for the title of a function.
fn no_condition(outline: &Outline, function: usize) -> &'static str {
    match outline.functions[function].decides {
        true => "",
        false => ". It has no condition: it stops nobody, unless something it calls does",
    }
}

/// The reason of an answer names a function that does not run for the page.
fn leans_on_other(
    outline: &Outline,
    who: &Who,
    shown: &BTreeSet<usize>,
    checks: &[String],
) -> bool {
    let words: BTreeSet<&str> = who
        .why
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .collect();
    let own = |name: &str| checks.iter().any(|c| c.rsplit("::").next() == Some(name));
    shown
        .iter()
        .map(|&f| outline.functions[f].name.as_str())
        /* Not words such as "check", which any reason has. */
        .filter(|name| name.chars().skip(1).any(|c| c == '_' || c.is_uppercase()))
        .filter(|name| !is_special(name) && !own(name))
        .any(|name| words.contains(name))
}

fn who_schema(checks: &[String]) -> Value {
    object(&[
        ("kind", one_of(&[SIGN_IN, OTHER_KIND])),
        ("why", short(300)),
        ("check", one_of(checks)),
        ("access", one_of(&["public", "login", "role", "key"])),
        ("roles", list(short(40), 6)),
    ])
}

fn open_to(who: &Who) -> OpenTo {
    let mut roles: Vec<String> = who
        .roles
        .iter()
        .map(|r| one_line(r.trim()).replace(',', " "))
        .filter(|r| !r.is_empty())
        .collect();
    roles.sort();
    roles.dedup();
    match who.access.as_str() {
        "public" => OpenTo::Everybody,
        "login" => OpenTo::Login,
        "role" if !roles.is_empty() => OpenTo::Roles(roles),
        "key" => OpenTo::Key(roles.into_iter().next().unwrap_or_default()),
        _ => OpenTo::Unknown,
    }
}

/// The code that runs for some pages of one class or file: what runs before
/// every page, the entries in a table, the constructors, the pages, and
/// what these call. What does not fit is named. Also the functions shown
/// that are no pages: one of them can be the check.
fn access_facts(
    project: &Project<'_>,
    index: &Index<'_>,
    guide: &Guide,
    room: u64,
    about: &About<'_>,
) -> (String, BTreeSet<usize>) {
    let About {
        drafts,
        class,
        units,
    } = *about;
    let outline = index.outline;
    let mut files: HashMap<String, String> = HashMap::new();
    let mut code = |file: &str, from: u32, to: u32| -> String {
        let text = files
            .entry(file.to_string())
            .or_insert_with(|| (project.read)(file).unwrap_or_default());
        numbered(text, from, to)
    };
    let mut used = 0;
    let mut left_out: Vec<String> = Vec::new();
    let mut add = |out: &mut String, title: String, code: String, limit: u64| {
        let part = piece(&title, &code);
        if used + estimate(&part) > limit {
            left_out.push(title);
        } else {
            used += estimate(&part);
            out.push_str(&part);
        }
    };

    /* The pages come first when room is given out, and last but one in the
     * text, where they are in the order they run. */
    let mut pages = String::new();
    let mut start = constructors(index, class);
    for unit in units {
        let (key, f) = (&unit.key, unit.function);
        let info = &outline.functions[f];
        let of_page = unit.drafts.iter().map(|&d| &drafts[d]);
        let addresses: Vec<&str> = of_page.map(|d| d.path.as_str()).collect();
        let title = format!(
            "page \"{key}\", address {}{}",
            addresses.join(", "),
            no_condition(outline, f)
        );
        add(
            &mut pages,
            title,
            code(&info.file, info.line, info.end),
            room * 2 / 3,
        );
    }
    let mut first = String::new();
    for &f in &start {
        let info = &outline.functions[f];
        let title = format!(
            "runs before these pages: {} ({}){}",
            outline.label(f),
            info.file,
            no_condition(outline, f)
        );
        add(
            &mut first,
            title,
            code(&info.file, info.line, info.end),
            room,
        );
    }
    /* These go with every question, so they get a third of the room, the
     * short ones first; the others are named as not shown. */
    let mut always = String::new();
    let mut files_before: Vec<(String, String)> = guide
        .always
        .iter()
        .map(|file| (file.clone(), code(file, 1, u32::MAX)))
        .collect();
    files_before.sort_by_key(|(_, text)| text.len());
    let mut room_before = room / 3;
    for (file, text) in files_before {
        let title = format!("runs before every page: {file}");
        let size = estimate(&text);
        let limit = if size > room_before { 0 } else { room };
        room_before = room_before.saturating_sub(size);
        add(&mut always, title, text, limit);
    }
    /* The entries with the groups around them, and nothing of the other
     * entries: what is not shown cannot be mixed up. */
    let mut entries = String::new();
    let mut of_table: Vec<usize> = Vec::new();
    for unit in units {
        let key = &unit.key;
        let mut lines: BTreeSet<(&str, u32)> = BTreeSet::new();
        for d in unit.drafts.iter().map(|&d| &drafts[d]) {
            let Some((file, line)) = &d.entry else {
                continue;
            };
            lines.extend(
                around(outline, file, *line)
                    .into_iter()
                    .map(|l| (file.as_str(), l)),
            );
        }
        let Some((file, _)) = lines.first().copied() else {
            continue;
        };
        let text: String = lines.iter().map(|(file, l)| code(file, *l, *l)).collect();
        of_table.extend(&unit.named);
        add(
            &mut entries,
            format!("entry of page \"{key}\" in {file}, with the groups around it"),
            text,
            room,
        );
    }
    of_table.sort_unstable();
    of_table.dedup();
    let mut helpers = String::new();
    let mut shown: BTreeSet<usize> = start.iter().copied().collect();
    let mut checks: BTreeSet<usize> = start.iter().copied().collect();
    checks.extend((0..outline.functions.len()).filter(|&i| {
        let f = &outline.functions[i];
        let only = |f: &Function| {
            let mut all = outline.functions.iter();
            f.name != TOP_LEVEL || !all.any(|o| o.file == f.file && o.name != TOP_LEVEL)
        };
        guide.always.contains(&f.file) && f.name != CLOSURE && only(f)
    }));
    let before = start.len();
    shown.extend(units.iter().map(|u| u.function));
    start.extend(units.iter().map(|u| u.function));
    let mut called = of_table;
    called.extend(index.reached(&start, class, SHOWN_DEPTH));
    called.extend(guide.always.iter().filter_map(|f| index.top_of(f)));
    for f in called {
        let info = &outline.functions[f];
        if !shown.insert(f) || info.name == TOP_LEVEL || guide.always.contains(&info.file) {
            continue;
        }
        let title = format!(
            "called: {} ({}){}",
            outline.label(f),
            info.file,
            no_condition(outline, f)
        );
        checks.insert(f);
        add(
            &mut helpers,
            title,
            code(&info.file, info.line, info.end),
            room,
        );
    }

    let what = match class {
        Some(c) => {
            let names: Vec<&str> = index
                .line_of(c)
                .iter()
                .map(|&c| outline.classes[c].name.as_str())
                .chain(index.outside_parent(c))
                .collect();
            format!("CLASS {}", names.join(", built on "))
        }
        None => "PAGES without a class".to_string(),
    };
    let mut facts = format!(
        "FRAMEWORK: {}\n{}\n\nCODE:\n",
        guide.framework,
        one_line(&what)
    );
    for part in [&helpers, &always, &entries, &first, &pages] {
        facts.push_str(part);
    }
    if before == 0 && class.is_some() {
        facts.push_str("(this class and the classes it is built on have no constructor)\n");
    }
    if !left_out.is_empty() {
        facts.push_str("\nNOT SHOWN, because it is too long:\n");
        for title in left_out {
            let _ = writeln!(facts, "  {}", one_line(&title));
        }
    }
    facts.push_str("\nPAGES to answer for, and the functions of the project that run for each:\n");
    (facts, checks)
}

/* ---- pages as routes ---- */

/// The pages of the list with what the code says about them: where the
/// function is, and the request values it reads.
///
/// With `language` the values of the visitor are followed as well.
pub fn routes(
    checked: &Checked,
    guide: &Guide,
    outline: &Outline,
    language: Option<Language<'_>>,
) -> Vec<Route> {
    let index = Index::new(outline);
    let calls = input_calls(guide);
    let mut found: Vec<(Route, Start)> = Vec::new();
    let mut pages: Vec<&Page> = Vec::new();
    for (page, f) in &checked.pages {
        let start = Start {
            function: *f,
            class: page
                .function
                .split_once("::")
                .and_then(|(name, _)| index.class(name)),
            in_path: page
                .path
                .split('/')
                .filter_map(|p| p.strip_prefix('{')?.strip_suffix('}'))
                .map(str::to_string)
                .collect(),
        };
        if let Some(route) = route(&index, &calls, page, *f) {
            pages.push(page);
            found.push((route, start));
        }
    }
    let (mut routes, starts): (Vec<Route>, Vec<Start>) = found.into_iter().unzip();
    if let Some(language) = language {
        /* The model said who gets in; whether the check stops the page can
         * be read from the code. */
        let check = |page: &Page| index.named(&page.check);
        let checks: BTreeSet<usize> = checked.pages.iter().filter_map(|(p, _)| check(p)).collect();
        let go_on = checks_that_go_on(&index, language, &checks);
        for (page, route) in pages.into_iter().zip(&mut routes) {
            for guard in &mut route.guards {
                if check(page).is_some_and(|c| go_on.contains_key(&c)) {
                    guard.enforced = false;
                }
            }
        }
        let hits = follow(&index, guide, language, &starts);
        for (route, hits) in routes.iter_mut().zip(hits) {
            route.flows = route_flows(&hits, route.method);
        }
    }
    routes
}

fn route(index: &Index<'_>, calls: &HashMap<&str, From>, page: &Page, f: usize) -> Option<Route> {
    let function = &index.outline.functions[f];
    let class = page
        .function
        .split_once("::")
        .and_then(|(name, _)| index.class(name));
    let here = Loc::new(function.file.clone(), function.line).ok()?;
    let mut params: Vec<Parameter> = Vec::new();
    let mut add = |name: &str, location: ParamIn, integer: bool, at: Loc| {
        if let Some(known) = params
            .iter_mut()
            .find(|p| p.name == name && p.location == location)
        {
            if integer {
                known.ty = "integer".to_string();
            }
            return;
        }
        params.push(Parameter {
            name: name.to_string(),
            location,
            ty: if integer { "integer" } else { "string" }.to_string(),
            required: location == ParamIn::Path,
            values: Vec::new(),
            evidence: at,
        });
    };
    for part in page.path.split('/') {
        if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
            let integer = function.args.iter().any(|a| a.name == name && a.integer);
            add(name, ParamIn::Path, integer, here.clone());
        }
    }
    let has_body = !matches!(
        page.method,
        HttpMethod::Get | HttpMethod::Head | HttpMethod::Options | HttpMethod::Trace
    );
    for v in visited(index, calls, f, class) {
        let location = match v.from {
            From::Query => ParamIn::Query,
            From::Cookie => ParamIn::Cookie,
            From::Header => ParamIn::Header,
            From::Any if !has_body => ParamIn::Query,
            From::Form | From::Any if has_body => ParamIn::Form,
            From::File if has_body => ParamIn::File,
            /* A value of the address is in the address already. */
            _ => continue,
        };
        if let Ok(at) = Loc::new(v.file, v.line) {
            add(&v.name, location, v.integer, at);
        }
    }
    let fields: Vec<String> = params
        .iter()
        .filter(|p| matches!(p.location, ParamIn::Form | ParamIn::File))
        .map(|p| p.name.clone())
        .collect();
    let body = (!fields.is_empty()).then(|| Body {
        content_type: if params.iter().any(|p| p.location == ParamIn::File) {
            "multipart/form-data"
        } else {
            "application/x-www-form-urlencoded"
        }
        .to_string(),
        fields,
    });
    let (kind, roles) = match &page.open_to {
        OpenTo::Everybody => (None, Vec::new()),
        OpenTo::Login => (Some(GuardKind::Authn), Vec::new()),
        OpenTo::Roles(roles) => (Some(GuardKind::Role), roles.clone()),
        OpenTo::Key(name) => (Some(GuardKind::ApiKey), vec![format!("api_key:{name}")]),
        OpenTo::Unknown => (Some(GuardKind::Unknown), Vec::new()),
    };
    let guards = kind
        .map(|kind| {
            let at = index
                .named(&page.check)
                .map(|c| &index.outline.functions[c])
                .and_then(|c| Loc::new(c.file.clone(), c.line).ok());
            RouteGuard {
                kind,
                roles,
                at: at.unwrap_or(here),
                via: if page.check.is_empty() {
                    "pages.yaml".to_string()
                } else {
                    format!("{} (pages.yaml)", one_line(&page.check))
                },
                enforced: true,
                scope: GuardScope::HandlerEntry,
            }
        })
        .into_iter()
        .collect();
    Some(Route {
        method: page.method,
        path: page.path.clone(),
        pack: PACK.to_string(),
        handler: Handler {
            file: function.file.clone(),
            line: function.line,
            function: match page.function.as_str() {
                "" => TOP_LEVEL.to_string(),
                name if name.starts_with("line ") => CLOSURE.to_string(),
                name => name.to_string(),
            },
        },
        params,
        body,
        guards,
        sinks: Vec::new(),
        bypass: None,
        flows: Vec::new(),
        group: Some(page.file.clone()),
    })
}

#[cfg(test)]
mod tests {
    use orange_core::outline::Arg;

    use super::*;

    #[test]
    fn an_address_must_stand_in_its_entry() {
        let source = "$t->group('/orders', function ($g) {\n  $g->get('', 'A:list');\n  $g->get('/{id:[0-9]+}', 'A:one');\n  $g->delete(\n    '/{id}/photo',\n    'A:photo');\n}\npublic function show($id)\n{\n  return x('orders');\n";
        let holds = |line, path| holds_address(&entry_text(source, line), path);
        assert!(holds(2, "/orders") && holds(3, "/orders/{id}") && holds(4, "/orders/{id}/photo"));
        /* The line of a function is no entry, whatever its code holds. */
        assert!(!holds(8, "/orders/{id}"));
        assert!(names_method(&entry_text(source, 4), HttpMethod::Delete));
        assert!(!names_method(&entry_text(source, 4), HttpMethod::Get));
    }

    #[test]
    fn values_in_an_address_get_the_name_of_the_code() {
        let arg = |name: &str| Arg {
            name: name.to_string(),
            integer: false,
            optional: false,
            class: None,
        };
        let function = Function {
            args: vec![arg("term"), arg("year")],
            ..Function::default()
        };
        let clean = |path, entry| clean_path(path, &function, entry);
        assert_eq!(
            clean("/a/{x}/{num}", "'a/(:any)/(:num)'"),
            "/a/{term}/{year}"
        );
        assert_eq!(clean("/a/{2}/{1}", "'a/#/#'"), "/a/{year}/{term}");
        assert_eq!(clean("a/:id/", "'/a/:id'"), "/a/{id}");
        assert_eq!(clean("/a/{id:[0-9]+}?x=1", "'/a/{id:[0-9]+}'"), "/a/{id}");
    }
}
