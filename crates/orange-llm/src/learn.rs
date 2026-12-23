/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The job "learn" (PLAN 7.0): a few short questions whose answers fill the
 * guide. Wherever possible the model picks from names the engine found, so
 * that it cannot invent one; the rest is looked up in the project before it
 * counts. For the address rule it picks real addresses of real functions,
 * and the engine works out which rule makes them (D88).
 */

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use orange_core::outline::{CLOSURE, Class, Function, Outline, TOP_LEVEL};
use orange_lang::taint::CallKind;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::ask::{Asker, Unresolved};
use crate::code::{Index, Project, piece};
use crate::discover::address_args;
use crate::guide::{AddressRule, Does, From, Guide, Input, Known, Letters, one_line, under};
use crate::prompts::Prompt;
use crate::redact::Redactor;
use crate::request::{Request, estimate};
use crate::settings::Settings;

/// Files read for the guide.
const MAX_FILES: usize = 12;
/// Folders the model is asked about; deeper ones are taken together.
const MAX_FOLDERS: usize = 40;
/// Functions the model says the address of.
const MAX_EXAMPLES: usize = 5;
/// Files shown because they look like a table of addresses.
const MAX_TABLES: usize = 2;
const MAX_CALLS: usize = 45;
/// Calls that lead out of the project: how many in one question, and in
/// all of them.
const OUTSIDE_AT_ONCE: usize = 30;
const MAX_OUTSIDE: usize = 180;
const NO_ADDRESS: &str = "no address";
/// Files that hold links.
const LINKED_IN: [&str; 7] = ["php", "phtml", "html", "htm", "twig", "tpl", "js"];
const NONE: &str = "none";
const NOT_SENT: &str = "not sent by the visitor";
/// Files that say what a project is made of, in any language.
const MANIFESTS: [&str; 6] = [
    "composer.json",
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Gemfile",
    "pom.xml",
];

/// Files that can name a class without being code.
const SETTINGS: [&str; 5] = [".json", ".yaml", ".yml", ".xml", ".ini"];

/// Asks the questions of one job and tells the person what goes on.
pub struct Job<'a> {
    pub asker: &'a mut Asker,
    pub prompt: Prompt,
    pub settings: &'a Settings,
    pub redactor: &'a Redactor,
    pub say: &'a dyn Fn(&str),
    /// What a person should know: questions without an answer, names that
    /// do not exist.
    pub notes: Vec<String>,
}

impl std::fmt::Debug for Job<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Job({})", self.prompt.version)
    }
}

impl Job<'_> {
    pub(crate) fn request(&self, part: &str, facts: &str, schema: Value) -> Request {
        let (prompt, question) = self.prompt.part(part);
        Request::with_question_last(
            prompt,
            facts,
            question,
            schema,
            self.settings.max_answer_tokens.min(6000),
            self.redactor,
        )
    }

    pub(crate) fn ask<T: DeserializeOwned + Serialize>(
        &mut self,
        part: &str,
        facts: &str,
        schema: Value,
        check: impl Fn(&T) -> Result<(), String>,
    ) -> Result<T, Unresolved> {
        let request = self.request(part, facts, schema);
        self.asker.ask::<T>(&request, check).map(|a| a.value)
    }

    /// An answer the guide can do without.
    fn try_ask<T: DeserializeOwned + Serialize>(
        &mut self,
        part: &str,
        facts: &str,
        schema: Value,
        check: impl Fn(&T) -> Result<(), String>,
    ) -> Option<T> {
        match self.ask(part, facts, schema, check) {
            Ok(value) => Some(value),
            Err(problem) => {
                self.notes
                    .push(format!("guide.md, question \"{part}\": {problem}"));
                None
            }
        }
    }

    /// Tokens left for facts and code.
    pub(crate) fn room(&self) -> u64 {
        self.settings.max_page_tokens.saturating_sub(1500)
    }
}

/* ---- answer formats ---- */

pub(crate) fn object(fields: &[(&str, Value)]) -> Value {
    let mut properties = Map::new();
    for (name, schema) in fields {
        properties.insert((*name).to_string(), schema.clone());
    }
    let names: Vec<&str> = fields.iter().map(|(n, _)| *n).collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": names,
        "properties": properties
    })
}

pub(crate) fn text() -> Value {
    json!({ "type": "string" })
}

/// A short text. Small models can go on without end.
pub(crate) fn short(max: u32) -> Value {
    json!({ "type": "string", "maxLength": max })
}

pub(crate) fn one_of<S: AsRef<str>>(items: &[S]) -> Value {
    let items: Vec<&str> = items.iter().map(AsRef::as_ref).collect();
    json!({ "type": "string", "enum": items })
}

pub(crate) fn list(item: Value, max: usize) -> Value {
    json!({ "type": "array", "items": item, "maxItems": max })
}

/* ---- answers ---- */

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Framework {
    framework: String,
    about: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Files {
    files: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRoles {
    routes: Vec<String>,
    before: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Example {
    why: String,
    address: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Addresses {
    examples: BTreeMap<String, Example>,
    start: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Names {
    why: String,
    default_function: String,
    underscore: bool,
    catch_all: String,
    method_ending: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checks {
    checks: Vec<String>,
}

/// The first question. It needs no other answer, so a dry run can show it.
pub fn first_question(project: &Project<'_>, job: &Job<'_>) -> Request {
    let index = Index::new(project.outline);
    job.request(
        "framework",
        &framework_facts(project, &index, job),
        framework_schema(),
    )
}

fn framework_schema() -> Value {
    object(&[("framework", short(60)), ("about", short(900))])
}

fn framework_facts(project: &Project<'_>, index: &Index<'_>, job: &Job<'_>) -> String {
    let mut facts = String::new();
    for path in project.paths {
        let name = path.rsplit('/').next().unwrap_or(path);
        if MANIFESTS.contains(&name)
            && path.matches('/').count() < 2
            && let Some(text) = (project.read)(path)
        {
            let start: String = text.chars().take(2500).collect();
            facts.push_str(&piece(path, &format!("{start}\n")));
        }
    }
    let _ = write!(
        facts,
        "FILES:\n{}\nBASE CLASSES that are not in the project: {}\n",
        file_list(project, job.room() / 2),
        outside_parents(index).join(", ")
    );
    facts
}

/// Asks the questions and builds the guide.
pub fn learn(project: &Project<'_>, job: &mut Job<'_>) -> Result<Guide, Unresolved> {
    let index = Index::new(project.outline);
    (job.say)("learning how the project works (about 8 questions)");

    let facts = framework_facts(project, &index, job);
    let named: Framework = job.ask("framework", &facts, framework_schema(), |_| Ok(()))?;
    let mut guide = Guide {
        framework: one_line(named.framework.trim()),
        about: named.about.trim().to_string(),
        ..Guide::default()
    };
    if guide.no_framework() {
        return Ok(guide);
    }
    let about = format!(
        "FRAMEWORK: {}. {}\n\n",
        guide.framework,
        one_line(&guide.about)
    );

    /* Files to read. */
    let facts = format!("{about}FILES:\n{}", file_list(project, job.room() / 2));
    /* Only files of code, which are the ones shown: a guessed `.env` must
     * not be sent. */
    let exists = |f: &String| index.top_of(f).is_some();
    let picked: Files = job.ask(
        "files",
        &facts,
        object(&[("files", list(text(), MAX_FILES))]),
        |a: &Files| match a.files.iter().any(exists) {
            true => Ok(()),
            false => Err("none of these files is in the list".to_string()),
        },
    )?;
    let files: Vec<String> = unique(picked.files.into_iter().filter(|f| exists(f)));
    /* A table of addresses is often long, or in a file nobody picks. */
    let named_elsewhere = named_by_code(project.outline);
    let files = unique(
        tables(project, &index, &named_elsewhere)
            .into_iter()
            .chain(files),
    );
    let code = code_of(project, &files, job.room() * 2 / 3);

    /* Folders. */
    let folders = folders(project.outline);
    let mut fields: Vec<(&str, Value)> = Vec::new();
    let mut facts = format!("{about}FOLDERS, with some of their files:\n");
    let mut known: BTreeMap<&str, &'static str> = BTreeMap::new();
    for folder in &folders {
        let files = files_in(project.outline, folder, &folders);
        /* One class among many templates makes no folder of classes. */
        let with_class: BTreeSet<&str> = files
            .iter()
            .copied()
            .filter(|f| project.outline.classes.iter().any(|c| c.file == **f))
            .collect();
        let classes = match with_class.len() * 2 >= files.len() {
            true => classes_in(&index, &files),
            false => Vec::new(),
        };
        if classes.is_empty()
            && let Some(kind) = kind_of_folder(&index, folder, &files, &named_elsewhere, &known)
        {
            known.insert(folder, kind);
            continue;
        }
        let _ = writeln!(facts, "  {}: {}", one_line(folder), some(&files, 5));
        if !classes.is_empty() {
            let _ = writeln!(facts, "    classes: {}", classes.join("; "));
        }
        /* Without a class there is no page function in a folder. */
        let kinds: &[&str] = if classes.is_empty() {
            &["loaded", "opened"]
        } else {
            &["pages", "loaded", "opened"]
        };
        fields.push((folder, one_of(kinds)));
    }
    let _ = write!(facts, "\nCODE:\n{code}");
    let answer: BTreeMap<String, String> =
        job.ask("folders", &facts, object(&fields), |_| Ok(()))?;
    let of_kind = |kind: &str| -> Vec<String> {
        folders
            .iter()
            .filter(|f| {
                let told = known.get(f.as_str()).copied();
                told.or(answer.get(*f).map(String::as_str)) == Some(kind)
            })
            .cloned()
            .collect()
    };
    let (pages, bases) = without_bases(&index, of_kind("pages"));
    guide.pages = outermost(pages);
    guide.closed = outermost(unique(of_kind("loaded").into_iter().chain(bases)));

    /* What the files read are for. */
    let facts = format!("{about}CODE:\n{code}");
    let names = list(one_of(&files), MAX_FILES);
    if let Some(roles) = job.try_ask::<FileRoles>(
        "roles_of_files",
        &facts,
        object(&[("routes", names.clone()), ("before", names)]),
        |_| Ok(()),
    ) {
        let in_pages = |f: &String| guide.pages.iter().any(|p| under(f, p));
        guide.routes = unique(roles.routes.into_iter());
        guide.always = unique(roles.before.into_iter().filter(|f| !in_pages(f)));
        /* What the framework runs by itself, no code of the project calls.
         * A helper that some pages call is shown with those pages, a class
         * that a table names with the entries of that table. */
        let mut called = files_called(&index);
        for f in &project.outline.functions {
            if guide.routes.contains(&f.file) {
                let classes = f.names.iter().filter_map(|n| index.class(n));
                called.extend(classes.map(|c| project.outline.classes[c].file.as_str()));
            }
        }
        guide
            .always
            .retain(|f| !guide.routes.contains(f) && !called.contains(f.as_str()));
        let picked = guide.always.len();
        guide.always.retain(|f| is_switched_on(project, &index, f));
        let off = picked - guide.always.len();
        if off > 0 {
            job.notes.push(format!(
                "guide.md: {off} file(s) said to run before every page only hold a class that no \
                 other code names, and were left out"
            ));
        }
    }

    address(project, &index, &about, job, &mut guide);
    names_question(&index, &about, job, &mut guide);
    inputs(project.outline, &about, job, &mut guide);
    outside_calls(project, &index, &about, job, &mut guide);

    let facts = format!("{about}CODE:\n{code}");
    if let Some(answer) = job.try_ask::<Checks>(
        "checks",
        &facts,
        object(&[("checks", list(short(80), 12))]),
        |_| Ok(()),
    ) {
        let (real, unknown): (Vec<String>, Vec<String>) =
            unique(answer.checks.into_iter().map(|c| one_line(c.trim())))
                .into_iter()
                .filter(|c| !c.contains(','))
                .partition(|c| index.exists(c));
        guide.checks = real;
        if !unknown.is_empty() {
            job.notes.push(format!(
                "guide.md: {} name(s) of checks do not exist in the code and were left out",
                unknown.len()
            ));
        }
    }
    Ok(guide)
}

fn unique(items: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items.filter(|i| seen.insert(i.clone())).collect()
}

/// Takes out folders that only hold what the pages are built on: the root
/// class of pages in another folder, and no page built on it.
fn without_bases(index: &Index<'_>, pages: Vec<String>) -> (Vec<String>, Vec<String>) {
    let classes = &index.outline.classes;
    /* Each class with the class at the root of its line, when that is another. */
    let built_on: Vec<(&str, &str)> = (0..classes.len())
        .filter_map(|c| {
            let root = *index.line_of(c).last()?;
            (root != c && classes[root].parent.is_none())
                .then(|| (classes[c].file.as_str(), classes[root].file.as_str()))
        })
        .collect();
    let is_base = |folder: &String| {
        let mut elsewhere = false;
        for (file, root) in &built_on {
            if !under(root, folder) {
                continue;
            }
            if under(file, folder) {
                return false;
            }
            elsewhere |= pages.iter().any(|p| under(file, p));
        }
        elsewhere
    };
    let (bases, rest) = pages.iter().cloned().partition(is_base);
    (rest, bases)
}

/// Folders without those that lie in another one of the list.
fn outermost(folders: Vec<String>) -> Vec<String> {
    let all = folders.clone();
    folders
        .into_iter()
        .filter(|f| !all.iter().any(|o| o != f && o != "." && under(f, o)))
        .collect()
}

fn outside_parents(index: &Index<'_>) -> Vec<String> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for class in 0..index.outline.classes.len() {
        if let Some(parent) = index.outside_parent(class) {
            *count.entry(parent).or_default() += 1;
        }
    }
    let mut names: Vec<(&str, usize)> = count.into_iter().collect();
    names.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), *name));
    names
        .into_iter()
        .take(25)
        .map(|(name, _)| one_line(name))
        .collect()
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(".", |(folder, _)| folder)
}

/// All files with code, or per folder some of them when there are many.
fn file_list(project: &Project<'_>, room: u64) -> String {
    let files: BTreeSet<&str> = project
        .outline
        .functions
        .iter()
        .map(|f| f.file.as_str())
        .collect();
    let all: String = files.iter().map(|f| format!("{}\n", one_line(f))).collect();
    if estimate(&all) <= room {
        return all;
    }
    let mut by_folder: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for file in files {
        by_folder.entry(folder_of(file)).or_default().push(file);
    }
    /* Folders near the top say most about how a project is put together. */
    let mut folders: Vec<(&str, Vec<&str>)> = by_folder.into_iter().collect();
    folders.sort_by_key(|(f, _)| (f.matches('/').count(), *f));
    let mut out = String::new();
    for (folder, files) in folders {
        let mut part: String = files
            .iter()
            .take(8)
            .map(|f| format!("{}\n", one_line(f)))
            .collect();
        if files.len() > 8 {
            let _ = writeln!(part, "({} more in {})", files.len() - 8, one_line(folder));
        }
        if estimate(&out) + estimate(&part) > room {
            out.push_str("(more folders, not shown)\n");
            break;
        }
        out.push_str(&part);
    }
    out
}

/// The folders with code; the deepest are joined with the folder above
/// until there are few enough.
fn folders(outline: &Outline) -> Vec<String> {
    let mut out: BTreeSet<String> = outline
        .functions
        .iter()
        .map(|f| folder_of(&f.file).to_string())
        .collect();
    while out.len() > MAX_FOLDERS {
        let depth = |f: &String| f.matches('/').count();
        let deepest = out.iter().map(depth).max().unwrap_or(0);
        if deepest == 0 {
            break;
        }
        out = out
            .into_iter()
            .map(|f| {
                if depth(&f) == deepest {
                    folder_of(&f).to_string()
                } else {
                    f
                }
            })
            .collect();
    }
    out.into_iter().take(MAX_FOLDERS * 2).collect()
}

/// Files whose nearest listed folder is this one.
fn files_in<'o>(outline: &'o Outline, folder: &str, folders: &[String]) -> Vec<&'o str> {
    let nearest = |file: &str| {
        folders
            .iter()
            .filter(|f| under(file, f))
            .max_by_key(|f| f.len())
            .map(String::as_str)
    };
    outline
        .functions
        .iter()
        .filter(|f| f.name == TOP_LEVEL && nearest(&f.file) == Some(folder))
        .map(|f| f.file.as_str())
        .collect()
}

/// Files without a class in which several lines name a function of a class
/// of the project together with that class: tables of addresses. Files that
/// functions name are templates with links. The fullest first.
fn tables(project: &Project<'_>, index: &Index<'_>, named: &BTreeSet<&str>) -> Vec<String> {
    let outline = project.outline;
    let mut found: Vec<(usize, String)> = Vec::new();
    for f in outline.functions.iter().filter(|f| f.name == TOP_LEVEL) {
        if named.contains(f.file.as_str()) || outline.classes.iter().any(|c| c.file == f.file) {
            continue;
        }
        let Some(source) = (project.read)(&f.file) else {
            continue;
        };
        let lines = source.lines().filter(|l| index.names_a_function(l)).count();
        if lines >= 3 {
            found.push((lines, f.file.clone()));
        }
    }
    found.sort_by_key(|(n, file)| (std::cmp::Reverse(*n), file.clone()));
    found.into_iter().take(MAX_TABLES).map(|(_, f)| f).collect()
}

/// What the code itself says about a folder without classes: files that
/// functions name are loaded; a file nobody names that reads what the
/// visitor sent is opened. A folder inside a known one is like that one.
fn kind_of_folder(
    index: &Index<'_>,
    folder: &str,
    files: &[&str],
    named: &BTreeSet<&str>,
    known: &BTreeMap<&str, &'static str>,
) -> Option<&'static str> {
    let count = files.iter().filter(|f| named.contains(*f)).count();
    let reads = |f: &&str| {
        let top = index.top_of(f).map(|i| &index.outline.functions[i]);
        !named.contains(*f) && top.is_some_and(|t| !t.reads.is_empty())
    };
    if files.iter().any(reads) {
        Some("opened")
    } else if count * 2 >= files.len() && count > 0 {
        Some("loaded")
    } else {
        let inside = known.iter().rev().find(|(k, _)| under(folder, k));
        inside.map(|(_, kind)| *kind)
    }
}

/// Files with a function that code in another file calls.
fn files_called<'o>(index: &Index<'o>) -> BTreeSet<&'o str> {
    let functions = &index.outline.functions;
    let mut out = BTreeSet::new();
    for (i, f) in functions.iter().enumerate() {
        for call in &f.calls {
            if let Some(to) = index.callee(i, None, call)
                && functions[to].file != f.file
            {
                out.insert(functions[to].file.as_str());
            }
        }
    }
    out
}

/// A class does nothing until something names it: other code, a text such
/// as the name of its file, or a settings file. A file without a class is
/// taken as it is.
fn is_switched_on(project: &Project<'_>, index: &Index<'_>, file: &str) -> bool {
    let outline = index.outline;
    let mut names: BTreeSet<String> = outline
        .classes
        .iter()
        .filter(|c| c.file == file)
        .map(|c| c.name.to_lowercase())
        .collect();
    if names.is_empty() {
        return true;
    }
    let is_parent = |c: &Class| {
        let parent = c.parent.as_ref().map(|p| p.to_lowercase());
        c.file != file && parent.is_some_and(|p| names.contains(&p))
    };
    if outline.classes.iter().any(is_parent) {
        return true;
    }
    let is_named = |f: &Function| f.names.iter().any(|n| names.contains(&n.to_lowercase()));
    let outside = |f: &&Function| f.file != file || f.name == TOP_LEVEL;
    if outline.functions.iter().filter(outside).any(is_named) {
        return true;
    }
    let last = file.rsplit('/').next().unwrap_or(file);
    names.insert(last.split('.').next().unwrap_or(last).to_lowercase());
    /* `Name`, `folder/Name.php`, `App\Name`, `Name::function`. A message for
     * people does not count: it can hold any word. */
    let says = |text: &str| {
        let class = text.split("::").next().unwrap_or(text);
        let class = class.split('@').next().unwrap_or(class);
        let last = class.rsplit(['/', '\\']).next().unwrap_or(class);
        names.contains(&last.split('.').next().unwrap_or(last).to_lowercase())
    };
    let mut others = outline.functions.iter().filter(|f| f.file != file);
    if others.any(|f| f.texts.iter().any(|t| says(t))) {
        return true;
    }
    let is_settings = |p: &&String| SETTINGS.iter().any(|ending| p.ends_with(ending));
    let mut settings = project.paths.iter().filter(is_settings);
    settings.any(|p| {
        let text = (project.read)(p).unwrap_or_default();
        text.split(|c: char| c.is_whitespace() || "\"',<>=[]{}".contains(c))
            .any(|word| says(word.trim_end_matches(':')))
    })
}

/// Files that a text in a function of another file names, with or without folder and
/// ending: `load('courses/list')`. Most such files are loaded, not opened.
fn named_by_code(outline: &Outline) -> BTreeSet<&str> {
    fn stem(text: &str) -> &str {
        let at = text.rfind('/').map_or(0, |i| i + 1);
        match text[at..].rfind('.') {
            Some(dot) if dot > 0 => &text[..at + dot],
            _ => text,
        }
    }
    let mut texts: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for f in outline.functions.iter().filter(|f| f.name != TOP_LEVEL) {
        for text in &f.texts {
            let text = stem(text.trim_start_matches(['.', '/'])).to_lowercase();
            if text.len() > 2 {
                texts.entry(text).or_default().insert(&f.file);
            }
        }
    }
    let mut out = BTreeSet::new();
    for f in outline.functions.iter().filter(|f| f.name == TOP_LEVEL) {
        let path = stem(&f.file).to_lowercase();
        let ends = std::iter::once(0).chain(path.match_indices('/').map(|(i, _)| i + 1));
        let named = ends.filter_map(|i| texts.get(&path[i..]));
        if named.flatten().any(|file| *file != f.file) {
            out.insert(f.file.as_str());
        }
    }
    out
}

/// The first names of some files.
fn some(files: &[&str], max: usize) -> String {
    let mut shown: Vec<String> = files
        .iter()
        .take(max)
        .map(|f| one_line(f.rsplit('/').next().unwrap_or(f)))
        .collect();
    if files.len() > max {
        shown.push(format!("{} more", files.len() - max));
    }
    shown.join(", ")
}

/// Some classes of these files with what they are built on and what a
/// visitor could reach in them.
fn classes_in(index: &Index<'_>, files: &[&str]) -> Vec<String> {
    let outline = index.outline;
    let files: BTreeSet<&str> = files.iter().copied().collect();
    let mut out = Vec::new();
    for (c, class) in outline.classes.iter().enumerate() {
        if !files.contains(class.file.as_str()) {
            continue;
        }
        let functions: Vec<&str> = index
            .functions_in(c)
            .iter()
            .map(|&f| &outline.functions[f])
            .filter(|f| f.public && !f.name.starts_with("__"))
            .map(|f| f.name.as_str())
            .take(4)
            .collect();
        let on = class
            .parent
            .as_ref()
            .map(|p| format!(" built on {p}"))
            .unwrap_or_default();
        out.push(one_line(&format!(
            "{}{on} ({})",
            class.name,
            functions.join(", ")
        )));
        if out.len() == 3 {
            break;
        }
    }
    out
}

/// The files that fit, most important first; a long one is cut.
fn code_of(project: &Project<'_>, files: &[String], room: u64) -> String {
    let mut out = String::new();
    let each = usize::try_from(room).unwrap_or(usize::MAX);
    for file in files {
        let Some(text) = (project.read)(file) else {
            continue;
        };
        let mut body = String::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if body.len() + line.len() > each {
                body.push_str("(the rest of the file is not shown)\n");
                break;
            }
            body.push_str(line.trim_end());
            body.push('\n');
        }
        let part = piece(file, &body);
        if estimate(&out) + estimate(&part) > room {
            let _ = writeln!(out, "--- {} (not shown, too long)", one_line(file));
            continue;
        }
        out.push_str(&part);
    }
    out
}

/* ---- addresses ---- */

struct Sample<'a> {
    folder: &'a str,
    class: &'a str,
    function: &'a Function,
}

impl Sample<'_> {
    fn address(&self, rule: &AddressRule, function: &str) -> String {
        rule.address(
            self.folder,
            self.class,
            function,
            &address_args(self.function),
        )
    }
}

/// An ending or beginning that most of the names share.
fn shared(names: &[&str], part: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for p in names.iter().filter_map(|n| part(n)) {
        *count.entry(p).or_default() += 1;
    }
    let (best, n) = count.into_iter().max_by_key(|(_, n)| *n)?;
    (n >= 3 && n * 3 > names.len() * 2).then_some(best)
}

fn last_word(name: &str) -> Option<String> {
    let at = name.rfind(|c: char| c.is_uppercase())?;
    (at > 0).then(|| name[at..].to_string())
}

fn first_word(name: &str) -> Option<String> {
    let at = name.find(|c: char| c.is_uppercase())?;
    (at > 0).then(|| name[..at].to_string())
}

fn address(
    project: &Project<'_>,
    index: &Index<'_>,
    about: &str,
    job: &mut Job<'_>,
    guide: &mut Guide,
) {
    let outline = project.outline;
    let tables: String = guide
        .routes
        .iter()
        .filter_map(|f| Some(piece(f, &(project.read)(f)?)))
        .collect();
    let lower = tables.to_lowercase();
    let samples: Vec<Sample<'_>> = outline
        .functions
        .iter()
        .filter_map(|function| {
            let class = &outline.classes[function.class?];
            let plain = function.public
                && function.name != CLOSURE
                && !function.name.starts_with('_')
                && http_ending(&function.name).is_none();
            let listed = lower.contains(&class.name.to_lowercase())
                && lower.contains(&function.name.to_lowercase());
            (plain && !listed).then_some(())?;
            Some(Sample {
                folder: guide.folder_in_pages(&function.file)?,
                class: &class.name,
                function,
            })
        })
        .collect();
    if samples.is_empty() {
        return;
    }

    /* The name most page classes have is the one an address may leave out. */
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &samples {
        *count.entry(&s.function.name).or_default() += 1;
    }
    let common = count
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .filter(|(_, n)| *n > 1)
        .map(|(name, _)| name);
    let is_common = |s: &&Sample<'_>| Some(s.function.name.as_str()) == common;
    /* Functions of different classes, those with arguments first, inside
     * and outside of folders in turn: one slip then decides nothing. */
    let mut found: [Vec<&Sample<'_>>; 2] = [Vec::new(), Vec::new()];
    for args in [true, false] {
        for s in samples.iter().filter(|s| !is_common(s)) {
            let list = &mut found[usize::from(s.folder.is_empty())];
            if s.function.args.is_empty() != args && list.iter().all(|o| o.class != s.class) {
                list.push(s);
            }
        }
    }
    let [deep, flat] = found;
    let mut chosen: Vec<&Sample<'_>> = Vec::new();
    for i in 0..MAX_EXAMPLES {
        chosen.extend(deep.get(i));
        chosen.extend(flat.get(i));
    }
    chosen.truncate(MAX_EXAMPLES);

    let class_names: Vec<&str> = samples
        .iter()
        .map(|s| s.class)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let function_names: Vec<&str> = samples.iter().map(|s| s.function.name.as_str()).collect();
    let rules = candidate_rules(
        shared(&class_names, last_word),
        shared(&function_names, first_word),
    );

    let mut facts = format!(
        "{about}{tables}BASE CLASSES that are not in the project: {}\n\n",
        outside_parents(index).join(", ")
    );
    let linked = links(project, guide, &samples, &rules);
    if !linked.is_empty() {
        facts.push_str(
            "ADDRESSES of functions without an entry that stand in the links and redirects of the project:\n",
        );
        for link in &linked {
            let _ = writeln!(facts, "  {}", one_line(link));
        }
        facts.push('\n');
    }
    facts.push_str("FUNCTIONS:\n");
    let mut fields: Vec<(String, Value)> = Vec::new();
    for (i, s) in chosen.iter().enumerate() {
        let mut choices: Vec<String> = unique(rules.iter().map(|r| s.address(r, &s.function.name)));
        choices.push(NO_ADDRESS.to_string());
        let key = format!("example_{}", i + 1);
        let args: Vec<String> = s.function.args.iter().map(|a| a.name.clone()).collect();
        let _ = writeln!(
            facts,
            "{key}: {}({}) of class {} in {}\n  choices: {}",
            one_line(&s.function.name),
            one_line(&args.join(", ")),
            one_line(s.class),
            one_line(&s.function.file),
            one_line(&choices.join(" | "))
        );
        fields.push((
            key,
            object(&[("why", short(220)), ("address", one_of(&choices))]),
        ));
    }
    let named: Vec<(&str, Value)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    let starts: Vec<String> = std::iter::once(NONE.to_string())
        .chain(
            samples
                .iter()
                .filter(is_common)
                .map(|s| format!("{}::{}", s.class, s.function.name)),
        )
        .take(100)
        .collect();
    let schema = object(&[("examples", object(&named)), ("start", one_of(&starts))]);
    let Some(answer) = job.try_ask::<Addresses>("address", &facts, schema, |_| Ok(())) else {
        return;
    };
    guide.start = (answer.start != NONE).then_some(answer.start);

    let picked: Vec<&str> = (1..=chosen.len())
        .filter_map(|i| answer.examples.get(&format!("example_{i}")))
        .map(|e| e.address.as_str())
        .collect();
    let fits = |rule: &AddressRule, i: usize| {
        let s = chosen[i];
        picked
            .get(i)
            .is_some_and(|p| *p == s.address(rule, &s.function.name))
    };
    /* The rule that explains most of the answers and of the addresses that
     * stand in the code; earlier rules are more usual. */
    let written = addresses_in_texts(outline);
    let functions: Vec<Sample<'_>> = outline
        .functions
        .iter()
        .filter_map(|function| {
            Some(Sample {
                folder: guide.folder_in_pages(&function.file)?,
                class: &outline.classes[function.class?].name,
                function,
            })
        })
        .collect();
    let best = rules
        .iter()
        .map(|r| {
            let answers = (0..chosen.len()).filter(|&i| fits(r, i)).count();
            let stand = functions
                .iter()
                .filter(|s| written.contains(&no_names(&s.address(r, &s.function.name))))
                .count();
            answers + stand.min(MAX_EXAMPLES)
        })
        .enumerate()
        .max_by_key(|(i, n)| (*n, std::cmp::Reverse(*i)))
        .filter(|(_, n)| *n > 0);
    let Some((best, _)) = best else {
        return;
    };
    guide.rule = Some(rules[best].clone());
}

/// An address in small letters without the names of its values.
fn no_names(address: &str) -> String {
    let parts: Vec<String> = address
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| match p.contains(['$', '{', '(', ':', '*', '<']) {
            true => "{}".to_string(),
            false => p.to_lowercase(),
        })
        .collect();
    parts.join("/")
}

/// Texts of the code that look like an address with two parts or more, as
/// in `redirect('admin/users')` or on the right side of a table.
fn addresses_in_texts(outline: &Outline) -> BTreeSet<String> {
    let texts = outline.functions.iter().flat_map(|f| &f.texts);
    texts
        .filter(|t| t.contains('/') && !t.contains(char::is_whitespace))
        .map(|t| no_names(t))
        .collect()
}

/// Addresses a rule makes for functions without an entry that really stand
/// in the project, as in `redirect('admin/users')`. Only those with two
/// parts or more: a single word stands everywhere.
fn links(
    project: &Project<'_>,
    guide: &Guide,
    samples: &[Sample<'_>],
    rules: &[AddressRule],
) -> Vec<String> {
    let mut texts: BTreeSet<String> = BTreeSet::new();
    for file in project.paths {
        let is_text = file
            .rsplit('.')
            .next()
            .is_some_and(|e| LINKED_IN.contains(&e));
        if !is_text || guide.routes.contains(file) {
            continue;
        }
        let Some(source) = (project.read)(file) else {
            continue;
        };
        for text in source.split(['"', '\'', '`', '(', ')', ' ', '<', '>', '?', '\n']) {
            let text = text.trim_matches('/');
            if (3..100).contains(&text.len()) && text.contains('/') {
                texts.insert(text.to_string());
            }
        }
    }
    let mut out = BTreeSet::new();
    for sample in samples {
        for rule in rules {
            let address = sample.address(rule, &sample.function.name);
            let start = address.split("/{").next().unwrap_or("").trim_matches('/');
            if start.contains('/')
                && start.ends_with(sample.function.name.as_str())
                && texts.range(start.to_string()..).next().is_some_and(|t| {
                    t.strip_prefix(start)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                })
            {
                out.insert(format!("/{start}"));
            }
        }
        if out.len() >= 12 {
            break;
        }
    }
    out.into_iter().collect()
}

/// The rules addresses are made of in practice, the most usual first.
fn candidate_rules(ending: Option<String>, start: Option<String>) -> Vec<AddressRule> {
    let endings: Vec<String> = ending.into_iter().chain([String::new()]).collect();
    let starts: Vec<String> = start.into_iter().chain([String::new()]).collect();
    let mut out = Vec::new();
    for class_ending in &endings {
        for function_start in &starts {
            for (pattern, letters) in [
                ("/{folder}/{class}/{function}/{arguments}", Letters::Small),
                (
                    "/{folder}/{class}/{function}/{arguments}",
                    Letters::AsWritten,
                ),
                ("/{folder}/{class}/{function}/{arguments}", Letters::Dashes),
                ("/{folder}/{class}/{arguments}/{function}", Letters::Small),
                ("/{class}/{function}/{arguments}", Letters::Small),
                ("/{folder}/{class}/{arguments}", Letters::Small),
            ] {
                out.push(AddressRule {
                    pattern: pattern.to_string(),
                    letters,
                    class_ending: class_ending.clone(),
                    function_start: function_start.clone(),
                });
            }
        }
    }
    out
}

/// `list_get` is `list` and GET.
pub(crate) fn http_ending(name: &str) -> Option<(&str, orange_core::plan::HttpMethod)> {
    let (rest, end) = name.rsplit_once('_')?;
    let method = orange_core::plan::HttpMethod::ALL
        .into_iter()
        .find(|m| m.as_str().eq_ignore_ascii_case(end))?;
    (!rest.is_empty()).then_some((rest, method))
}

/* ---- names and calls ---- */

fn names_question(index: &Index<'_>, about: &str, job: &mut Job<'_>, guide: &mut Guide) {
    let outline = index.outline;
    let mut underscore: BTreeMap<String, String> = BTreeMap::new();
    let mut endings: BTreeMap<String, String> = BTreeMap::new();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &outline.functions {
        let Some(class) = f.class else { continue };
        if !f.public || f.name.starts_with("__") || guide.folder_in_pages(&f.file).is_none() {
            continue;
        }
        let parent = index.outside_parent(class).unwrap_or(NONE);
        let what = format!("class {}, built on {parent}", outline.classes[class].name);
        if f.name.starts_with('_') {
            underscore.entry(f.name.clone()).or_insert(what);
        } else if http_ending(&f.name).is_some() {
            endings.entry(f.name.clone()).or_insert(what);
        } else {
            *count.entry(&f.name).or_default() += 1;
        }
    }
    /* Names many page classes have: one of them can answer for the class. */
    let mut common: Vec<(&str, usize)> = count.into_iter().filter(|(_, n)| *n > 1).collect();
    common.sort_by_key(|(name, n)| (std::cmp::Reverse(*n), *name));
    common.truncate(5);
    if underscore.is_empty() && endings.is_empty() && common.is_empty() {
        return;
    }
    let mut facts = format!("{about}FUNCTION NAMES in classes with pages:\n");
    for (name, what) in underscore.iter().take(20).chain(endings.iter().take(10)) {
        let _ = writeln!(facts, "  {} ({})", one_line(name), one_line(what));
    }
    for (name, n) in &common {
        let _ = writeln!(facts, "  {} (in {n} classes)", one_line(name));
    }
    let default_function: Vec<&str> = common.iter().map(|(name, _)| *name).chain([NONE]).collect();
    let choices: Vec<String> = std::iter::once(NONE.to_string())
        .chain(underscore.keys().take(20).cloned())
        .collect();
    let schema = object(&[
        ("why", short(500)),
        ("default_function", one_of(&default_function)),
        ("underscore", json!({ "type": "boolean" })),
        ("catch_all", one_of(&choices)),
        ("method_ending", json!({ "type": "boolean" })),
    ]);
    if let Some(answer) = job.try_ask::<Names>("names", &facts, schema, |_| Ok(())) {
        guide.left_out = (answer.default_function != NONE).then_some(answer.default_function);
        if !underscore.is_empty() && !answer.underscore {
            guide.hidden = vec!["_".to_string()];
        }
        guide.catch_all = (answer.catch_all != NONE).then_some(answer.catch_all);
        guide.method_ending = answer.method_ending && !endings.is_empty();
    }
}

fn inputs(outline: &Outline, about: &str, job: &mut Job<'_>, guide: &mut Guide) {
    /* Calls with a text as the first argument are the ones that name a
     * value. Functions of the language itself hold no object. */
    let mut count: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
    let all = || outline.functions.iter().flat_map(|f| &f.calls);
    /* A call whose result is thrown away somewhere is there for what it
     * does, not for a value. */
    let does: BTreeSet<&str> = all()
        .filter(|c| !c.used)
        .map(|c| c.written.as_str())
        .collect();
    for call in all() {
        /* A text with spaces is a query or a message, not a name. */
        let names = |t: &String| !t.contains(char::is_whitespace);
        if call.text.as_ref().is_some_and(names)
            && call.written.len() > call.name.len()
            && !does.contains(call.written.as_str())
        {
            let entry = count.entry(&call.written).or_default();
            entry.0 += 1;
            entry.1 = call.key;
        }
    }
    let mut calls: Vec<(&str, (usize, bool))> = count.into_iter().collect();
    calls.sort_by_key(|(name, (n, _))| (std::cmp::Reverse(*n), *name));
    calls.truncate(MAX_CALLS);
    if calls.is_empty() {
        return;
    }
    let mut facts = format!("{about}CALLS in the code, and how often:\n");
    for (name, (n, key)) in &calls {
        let how = if *key { "()[\"...\"]" } else { "(\"...\")" };
        let _ = writeln!(facts, "  {}{how} {n}", one_line(name));
    }
    let names: Vec<&str> = calls.iter().map(|(n, _)| *n).collect();
    /* An answer for every call: a list invites a model to name them all. */
    let kinds: Vec<&str> = std::iter::once(NOT_SENT)
        .chain(From::ALL.map(From::as_str))
        .collect();
    let fields: Vec<(&str, Value)> = names.iter().map(|n| (*n, one_of(&kinds))).collect();
    if let Some(answer) =
        job.try_ask::<BTreeMap<String, String>>("inputs", &facts, object(&fields), |_| Ok(()))
    {
        for name in names {
            if let Some(from) = answer.get(name).and_then(|from| From::parse(from)) {
                guide.inputs.push(Input {
                    call: name.to_string(),
                    from,
                });
            }
        }
    }
}

/// Asks what the calls do that lead out of the project and that the
/// language does not know: the database, templates, redirects.
fn outside_calls(
    project: &Project<'_>,
    index: &Index<'_>,
    about: &str,
    job: &mut Job<'_>,
    guide: &mut Guide,
) {
    let Some(catalogue) = project.catalogue else {
        return;
    };
    let inputs: BTreeSet<&str> = guide.inputs.iter().map(|i| i.call.as_str()).collect();
    /* How often, and one place to show. */
    let mut found: BTreeMap<String, (usize, &str, u32)> = BTreeMap::new();
    for (i, f) in index.outline.functions.iter().enumerate() {
        for call in &f.calls {
            let plain = call.written.len() == call.name.len();
            let known = if plain {
                catalogue.function(&call.name.to_lowercase()) != CallKind::Unknown
            } else {
                catalogue.knows_method(&call.name.to_lowercase())
            };
            if known
                || call.key
                || call.name.starts_with("__")
                || call.name.starts_with('$')
                || inputs.contains(call.written.as_str())
                || index.callee(i, None, call).is_some()
            {
                continue;
            }
            let entry = found.entry(index.key_of(i, call));
            entry.or_insert((0, &f.file, call.line)).0 += 1;
        }
    }
    let mut calls: Vec<(String, (usize, &str, u32))> = found.into_iter().collect();
    calls.sort_by(|a, b| (b.1.0, &a.0).cmp(&(a.1.0, &b.0)));
    calls.truncate(MAX_OUTSIDE);
    calls.sort_by(|a, b| a.0.cmp(&b.0));
    let kinds: Vec<&str> = Does::ALL
        .map(Does::word)
        .into_iter()
        .chain([NONE])
        .collect();
    for part in calls.chunks(OUTSIDE_AT_ONCE) {
        let mut facts = format!("{about}CALLS, how often, and one line with it:\n");
        for (name, (n, file, line)) in part {
            let shown = (project.read)(file)
                .and_then(|t| {
                    t.lines()
                        .nth((*line as usize).saturating_sub(1))
                        .map(str::to_string)
                })
                .unwrap_or_default();
            let shown: String = one_line(shown.trim()).chars().take(160).collect();
            let _ = writeln!(facts, "  {} ({n})   {shown}", one_line(name));
        }
        let names: Vec<&str> = part.iter().map(|(n, _)| n.as_str()).collect();
        let fields: Vec<(&str, Value)> = names.iter().map(|n| (*n, one_of(&kinds))).collect();
        let answer: Option<BTreeMap<String, String>> =
            job.try_ask("calls", &facts, object(&fields), |_| Ok(()));
        for name in names {
            let word = answer.as_ref().and_then(|a| a.get(name));
            let does = word.and_then(|w| Does::ALL.into_iter().find(|d| d.word() == w));
            if let Some(does) = does {
                guide.calls.push(Known {
                    call: name.to_string(),
                    does,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(file: &str, name: &str, parent: Option<&str>) -> Class {
        Class {
            file: file.to_string(),
            name: name.to_string(),
            parent: parent.map(str::to_string),
            ..Class::default()
        }
    }

    #[test]
    fn a_folder_of_base_classes_has_no_pages() {
        let folders = |names: &[&str]| names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>();
        let mut outline = Outline {
            classes: vec![
                class("core/Base.php", "Base", None),
                class("core/Writer.php", "Writer", None),
                class("pages/Shop.php", "Shop", Some("Base")),
            ],
            ..Outline::default()
        };
        let picked = || folders(&["core", "pages"]);
        let split = without_bases(&Index::new(&outline), picked());
        assert_eq!(split, (folders(&["pages"]), folders(&["core"])));
        /* With a page of its own next to the base class it stays. */
        outline
            .classes
            .push(class("core/Home.php", "Home", Some("Base")));
        let split = without_bases(&Index::new(&outline), picked());
        assert_eq!(split.0, picked());
    }

    #[test]
    fn a_class_nobody_names_does_not_run_before_a_page() {
        let function = |file: &str, name: &str, texts: &[&str]| Function {
            file: file.to_string(),
            name: name.to_string(),
            texts: texts.iter().map(|t| (*t).to_string()).collect(),
            ..Function::default()
        };
        let on = |text: &str, settings: &'static str| {
            let outline = Outline {
                classes: vec![class("hooks/Guard.php", "Guard", None)],
                functions: vec![
                    function("hooks/Guard.php", TOP_LEVEL, &[]),
                    /* Its own texts do not count. */
                    function("hooks/Guard.php", "check", &["Guard"]),
                    function("config/start.php", TOP_LEVEL, &[text]),
                ],
            };
            let paths = BTreeSet::from(["app.yaml".to_string()]);
            let read = |_: &str| Some(settings.to_string());
            let project = Project {
                paths: &paths,
                outline: &outline,
                read: &read,
                catalogue: None,
            };
            let index = Index::new(&outline);
            /* A file without a class is code that can run by itself. */
            assert!(is_switched_on(&project, &index, "config/start.php"));
            is_switched_on(&project, &index, "hooks/Guard.php")
        };
        for text in [
            "Guard",
            "guard.php",
            "App\\Guard",
            "hooks/Guard",
            "Guard::check",
        ] {
            assert!(on(text, ""), "{text}");
        }
        assert!(on("", "before: [App\\Guard]"));
        assert!(!on("Ask the guard at the door", "name: shop"));
        assert!(!on("GuardRail", ""));
    }
}
