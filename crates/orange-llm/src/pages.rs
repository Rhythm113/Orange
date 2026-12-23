/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * One question per page function (PLAN 7.0, 7.2): what the engine knows
 * about the page, and the code that runs for it. The code is the function
 * itself, the functions with its access checks, the files it includes and
 * the functions it calls, up to three calls deep.
 *
 * Nothing is cut without saying so: a function that does not fit is named in
 * the question, and a page whose own function does not fit is not asked
 * about and is returned as too long.
 *
 * What the engine already suspects is not mentioned, so that the model's
 * findings can be compared with the engine's.
 */

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;

use orange_core::ir::{CodeModel, FunctionInfo};
use orange_core::plan::{AuthRequired, Endpoint, HttpMethod, Plan};

use crate::answers::page_schema;
use crate::prompts::Prompt;
use crate::redact::Redactor;
use crate::request::{Request, estimate};
use crate::settings::Settings;

/// Calls followed from the page function.
const MAX_DEPTH: u32 = 3;
/// A longer line is packed data or minified script; its rest is not shown.
const MAX_LINE: usize = 500;
/// Room kept for the facts, the answer format and the names left out.
const RESERVE: u64 = 500;

/// Functions that run before another one, by file and line of both.
pub type Before = HashMap<(String, u32), Vec<(String, u32)>>;

const TOP_LEVEL: &str = "<file>";

/// A question about one page function.
#[derive(Debug, Clone)]
pub struct PageQuestion {
    /// `file (function)`, for people.
    pub name: String,
    /// The addresses that run this function, for example `GET /a.php`.
    pub pages: Vec<String>,
    pub request: Request,
    /// What is known about the page, and its code.
    pub facts: String,
    /// Functions named in the question but not shown.
    pub left_out: Vec<String>,
    /// The higher, the earlier it is asked.
    pub risk: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PageQuestions {
    pub questions: Vec<PageQuestion>,
    /// Page functions that are too long to ask about.
    pub too_long: Vec<String>,
}

/// What a page can do wrong, seen from outside: the engine found something,
/// everybody can open it, it takes values or changes something.
fn risk(endpoints: &[&Endpoint]) -> usize {
    let of = |e: &&Endpoint| {
        let open = e.auth.required != AuthRequired::Known(true);
        let changes = !matches!(e.method, HttpMethod::Get | HttpMethod::Head);
        e.candidates.len().min(5) * 20
            + e.parameters.len().min(8) * 2
            + usize::from(open && !e.parameters.is_empty()) * 10
            + usize::from(changes) * 8
    };
    endpoints.iter().map(of).max().unwrap_or(0)
}

/// Builds the questions. `read` gives the text of a project file; `before`
/// the places of functions that run before the one at a file and line.
pub fn page_questions(
    plan: &Plan,
    model: &CodeModel,
    before: &Before,
    read: &dyn Fn(&str) -> Option<String>,
    prompt: &Prompt,
    settings: &Settings,
    redactor: &Redactor,
) -> PageQuestions {
    let mut by_function: BTreeMap<(&str, &str, u32), Vec<&Endpoint>> = BTreeMap::new();
    for endpoint in &plan.endpoints {
        let h = &endpoint.handler;
        /* Top-level code is one handler, wherever a method starts in it. */
        let line = if h.function == TOP_LEVEL { 1 } else { h.line };
        by_function
            .entry((&h.file, &h.function, line))
            .or_default()
            .push(endpoint);
    }
    let mut code = Code::new(model, read, redactor);
    let mut out = PageQuestions::default();
    let limit = settings
        .max_page_tokens
        .saturating_sub(estimate(&prompt.text));
    for ((file, function, line), endpoints) in by_function {
        let name = place(file, function);
        let Some(own) = code.find(file, function, line) else {
            out.too_long.push(name);
            continue;
        };
        let facts = facts(&endpoints);
        let room = limit.saturating_sub(estimate(&facts) + RESERVE);
        let guards: BTreeSet<(&str, u32)> = endpoints
            .iter()
            .flat_map(|e| &e.auth.guards)
            .map(|g| (g.at.file(), g.at.line()))
            .chain(
                endpoints
                    .iter()
                    .filter_map(|e| before.get(&(e.handler.file.clone(), e.handler.line)))
                    .flatten()
                    .map(|(file, line)| (file.as_str(), *line)),
            )
            .collect();
        let Some((shown, left_out)) = code.around(own, &guards, room) else {
            out.too_long.push(name);
            continue;
        };
        let mut question = format!("{facts}\nCODE:\n{shown}");
        if !left_out.is_empty() {
            question.push_str("\nNOT SHOWN, because the page is too long:\n");
            for item in &left_out {
                let _ = writeln!(question, "  {item}");
            }
        }
        out.questions.push(PageQuestion {
            name,
            pages: endpoints.iter().map(|e| address(e)).collect(),
            request: Request::new(
                prompt.clone(),
                &question,
                page_schema(),
                settings.max_answer_tokens,
                redactor,
            ),
            facts: question,
            left_out,
            risk: risk(&endpoints),
        });
    }
    out
}

/// `GET /path`, as in the questions.
pub fn address(endpoint: &Endpoint) -> String {
    one_line(&format!("{} {}", endpoint.method.as_str(), endpoint.path))
}

/// Names come from the scanned project, so one must not start a new line and
/// pass for a part of the question.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn place(file: &str, function: &str) -> String {
    let what = if function == TOP_LEVEL {
        "code outside functions"
    } else {
        function
    };
    one_line(&format!("{file} ({what})"))
}

fn facts(endpoints: &[&Endpoint]) -> String {
    let mut out = String::from("PAGE:\n");
    for endpoint in endpoints {
        let _ = writeln!(out, "  {}", address(endpoint));
        let login = match endpoint.auth.required {
            AuthRequired::Known(true) => "yes",
            AuthRequired::Known(false) => "no check found",
            AuthRequired::Unknown(_) => "not known",
        };
        let _ = writeln!(out, "    login needed: {login}");
        if !endpoint.auth.roles.is_empty() {
            let _ = writeln!(
                out,
                "    roles: {}",
                one_line(&endpoint.auth.roles.join(", "))
            );
        }
        for guard in &endpoint.auth.guards {
            let stops = if guard.enforced {
                ""
            } else {
                ", does not stop the page"
            };
            let _ = writeln!(
                out,
                "    check: {} at {}{stops}",
                one_line(&guard.via),
                one_line(&guard.at.to_string())
            );
        }
        for p in &endpoint.parameters {
            let _ = writeln!(
                out,
                "    request value: {} at {}",
                one_line(&p.name),
                one_line(&p.evidence.to_string())
            );
        }
        if let Some(body) = &endpoint.body {
            let _ = writeln!(
                out,
                "    form fields: {}",
                one_line(&body.fields.join(", "))
            );
        }
    }
    out
}

/// The code of the project, cut into functions. Files are read and
/// redacted once.
struct Code<'a> {
    model: &'a CodeModel,
    read: &'a dyn Fn(&str) -> Option<String>,
    redactor: &'a Redactor,
    files: HashMap<String, Option<Vec<String>>>,
    of_file: HashMap<&'a str, Vec<usize>>,
    next: HashMap<usize, BTreeSet<usize>>,
}

impl<'a> Code<'a> {
    fn new(
        model: &'a CodeModel,
        read: &'a dyn Fn(&str) -> Option<String>,
        redactor: &'a Redactor,
    ) -> Self {
        let mut of_file: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in model.functions.iter().enumerate() {
            of_file.entry(&f.file).or_default().push(i);
        }
        let top = |file: &str| {
            of_file
                .get(file)?
                .iter()
                .copied()
                .find(|&i| model.functions[i].name == TOP_LEVEL)
        };
        let mut next: HashMap<usize, BTreeSet<usize>> = HashMap::new();
        for call in &model.calls {
            next.entry(call.from).or_default().insert(call.to);
        }
        for include in &model.includes {
            let Some(to) = include.to_file.as_deref().and_then(top) else {
                continue;
            };
            let from = of_file
                .get(include.from_file.as_str())
                .and_then(|list| holder(model, list, include.line));
            if let Some(from) = from {
                next.entry(from).or_default().insert(to);
            }
        }
        Self {
            model,
            read,
            redactor,
            files: HashMap::new(),
            of_file,
            next,
        }
    }

    /// The function an endpoint names. Two of one name in a file are told
    /// apart by the line.
    fn find(&self, file: &str, function: &str, line: u32) -> Option<usize> {
        let of_name = self
            .of_file
            .get(file)?
            .iter()
            .copied()
            .filter(|&i| self.model.functions[i].name.eq_ignore_ascii_case(function));
        of_name.min_by_key(|&i| self.model.functions[i].line.abs_diff(line))
    }

    /// The code of a page: its own function first, then the functions with
    /// its checks, then what it calls, nearest first. None when its own
    /// function does not fit or cannot be read.
    fn around(
        &mut self,
        own: usize,
        guards: &BTreeSet<(&str, u32)>,
        room: u64,
    ) -> Option<(String, Vec<String>)> {
        let mut queue = VecDeque::from([(own, 0)]);
        for (file, line) in guards {
            let holder = self
                .of_file
                .get(file)
                .and_then(|list| holder(self.model, list, *line));
            queue.extend(holder.map(|h| (h, MAX_DEPTH)));
        }
        let mut seen = BTreeSet::new();
        let mut shown = String::new();
        let mut left_out = Vec::new();
        let mut used = 0;
        while let Some((i, depth)) = queue.pop_front() {
            if !seen.insert(i) {
                continue;
            }
            let info = &self.model.functions[i];
            match self.fragment(info) {
                Some(text) if used + estimate(&text) <= room => {
                    used += estimate(&text);
                    shown.push_str(&text);
                }
                Some(_) | None if i == own => return None,
                Some(text) if !text.is_empty() => {
                    left_out.push(format!("{}:{}", place(&info.file, &info.name), info.line));
                }
                _ => {}
            }
            if depth < MAX_DEPTH {
                let next = self.next.get(&i).into_iter().flatten();
                queue.extend(next.map(|&n| (n, depth + 1)));
            }
        }
        Some((shown, left_out))
    }

    /// A function with its real line numbers; empty lines are left out.
    /// Top-level code is the file without its functions.
    fn fragment(&mut self, info: &FunctionInfo) -> Option<String> {
        if !self.files.contains_key(&info.file) {
            let lines = (self.read)(&info.file).map(|text| {
                let clean = self.redactor.redact(&text);
                clean.as_str().lines().map(str::to_string).collect()
            });
            self.files.insert(info.file.clone(), lines);
        }
        let lines = self.files.get(&info.file)?.as_ref()?;
        let inner: Vec<(u32, u32)> = if info.name == TOP_LEVEL {
            self.of_file[info.file.as_str()]
                .iter()
                .map(|&i| &self.model.functions[i])
                .filter(|f| f.name != TOP_LEVEL)
                .map(|f| (f.line, f.end))
                .collect()
        } else {
            Vec::new()
        };
        let mut body = String::new();
        for (number, line) in (1u32..).zip(lines) {
            if number < info.line || number > info.end || line.trim().is_empty() {
                continue;
            }
            /* The first line of a function can hold code before it; a plain
             * header can not. */
            if inner.iter().any(|(from, to)| {
                (*from..=*to).contains(&number) && (number > *from || is_header(line))
            }) {
                continue;
            }
            let line = line.trim_end();
            let _ = match line.char_indices().nth(MAX_LINE) {
                Some((at, _)) => writeln!(
                    body,
                    "{number:>5}| {} [... {} more characters, not shown]",
                    &line[..at],
                    line[at..].chars().count()
                ),
                None => writeln!(body, "{number:>5}| {line}"),
            };
        }
        if body.is_empty() {
            return Some(body);
        }
        Some(format!("--- {}\n{body}", place(&info.file, &info.name)))
    }
}

/// Only words before `function`: nothing of the code outside is on the line.
fn is_header(line: &str) -> bool {
    line.split_once("function").is_some_and(|(before, _)| {
        before
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c == ' ' || c == '\t')
    })
}

/// The innermost function around a line.
fn holder(model: &CodeModel, list: &[usize], line: u32) -> Option<usize> {
    list.iter()
        .copied()
        .filter(|&i| {
            let f = &model.functions[i];
            f.line <= line && line <= f.end
        })
        .max_by_key(|&i| {
            (
                model.functions[i].name != TOP_LEVEL,
                model.functions[i].line,
            )
        })
}
