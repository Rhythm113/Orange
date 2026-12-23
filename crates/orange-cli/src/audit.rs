/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange audit DIR` (D58): one command for people who do not write code
 * every day. It scans the project, writes the two usual files and a
 * `report.html` in plain words: what was found, where, what it means and
 * how to fix it. The count of every issue class is always shown, zero
 * included, and so is what Orange could not check: a framework it cannot
 * read yet must never look like a clean result.
 *
 * The scanned project is untrusted, so every value from it is escaped, and
 * the report has no script and loads nothing from the network.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use orange_core::emit::{self, EmitError};
use orange_core::openapi::OpenApi;
use orange_core::plan::{Candidate, Confidence, IssueClass, Origin, Plan, Status};

use crate::judging::{self, Reading};
use crate::modelpages::{ModelPages, PagesError, Wish};
use crate::scan::{self, Framework, Options, Outcome, ScanError};

pub const REPORT_FILE: &str = "report.html";

/// The plain words for one issue class.
struct Words {
    name: &'static str,
    severity: Severity,
    means: &'static str,
    fix: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    fn word(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }
}

fn words(class: IssueClass) -> Words {
    let (name, severity, means, fix) = match class {
        IssueClass::Rce => (
            "Running code on the server (RCE)",
            Severity::Critical,
            "A visitor may be able to run their own commands or code on the server and take it over.",
            "Do not pass visitor input to commands or eval. Use a fixed list of allowed actions; if a command is unavoidable, quote each value with escapeshellarg().",
        ),
        IssueClass::Sqli => (
            "Database injection (SQL injection)",
            Severity::Critical,
            "A visitor may be able to change a database query, and so read or change data they should not see.",
            "Use prepared statements with bound values instead of joining text into the query.",
        ),
        IssueClass::Deserialization => (
            "Unsafe data loading (deserialization)",
            Severity::High,
            "Data from a visitor is turned back into program objects, which can lead to running code.",
            "Use json_decode() instead of unserialize() for anything that comes from a visitor.",
        ),
        IssueClass::PathTraversal => (
            "Reading or writing the wrong file (path traversal)",
            Severity::High,
            "A visitor may be able to reach files outside the intended folder, such as settings with passwords.",
            "Choose the file from a fixed list, or use basename() and check the final folder.",
        ),
        IssueClass::BrokenAccessControl => (
            "Missing or broken access check",
            Severity::High,
            "Someone may be able to use a page or an action without the login or role it should need.",
            "Check the login and the role first, and stop the page (exit) when the check fails.",
        ),
        IssueClass::Idor => (
            "Seeing other people's records (IDOR)",
            Severity::High,
            "A logged-in user may be able to open another user's record by changing a number in the address.",
            "Add the logged-in user's id to the query, so only their own records are found.",
        ),
        IssueClass::Xss => (
            "Script injection into pages (XSS)",
            Severity::Medium,
            "A visitor may be able to put their own script into a page that other people open.",
            "Escape values when printing them, for example with htmlspecialchars().",
        ),
        IssueClass::OpenRedirect => (
            "Sending visitors to another site (open redirect)",
            Severity::Low,
            "A link to your site can send people to a site the attacker chose, which helps phishing.",
            "Redirect only to addresses inside your own site or on a fixed list.",
        ),
    };
    Words {
        name,
        severity,
        means,
        fix,
    }
}

/// One problem in the code, however many pages reach it.
#[derive(Debug)]
struct Finding<'a> {
    class: IssueClass,
    candidate: &'a Candidate,
    pages: Vec<String>,
}

impl Finding<'_> {
    fn needs_review(&self) -> bool {
        self.candidate.status == Status::Unresolved
    }

    fn certainty(&self) -> &'static str {
        match (self.needs_review(), self.candidate.confidence) {
            (true, _) => "Needs a person to check",
            (false, Confidence::High) => "Very likely real",
            (false, Confidence::Medium) => "Probably real",
            (false, Confidence::Low) => "Possible",
        }
    }
}

fn findings(plan: &Plan) -> Vec<Finding<'_>> {
    let mut grouped: BTreeMap<(String, String, String), Finding<'_>> = BTreeMap::new();
    for endpoint in &plan.endpoints {
        let page = format!("{} {}", endpoint.method.as_str(), endpoint.path);
        for candidate in &endpoint.candidates {
            if candidate.status == Status::Dismissed {
                continue;
            }
            let rule = match &candidate.origin {
                Origin::Graph { rule } | Origin::Llm { rule, .. } => rule.clone(),
            };
            let place = match &candidate.sink {
                Some(sink) => format!("{} {}", sink.at, sink.context),
                None => endpoint.handler.file.clone(),
            };
            let param = candidate
                .source
                .as_ref()
                .map(|s| s.param.clone())
                .unwrap_or_default();
            grouped
                .entry((rule, place, param))
                .or_insert_with(|| Finding {
                    class: candidate.class,
                    candidate,
                    pages: Vec::new(),
                })
                .pages
                .push(page.clone());
        }
    }
    let mut found: Vec<Finding<'_>> = grouped.into_values().collect();
    for finding in &mut found {
        finding.pages.sort();
    }
    found.sort_by(|a, b| {
        (
            a.needs_review(),
            words(a.class).severity,
            a.class,
            a.candidate.confidence,
            &a.pages,
        )
            .cmp(&(
                b.needs_review(),
                words(b.class).severity,
                b.class,
                b.candidate.confidence,
                &b.pages,
            ))
    });
    found
}

/// What the project holds that Orange cannot read yet, in plain words.
fn blind_spots(root: &Path, outcome: &Outcome, pages: Option<&ModelPages>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(pages) = pages {
        out.extend(model_words(pages, outcome));
    }
    let frameworks: &[Framework] = &outcome.frameworks;
    for framework in frameworks {
        let name = &framework.title;
        let line = if framework.read {
            format!(
                "This project uses {name}. Its pages and access checks were read, but its code was NOT checked for the other problems (running commands, SQL injection, script injection and the rest); a 0 there means not checked."
            )
        } else {
            format!(
                "This project uses {name}. Orange cannot find its pages by itself, so most of the project was NOT checked. {ASK}"
            )
        };
        if !out.contains(&line) {
            out.push(line);
        }
    }
    /* A project without PHP, or one that is run by Node, is JavaScript;
     * otherwise its scripts belong to the browser. */
    let no_php = outcome.plan.run.files_scanned == 0;
    for (language, files) in &outcome.other_code {
        if *language != "JavaScript" || no_php || root.join("package.json").is_file() {
            out.push(format!(
                "{language} code was NOT checked ({files} files); Orange reads PHP only for now."
            ));
        }
    }
    if outcome.plan.endpoints.is_empty() {
        out.push(
            format!("Orange found no page in this project, so NOTHING was checked. It may use a framework that Orange does not know. {ASK}"),
        );
    } else if frameworks.is_empty() && pages.is_none() {
        let (unused, all) = unused_files(outcome);
        if unused >= 3 && unused * 3 > all {
            out.push(format!(
                "{unused} of {all} PHP files belong to no page that Orange found, so they were NOT checked. The project may use a framework that Orange does not know. {ASK}"
            ));
        }
    }
    out
}

const ASK: &str = "With --ask-model, a model reads the framework and lists the pages.";

/// What a model found, and what that does not mean.
fn model_words(pages: &ModelPages, outcome: &Outcome) -> Vec<String> {
    let mut out = Vec::new();
    if outcome.found_by_model > 0 {
        out.push(format!(
            "{} pages were found with the help of a model, which also said who may open them. Models make mistakes: please read guide.md and pages.yaml next to this report and correct them.",
            outcome.found_by_model
        ));
    }
    if pages.not_known() > 0 {
        out.push(format!(
            "For {} of these pages it is not known who may open them.",
            pages.not_known()
        ));
    }
    if pages.not_listed > 0 {
        out.push(format!(
            "{} functions in the page folders belong to no page. They are listed at the end of pages.yaml; a page may be missing.",
            pages.not_listed
        ));
    }
    out.extend(pages.notes.iter().cloned());
    out
}

/// Which model was asked and where it ran, so that a reader can weigh what it
/// said and knows where the code went.
fn model_asked(reading: Option<&Reading>) -> String {
    match reading {
        None => "Model asked in this run: none".to_string(),
        Some(r) if r.here => format!(
            "Model asked in this run: {}, on this computer",
            r.judge.model
        ),
        Some(r) => format!(
            "Model asked in this run: {}, through {}, outside this computer",
            r.judge.model, r.judge.provider
        ),
    }
}

/// Who looked at the pages a model found: the engine, a model or both.
fn who_read(outcome: &Outcome, reading: Option<&Reading>) -> Vec<String> {
    if outcome.found_by_model == 0 {
        return Vec::new();
    }
    let engine = "Orange followed the visitor's values through the code of these pages, as far as guide.md says what the calls to the framework do.";
    let Some(reading) = reading else {
        return vec![format!(
            "{engine} No model read them in this run, so missing access checks were NOT looked for. {ASK_PAGES}"
        )];
    };
    let (read, left) = (reading.judged.read.len(), reading.judged.not_read.len());
    let mut out = vec![format!(
        "{engine} A model also read {read} of {} page functions.",
        read + left
    )];
    if left > 0 {
        out.push(format!(
            "{left} page functions were NOT read by the model, so missing access checks were not looked for there. The report lists them at the end, with the reason. Run the same command again to go on."
        ));
    }
    let back = reading.judged.taken_back;
    if back > 0 {
        let claims = if back == 1 { "claim" } else { "claims" };
        out.push(format!(
            "Asked again about each problem it named, the model took {back} {claims} back."
        ));
    }
    if reading.judged.dropped > 0 {
        out.push(format!(
            "{} answers of the model named a line that is not in the code. They were left out.",
            reading.judged.dropped
        ));
    }
    out
}

const ASK_PAGES: &str = "With --ask-model, a model reads the pages as well.";

/// PHP files no page reaches through its calls and includes, and all PHP
/// files. Many of them are a sign that pages were missed.
fn unused_files(outcome: &Outcome) -> (usize, usize) {
    let model = &outcome.model;
    let all: BTreeSet<&str> = model.functions.iter().map(|f| f.file.as_str()).collect();
    let mut next: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for call in &model.calls {
        let (from, to) = (&model.functions[call.from], &model.functions[call.to]);
        next.entry(&from.file).or_default().insert(&to.file);
    }
    for include in &model.includes {
        if let Some(to) = &include.to_file {
            next.entry(&include.from_file).or_default().insert(to);
        }
    }
    let mut pending: Vec<&str> = Vec::new();
    for endpoint in &outcome.plan.endpoints {
        pending.push(&endpoint.handler.file);
        pending.extend(endpoint.auth.guards.iter().map(|g| g.at.file()));
    }
    let mut used = BTreeSet::new();
    while let Some(file) = pending.pop() {
        if used.insert(file) {
            pending.extend(next.get(file).into_iter().flatten());
        }
    }
    (all.difference(&used).count(), all.len())
}

/// What `orange audit` did, for the closing lines on screen.
#[derive(Debug)]
pub struct Audit {
    pub report: PathBuf,
    pub summary: String,
    pub outcome: Outcome,
}

/// Where the results go when `--out` is not given: orange-out/<project>.
pub fn default_out(root: &Path) -> PathBuf {
    PathBuf::from("orange-out").join(safe_name(&project_name(root)))
}

fn project_name(root: &Path) -> String {
    std::fs::canonicalize(root)
        .ok()
        .as_deref()
        .and_then(Path::file_name)
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".to_string())
}

fn safe_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .collect();
    if clean.trim_matches('.').is_empty() {
        "project".to_string()
    } else {
        clean
    }
}

pub fn run(options: &Options, wish: &Wish) -> Result<Audit, PagesError> {
    let mut outcome = scan::analyse(options)?;
    let mut reading = None;
    if wish.ask {
        let read = judging::read_pages(options, wish, &outcome)?;
        judging::apply(&mut outcome.plan, &read, &outcome.made_safe);
        reading = Some(read);
    }
    let api = OpenApi::from_plan("Orange scan", &outcome.plan, None).map_err(ScanError::from)?;
    emit::write_outputs(&options.out, &outcome.plan, &api).map_err(ScanError::from)?;
    let name = project_name(&options.root);
    let mut blind = blind_spots(&options.root, &outcome, options.pages.as_ref());
    blind.extend(who_read(&outcome, reading.as_ref()));
    let asked = model_asked(reading.as_ref());
    let found = findings(&outcome.plan);
    let report = options.out.join(REPORT_FILE);
    let not_read = reading.map_or(Vec::new(), |r| r.judged.not_read);
    std::fs::write(
        &report,
        html(&name, &asked, &outcome.plan, &found, &blind, &not_read),
    )
    .map_err(|source| {
        ScanError::from(EmitError::Io {
            path: report.clone(),
            source,
        })
    })?;
    Ok(Audit {
        report,
        summary: summary(&name, &asked, &outcome.plan, &found, &blind),
        outcome,
    })
}

/// Number of findings of a class: (likely, needs a person).
fn count(found: &[Finding<'_>], class: IssueClass) -> (usize, usize) {
    let of_class = found.iter().filter(|f| f.class == class);
    let review = of_class.clone().filter(|f| f.needs_review()).count();
    (of_class.count() - review, review)
}

/// The classes in the order the report shows them, worst first.
fn classes() -> Vec<IssueClass> {
    let mut all = IssueClass::ALL.to_vec();
    all.sort_by_key(|c| (words(*c).severity, *c != IssueClass::Rce, *c));
    all
}

fn headline(found: &[Finding<'_>], blind: &[String]) -> String {
    let review = found.iter().filter(|f| f.needs_review()).count();
    let likely = found.len() - review;
    let mut text = match likely {
        0 => "No likely problem found in the pages Orange could read".to_string(),
        1 => "1 likely problem found".to_string(),
        n => format!("{n} likely problems found"),
    };
    if review > 0 {
        text.push_str(&format!(", and {review} more for a person to check"));
    }
    text.push('.');
    if !blind.is_empty() {
        text.push_str(" Part of this project was not checked.");
    }
    text
}

fn summary(
    name: &str,
    asked: &str,
    plan: &Plan,
    found: &[Finding<'_>],
    blind: &[String],
) -> String {
    let mut text = format!(
        "\n{name}: {}\n\n  {:<52} likely  to check\n",
        headline(found, blind),
        "problem"
    );
    for class in classes() {
        let (likely, review) = count(found, class);
        text.push_str(&format!(
            "  {:<52} {likely:>6} {review:>9}\n",
            words(class).name
        ));
    }
    text.push_str(&format!(
        "\n  pages found: {}, files read: {}\n  {asked}\n",
        plan.endpoints.len(),
        plan.run.files_scanned
    ));
    for line in blind {
        text.push_str(&format!("  NOTE: {line}\n"));
    }
    text
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--soft:#5c5c66;--line:#d9d9e0;--card:#f7f7f9;\
--critical:#b00020;--high:#b34700;--medium:#7a5c00;--low:#35608a}\
@media(prefers-color-scheme:dark){:root{--bg:#17171a;--fg:#ececf1;--soft:#a9a9b5;--line:#3a3a42;\
--card:#212126;--critical:#ff8a94;--high:#ffab70;--medium:#e6c35c;--low:#8fc1f0}}\
body{font:16px/1.55 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:54rem;\
margin:2rem auto;padding:0 1rem}\
h1{font-size:1.6rem}h2{font-size:1.2rem;margin-top:2.2rem}h3{font-size:1.02rem;margin:0 0 .4rem}\
table{border-collapse:collapse;width:100%}td,th{padding:.4rem .6rem;border-bottom:1px solid var(--line);\
text-align:left}td.n,th.n{text-align:right}\
.card{background:var(--card);border:1px solid var(--line);border-radius:.5rem;padding:.9rem 1rem;margin:.9rem 0}\
.warn{border-left:.35rem solid var(--high)}.tag{font-weight:600}\
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}\
.soft{color:var(--soft)}code{overflow-wrap:anywhere}dl{margin:0}dt{font-weight:600;margin-top:.5rem}dd{margin:0}\
";

fn html(
    name: &str,
    asked: &str,
    plan: &Plan,
    found: &[Finding<'_>],
    blind: &[String],
    not_read: &[(String, String)],
) -> String {
    let mut t = format!(
        "<!DOCTYPE html>\n<!--\n  Orange - static analyser (Part 1): source code to a YAML test plan\n  \
         Author: Rhythm113\n-->\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Orange report: {0}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n\
         <h1>Security report: {0}</h1>\n<p>{1}</p>\n<p class=\"soft\">{2}.</p>\n",
        escape(name),
        escape(&headline(found, blind)),
        escape(asked)
    );
    if !blind.is_empty() {
        t.push_str("<div class=\"card warn\"><h3>What was not checked</h3>\n<ul>\n");
        for line in blind {
            t.push_str(&format!("<li>{}</li>\n", escape(line)));
        }
        t.push_str("</ul>\n<p>No findings here does not mean the project is safe.</p></div>\n");
    }

    t.push_str(
        "<h2>Summary</h2>\n<table>\n<tr><th>Problem</th><th>How bad</th>\
         <th class=\"n\">Likely</th><th class=\"n\">To check</th></tr>\n",
    );
    for class in classes() {
        let w = words(class);
        let (likely, review) = count(found, class);
        t.push_str(&format!(
            "<tr><td>{}</td><td class=\"{}\">{}</td><td class=\"n\">{likely}</td><td class=\"n\">{review}</td></tr>\n",
            escape(w.name),
            w.severity.word().to_lowercase(),
            w.severity.word()
        ));
    }
    t.push_str(&format!(
        "</table>\n<p class=\"soft\">Pages found: {}. Files read: {}. Files or links Orange could not fully read: {}.</p>\n",
        plan.endpoints.len(),
        plan.run.files_scanned,
        plan.run.warnings
    ));

    for (title, review) in [("Likely problems", false), ("For a person to check", true)] {
        let mut listed = found
            .iter()
            .filter(|f| f.needs_review() == review)
            .peekable();
        if listed.peek().is_none() {
            continue;
        }
        t.push_str(&format!("<h2>{title}</h2>\n"));
        for finding in listed {
            card(&mut t, finding);
        }
    }

    if !not_read.is_empty() {
        t.push_str(
            "<h2>Pages the model did not read</h2>\n\
             <p>Orange followed the visitor's values there, but nobody looked for missing access \
             checks. Nothing here means that these pages are safe.</p>\n<ul>\n",
        );
        for (name, why) in not_read {
            t.push_str(&format!(
                "<li><code>{}</code>: {}</li>\n",
                escape(name),
                escape(why)
            ));
        }
        t.push_str("</ul>\n");
    }

    t.push_str(
        "<h2>What to do next</h2>\n<ol>\n<li>Start with the Critical and High items.</li>\n\
         <li>Give this file to the developer; every item names the file and line.</li>\n\
         <li>After a fix, run Orange again and check that the item is gone.</li>\n</ol>\n\
         <p class=\"soft\">Orange reads code and does not attack anything, so each item is a strong \
         hint and not yet a proof. The files orange-plan.yaml and openapi.yaml next to this report \
         are for developers and tools.</p>\n</body>\n</html>\n",
    );
    t
}

fn card(t: &mut String, finding: &Finding<'_>) {
    let w = words(finding.class);
    let c = finding.candidate;
    t.push_str(&format!(
        "<div class=\"card\"><h3><span class=\"tag {}\">{}</span> - {}</h3>\n<dl>\n\
         <dt>Where</dt><dd><code>{}</code></dd>\n",
        w.severity.word().to_lowercase(),
        w.severity.word(),
        escape(w.name),
        escape(&finding.pages.join(", "))
    ));
    let mut places: Vec<String> = Vec::new();
    for at in c
        .evidence
        .iter()
        .map(|e| e.at.to_string())
        .chain(c.sink.iter().map(|s| s.at.to_string()))
    {
        if !places.contains(&at) {
            places.push(at);
        }
    }
    if !places.is_empty() {
        t.push_str(&format!(
            "<dt>In the code</dt><dd><code>{}</code></dd>\n",
            escape(&places.join(" -> "))
        ));
    }
    t.push_str(&format!(
        "<dt>What it means</dt><dd>{}</dd>\n<dt>How to fix it</dt><dd>{}</dd>\n\
         <dt>How sure</dt><dd>{}</dd>\n<dt>Detail for the developer</dt><dd class=\"soft\">{}</dd>\n</dl></div>\n",
        escape(w.means),
        escape(w.fix),
        finding.certainty(),
        escape(&c.note)
    ));
}

/// Opens the report in the default browser. The path is one argument and
/// no shell reads it. Returns false when nothing could be started.
pub fn open(report: &Path) -> bool {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(program)
        .arg(report)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_from_the_project_are_escaped() {
        assert_eq!(
            escape("<img src=x onerror='a'>&\""),
            "&lt;img src=x onerror=&#39;a&#39;&gt;&amp;&quot;"
        );
    }

    #[test]
    fn output_folder_names_are_safe() {
        assert_eq!(safe_name("my shop & co"), "my_shop___co");
        assert_eq!(safe_name(".."), "project");
        assert_eq!(safe_name("shop-1.2"), "shop-1.2");
    }

    #[test]
    fn rce_is_listed_first_and_every_class_is_listed() {
        assert_eq!(classes().first(), Some(&IssueClass::Rce));
        assert_eq!(classes().len(), IssueClass::ALL.len());
    }
}
