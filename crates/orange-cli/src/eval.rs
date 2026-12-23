/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange eval DIR` (PLAN 9.2, D57): scans every fixture app under DIR
 * that has an `expected.yaml` and scores the plan against it. Candidates
 * match seeded issues by (rule, endpoint, source parameter); a candidate
 * on a safe look-alike is a false positive, one in neither list is
 * unlabelled. Also endpoint recall and precision, parameter recall and
 * auth accuracy. With `--baseline FILE` the run fails when a rule's recall
 * drops or its precision drops by more than the regression margin, or an
 * accuracy figure drops; `--write-baseline FILE` stores the numbers.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use orange_core::plan::{AuthRequired, Plan, Status};
use serde::{Deserialize, Serialize};

use crate::judging;
use crate::modelpages::{self, PagesError, Wish};
use crate::scan::{self, Options, ScanError};

/// A precision drop larger than this fails the gate (PLAN 11).
pub const REGRESSION_MARGIN: f64 = 0.10;
/// How deep the search for expected.yaml goes below DIR.
const MAX_DEPTH: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Pages(Box<PagesError>),
    #[error("cannot read {path}: {message}")]
    Read { path: PathBuf, message: String },
    #[error("no fixture app with an expected.yaml under {0}")]
    NoApps(PathBuf),
}

impl EvalError {
    pub fn is_usage(&self) -> bool {
        match self {
            EvalError::Scan(e) => e.is_usage(),
            EvalError::Pages(_) => true,
            EvalError::Read { .. } | EvalError::NoApps(_) => true,
        }
    }
}

#[derive(Debug, Deserialize)]
struct Expected {
    /// Orange cannot find the pages of this app without a model.
    #[serde(default)]
    needs_model: bool,
    endpoints: Vec<ExpectedEndpoint>,
    #[serde(default)]
    vulns: Vec<Case>,
    #[serde(default)]
    safe: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct ExpectedEndpoint {
    method: String,
    path: String,
    #[serde(default)]
    auth: Option<ExpectedAuth>,
    #[serde(default)]
    params: Vec<ExpectedParam>,
}

#[derive(Debug, Deserialize)]
struct ExpectedAuth {
    required: bool,
    roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ExpectedParam {
    name: String,
    #[serde(rename = "in")]
    location: String,
}

#[derive(Debug, Deserialize)]
struct Case {
    rule: String,
    endpoint: String,
    #[serde(default)]
    param: Option<String>,
}

/// Counts for one rule.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleScore {
    pub seeded: usize,
    pub found: usize,
    pub missed: usize,
    pub false_positives: usize,
    pub unlabelled: usize,
    pub recall: f64,
    pub precision: f64,
}

/// The scores of one fixture app.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppScore {
    pub rules: BTreeMap<String, RuleScore>,
    pub classes: BTreeMap<String, RuleScore>,
    pub endpoint_recall: f64,
    pub endpoint_precision: f64,
    pub param_recall: f64,
    pub auth_accuracy: f64,
    /// Every miss, false positive and unlabelled candidate, in words.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

/// The scores of every app, by its path under DIR.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub apps: BTreeMap<String, AppScore>,
}

/// With a model, its pages are scored in place of those of the framework
/// packs; its files go to a folder per app.
pub fn run(dir: &Path, model: Option<&(Wish, PathBuf)>) -> Result<Report, EvalError> {
    let mut apps = Vec::new();
    find_apps(dir, 0, &mut apps);
    apps.sort();
    if apps.is_empty() {
        return Err(EvalError::NoApps(dir.to_path_buf()));
    }
    let mut report = Report::default();
    for app in apps {
        let name = app
            .strip_prefix(dir)
            .unwrap_or(&app)
            .to_string_lossy()
            .replace('\\', "/");
        let name = if name.is_empty() {
            ".".to_string()
        } else {
            name
        };
        let model = model.map(|(wish, out)| (wish, out.join(name.replace('/', "-"))));
        let scores = score_app(&app, model)?;
        if scores.is_empty() {
            eprintln!("note: {name} is not scored: it needs --ask-model or --lists");
        }
        for (by, score) in scores {
            report.apps.insert(format!("{name}{by}"), score);
        }
    }
    Ok(report)
}

fn find_apps(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if dir.join("expected.yaml").is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    if depth >= MAX_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let hidden = entry.file_name().to_string_lossy().starts_with('.');
        if path.is_dir() && !hidden {
            find_apps(&path, depth + 1, out);
        }
    }
}

/// One score, or three with a model: by who found the problems. None when
/// the app needs a model and there is none.
fn score_app(
    app: &Path,
    model: Option<(&Wish, PathBuf)>,
) -> Result<Vec<(String, AppScore)>, EvalError> {
    let path = app.join("expected.yaml");
    let text = fs::read_to_string(&path).map_err(|e| EvalError::Read {
        path: path.clone(),
        message: e.to_string(),
    })?;
    let expected: Expected = serde_saphyr::from_str(&text).map_err(|e| EvalError::Read {
        path: path.clone(),
        message: e.to_string(),
    })?;
    if expected.needs_model && model.is_none() {
        return Ok(Vec::new());
    }
    let wish = model.as_ref().map(|(wish, _)| *wish);
    let mut options = Options {
        root: app.to_path_buf(),
        out: PathBuf::from("orange-out"),
        web_root: None,
        include_vendor: false,
        explain: false,
        quiet: false,
        pages: None,
    };
    if let Some((wish, out)) = model {
        options.out = out;
        options.pages =
            modelpages::prepare(&options, wish).map_err(|e| EvalError::Pages(Box::new(e)))?;
        if options.pages.is_none() {
            return Ok(Vec::new());
        }
    }
    let outcome = scan::analyse(&options)?;
    let mut out = vec![(String::new(), score(&outcome.plan, &expected))];
    if let Some(wish) = wish.filter(|w| w.ask) {
        let reading = judging::read_pages(&options, wish, &outcome)
            .map_err(|e| EvalError::Pages(Box::new(e)))?;
        let mut both = outcome.plan.clone();
        let mut alone = outcome.plan;
        for endpoint in &mut alone.endpoints {
            endpoint.candidates.clear();
        }
        judging::apply(&mut both, &reading, &outcome.made_safe);
        judging::apply(&mut alone, &reading, &[]);
        out[0].0 = " (engine alone)".to_string();
        let mut both = score(&both, &expected);
        both.problems.push(format!(
            "the model read {} page functions, not {}; it took {} claims back; {} named a line that is not there",
            reading.judged.read.len(),
            reading.judged.not_read.len(),
            reading.judged.taken_back,
            reading.judged.dropped
        ));
        out.push((" (engine and model)".to_string(), both));
        out.push((" (model alone)".to_string(), score(&alone, &expected)));
    }
    Ok(out)
}

type Key = (String, String, Option<String>);

fn rule_class(rule: &str) -> &'static str {
    match rule {
        "SQLI-1" => "sqli",
        "XSS-1" => "xss",
        "RCE-1" => "rce",
        "PATH-1" => "path_traversal",
        "DESER-1" => "deserialization",
        "REDIR-1" => "open_redirect",
        "IDOR-1" => "idor",
        r if r.starts_with("BAC-") => "broken_access_control",
        _ => "context",
    }
}

fn score(plan: &Plan, expected: &Expected) -> AppScore {
    let mut out = AppScore::default();

    /* Candidates. */
    let mut fired: BTreeSet<Key> = BTreeSet::new();
    let mut fired_class: BTreeMap<Key, String> = BTreeMap::new();
    for endpoint in &plan.endpoints {
        let ep = format!("{} {}", endpoint.method.as_str(), endpoint.path);
        for candidate in &endpoint.candidates {
            /* The report does not show it, so it is not a hit. */
            if candidate.status == Status::Dismissed {
                continue;
            }
            let rule = match &candidate.origin {
                orange_core::plan::Origin::Graph { rule } => rule.clone(),
                /* A model does not know the rules for access by number. */
                orange_core::plan::Origin::Llm { rule, .. } => expected
                    .vulns
                    .iter()
                    .chain(&expected.safe)
                    .filter(|c| c.endpoint == ep && rule_class(&c.rule) == candidate.class.as_str())
                    .map(|c| c.rule.clone())
                    .next()
                    .unwrap_or_else(|| rule.clone()),
            };
            let key = (
                rule,
                ep.clone(),
                candidate.source.as_ref().map(|s| s.param.clone()),
            );
            fired_class.insert(key.clone(), candidate.class.as_str().to_string());
            fired.insert(key);
        }
    }
    let want: BTreeSet<Key> = expected
        .vulns
        .iter()
        .map(|v| (v.rule.clone(), v.endpoint.clone(), v.param.clone()))
        .collect();
    let is_safe = |key: &Key| {
        expected.safe.iter().any(|s| {
            s.rule == key.0 && s.endpoint == key.1 && (s.param.is_none() || s.param == key.2)
        })
    };
    let mut rules: BTreeMap<String, RuleScore> = BTreeMap::new();
    let mut classes: BTreeMap<String, RuleScore> = BTreeMap::new();
    let mut bump = |rule: &str, class: &str, f: &dyn Fn(&mut RuleScore)| {
        f(rules.entry(rule.to_string()).or_default());
        f(classes.entry(class.to_string()).or_default());
    };
    for key in &want {
        let class = fired_class
            .get(key)
            .map(String::as_str)
            .unwrap_or_else(|| rule_class(&key.0))
            .to_string();
        if fired.contains(key) {
            bump(&key.0, &class, &|s| {
                s.seeded += 1;
                s.found += 1;
            });
        } else {
            bump(&key.0, &class, &|s| {
                s.seeded += 1;
                s.missed += 1;
            });
            out.problems.push(format!(
                "missed {} on {} ({})",
                key.0,
                key.1,
                key.2.as_deref().unwrap_or("-")
            ));
        }
    }
    for key in fired.difference(&want) {
        let class = fired_class.get(key).cloned().unwrap_or_default();
        if is_safe(key) {
            bump(&key.0, &class, &|s| s.false_positives += 1);
            out.problems.push(format!(
                "{} on safe look-alike {} ({})",
                key.0,
                key.1,
                key.2.as_deref().unwrap_or("-")
            ));
        } else {
            bump(&key.0, &class, &|s| s.unlabelled += 1);
            out.problems.push(format!(
                "unlabelled {} on {} ({})",
                key.0,
                key.1,
                key.2.as_deref().unwrap_or("-")
            ));
        }
    }
    for score in rules.values_mut().chain(classes.values_mut()) {
        score.recall = ratio(score.found, score.seeded);
        score.precision = ratio(
            score.found,
            score.found + score.false_positives + score.unlabelled,
        );
    }
    out.rules = rules;
    out.classes = classes;

    /* Endpoints, parameters, auth. */
    let found: BTreeMap<(String, String), &orange_core::plan::Endpoint> = plan
        .endpoints
        .iter()
        .map(|e| ((e.method.as_str().to_string(), e.path.clone()), e))
        .collect();
    let want_eps: BTreeSet<(String, String)> = expected
        .endpoints
        .iter()
        .map(|e| (e.method.clone(), e.path.clone()))
        .collect();
    let hit_eps = want_eps.iter().filter(|k| found.contains_key(*k)).count();
    out.endpoint_recall = ratio(hit_eps, want_eps.len());
    out.endpoint_precision = ratio(hit_eps, found.len());
    for (method, path) in found.keys().filter(|k| !want_eps.contains(*k)) {
        out.problems.push(format!("no such page: {method} {path}"));
    }
    let (mut params_total, mut params_hit, mut auth_total, mut auth_hit) = (0, 0, 0, 0);
    for e in &expected.endpoints {
        let Some(endpoint) = found.get(&(e.method.clone(), e.path.clone())) else {
            params_total += e.params.len();
            out.problems
                .push(format!("page not found: {} {}", e.method, e.path));
            continue;
        };
        for p in &e.params {
            params_total += 1;
            let location = |l: orange_core::plan::ParamIn| {
                serde_json::to_value(l)
                    .ok()
                    .and_then(|v| v.as_str().map(String::from))
            };
            if endpoint.parameters.iter().any(|q| {
                q.name == p.name && location(q.location).as_deref() == Some(p.location.as_str())
            }) {
                params_hit += 1;
            } else {
                out.problems.push(format!(
                    "parameter not found: {} ({}) of {} {}",
                    p.name, p.location, e.method, e.path
                ));
            }
        }
        if let Some(auth) = &e.auth {
            auth_total += 1;
            if endpoint.auth.required == AuthRequired::Known(auth.required)
                && endpoint.auth.roles == auth.roles
            {
                auth_hit += 1;
            } else {
                out.problems.push(format!(
                    "who may open {} {}: {:?}, expected {:?}",
                    e.method, e.path, endpoint.auth.roles, auth.roles
                ));
            }
        }
    }
    out.param_recall = ratio(params_hit, params_total);
    out.auth_accuracy = ratio(auth_hit, auth_total);
    out
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 {
        1.0
    } else {
        /* Rounded to 4 places so the baseline file stays readable. */
        ((a as f64 / b as f64) * 10_000.0).round() / 10_000.0
    }
}

/// The table a person reads.
pub fn render(report: &Report) -> String {
    let mut text = String::new();
    for (app, score) in &report.apps {
        text.push_str(&format!(
            "{app}: endpoints recall {:.1}% precision {:.1}%, parameters recall {:.1}%, auth {:.1}%\n",
            score.endpoint_recall * 100.0,
            score.endpoint_precision * 100.0,
            score.param_recall * 100.0,
            score.auth_accuracy * 100.0
        ));
        text.push_str("  rule      seeded found missed fp unlabelled  recall precision\n");
        for (rule, s) in &score.rules {
            text.push_str(&format!(
                "  {rule:<9} {:>6} {:>5} {:>6} {:>2} {:>10}  {:>5.1}% {:>8.1}%\n",
                s.seeded,
                s.found,
                s.missed,
                s.false_positives,
                s.unlabelled,
                s.recall * 100.0,
                s.precision * 100.0
            ));
        }
        text.push_str("  class                  seeded found  recall precision\n");
        for (class, s) in &score.classes {
            text.push_str(&format!(
                "  {class:<22} {:>6} {:>5}  {:>5.1}% {:>8.1}%\n",
                s.seeded,
                s.found,
                s.recall * 100.0,
                s.precision * 100.0
            ));
        }
        for problem in &score.problems {
            text.push_str(&format!("  ! {problem}\n"));
        }
    }
    text
}

/// What got worse than the baseline (D57). Empty means the gate passes.
pub fn regressions(report: &Report, baseline: &Report) -> Vec<String> {
    let mut out = Vec::new();
    for (app, base) in &baseline.apps {
        let Some(now) = report.apps.get(app) else {
            out.push(format!("{app}: missing from this run"));
            continue;
        };
        for (rule, b) in &base.rules {
            let n = now.rules.get(rule).cloned().unwrap_or_default();
            if n.recall < b.recall {
                out.push(format!(
                    "{app} {rule}: recall {:.1}% < baseline {:.1}%",
                    n.recall * 100.0,
                    b.recall * 100.0
                ));
            }
            if n.precision < b.precision - REGRESSION_MARGIN {
                out.push(format!(
                    "{app} {rule}: precision {:.1}% < baseline {:.1}% by more than the margin",
                    n.precision * 100.0,
                    b.precision * 100.0
                ));
            }
        }
        for (name, n, b) in [
            ("endpoint recall", now.endpoint_recall, base.endpoint_recall),
            (
                "endpoint precision",
                now.endpoint_precision,
                base.endpoint_precision,
            ),
            ("parameter recall", now.param_recall, base.param_recall),
            ("auth accuracy", now.auth_accuracy, base.auth_accuracy),
        ] {
            if n < b {
                out.push(format!(
                    "{app}: {name} {:.1}% < baseline {:.1}%",
                    n * 100.0,
                    b * 100.0
                ));
            }
        }
    }
    out
}

pub fn read_baseline(path: &Path) -> Result<Report, EvalError> {
    let text = fs::read_to_string(path).map_err(|e| EvalError::Read {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    serde_json::from_str(&text).map_err(|e| EvalError::Read {
        path: path.to_path_buf(),
        message: e.to_string(),
    })
}

/// The baseline file: the report without the problem lines, pretty JSON.
pub fn baseline_text(report: &Report) -> String {
    let mut clean = report.clone();
    for app in clean.apps.values_mut() {
        app.problems.clear();
    }
    let mut text = serde_json::to_string_pretty(&clean).unwrap_or_default();
    text.push('\n');
    text
}
