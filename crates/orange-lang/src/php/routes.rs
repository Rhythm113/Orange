/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Turns the facts of every PHP file into routes (PLAN 8.1). For each PHP
 * file under the web root it follows what the file reaches (D24), decides
 * whether the file is an endpoint (D22, D16), which methods it answers
 * (D23) and which parameters each method takes (D25).
 *
 * Everything here is deterministic: files are visited in path order and
 * reach is breadth first, so parameter order and evidence lines are the
 * same on every run.
 */

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use orange_core::evidence::Loc;
use orange_core::ir::{Diagnostic, Route};
use orange_core::plan::{Body as PlanBody, Handler, HttpMethod, ParamIn, Parameter};

use super::facts::{
    Container, Ctx, DispatchTag, FileFacts, IncludeTarget, InputRef, MethodCheck, Read,
};
use crate::{Project, join_normalize, parent_dir};

/// Bodies visited for one endpoint before the walk stops with a warning.
const MAX_VISITS: usize = 20_000;

const PACK: &str = "php-plain";

/// One possible target of an include: the project path or why it could
/// not be found, and the dispatch index and value it belongs to, if any.
type Resolution = (Result<String, String>, Option<(usize, String)>);

/// Why a PHP file under the web root is not an endpoint (D22, D16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotEndpoint {
    HtaccessDenied,
    DirectAccessGuard,
    DispatchTarget,
    Partial,
    Library,
}

impl NotEndpoint {
    pub fn as_str(self) -> &'static str {
        match self {
            NotEndpoint::HtaccessDenied => "htaccess_denied",
            NotEndpoint::DirectAccessGuard => "direct_access_guard",
            NotEndpoint::DispatchTarget => "dispatch_target",
            NotEndpoint::Partial => "partial",
            NotEndpoint::Library => "library",
        }
    }
}

/// The verdict on one PHP file under the web root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRole {
    pub path: String,
    /// None when the file is an endpoint.
    pub not_endpoint: Option<NotEndpoint>,
}

/// What one entry file reaches.
#[derive(Debug, Default)]
struct Reach {
    /// Each read with its context merged along the way, and the file it
    /// is in.
    reads: Vec<(Read, usize)>,
    checks: Vec<MethodCheck>,
    /// The dispatch parameter and the values of each dispatch reached.
    dispatches: Vec<(InputRef, Vec<String>)>,
    output: bool,
    raw_body: Vec<Ctx>,
    /// Whole-array or non-literal-key reads, with their merged context.
    dynamic: Vec<(Container, Ctx)>,
    /// Files included, and whether through a dispatch branch.
    included: Vec<(String, bool)>,
}

struct Builder<'a> {
    facts: &'a [FileFacts],
    by_path: HashMap<&'a str, usize>,
    /// function name -> (file index, function index)
    functions: HashMap<&'a str, Vec<(usize, usize)>>,
    project: &'a Project<'a>,
    diagnostics: BTreeSet<Diagnostic>,
}

pub(crate) fn build(
    facts: &[FileFacts],
    project: &Project<'_>,
) -> (Vec<Route>, Vec<FileRole>, Vec<Diagnostic>) {
    let mut by_path = HashMap::new();
    let mut functions: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
    for (i, file) in facts.iter().enumerate() {
        by_path.insert(file.path.as_str(), i);
        for (j, function) in file.functions.iter().enumerate() {
            functions
                .entry(function.name.as_str())
                .or_default()
                .push((i, j));
        }
    }
    let mut builder = Builder {
        facts,
        by_path,
        functions,
        project,
        diagnostics: BTreeSet::new(),
    };

    let denied = denied_dirs(project);
    let candidates: Vec<usize> = facts
        .iter()
        .enumerate()
        .filter(|(_, f)| is_endpoint_extension(&f.path) && in_web_root(&f.path, project.web_root))
        .map(|(i, _)| i)
        .collect();

    /* Files a .htaccess denies or a guard blocks are settled without
     * following what they reach: nobody can request them, so their
     * includes and calls change no endpoint and would only add warnings.
     * On real projects (PLAN 8.4) that was most of the scan time and most
     * of the warnings. */
    let mut settled: HashMap<usize, NotEndpoint> = HashMap::new();
    let mut denied_count: BTreeMap<&str, usize> = BTreeMap::new();
    for &i in &candidates {
        let path = &facts[i].path;
        if let Some(dir) = denied
            .iter()
            .filter(|d| is_under(path, d))
            .max_by_key(|d| d.len())
        {
            settled.insert(i, NotEndpoint::HtaccessDenied);
            *denied_count.entry(dir.as_str()).or_default() += 1;
        } else if facts[i].direct_access_guard {
            settled.insert(i, NotEndpoint::DirectAccessGuard);
        }
    }

    let reaches: Vec<(usize, Reach)> = candidates
        .iter()
        .filter(|i| !settled.contains_key(i))
        .map(|&i| (i, builder.reach(i)))
        .collect();

    let dispatch_targets: HashSet<&str> = reaches
        .iter()
        .flat_map(|(_, r)| r.included.iter())
        .filter(|(_, through_dispatch)| *through_dispatch)
        .map(|(path, _)| path.as_str())
        .collect();
    let included_by_any = builder.included_by_any(&reaches);

    let mut roles: Vec<FileRole> = candidates
        .iter()
        .filter_map(|i| {
            settled.get(i).map(|&reason| FileRole {
                path: facts[*i].path.clone(),
                not_endpoint: Some(reason),
            })
        })
        .collect();
    let mut routes = Vec::new();
    for (index, reach) in &reaches {
        let file = &facts[*index];
        let not_endpoint = if dispatch_targets.contains(file.path.as_str()) {
            Some(NotEndpoint::DispatchTarget)
        } else if included_by_any.contains(file.path.as_str())
            && file.top.reads.is_empty()
            && file.top.dynamic_reads.is_empty()
        {
            Some(NotEndpoint::Partial)
        } else if reach.reads.is_empty()
            && reach.dynamic.is_empty()
            && !reach.output
            && reach.raw_body.is_empty()
        {
            Some(NotEndpoint::Library)
        } else {
            None
        };
        roles.push(FileRole {
            path: file.path.clone(),
            not_endpoint,
        });
        if not_endpoint.is_none() {
            routes.extend(builder.routes_for(*index, reach));
        }
    }

    /* One note per denied folder, not per file. */
    for (dir, count) in denied_count {
        let at = if dir.is_empty() {
            ".".to_string()
        } else {
            format!("{dir}/")
        };
        builder.diagnostics.insert(Diagnostic::note(
            at,
            format!("{count} PHP file(s) here are not endpoints: a .htaccess denies the folder (honoured on Apache only)"),
        ));
    }

    roles.sort_by(|a, b| a.path.cmp(&b.path));
    routes.sort_by(|a, b| (a.path.as_str(), a.method).cmp(&(b.path.as_str(), b.method)));
    (routes, roles, builder.diagnostics.into_iter().collect())
}

impl<'a> Builder<'a> {
    fn reach(&mut self, entry: usize) -> Reach {
        let entry_dir = parent_dir(&self.facts[entry].path).to_string();
        let closure = self.include_closure(entry, &entry_dir);
        let mut reach = Reach::default();
        let mut queue: VecDeque<(usize, Option<usize>, Ctx)> = VecDeque::new();
        let mut seen: HashSet<(usize, Option<usize>, Ctx)> = HashSet::new();
        queue.push_back((entry, None, Ctx::default()));
        seen.insert((entry, None, Ctx::default()));
        let mut visits = 0usize;

        while let Some((file, function, ctx)) = queue.pop_front() {
            visits += 1;
            if visits > MAX_VISITS {
                self.diagnostics.insert(Diagnostic::warning(
                    self.facts[entry].path.clone(),
                    format!("stopped following includes and calls after {MAX_VISITS} steps; parameters may be missing"),
                ));
                break;
            }
            let facts = &self.facts[file];
            let body = match function {
                None => &facts.top,
                Some(i) => &facts.functions[i].body,
            };

            for read in &body.reads {
                let mut read = read.clone();
                read.ctx = ctx.within(&read.ctx);
                reach.reads.push((read, file));
            }
            reach.checks.extend(body.method_checks.iter().cloned());
            for dispatch in &body.dispatches {
                reach
                    .dispatches
                    .push((dispatch.input.clone(), dispatch.values.clone()));
            }
            reach.output |= body.output;
            reach
                .raw_body
                .extend(body.raw_body.iter().map(|c| ctx.within(c)));
            for dynamic in &body.dynamic_reads {
                reach
                    .dynamic
                    .push((dynamic.container, ctx.within(&dynamic.ctx)));
                self.diagnostics.insert(Diagnostic::note(
                    format!("{}:{}", facts.path, dynamic.line),
                    "reads a whole request array, or one with a key that is not a literal; some parameters may be missing",
                ));
            }

            for include in &body.includes {
                let site = ctx.within(&include.ctx);
                for (resolved, dispatch) in self.resolve(&include.target, &facts.path, &entry_dir) {
                    match resolved {
                        Ok(path) => {
                            let mut inner = site.clone();
                            if let Some((index, value)) = dispatch {
                                inner.dispatch = Some(DispatchTag {
                                    file: facts.path.clone(),
                                    index,
                                    value,
                                });
                            }
                            reach
                                .included
                                .push((path.clone(), inner.dispatch.is_some()));
                            if let Some(&target) = self.by_path.get(path.as_str()) {
                                let key = (target, None, inner);
                                if seen.insert(key.clone()) {
                                    queue.push_back(key);
                                }
                            }
                        }
                        Err(message) => {
                            self.diagnostics.insert(Diagnostic::warning(
                                format!("{}:{}", facts.path, include.line),
                                message,
                            ));
                        }
                    }
                }
            }

            for call in &body.calls {
                let Some(definitions) = self.functions.get(call.name.as_str()) else {
                    continue;
                };
                let mut chosen: Vec<(usize, usize)> = definitions
                    .iter()
                    .copied()
                    .filter(|(f, _)| closure.contains(f))
                    .collect();
                if chosen.is_empty() && definitions.len() == 1 {
                    chosen = definitions.clone();
                }
                for (target_file, target_function) in chosen {
                    let key = (target_file, Some(target_function), ctx.within(&call.ctx));
                    if seen.insert(key.clone()) {
                        queue.push_back(key);
                    }
                }
            }
        }
        reach
    }

    /// Files an entry includes, directly or through other includes, used
    /// to choose among functions of the same name (D24).
    fn include_closure(&self, entry: usize, entry_dir: &str) -> HashSet<usize> {
        let mut seen = HashSet::from([entry]);
        let mut queue = VecDeque::from([entry]);
        while let Some(file) = queue.pop_front() {
            let facts = &self.facts[file];
            let bodies = std::iter::once(&facts.top).chain(facts.functions.iter().map(|f| &f.body));
            for body in bodies {
                for include in &body.includes {
                    for (resolved, _) in self.resolve(&include.target, &facts.path, entry_dir) {
                        if let Ok(path) = resolved
                            && let Some(&target) = self.by_path.get(path.as_str())
                            && seen.insert(target)
                        {
                            queue.push_back(target);
                        }
                    }
                }
            }
        }
        seen
    }

    /// Every file any PHP file includes, resolved from the includer's own
    /// folder, plus what the endpoints' reach found with the real entry
    /// folders. Used for the partial rule (D22).
    fn included_by_any(&self, reaches: &[(usize, Reach)]) -> HashSet<&'a str> {
        let mut set = HashSet::new();
        for facts in self.facts {
            let dir = parent_dir(&facts.path);
            let bodies = std::iter::once(&facts.top).chain(facts.functions.iter().map(|f| &f.body));
            for body in bodies {
                for include in &body.includes {
                    for (resolved, _) in self.resolve(&include.target, &facts.path, dir) {
                        if let Ok(path) = resolved
                            && let Some((&known, _)) = self.by_path.get_key_value(path.as_str())
                        {
                            set.insert(known);
                        }
                    }
                }
            }
        }
        for (_, reach) in reaches {
            for (path, _) in &reach.included {
                if let Some((&known, _)) = self.by_path.get_key_value(path.as_str()) {
                    set.insert(known);
                }
            }
        }
        set
    }

    /// The files an include can load. A dispatch include gives one entry
    /// per value, tagged with its dispatch index and value.
    fn resolve(&self, target: &IncludeTarget, including: &str, entry_dir: &str) -> Vec<Resolution> {
        match target {
            IncludeTarget::Dispatch { index, targets } => targets
                .iter()
                .map(|(value, t)| {
                    (
                        self.resolve_one(t, including, entry_dir),
                        Some((*index, value.clone())),
                    )
                })
                .collect(),
            other => vec![(self.resolve_one(other, including, entry_dir), None)],
        }
    }

    fn resolve_one(
        &self,
        target: &IncludeTarget,
        including: &str,
        entry_dir: &str,
    ) -> Result<String, String> {
        match target {
            IncludeTarget::Project(path) => {
                if self.project.all_paths.contains(path) {
                    Ok(path.clone())
                } else {
                    Err(format!("included file {path} does not exist"))
                }
            }
            IncludeTarget::Relative(path) => {
                /* PHP tries include_path ('.', the entry script's folder)
                 * first, then the including file's folder; ./ and ../
                 * paths only the former. */
                let mut dirs = vec![entry_dir];
                if !path.starts_with("./") && !path.starts_with("../") {
                    dirs.push(parent_dir(including));
                }
                dirs.into_iter()
                    .filter_map(|dir| join_normalize(dir, path))
                    .find(|candidate| self.project.all_paths.contains(candidate))
                    .ok_or_else(|| format!("include '{path}' could not be resolved"))
            }
            IncludeTarget::FromInput(input) => Err(format!(
                "include path is built from request parameter '{}' with no allowlist; its targets are unknown",
                input.key
            )),
            IncludeTarget::Unknown => {
                Err("include path is not a literal; its target is unknown".to_string())
            }
            IncludeTarget::Dispatch { .. } => Err("nested dispatch include".to_string()),
        }
    }

    fn routes_for(&self, entry: usize, reach: &Reach) -> Vec<Route> {
        let file = &self.facts[entry].path;
        let path = url_path(file, self.project.web_root);
        let mut values: HashMap<&InputRef, Vec<String>> = HashMap::new();
        for (input, list) in &reach.dispatches {
            let slot = values.entry(input).or_default();
            for value in list {
                if !slot.contains(value) {
                    slot.push(value.clone());
                }
            }
        }

        methods(reach)
            .into_iter()
            .map(|method| {
                let (params, body) = self.params_for(method, reach, &values);
                Route {
                    method,
                    path: path.clone(),
                    pack: PACK.to_string(),
                    handler: Handler {
                        file: file.clone(),
                        line: 1,
                        function: "<file>".to_string(),
                    },
                    params,
                    body,
                }
            })
            .collect()
    }

    fn params_for(
        &self,
        method: HttpMethod,
        reach: &Reach,
        values: &HashMap<&InputRef, Vec<String>>,
    ) -> (Vec<Parameter>, Option<PlanBody>) {
        let has_body = method_has_body(method);
        let mut order: Vec<(String, ParamIn)> = Vec::new();
        let mut merged: HashMap<(String, ParamIn), Parameter> = HashMap::new();

        for (read, file) in &reach.reads {
            let explicit = read.ctx.methods.as_ref();
            if explicit.is_some_and(|methods| !methods.contains(&method)) {
                continue;
            }
            let body_allowed = explicit.is_some() || has_body;
            let location = match read.input.container {
                Container::Query => ParamIn::Query,
                Container::Cookie => ParamIn::Cookie,
                Container::Header => ParamIn::Header,
                Container::Form if body_allowed => ParamIn::Form,
                Container::File if body_allowed => ParamIn::File,
                Container::Json if body_allowed => ParamIn::Json,
                Container::Request if has_body => ParamIn::Form,
                Container::Request => ParamIn::Query,
                Container::Form | Container::File | Container::Json => continue,
            };
            let optional = read.optional || read.ctx.dispatch.is_some();
            let key = (read.input.key.clone(), location);
            match merged.get_mut(&key) {
                Some(param) => {
                    param.required &= !optional;
                    if read.integer {
                        param.ty = "integer".to_string();
                    }
                }
                None => {
                    let Ok(evidence) = Loc::new(self.facts[*file].path.clone(), read.line) else {
                        continue;
                    };
                    let param_values = values.get(&read.input).cloned().unwrap_or_default();
                    order.push(key.clone());
                    merged.insert(
                        key,
                        Parameter {
                            name: read.input.key.clone(),
                            location,
                            ty: if read.integer { "integer" } else { "string" }.to_string(),
                            required: !optional,
                            values: param_values,
                            evidence,
                        },
                    );
                }
            }
        }

        let params: Vec<Parameter> = order
            .into_iter()
            .filter_map(|key| merged.remove(&key))
            .collect();
        let body_fields: Vec<&Parameter> = params
            .iter()
            .filter(|p| matches!(p.location, ParamIn::Form | ParamIn::File | ParamIn::Json))
            .collect();
        let raw_body = reach.raw_body.iter().any(|ctx| match &ctx.methods {
            Some(methods) => methods.contains(&method),
            None => has_body,
        });
        let body = if !body_fields.is_empty() {
            let content_type = if body_fields.iter().any(|p| p.location == ParamIn::File) {
                "multipart/form-data"
            } else if body_fields.iter().any(|p| p.location == ParamIn::Json) {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            Some(PlanBody {
                content_type: content_type.to_string(),
                fields: body_fields.iter().map(|p| p.name.clone()).collect(),
            })
        } else if raw_body {
            Some(PlanBody {
                content_type: "application/json".to_string(),
                fields: Vec::new(),
            })
        } else {
            /* A whole-array read of the body: a body exists, its fields
             * are not known. */
            let applies = |c: &Container, ctx: &Ctx| {
                let here = match &ctx.methods {
                    Some(methods) => methods.contains(&method),
                    None => has_body,
                };
                here && matches!(c, Container::Form | Container::File)
                    || here && has_body && *c == Container::Request
            };
            let dynamic: Vec<Container> = reach
                .dynamic
                .iter()
                .filter(|(c, ctx)| applies(c, ctx))
                .map(|(c, _)| *c)
                .collect();
            (!dynamic.is_empty()).then(|| PlanBody {
                content_type: if dynamic.contains(&Container::File) {
                    "multipart/form-data"
                } else {
                    "application/x-www-form-urlencoded"
                }
                .to_string(),
                fields: Vec::new(),
            })
        };
        (params, body)
    }
}

/// The methods an endpoint answers (D23).
fn methods(reach: &Reach) -> Vec<HttpMethod> {
    let mut negative = Vec::new();
    let mut positive = Vec::new();
    let mut switch = Vec::new();
    for check in &reach.checks {
        let (list, methods) = match check {
            MethodCheck::Negative(m) => (&mut negative, m),
            MethodCheck::Positive(m) => (&mut positive, m),
            MethodCheck::Switch(m) => (&mut switch, m),
        };
        for method in methods {
            if !list.contains(method) {
                list.push(*method);
            }
        }
    }

    let mut set: Vec<HttpMethod> = if !negative.is_empty() {
        negative
    } else if !switch.is_empty() && positive.is_empty() {
        switch
    } else if !positive.is_empty() || !switch.is_empty() {
        let mut all = positive;
        all.extend(switch);
        all.push(HttpMethod::Get);
        all
    } else {
        let mut all = vec![HttpMethod::Get];
        let is_body = |c: Container| {
            matches!(
                c,
                Container::Form | Container::File | Container::Json | Container::Request
            )
        };
        let posts = reach
            .reads
            .iter()
            .any(|(read, _)| is_body(read.input.container))
            || reach.dynamic.iter().any(|(c, _)| is_body(*c))
            || !reach.raw_body.is_empty();
        if posts {
            all.push(HttpMethod::Post);
        }
        all
    };
    set.sort();
    set.dedup();
    set
}

fn method_has_body(method: HttpMethod) -> bool {
    matches!(
        method,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch
    )
}

fn is_endpoint_extension(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("php"))
}

fn in_web_root(path: &str, web_root: &str) -> bool {
    web_root.is_empty() || is_under(path, web_root)
}

fn is_under(path: &str, dir: &str) -> bool {
    dir.is_empty()
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn url_path(file: &str, web_root: &str) -> String {
    let relative = if web_root.is_empty() {
        file
    } else {
        file.strip_prefix(web_root)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(file)
    };
    format!("/{relative}")
}

/// Folders inside the web root that a `.htaccess` denies (D22).
fn denied_dirs(project: &Project<'_>) -> Vec<String> {
    project
        .aux
        .iter()
        .filter(|f| f.path == ".htaccess" || f.path.ends_with("/.htaccess"))
        .filter(|f| {
            let dir = parent_dir(&f.path);
            project.web_root.is_empty()
                || dir == project.web_root
                || is_under(dir, project.web_root)
        })
        .filter(|f| {
            String::from_utf8_lossy(&f.source).lines().any(|line| {
                let line = line.trim().to_ascii_lowercase();
                let words: Vec<&str> = line.split_whitespace().collect();
                words == ["deny", "from", "all"] || words == ["require", "all", "denied"]
            })
        })
        .map(|f| parent_dir(&f.path).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_paths_start_at_the_web_root() {
        assert_eq!(url_path("public/api/x.php", "public"), "/api/x.php");
        assert_eq!(url_path("index.php", ""), "/index.php");
        assert!(in_web_root("public/a.php", "public"));
        assert!(!in_web_root("publicity/a.php", "public"));
        assert!(!in_web_root("inc/a.php", "public"));
        assert!(is_endpoint_extension("a/B.PHP"));
        assert!(!is_endpoint_extension("a/b.inc"));
    }
}
