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

use orange_core::config::GuardConfigKind;
use orange_core::evidence::Loc;
use orange_core::ir::{
    Bypass, CallEdge, CodeModel, Diagnostic, Flow, FunctionInfo, IncludeEdge, Route, RouteGuard,
    RouteSink,
};
use orange_core::plan::{
    Body as PlanBody, GuardKind, GuardScope, Handler, HttpMethod, ParamIn, Parameter,
};

use super::catalogue::PhpCatalogue;
use super::facts::{
    Active, Container, Ctx, DispatchTag, FileFacts, GuardRef, GuardSyntax, GuardTest,
    IncludeTarget, InputRef, MethodCheck, Read, Sink, SiteKind,
};
use crate::taint::engine::{Catalogue, Engine, FileId, FlowHit, FnId, Program};
use crate::taint::ir::{Container as TaintContainer, FunctionIr, Line, Stmt};
use crate::{Project, join_normalize, parent_dir};

/// A body of the project: file index and function index (None for the
/// file's top-level code).
type BodyId = (usize, Option<usize>);

/// One guard as written, before it is seen from a route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GuardDef {
    kind: GuardKind,
    roles: Vec<String>,
    at: Loc,
    enforced: bool,
}

/// A guard and how it is reached, in words.
type DefVia = (GuardDef, String);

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
    /// Every site visited that may be a guard, with its merged context.
    sites: Vec<(GuardRef, Ctx)>,
    /// Sinks with their merged context, file and function.
    sinks: Vec<(Sink, BodyId, Ctx)>,
    /// Pages included through a dispatch: path, include location, and the
    /// guard sites in force at the include (D39).
    dispatch_includes: Vec<(String, Loc, BTreeSet<GuardRef>)>,
    /// The entry's guard sites in force at its end (D41).
    end: Vec<Active>,
    /// The include closure, for resolving calls of guard sites.
    closure: HashSet<usize>,
    entry_dir: String,
}

struct Builder<'a> {
    facts: &'a [FileFacts],
    by_path: HashMap<&'a str, usize>,
    /// function name -> (file index, function index)
    functions: HashMap<&'a str, Vec<(usize, usize)>>,
    project: &'a Project<'a>,
    diagnostics: BTreeSet<Diagnostic>,
    /// Calls and includes as reach followed them, for the code model.
    call_edges: BTreeSet<(BodyId, BodyId, u32)>,
    include_edges: BTreeSet<(usize, Option<String>, u32)>,
    /// Each file's functions in the taint IR, for the engine (D52).
    function_irs: Vec<Vec<FunctionIr>>,
    /// Entries whose taint run hit its step limit.
    truncated: std::cell::RefCell<BTreeSet<String>>,
}

/// What the route builder returns.
pub(crate) struct Built {
    pub routes: Vec<Route>,
    pub roles: Vec<FileRole>,
    pub diagnostics: Vec<Diagnostic>,
    pub code_model: CodeModel,
}

pub(crate) fn build(facts: &[FileFacts], project: &Project<'_>) -> Built {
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
        call_edges: BTreeSet::new(),
        include_edges: BTreeSet::new(),
        function_irs: facts
            .iter()
            .map(|f| {
                f.functions
                    .iter()
                    .map(|d| FunctionIr {
                        name: d.name.clone(),
                        params: d.params.clone(),
                        body: d.ir.clone(),
                    })
                    .collect()
            })
            .collect(),
        truncated: std::cell::RefCell::new(BTreeSet::new()),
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
    /* D39: a page a front controller includes behind a guard, with no
     * guard of its own, is reachable directly and so an endpoint. */
    let mut bypasses: BTreeMap<&str, Bypass> = BTreeMap::new();
    for (index, reach) in &reaches {
        let front = url_path(&facts[*index].path, project.web_root);
        for (page, include_at, refs) in &reach.dispatch_includes {
            let guards: Vec<RouteGuard> = builder
                .resolve_refs(refs, None, reach)
                .into_iter()
                .filter(|(def, _)| def.enforced)
                .map(|(def, via)| route_guard(def, via, GuardScope::Branch))
                .collect();
            if guards.is_empty() || bypasses.contains_key(page.as_str()) {
                continue;
            }
            if let Some((&known, _)) = builder.by_path.get_key_value(page.as_str()) {
                bypasses.insert(
                    known,
                    Bypass {
                        front_controller: front.clone(),
                        include_at: include_at.clone(),
                        guards,
                    },
                );
            }
        }
    }

    let mut routes = Vec::new();
    for (index, reach) in &reaches {
        let file = &facts[*index];
        let own_guard = || {
            builder
                .resolve_actives(*index, None, &reach.end, None, reach)
                .iter()
                .any(|(def, _)| def.enforced)
        };
        let bypass = bypasses.get(file.path.as_str()).filter(|_| !own_guard());
        let not_endpoint = if dispatch_targets.contains(file.path.as_str()) && bypass.is_none() {
            Some(NotEndpoint::DispatchTarget)
        } else if bypass.is_some() {
            None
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
            routes.extend(builder.routes_for(*index, reach, bypass));
        }
    }

    for path in builder.truncated.borrow().clone() {
        builder.diagnostics.insert(Diagnostic::warning(
            path,
            "taint analysis stopped at its step limit; findings may be missing",
        ));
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
    let code_model = builder.code_model();
    Built {
        routes,
        roles,
        diagnostics: builder.diagnostics.into_iter().collect(),
        code_model,
    }
}

fn route_guard(def: GuardDef, via: String, scope: GuardScope) -> RouteGuard {
    RouteGuard {
        kind: def.kind,
        roles: def.roles,
        at: def.at,
        via,
        enforced: def.enforced,
        scope,
    }
}

fn applies(methods: Option<&Vec<HttpMethod>>, method: Option<HttpMethod>) -> bool {
    match (methods, method) {
        (Some(list), Some(m)) => list.contains(&m),
        _ => true,
    }
}

impl<'a> Builder<'a> {
    fn reach(&mut self, entry: usize) -> Reach {
        let entry_dir = parent_dir(&self.facts[entry].path).to_string();
        let closure = self.include_closure(entry, &entry_dir);
        let mut reach = Reach {
            end: self.facts[entry].top.end_active.clone(),
            closure: closure.clone(),
            entry_dir: entry_dir.clone(),
            ..Reach::default()
        };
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
            /* A fact's context: the context the body was reached in, plus
             * the guard sites of this body in force before the fact. */
            let local = |l: &Ctx| -> Ctx {
                let mut merged = ctx.within(l);
                merged.guards.extend(l.after.iter().map(|a| GuardRef {
                    file: index_u32(file),
                    function: function.map(index_u32),
                    site: a.site,
                    methods: a.methods.clone(),
                }));
                merged.after.clear();
                merged
            };

            for read in &body.reads {
                let mut read = read.clone();
                read.ctx = local(&read.ctx);
                reach.reads.push((read, file));
            }
            for (i, site) in body.sites.iter().enumerate() {
                reach.sites.push((
                    GuardRef {
                        file: index_u32(file),
                        function: function.map(index_u32),
                        site: index_u32(i),
                        methods: None,
                    },
                    local(&site.ctx),
                ));
            }
            for sink in &body.sinks {
                reach
                    .sinks
                    .push((sink.clone(), (file, function), local(&sink.ctx)));
            }
            reach.checks.extend(body.method_checks.iter().cloned());
            for dispatch in &body.dispatches {
                reach
                    .dispatches
                    .push((dispatch.input.clone(), dispatch.values.clone()));
            }
            reach.output |= body.output;
            reach.raw_body.extend(body.raw_body.iter().map(&local));
            for dynamic in &body.dynamic_reads {
                reach.dynamic.push((dynamic.container, local(&dynamic.ctx)));
                self.diagnostics.insert(Diagnostic::note(
                    format!("{}:{}", facts.path, dynamic.line),
                    "reads a whole request array, or one with a key that is not a literal; some parameters may be missing",
                ));
            }

            for include in &body.includes {
                let site = local(&include.ctx);
                for (resolved, dispatch) in self.resolve(&include.target, &facts.path, &entry_dir) {
                    self.include_edges.insert((
                        file,
                        resolved.as_ref().ok().cloned(),
                        include.line,
                    ));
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
                            /* A page included from a dispatch branch, by a
                             * switch case or an array map (D39). */
                            if inner.dispatch.is_some()
                                && let Ok(at) = Loc::new(facts.path.clone(), include.line)
                            {
                                reach.dispatch_includes.push((
                                    path.clone(),
                                    at,
                                    site.guards.clone(),
                                ));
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
                for (target_file, target_function) in self.resolve_call(&call.name, &closure) {
                    self.call_edges.insert((
                        (file, function),
                        (target_file, Some(target_function)),
                        call.line,
                    ));
                    let key = (target_file, Some(target_function), local(&call.ctx));
                    if seen.insert(key.clone()) {
                        queue.push_back(key);
                    }
                }
            }
        }
        reach
    }

    /// The functions a call can run (D24): those defined in a file the
    /// entry includes, or else the only function of that name.
    fn resolve_call(&self, name: &str, closure: &HashSet<usize>) -> Vec<(usize, usize)> {
        let Some(definitions) = self.functions.get(name) else {
            return Vec::new();
        };
        let chosen: Vec<(usize, usize)> = definitions
            .iter()
            .copied()
            .filter(|(f, _)| closure.contains(f))
            .collect();
        if chosen.is_empty() && definitions.len() == 1 {
            definitions.clone()
        } else {
            chosen
        }
    }

    /// The guards that guard sites establish, for one method (None: any).
    fn resolve_refs(
        &self,
        refs: &BTreeSet<GuardRef>,
        method: Option<HttpMethod>,
        reach: &Reach,
    ) -> Vec<DefVia> {
        let mut out: Vec<DefVia> = Vec::new();
        for r in refs.iter().filter(|r| applies(r.methods.as_ref(), method)) {
            for item in self.site_defs(
                r.file as usize,
                r.function.map(|f| f as usize),
                r.site as usize,
                reach,
                &mut Vec::new(),
            ) {
                if !out.iter().any(|(d, _)| d == &item.0) {
                    out.push(item);
                }
            }
        }
        out
    }

    fn resolve_actives(
        &self,
        file: usize,
        function: Option<usize>,
        actives: &[Active],
        method: Option<HttpMethod>,
        reach: &Reach,
    ) -> Vec<DefVia> {
        let refs: BTreeSet<GuardRef> = actives
            .iter()
            .map(|a| GuardRef {
                file: index_u32(file),
                function: function.map(index_u32),
                site: a.site,
                methods: a.methods.clone(),
            })
            .collect();
        self.resolve_refs(&refs, method, reach)
    }

    /// The guards one site establishes, followed through calls and
    /// includes (D42). `stack` stops recursion through cycles.
    fn site_defs(
        &self,
        file: usize,
        function: Option<usize>,
        site: usize,
        reach: &Reach,
        stack: &mut Vec<BodyId>,
    ) -> Vec<DefVia> {
        let facts = &self.facts[file];
        let body = body_of(facts, function);
        let Some(site) = body.sites.get(site) else {
            return Vec::new();
        };
        let Ok(here) = Loc::new(facts.path.clone(), site.line) else {
            return Vec::new();
        };
        match &site.kind {
            SiteKind::Guard(syntax) => {
                let place = match function {
                    Some(i) => format!("check in {}()", facts.functions[i].name),
                    None => format!("check in {}", facts.path),
                };
                self.guard_defs(syntax, here, reach)
                    .into_iter()
                    .map(|def| (def, place.clone()))
                    .collect()
            }
            SiteKind::Call(name) => {
                let via = format!("{name}() called at {here}");
                if let Some(config) = self.project.config.guard_for(name) {
                    let at = self.function_loc(name, reach).unwrap_or(here);
                    let def = GuardDef {
                        kind: match config.kind {
                            GuardConfigKind::Authn => GuardKind::Authn,
                            GuardConfigKind::Role => GuardKind::Role,
                        },
                        roles: sorted(config.roles.clone()),
                        at,
                        enforced: true,
                    };
                    return vec![(def, format!("{via} (orange.toml)"))];
                }
                let mut out = Vec::new();
                for (target_file, target_function) in self.resolve_call(name, &reach.closure) {
                    let id = (target_file, Some(target_function));
                    if stack.contains(&id) || stack.len() >= MAX_GUARD_DEPTH {
                        continue;
                    }
                    stack.push(id);
                    for (def, _) in self.summary(target_file, Some(target_function), reach, stack) {
                        out.push((def, via.clone()));
                    }
                    stack.pop();
                }
                out
            }
            SiteKind::Include(index) => {
                let Some(include) = body.includes.get(*index) else {
                    return Vec::new();
                };
                if matches!(include.target, IncludeTarget::Dispatch { .. }) {
                    return Vec::new();
                }
                let mut out = Vec::new();
                for (resolved, _) in self.resolve(&include.target, &facts.path, &reach.entry_dir) {
                    let Ok(path) = resolved else { continue };
                    let Some(&target) = self.by_path.get(path.as_str()) else {
                        continue;
                    };
                    let id = (target, None);
                    if stack.contains(&id) || stack.len() >= MAX_GUARD_DEPTH {
                        continue;
                    }
                    stack.push(id);
                    for (def, _) in self.summary(target, None, reach, stack) {
                        out.push((def, format!("include of {path} at {here}")));
                    }
                    stack.pop();
                }
                out
            }
        }
    }

    /// The guards a body establishes on every path to its end, for every
    /// method: what calling or including it guarantees (D42).
    fn summary(
        &self,
        file: usize,
        function: Option<usize>,
        reach: &Reach,
        stack: &mut Vec<BodyId>,
    ) -> Vec<DefVia> {
        let body = body_of(&self.facts[file], function);
        body.end_active
            .iter()
            .filter(|a| a.methods.is_none())
            .flat_map(|a| self.site_defs(file, function, a.site as usize, reach, stack))
            .collect()
    }

    /// The guards an `if` stands for (D42), one per test it makes.
    fn guard_defs(&self, syntax: &GuardSyntax, at: Loc, reach: &Reach) -> Vec<GuardDef> {
        let mut kinds: Vec<(GuardKind, Vec<String>)> = Vec::new();
        let mut push = |kind: GuardKind, roles: Vec<String>| {
            let item = (kind, sorted(roles));
            if !kinds.contains(&item) {
                kinds.push(item);
            }
        };
        for test in &syntax.tests {
            match test {
                GuardTest::Authn => push(GuardKind::Authn, Vec::new()),
                GuardTest::Role(roles) => push(GuardKind::Role, roles.clone()),
                GuardTest::ApiKey(input) => {
                    push(GuardKind::ApiKey, vec![format!("api_key:{}", input.key)])
                }
                GuardTest::Unknown => push(GuardKind::Unknown, Vec::new()),
                GuardTest::Predicate(name) => {
                    if let Some(config) = self.project.config.guard_for(name) {
                        match config.kind {
                            GuardConfigKind::Authn => push(GuardKind::Authn, Vec::new()),
                            GuardConfigKind::Role => push(GuardKind::Role, config.roles.clone()),
                        }
                        continue;
                    }
                    let returns: Vec<&GuardTest> = self
                        .resolve_call(name, &reach.closure)
                        .into_iter()
                        .flat_map(|(f, i)| self.facts[f].functions[i].body.returns.iter())
                        .filter(|t| !matches!(t, GuardTest::Predicate(_) | GuardTest::Unknown))
                        .collect();
                    if returns.is_empty() {
                        if syntax.ends && syntax.denies {
                            push(GuardKind::Unknown, Vec::new());
                        }
                        continue;
                    }
                    for t in returns {
                        match t {
                            GuardTest::Authn => push(GuardKind::Authn, Vec::new()),
                            GuardTest::Role(roles) => push(GuardKind::Role, roles.clone()),
                            GuardTest::ApiKey(input) => {
                                push(GuardKind::ApiKey, vec![format!("api_key:{}", input.key)])
                            }
                            GuardTest::Predicate(_) | GuardTest::Unknown => {}
                        }
                    }
                }
            }
        }
        kinds
            .into_iter()
            .map(|(kind, roles)| GuardDef {
                kind,
                roles,
                at: at.clone(),
                enforced: syntax.ends,
            })
            .collect()
    }

    /// Where a function is defined, for a guard named in `orange.toml`.
    fn function_loc(&self, name: &str, reach: &Reach) -> Option<Loc> {
        let (file, index) = *self.resolve_call(name, &reach.closure).first()?;
        let facts = &self.facts[file];
        Loc::new(facts.path.clone(), facts.functions[index].line).ok()
    }

    /// Every guard that runs for one method, once per guard (PLAN 5.4):
    /// those in force at the end of the handler first (handler_entry),
    /// then those that cover part of it (branch).
    fn route_guards(&self, entry: usize, reach: &Reach, method: HttpMethod) -> Vec<RouteGuard> {
        let mut out: Vec<RouteGuard> = Vec::new();
        let add = |def: GuardDef, via: String, scope: GuardScope, out: &mut Vec<RouteGuard>| {
            let seen = out.iter().any(|g| {
                g.kind == def.kind
                    && g.roles == def.roles
                    && g.at == def.at
                    && g.enforced == def.enforced
            });
            if !seen {
                out.push(route_guard(def, via, scope));
            }
        };
        for (def, via) in self.resolve_actives(entry, None, &reach.end, Some(method), reach) {
            add(def, via, GuardScope::HandlerEntry, &mut out);
        }
        for (r, ctx) in &reach.sites {
            if !applies(ctx.methods.as_ref(), Some(method)) {
                continue;
            }
            for (def, via) in self.site_defs(
                r.file as usize,
                r.function.map(|f| f as usize),
                r.site as usize,
                reach,
                &mut Vec::new(),
            ) {
                add(def, via, GuardScope::Branch, &mut out);
            }
        }
        out
    }

    /// Runs the taint engine from an entry file (D52). The run is the
    /// same for every method; flows carry the methods they are limited to.
    fn taint(&self, entry: usize, reach: &Reach) -> Vec<FlowHit> {
        let program = TaintProgram {
            builder: self,
            reach,
            catalogue: PhpCatalogue,
        };
        let mut engine = Engine::new(&program);
        let hits = engine.run(entry);
        if engine.truncated {
            /* The flows found so far are kept; build() reports the file. */
            self.truncated
                .borrow_mut()
                .insert(self.facts[entry].path.clone());
        }
        hits
    }

    /// The code model for the graph dump (PLAN 5.2, 5.3).
    fn code_model(&self) -> CodeModel {
        let mut functions = Vec::new();
        let mut index: HashMap<BodyId, usize> = HashMap::new();
        for (i, file) in self.facts.iter().enumerate() {
            index.insert((i, None), functions.len());
            functions.push(FunctionInfo {
                file: file.path.clone(),
                name: "<file>".to_string(),
                line: 1,
            });
            for (j, function) in file.functions.iter().enumerate() {
                index.insert((i, Some(j)), functions.len());
                functions.push(FunctionInfo {
                    file: file.path.clone(),
                    name: function.name.clone(),
                    line: function.line,
                });
            }
        }
        let calls = self
            .call_edges
            .iter()
            .filter_map(|(from, to, line)| {
                Some(CallEdge {
                    from: *index.get(from)?,
                    to: *index.get(to)?,
                    line: *line,
                })
            })
            .collect();
        let includes = self
            .include_edges
            .iter()
            .map(|(from, to, line)| IncludeEdge {
                from_file: self.facts[*from].path.clone(),
                to_file: to.clone(),
                line: *line,
            })
            .collect();
        CodeModel {
            functions,
            calls,
            includes,
        }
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

    fn routes_for(&self, entry: usize, reach: &Reach, bypass: Option<&Bypass>) -> Vec<Route> {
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

        let hits = self.taint(entry, reach);
        methods(reach)
            .into_iter()
            .map(|method| {
                let (params, body) = self.params_for(method, reach, &values);
                let guards = self.route_guards(entry, reach, method);
                let sinks = self.route_sinks(reach, method, &guards);
                let flows = route_flows(&hits, method);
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
                    guards,
                    sinks,
                    bypass: bypass.cloned(),
                    flows,
                }
            })
            .collect()
    }

    /// The sinks reached for one method, each with the enforced guards
    /// that run before it on every path (D41), as indexes into `guards`.
    fn route_sinks(
        &self,
        reach: &Reach,
        method: HttpMethod,
        guards: &[RouteGuard],
    ) -> Vec<RouteSink> {
        let mut out: Vec<RouteSink> = Vec::new();
        for (sink, (file, function), ctx) in &reach.sinks {
            if !applies(ctx.methods.as_ref(), Some(method)) {
                continue;
            }
            let facts = &self.facts[*file];
            let Ok(at) = Loc::new(facts.path.clone(), sink.line) else {
                continue;
            };
            let protecting = self.resolve_refs(&ctx.guards, Some(method), reach);
            let mut guarded_by: Vec<usize> = protecting
                .iter()
                .filter(|(def, _)| def.enforced)
                .filter_map(|(def, _)| {
                    guards.iter().position(|g| {
                        g.kind == def.kind && g.roles == def.roles && g.at == def.at && g.enforced
                    })
                })
                .collect();
            guarded_by.sort_unstable();
            guarded_by.dedup();
            let item = RouteSink {
                kind: sink.kind,
                callee: sink.callee.clone(),
                at,
                function: match function {
                    Some(i) => facts.functions[*i].name.clone(),
                    None => "<file>".to_string(),
                },
                state_changing: sink.state_changing,
                guarded_by,
            };
            /* The same sink reached on two paths keeps the weakest
             * protection: an unguarded path is what matters. */
            match out
                .iter_mut()
                .find(|s| s.at == item.at && s.callee == item.callee)
            {
                Some(existing) => existing.guarded_by.retain(|g| item.guarded_by.contains(g)),
                None => out.push(item),
            }
        }
        out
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

/// The engine's view of the project for one entry (D52): its include
/// closure decides which functions a call runs and where includes go.
struct TaintProgram<'b, 'a> {
    builder: &'b Builder<'a>,
    reach: &'b Reach,
    catalogue: PhpCatalogue,
}

impl Program for TaintProgram<'_, '_> {
    fn catalogue(&self) -> &dyn Catalogue {
        &self.catalogue
    }

    fn file_path(&self, file: FileId) -> &str {
        &self.builder.facts[file].path
    }

    fn file_top(&self, file: FileId) -> &[Stmt] {
        &self.builder.facts[file].top_ir
    }

    fn function(&self, id: FnId) -> &FunctionIr {
        &self.builder.function_irs[id.0][id.1]
    }

    fn resolve_call(&self, name: &str) -> Vec<FnId> {
        self.builder.resolve_call(name, &self.reach.closure)
    }

    fn resolve_include(
        &self,
        file: FileId,
        function: Option<usize>,
        line: Line,
        nth: u32,
    ) -> Vec<FileId> {
        let facts = &self.builder.facts[file];
        let body = body_of(facts, function);
        let Some(include) = body
            .includes
            .iter()
            .filter(|i| i.line == line)
            .nth(nth as usize)
        else {
            return Vec::new();
        };
        self.builder
            .resolve(&include.target, &facts.path, &self.reach.entry_dir)
            .into_iter()
            .filter_map(|(resolved, _)| resolved.ok())
            .filter_map(|path| self.builder.by_path.get(path.as_str()).copied())
            .collect()
    }
}

/// The engine's flows for one method: limited to it, with the source
/// mapped to a parameter location as D25 does for parameters.
fn route_flows(hits: &[FlowHit], method: HttpMethod) -> Vec<Flow> {
    let has_body = method_has_body(method);
    let mut out: Vec<Flow> = Vec::new();
    for hit in hits {
        if !applies(hit.methods.as_ref(), Some(method)) {
            continue;
        }
        let explicit = hit.methods.is_some();
        let body_allowed = explicit || has_body;
        let location = match hit.container {
            TaintContainer::Query => ParamIn::Query,
            TaintContainer::Cookie => ParamIn::Cookie,
            TaintContainer::Header => ParamIn::Header,
            TaintContainer::Form if body_allowed => ParamIn::Form,
            TaintContainer::File if body_allowed => ParamIn::File,
            TaintContainer::Json if body_allowed => ParamIn::Json,
            TaintContainer::Request if has_body => ParamIn::Form,
            TaintContainer::Request => ParamIn::Query,
            TaintContainer::Form | TaintContainer::File | TaintContainer::Json => continue,
        };
        let (Ok(at), Ok(source_at)) = (
            Loc::new(hit.file.clone(), hit.line),
            Loc::new(hit.source_file.clone(), hit.source_line),
        ) else {
            continue;
        };
        let flow = Flow {
            sink: hit.sink,
            callee: hit.callee.clone(),
            at,
            function: hit.function.clone(),
            context: hit.context.clone(),
            param: hit.key.clone(),
            location,
            source_at,
            sanitizers: hit
                .sanitizers
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            covered: hit.covered,
            unresolved: hit.unresolved.clone(),
            hops: hit
                .hops
                .iter()
                .filter_map(|(file, line, note)| {
                    Loc::new(file.clone(), *line)
                        .ok()
                        .map(|l| (l, note.clone()))
                })
                .collect(),
            injectable: hit.injectable,
            lookup: hit.lookup,
            owner_filter: hit.owner_filter,
        };
        /* The same value at the same sink from two paths: keep the worst
         * (uncovered before covered, resolved before unresolved). */
        let same = out.iter_mut().find(|f| {
            f.at == flow.at
                && f.callee == flow.callee
                && f.param == flow.param
                && f.location == flow.location
                && f.context == flow.context
                && f.injectable == flow.injectable
        });
        match same {
            Some(existing) => {
                let worse = (existing.covered && !flow.covered)
                    || (existing.unresolved.is_some()
                        && flow.unresolved.is_none()
                        && !flow.covered);
                if worse {
                    *existing = flow;
                } else if existing.lookup && !flow.owner_filter {
                    existing.owner_filter &= flow.owner_filter;
                }
            }
            None => out.push(flow),
        }
    }
    out
}

/// How deep guard summaries follow calls and includes.
const MAX_GUARD_DEPTH: usize = 32;

fn index_u32(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

fn body_of(facts: &FileFacts, function: Option<usize>) -> &super::facts::Body {
    match function {
        Some(i) => &facts.functions[i].body,
        None => &facts.top,
    }
}

fn sorted(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list.dedup();
    list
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
