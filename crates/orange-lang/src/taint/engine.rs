/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The taint interpreter (D52). A value's taint is a set of labels; a label
 * says where the value came from (a request parameter, the session, or a
 * function parameter while a summary is built), which sanitizers it went
 * through, the literal text before it in the string it was put into (for
 * the sink's context, D54), and a short path of hops for the evidence.
 *
 * Statements run in order. An `if` runs both branches and joins them; a
 * branch that ends the request is dropped. Loops run twice and join. A
 * switch joins its cases. Includes run inline in the same scope. A call to
 * a user function applies that function's summary, built once per route
 * run with the parameters as symbolic labels and reused at every call.
 */

use std::collections::{BTreeMap, BTreeSet, HashMap};

use orange_core::plan::{HttpMethod, SinkKind};

use super::ir::{Callee, Container, Expr, FunctionIr, Line, Sanitizer, Stmt};

pub type FileId = usize;
/// A function: file and index within the file.
pub type FnId = (usize, usize);

/// Labels kept per value; more are dropped (the first ones stay).
const MAX_LABELS: usize = 32;
/// Hops kept per label for the evidence path.
const MAX_HOPS: usize = 6;
/// Literal text kept before a value, for its context.
const MAX_PREFIX: usize = 240;
/// Output text kept, for the context of the next value written.
const MAX_TAIL: usize = 400;
/// Statements run for one route before the run stops (reported).
const MAX_STEPS: usize = 400_000;
/// How deep includes nest.
const MAX_INCLUDE_DEPTH: usize = 24;

/// Which arguments a catalogued call reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkArg {
    Index(usize),
    Last,
    /// Every argument from this index on.
    From(usize),
}

/// What a known call does with its arguments (D53, D54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    /// A known function whose result carries its arguments.
    Propagate,
    /// A known function whose result carries no input (count, md5).
    Clean,
    Sanitize(Sanitizer, usize),
    Sink(SinkKind, SinkArg),
    /// Writes its arguments to the response (printf).
    Output(SinkArg),
    /// `header()`: redirects and content types.
    Header,
    /// Bound statement parameters: an object lookup for IDOR-1 (D56).
    Lookup(SinkArg),
    /// Not a known function and not defined in the project.
    Unknown,
}

pub trait Catalogue {
    fn function(&self, name: &str) -> CallKind;
    fn method(&self, name: &str) -> CallKind;
}

/// What the engine needs from a pack.
pub trait Program {
    fn catalogue(&self) -> &dyn Catalogue;
    fn file_path(&self, file: FileId) -> &str;
    fn file_top(&self, file: FileId) -> &[Stmt];
    fn function(&self, id: FnId) -> &FunctionIr;
    /// The user functions a call by name can run.
    fn resolve_call(&self, name: &str) -> Vec<FnId>;
    /// The files the `nth` include on `line` of a body can load.
    fn resolve_include(
        &self,
        file: FileId,
        function: Option<usize>,
        line: Line,
        nth: u32,
    ) -> Vec<FileId>;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Source {
        container: Container,
        key: String,
        file: String,
        line: Line,
    },
    Session,
    Param(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Label {
    origin: Origin,
    sanitizers: BTreeSet<Sanitizer>,
    hops: Vec<(String, Line, String)>,
    /// A function on the path that Orange cannot see into (PLAN 5.7).
    unknown: Option<String>,
    /// Literal text before the value in the string it was put into.
    prefix: String,
}

type Taint = BTreeSet<Label>;

fn insert(taint: &mut Taint, label: Label) {
    if taint.len() < MAX_LABELS || taint.contains(&label) {
        taint.insert(label);
    }
}

fn union(into: &mut Taint, from: Taint) {
    for label in from {
        insert(into, label);
    }
}

fn tail(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Exit,
    Return,
}

#[derive(Debug, Clone, Default)]
struct State {
    env: BTreeMap<String, Taint>,
    ended: Option<End>,
    /// The response so far, as far as it is literal.
    tail: String,
    /// False once a non-HTML Content-Type was set.
    not_html: bool,
    ret: Taint,
}

fn join(a: State, b: State) -> State {
    let mut ret = a.ret.clone();
    union(&mut ret, b.ret.clone());
    let mut out = match (a.ended, b.ended) {
        (Some(_), Some(_)) => a,
        (Some(_), None) => b,
        (None, Some(_)) => a,
        (None, None) => {
            let mut env = a.env;
            for (k, v) in b.env {
                union(env.entry(k).or_default(), v);
            }
            State {
                env,
                ended: None,
                tail: b.tail,
                not_html: a.not_html && b.not_html,
                ret: Taint::new(),
            }
        }
    };
    out.ret = ret;
    out
}

#[derive(Debug, Clone)]
struct Frame {
    file: FileId,
    function: Option<usize>,
    name: String,
    methods: Option<Vec<HttpMethod>>,
    includes: Vec<FileId>,
}

/// A sink reached, before its labels are turned into flows.
#[derive(Debug, Clone)]
struct RawHit {
    kind: SinkKind,
    callee: String,
    file: String,
    line: Line,
    function: String,
    /// Output text before the value (html output only).
    tail: String,
    labels: Taint,
    methods: Option<Vec<HttpMethod>>,
    /// A real sink (not only a lookup).
    injectable: bool,
    /// An object lookup (D56).
    lookup: bool,
    /// For redirects: only labels that start the target count.
    redirect: bool,
}

#[derive(Debug, Clone, Default)]
struct Summary {
    ret: Taint,
    hits: Vec<RawHit>,
}

/// One flow from a request value to a sink, for one route run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowHit {
    pub sink: SinkKind,
    pub callee: String,
    pub file: String,
    pub line: Line,
    pub function: String,
    pub context: String,
    pub container: Container,
    /// `*` when the name is unknown (D50).
    pub key: String,
    pub source_file: String,
    pub source_line: Line,
    pub sanitizers: Vec<Sanitizer>,
    /// A sanitizer covers this sink in this context.
    pub covered: bool,
    pub unresolved: Option<String>,
    pub hops: Vec<(String, Line, String)>,
    pub methods: Option<Vec<HttpMethod>>,
    pub injectable: bool,
    pub lookup: bool,
    /// A session value reaches the same call (D56).
    pub owner_filter: bool,
}

pub struct Engine<'p> {
    program: &'p dyn Program,
    summaries: HashMap<FnId, Summary>,
    in_progress: Vec<FnId>,
    steps: usize,
    /// True when the run hit MAX_STEPS.
    pub truncated: bool,
}

impl std::fmt::Debug for Engine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("summaries", &self.summaries.len())
            .finish()
    }
}

impl<'p> Engine<'p> {
    pub fn new(program: &'p dyn Program) -> Self {
        Engine {
            program,
            summaries: HashMap::new(),
            in_progress: Vec::new(),
            steps: 0,
            truncated: false,
        }
    }

    /// Runs one entry file's top-level code and returns its flows.
    pub fn run(&mut self, entry: FileId) -> Vec<FlowHit> {
        let frame = Frame {
            file: entry,
            function: None,
            name: "<file>".to_string(),
            methods: None,
            includes: vec![entry],
        };
        let mut state = State::default();
        let mut out = Vec::new();
        let program = self.program;
        let body = program.file_top(entry);
        self.exec(body, &mut state, &frame, &mut out);
        let mut flows: Vec<FlowHit> = Vec::new();
        for hit in out {
            for flow in to_flows(&hit) {
                if !flows.contains(&flow) {
                    flows.push(flow);
                }
            }
        }
        flows
    }

    fn exec(&mut self, stmts: &[Stmt], st: &mut State, fr: &Frame, out: &mut Vec<RawHit>) {
        for stmt in stmts {
            if st.ended.is_some() {
                return;
            }
            self.steps += 1;
            if self.steps > MAX_STEPS {
                self.truncated = true;
                st.ended = Some(End::Exit);
                return;
            }
            match stmt {
                Stmt::Assign {
                    target,
                    value,
                    line,
                } => {
                    let t = self.eval(value, st, fr, out);
                    let t = with_hop(t, self.path(fr), *line, &format!("assigned to ${target}"));
                    st.env.insert(target.clone(), t);
                }
                Stmt::AssignAdd {
                    target,
                    value,
                    line,
                } => {
                    let t = self.eval(value, st, fr, out);
                    let t = with_hop(t, self.path(fr), *line, &format!("added to ${target}"));
                    union(st.env.entry(target.clone()).or_default(), t);
                }
                Stmt::Eval { expr, .. } => {
                    self.eval(expr, st, fr, out);
                }
                Stmt::Echo { parts, line } => {
                    for part in parts {
                        match part {
                            Expr::Lit(text) => st.tail = tail(&(st.tail.clone() + text), MAX_TAIL),
                            other => {
                                let t = self.eval(other, st, fr, out);
                                if !t.is_empty() && !st.not_html {
                                    out.push(self.hit(
                                        SinkKind::HtmlOutput,
                                        "echo",
                                        *line,
                                        fr,
                                        st.tail.clone(),
                                        t,
                                    ));
                                }
                                st.tail = tail(&(st.tail.clone() + "X"), MAX_TAIL);
                            }
                        }
                    }
                }
                Stmt::Text(text) => st.tail = tail(&(st.tail.clone() + text), MAX_TAIL),
                Stmt::Return { value, .. } => {
                    if let Some(value) = value {
                        let t = self.eval(value, st, fr, out);
                        union(&mut st.ret, t);
                    }
                    st.ended = Some(End::Return);
                }
                Stmt::If {
                    cond,
                    then,
                    els,
                    methods,
                    validates,
                } => {
                    self.eval(cond, st, fr, out);
                    let mut a = st.clone();
                    let mut then_frame = fr.clone();
                    if methods.is_some() {
                        then_frame.methods = methods.clone();
                    }
                    self.exec(then, &mut a, &then_frame, out);
                    let mut b = st.clone();
                    self.exec(els, &mut b, fr, out);
                    if a.ended.is_some() {
                        for (var, sanitizer) in validates {
                            if let Some(t) = b.env.get(var).cloned() {
                                b.env.insert(var.clone(), with_sanitizer(t, *sanitizer));
                            }
                        }
                    }
                    let ret = st.ret.clone();
                    *st = join(a, b);
                    union(&mut st.ret, ret);
                }
                Stmt::Loop { bind, body } => {
                    for (var, value) in bind {
                        let t = self.eval(value, st, fr, out);
                        union(st.env.entry(var.clone()).or_default(), t);
                    }
                    let mut current = st.clone();
                    for _ in 0..2 {
                        let mut round = current.clone();
                        self.exec(body, &mut round, fr, out);
                        let ret = round.ret.clone();
                        if round.ended == Some(End::Exit) || round.ended == Some(End::Return) {
                            union(&mut current.ret, ret);
                            continue;
                        }
                        current = join(current, round);
                    }
                    current.ended = None;
                    *st = current;
                }
                Stmt::Switch {
                    subject,
                    cases,
                    exhaustive,
                } => {
                    self.eval(subject, st, fr, out);
                    let mut joined: Option<State> = (!exhaustive).then(|| st.clone());
                    for case in cases {
                        let mut s = st.clone();
                        let mut case_frame = fr.clone();
                        if case.methods.is_some() {
                            case_frame.methods = case.methods.clone();
                        }
                        self.exec(&case.body, &mut s, &case_frame, out);
                        joined = Some(match joined {
                            None => s,
                            Some(j) => join(j, s),
                        });
                    }
                    if let Some(j) = joined {
                        *st = j;
                    }
                }
                Stmt::Include { line, nth } => {
                    if fr.includes.len() >= MAX_INCLUDE_DEPTH {
                        continue;
                    }
                    let targets = self
                        .program
                        .resolve_include(fr.file, fr.function, *line, *nth);
                    let mut joined: Option<State> = None;
                    for target in targets {
                        if fr.includes.contains(&target) {
                            continue;
                        }
                        let mut inner = fr.clone();
                        inner.file = target;
                        inner.function = None;
                        inner.includes.push(target);
                        if fr.function.is_none() {
                            inner.name = "<file>".to_string();
                        }
                        let mut s = st.clone();
                        let program = self.program;
                        let body = program.file_top(target);
                        self.exec(body, &mut s, &inner, out);
                        /* A `return` in an included file ends only it. */
                        if s.ended == Some(End::Return) {
                            s.ended = None;
                        }
                        joined = Some(match joined {
                            None => s,
                            Some(j) => join(j, s),
                        });
                    }
                    if let Some(j) = joined {
                        *st = j;
                    }
                }
                Stmt::Exit { .. } => st.ended = Some(End::Exit),
            }
        }
    }

    fn path(&self, fr: &Frame) -> &str {
        self.program.file_path(fr.file)
    }

    fn hit(
        &self,
        kind: SinkKind,
        callee: &str,
        line: Line,
        fr: &Frame,
        tail: String,
        labels: Taint,
    ) -> RawHit {
        RawHit {
            kind,
            callee: callee.to_string(),
            file: self.path(fr).to_string(),
            line,
            function: fr.name.clone(),
            tail,
            labels,
            methods: fr.methods.clone(),
            injectable: true,
            lookup: false,
            redirect: false,
        }
    }

    fn eval(&mut self, expr: &Expr, st: &mut State, fr: &Frame, out: &mut Vec<RawHit>) -> Taint {
        match expr {
            Expr::Source {
                container,
                key,
                line,
            } => {
                let mut t = Taint::new();
                t.insert(Label {
                    origin: Origin::Source {
                        container: *container,
                        key: key.clone(),
                        file: self.path(fr).to_string(),
                        line: *line,
                    },
                    sanitizers: BTreeSet::new(),
                    hops: Vec::new(),
                    unknown: None,
                    prefix: String::new(),
                });
                t
            }
            Expr::Session => {
                let mut t = Taint::new();
                t.insert(Label {
                    origin: Origin::Session,
                    sanitizers: BTreeSet::new(),
                    hops: Vec::new(),
                    unknown: None,
                    prefix: String::new(),
                });
                t
            }
            Expr::Var(name) => st.env.get(name).cloned().unwrap_or_default(),
            Expr::Lit(_) | Expr::Clean => Taint::new(),
            Expr::Concat(parts) => {
                let mut text = String::new();
                let mut t = Taint::new();
                for part in parts {
                    match part {
                        Expr::Lit(s) => text.push_str(s),
                        other => {
                            for mut label in self.eval(other, st, fr, out) {
                                label.prefix = tail(&(text.clone() + &label.prefix), MAX_PREFIX);
                                insert(&mut t, label);
                            }
                            text.push('X');
                        }
                    }
                }
                t
            }
            Expr::Index { base, key } => {
                let t = self.eval(base, st, fr, out);
                match key {
                    Some(k) => t
                        .into_iter()
                        .map(|mut label| {
                            if let Origin::Source { key, .. } = &mut label.origin
                                && key == "*"
                            {
                                *key = k.clone();
                            }
                            label
                        })
                        .collect(),
                    None => t,
                }
            }
            Expr::Cast { numeric, inner } => {
                let t = self.eval(inner, st, fr, out);
                if *numeric {
                    with_sanitizer(t, Sanitizer::All)
                } else {
                    t
                }
            }
            Expr::Union(parts) => {
                let mut t = Taint::new();
                for part in parts {
                    let p = self.eval(part, st, fr, out);
                    union(&mut t, p);
                }
                t
            }
            Expr::Call { callee, args, line } => self.call(callee, args, *line, st, fr, out),
        }
    }

    fn call(
        &mut self,
        callee: &Callee,
        args: &[Expr],
        line: Line,
        st: &mut State,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) -> Taint {
        let arg_taints: Vec<Taint> = args.iter().map(|a| self.eval(a, st, fr, out)).collect();
        let (name, kind, receiver) = match callee {
            Callee::Function(name) => {
                let user = self.program.resolve_call(name);
                if !user.is_empty() {
                    return self.apply_user(&user, &arg_taints, name, line, fr, out);
                }
                (
                    name.clone(),
                    self.program.catalogue().function(name),
                    Taint::new(),
                )
            }
            Callee::Method { name, receiver } => {
                let r = self.eval(receiver, st, fr, out);
                (
                    format!("->{name}"),
                    self.program.catalogue().method(name),
                    r,
                )
            }
            Callee::Dynamic => (
                "a dynamic call".to_string(),
                CallKind::Unknown,
                Taint::new(),
            ),
        };
        let all = || {
            let mut t = receiver.clone();
            for a in &arg_taints {
                union(&mut t, a.clone());
            }
            t
        };
        match kind {
            CallKind::Propagate => all(),
            CallKind::Clean => Taint::new(),
            CallKind::Sanitize(sanitizer, index) => with_sanitizer(
                arg_taints.get(index).cloned().unwrap_or_default(),
                sanitizer,
            ),
            CallKind::Sink(sink, which) => {
                let labels = select(&arg_taints, which);
                if !labels.is_empty() {
                    let mut h = self.hit(sink, &name, line, fr, String::new(), labels);
                    h.lookup = matches!(sink, SinkKind::Sql | SinkKind::FileRead);
                    out.push(h);
                }
                Taint::new()
            }
            CallKind::Output(which) => {
                let labels = select(&arg_taints, which);
                if !labels.is_empty() && !st.not_html {
                    out.push(self.hit(
                        SinkKind::HtmlOutput,
                        &name,
                        line,
                        fr,
                        st.tail.clone(),
                        labels,
                    ));
                }
                st.tail = tail(&(st.tail.clone() + "X"), MAX_TAIL);
                Taint::new()
            }
            CallKind::Header => {
                let text = args
                    .first()
                    .map(literal_start)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if text.starts_with("content-type:") && !text.contains("text/html") {
                    st.not_html = true;
                }
                if text.trim_start().starts_with("location") {
                    let labels = arg_taints.first().cloned().unwrap_or_default();
                    if !labels.is_empty() {
                        let mut h = self.hit(
                            SinkKind::Redirect,
                            "header",
                            line,
                            fr,
                            String::new(),
                            labels,
                        );
                        h.redirect = true;
                        out.push(h);
                    }
                }
                Taint::new()
            }
            CallKind::Lookup(which) => {
                let mut labels = select(&arg_taints, which);
                union(&mut labels, receiver.clone());
                if !labels.is_empty() {
                    let mut h = self.hit(SinkKind::Sql, &name, line, fr, String::new(), labels);
                    h.injectable = false;
                    h.lookup = true;
                    out.push(h);
                }
                Taint::new()
            }
            CallKind::Unknown => all()
                .into_iter()
                .map(|mut label| {
                    if label.unknown.is_none() {
                        label.unknown = Some(name.clone());
                    }
                    label
                })
                .collect(),
        }
    }

    fn apply_user(
        &mut self,
        ids: &[FnId],
        args: &[Taint],
        name: &str,
        line: Line,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) -> Taint {
        let here = self.path(fr).to_string();
        let note = format!("passed to {name}()");
        let mut result = Taint::new();
        for id in ids {
            let summary = self.summary(*id);
            union(
                &mut result,
                substitute(&summary.ret, args, &here, line, &note),
            );
            for hit in &summary.hits {
                let labels = substitute(&hit.labels, args, &here, line, &note);
                if labels.iter().all(|l| matches!(l.origin, Origin::Param(_))) || labels.is_empty()
                {
                    continue;
                }
                let mut h = hit.clone();
                h.labels = labels;
                if h.methods.is_none() {
                    h.methods = fr.methods.clone();
                }
                out.push(h);
            }
        }
        result
    }

    fn summary(&mut self, id: FnId) -> Summary {
        if let Some(s) = self.summaries.get(&id) {
            return s.clone();
        }
        if self.in_progress.contains(&id) {
            return Summary::default();
        }
        self.in_progress.push(id);
        let program = self.program;
        let function = program.function(id);
        let mut st = State::default();
        for (i, param) in function.params.iter().enumerate() {
            let mut t = Taint::new();
            t.insert(Label {
                origin: Origin::Param(i),
                sanitizers: BTreeSet::new(),
                hops: Vec::new(),
                unknown: None,
                prefix: String::new(),
            });
            st.env.insert(param.clone(), t);
        }
        let frame = Frame {
            file: id.0,
            function: Some(id.1),
            name: function.name.clone(),
            methods: None,
            includes: vec![id.0],
        };
        let mut hits = Vec::new();
        self.exec(&function.body, &mut st, &frame, &mut hits);
        let summary = Summary { ret: st.ret, hits };
        self.in_progress.retain(|f| *f != id);
        self.summaries.insert(id, summary.clone());
        summary
    }
}

/// The leading literal text of an expression.
fn literal_start(expr: &Expr) -> String {
    match expr {
        Expr::Lit(s) => s.clone(),
        Expr::Concat(parts) => {
            let mut text = String::new();
            for part in parts {
                match part {
                    Expr::Lit(s) => text.push_str(s),
                    _ => break,
                }
            }
            text
        }
        _ => String::new(),
    }
}

fn select(args: &[Taint], which: SinkArg) -> Taint {
    let mut t = Taint::new();
    match which {
        SinkArg::Index(i) => {
            if let Some(a) = args.get(i) {
                union(&mut t, a.clone());
            }
        }
        SinkArg::Last => {
            if let Some(a) = args.last() {
                union(&mut t, a.clone());
            }
        }
        SinkArg::From(i) => {
            for a in args.iter().skip(i) {
                union(&mut t, a.clone());
            }
        }
    }
    t
}

fn with_sanitizer(t: Taint, sanitizer: Sanitizer) -> Taint {
    t.into_iter()
        .map(|mut label| {
            label.sanitizers.insert(sanitizer);
            label
        })
        .collect()
}

fn with_hop(t: Taint, file: &str, line: Line, note: &str) -> Taint {
    t.into_iter()
        .map(|mut label| {
            if !matches!(label.origin, Origin::Session) && label.hops.len() < MAX_HOPS {
                label.hops.push((file.to_string(), line, note.to_string()));
            }
            label
        })
        .collect()
}

/// Replaces parameter labels of a summary by the caller's argument labels.
fn substitute(t: &Taint, args: &[Taint], file: &str, line: Line, note: &str) -> Taint {
    let mut out = Taint::new();
    for label in t {
        match &label.origin {
            Origin::Param(i) => {
                for actual in args.get(*i).into_iter().flatten() {
                    let mut l = actual.clone();
                    l.sanitizers.extend(label.sanitizers.iter().copied());
                    if l.hops.len() < MAX_HOPS {
                        l.hops.push((file.to_string(), line, note.to_string()));
                    }
                    for hop in &label.hops {
                        if l.hops.len() < MAX_HOPS {
                            l.hops.push(hop.clone());
                        }
                    }
                    if l.unknown.is_none() {
                        l.unknown = label.unknown.clone();
                    }
                    l.prefix = tail(&(label.prefix.clone() + &actual.prefix), MAX_PREFIX);
                    insert(&mut out, l);
                }
            }
            _ => {
                let mut l = label.clone();
                if !matches!(l.origin, Origin::Session) && l.hops.len() < MAX_HOPS {
                    l.hops.push((file.to_string(), line, note.to_string()));
                }
                insert(&mut out, l);
            }
        }
    }
    out
}

/// The context a value lands in (D54).
fn context(kind: SinkKind, label: &Label, tail_text: &str) -> String {
    match kind {
        SinkKind::Sql => {
            let quotes_single = unescaped_count(&label.prefix, '\'');
            let quotes_double = unescaped_count(&label.prefix, '"');
            if quotes_single % 2 == 1 || quotes_double % 2 == 1 {
                "sql_string".to_string()
            } else {
                "sql_numeric".to_string()
            }
        }
        SinkKind::HtmlOutput => html_context(&(tail_text.to_string() + &label.prefix)).to_string(),
        SinkKind::Command => "shell".to_string(),
        SinkKind::CodeEval => "code".to_string(),
        SinkKind::FileRead | SinkKind::FileWrite | SinkKind::FileInclude => "path".to_string(),
        SinkKind::Deserialize => "serialized".to_string(),
        SinkKind::Redirect => "url".to_string(),
    }
}

fn unescaped_count(text: &str, quote: char) -> usize {
    let mut count = 0;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            count += 1;
        }
    }
    count
}

/// Where the next value lands in HTML, from the text before it.
fn html_context(before: &str) -> &'static str {
    let lower = before.to_ascii_lowercase();
    let last_open = lower.rfind('<');
    let last_close = lower.rfind('>');
    let in_tag = match (last_open, last_close) {
        (Some(o), Some(c)) => o > c,
        (Some(_), None) => true,
        _ => false,
    };
    if in_tag {
        let tag = &lower[last_open.unwrap_or(0)..];
        /* Inside a quoted attribute value: find the attribute name. */
        for quote in ['"', '\''] {
            if unescaped_count(tag, quote) % 2 == 1
                && let Some(q) = tag.rfind(quote)
            {
                let before_quote = tag[..q].trim_end().trim_end_matches('=').trim_end();
                let name: String = before_quote
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                return match name.as_str() {
                    "href" | "src" | "action" | "formaction" | "data" | "poster" => "url_attr",
                    n if n.starts_with("on") => "js",
                    "style" => "css",
                    _ => "html_attr",
                };
            }
        }
        return "html_attr";
    }
    let script_open = lower.rfind("<script");
    let script_close = lower.rfind("</script");
    match (script_open, script_close) {
        (Some(o), Some(c)) if o > c => "js",
        (Some(_), None) => "js",
        _ => "html_body",
    }
}

/// Whether a sanitizer neutralises this sink in this context (D53, D54).
fn covers(sanitizer: Sanitizer, kind: SinkKind, context: &str) -> bool {
    match sanitizer {
        Sanitizer::All => true,
        Sanitizer::Html => {
            kind == SinkKind::HtmlOutput && matches!(context, "html_body" | "html_attr")
        }
        Sanitizer::Url => {
            (kind == SinkKind::HtmlOutput
                && matches!(context, "html_body" | "html_attr" | "url_attr"))
                || kind == SinkKind::Redirect
        }
        Sanitizer::SqlEscape => kind == SinkKind::Sql && context == "sql_string",
        Sanitizer::Shell => kind == SinkKind::Command,
        Sanitizer::Path => matches!(
            kind,
            SinkKind::FileRead | SinkKind::FileWrite | SinkKind::FileInclude
        ),
        Sanitizer::NoObjects => kind == SinkKind::Deserialize,
    }
}

fn to_flows(hit: &RawHit) -> Vec<FlowHit> {
    let owner_filter = hit.labels.iter().any(|l| l.origin == Origin::Session);
    let mut flows = Vec::new();
    for label in &hit.labels {
        let Origin::Source {
            container,
            key,
            file,
            line,
        } = &label.origin
        else {
            continue;
        };
        if hit.redirect {
            /* Only a value that starts the target, or its host, redirects
             * off-site (D54). */
            let rest = label.prefix.trim_start();
            let rest = rest
                .get(..9)
                .filter(|p| p.eq_ignore_ascii_case("location:"))
                .map(|_| rest[9..].trim_start())
                .unwrap_or(rest);
            let lower = rest.to_ascii_lowercase();
            if !(rest.is_empty() || lower == "http://" || lower == "https://" || lower == "//") {
                continue;
            }
        }
        let context = context(hit.kind, label, &hit.tail);
        let covered = label
            .sanitizers
            .iter()
            .any(|s| covers(*s, hit.kind, &context));
        flows.push(FlowHit {
            sink: hit.kind,
            callee: hit.callee.clone(),
            file: hit.file.clone(),
            line: hit.line,
            function: hit.function.clone(),
            context,
            container: *container,
            key: key.clone(),
            source_file: file.clone(),
            source_line: *line,
            sanitizers: label.sanitizers.iter().copied().collect(),
            covered,
            unresolved: label.unknown.clone(),
            hops: label.hops.clone(),
            methods: hit.methods.clone(),
            injectable: hit.injectable,
            lookup: hit.lookup,
            owner_filter,
        });
    }
    flows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_contexts() {
        assert_eq!(html_context("<p>Hello "), "html_body");
        assert_eq!(html_context("<a href=\""), "url_attr");
        assert_eq!(html_context("<input value='"), "html_attr");
        assert_eq!(html_context("<div onclick=\""), "js");
        assert_eq!(html_context("<script>var a = "), "js");
        assert_eq!(html_context("<script>x</script><b>"), "html_body");
        assert_eq!(html_context("<img src=x alt="), "html_attr");
    }

    #[test]
    fn coverage_by_context() {
        assert!(covers(Sanitizer::Html, SinkKind::HtmlOutput, "html_body"));
        assert!(!covers(Sanitizer::Html, SinkKind::HtmlOutput, "url_attr"));
        assert!(!covers(Sanitizer::Html, SinkKind::HtmlOutput, "js"));
        assert!(covers(Sanitizer::SqlEscape, SinkKind::Sql, "sql_string"));
        assert!(!covers(Sanitizer::SqlEscape, SinkKind::Sql, "sql_numeric"));
        assert!(covers(Sanitizer::All, SinkKind::CodeEval, "code"));
        assert!(!covers(Sanitizer::Shell, SinkKind::CodeEval, "code"));
        assert!(covers(Sanitizer::Path, SinkKind::FileRead, "path"));
    }
}
