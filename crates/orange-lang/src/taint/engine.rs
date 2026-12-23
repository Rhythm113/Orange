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
 *
 * Code in classes is followed when the program can say which function a
 * method call means (PLAN 8.14). `$this` is one more parameter. A label
 * keeps the key it was stored under, so that `$data['a']` does not carry
 * what `$data['b']` holds, also through a template that gets `$data`.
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
/// Hits kept for one function; more are dropped.
const MAX_HITS: usize = 600;
/// How deep calls are followed.
const MAX_CALL_DEPTH: usize = 40;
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
    /// Gives back a request value: the one its first argument names.
    Source(Container),
    /// Gives back something kept about who is logged in.
    Session,
    /// The first argument is query text, the others are bound values.
    Query,
    /// Bound values that pick records. A first argument put together from
    /// text and a value is query text.
    Records,
    /// Saves, changes or removes the records picked before.
    Save,
    /// Runs the template its first argument names, with the values of the
    /// other arguments as variables.
    Template,
    /// Sends the visitor to its first argument.
    Redirect,
    /// The same, and ends the request.
    RedirectStop,
    /// The variables named by the keys of its first argument.
    Spread,
    /// Ends the request.
    Stop,
}

/// Who calls a method: file, function in it, and the class of `$this`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    pub file: FileId,
    pub function: Option<usize>,
    pub this: Option<usize>,
}

pub trait Catalogue: Sync {
    fn function(&self, name: &str) -> CallKind;
    fn method(&self, name: &str) -> CallKind;
    /// A method of the language itself: nobody needs to ask what it does.
    fn knows_method(&self, name: &str) -> bool {
        self.method(name) != CallKind::Propagate
    }
    /// The result keeps the keys of the arrays it was given.
    fn keeps_keys(&self, _name: &str) -> bool {
        false
    }
}

/// What the engine needs from a pack.
pub trait Program {
    fn catalogue(&self) -> &dyn Catalogue;
    fn file_path(&self, file: FileId) -> &str;
    fn file_top(&self, file: FileId) -> &[Stmt];
    fn function(&self, id: FnId) -> &FunctionIr;
    /// Where the function starts, for the evidence of its parameters.
    fn function_line(&self, _id: FnId) -> Line {
        1
    }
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
    /// What is said about a call in the project's own guide; `on` is empty
    /// for a plain function.
    fn described(&self, _caller: Caller, _on: &str, _name: &str) -> Option<CallKind> {
        None
    }
    /// The function a method call means, and the class of `$this` in it.
    fn resolve_method(
        &self,
        _caller: Caller,
        _on: &str,
        _name: &str,
    ) -> Option<(FnId, Option<usize>)> {
        None
    }
    /// The template file a text names.
    fn template(&self, _text: &str) -> Option<FileId> {
        None
    }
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
    /// A record from the database (D56).
    Record,
    /// A text that names a template.
    Template(FileId),
    Param(usize),
}

/// The parameter that stands for `$this`.
const THIS: usize = usize::MAX;
const THIS_NAME: &str = "this";
/// Keys kept per label; deeper ones are taken together.
const MAX_FIELDS: usize = 4;
/// A key that is not known, or any key.
const ANY: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Label {
    origin: Origin,
    /// For a parameter: the keys taken out of it so far.
    takes: Vec<String>,
    /// The keys the value is stored under, outermost first.
    fields: Vec<String>,
    sanitizers: BTreeSet<Sanitizer>,
    hops: Vec<(String, Line, String)>,
    /// A function on the path that Orange cannot see into (PLAN 5.7).
    unknown: Option<String>,
    /// Literal text before the value in the string it was put into.
    prefix: String,
}

impl Label {
    fn new(origin: Origin) -> Self {
        Label {
            origin,
            takes: Vec::new(),
            fields: Vec::new(),
            sanitizers: BTreeSet::new(),
            hops: Vec::new(),
            unknown: None,
            prefix: String::new(),
        }
    }

    /// What is left of the label when `key` is taken out of its value;
    /// None when the value is stored under another key.
    fn take(mut self, key: &str) -> Option<Self> {
        match self.fields.first() {
            Some(field) if field == key || field == ANY || key == ANY => {
                self.fields.remove(0);
            }
            Some(_) => return None,
            None => match &mut self.origin {
                Origin::Source { key: name, .. } if name == ANY => *name = key.to_string(),
                Origin::Param(_) if self.takes.len() < MAX_FIELDS => {
                    self.takes.push(key.to_string());
                }
                _ => {}
            },
        }
        Some(self)
    }

    fn put(mut self, path: &[String]) -> Self {
        for key in path.iter().rev() {
            self.fields.insert(0, key.clone());
        }
        self.fields.truncate(MAX_FIELDS);
        self
    }
}

type Taint = BTreeSet<Label>;

fn one(origin: Origin) -> Taint {
    Taint::from([Label::new(origin)])
}

fn take(t: Taint, key: &str) -> Taint {
    t.into_iter().filter_map(|l| l.take(key)).collect()
}

/// Taking an unknown key out of a request value leaves its name open.
fn take_any(t: Taint) -> Taint {
    take(t, ANY)
}

fn put(t: Taint, path: &[String]) -> Taint {
    t.into_iter().map(|l| l.put(path)).collect()
}

/// The value as a whole: a text made of a list holds all of the list.
fn whole(t: Taint) -> Taint {
    t.into_iter()
        .map(|mut l| {
            l.fields.clear();
            l
        })
        .collect()
}

fn has(t: &Taint, origin: &Origin) -> bool {
    t.iter().any(|l| l.origin == *origin)
}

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
    /// Variables of a template that come from a list of values.
    given: Taint,
    /// The owner of a record was compared with the visitor (D56).
    owner: bool,
    /// The query being put together; its lookups belong together.
    query: u32,
    /// The query was run: the next lookup starts a new one.
    query_done: bool,
    /// The outputs so far on this way through the code, by number.
    prints: BTreeSet<u32>,
}

impl State {
    fn write(&mut self, target: &str, path: &[String], replace: bool, value: Taint) {
        let slot = self.env.entry(target.to_string()).or_default();
        if replace && !path.is_empty() && !path.iter().any(|k| k == ANY) {
            slot.retain(|l| !l.fields.starts_with(path));
        }
        union(slot, put(value, path));
    }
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
            let mut prints = a.prints;
            prints.extend(b.prints);
            for (k, v) in b.env {
                union(env.entry(k).or_default(), v);
            }
            State {
                env,
                ended: None,
                tail: b.tail,
                not_html: a.not_html && b.not_html,
                ret: Taint::new(),
                given: a.given,
                owner: a.owner && b.owner,
                query: b.query,
                query_done: a.query_done || b.query_done,
                prints,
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
    this: Option<usize>,
    name: String,
    methods: Option<Vec<HttpMethod>>,
    includes: Vec<FileId>,
}

impl Frame {
    fn caller(&self) -> Caller {
        Caller {
            file: self.file,
            function: self.function,
            this: self.this,
        }
    }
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
    /// Who owns the object was checked (D56).
    owner: bool,
    /// Lookups of one query have the same number; the values of all of
    /// them are in `together` once the function was read to its end.
    query: u32,
    together: Taint,
    /// The number of an output, to take it back when a later line says
    /// that the answer is not HTML.
    print: u32,
    /// The guide of the project says what this call does.
    guided: bool,
}

/// A template named by a parameter: it runs where the name is known.
#[derive(Debug, Clone)]
struct Render {
    name: Taint,
    values: Taint,
    this: Taint,
    not_html: bool,
}

#[derive(Debug, Clone, Default)]
struct Summary {
    ret: Taint,
    hits: Vec<RawHit>,
    /// What the function stored in `$this`.
    this: Taint,
    /// It always ends the request.
    ends: bool,
    owner: bool,
    renders: Vec<Render>,
}

/// What a caller hands to a function.
struct Given<'a> {
    args: &'a [Taint],
    this: &'a Taint,
    /// The place of the call, for the trace.
    hop: Option<(&'a str, Line, &'a str)>,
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
    /// What the sink does is known from the project's guide only.
    pub guided: bool,
}

pub struct Engine<'p> {
    program: &'p dyn Program,
    summaries: HashMap<(FnId, Option<usize>), Summary>,
    in_progress: Vec<(FnId, Option<usize>)>,
    steps: usize,
    /// The condition just read compares a record with the visitor.
    compared: bool,
    /// Queries and outputs are numbered.
    count: u32,
    /// Templates of the function being read that wait for their name.
    renders: Vec<Render>,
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
            compared: false,
            count: 0,
            renders: Vec::new(),
            truncated: false,
        }
    }

    /// Runs one entry file's top-level code and returns its flows.
    pub fn run(&mut self, entry: FileId) -> Vec<FlowHit> {
        let frame = Frame {
            file: entry,
            function: None,
            this: None,
            name: "<file>".to_string(),
            methods: None,
            includes: vec![entry],
        };
        let mut state = State::default();
        let mut out = Vec::new();
        let program = self.program;
        let body = program.file_top(entry);
        self.exec(body, &mut state, &frame, &mut out);
        flows_of(out)
    }

    /// Runs the functions of one page in order, as methods of the class
    /// `this`. `values` are the request values in the last one's parameters:
    /// container, and name or `*`.
    pub fn run_page(
        &mut self,
        functions: &[FnId],
        this: Option<usize>,
        values: &[Option<(Container, String)>],
    ) -> Vec<FlowHit> {
        self.steps = 0;
        let mut out = Vec::new();
        let mut st = State::default();
        for (i, id) in functions.iter().enumerate() {
            let last = i + 1 == functions.len();
            let file = self.program.file_path(id.0).to_string();
            let line = self.program.function_line(*id);
            let args: Vec<Taint> = values
                .iter()
                .filter(|_| last)
                .map(|v| match v {
                    Some((container, key)) => one(Origin::Source {
                        container: *container,
                        key: key.clone(),
                        file: file.clone(),
                        line,
                    }),
                    None => Taint::new(),
                })
                .collect();
            let held = st.env.get(THIS_NAME).cloned().unwrap_or_default();
            let given = Given {
                args: &args,
                this: &held,
                hop: None,
            };
            let done = self.apply(*id, this, &given, &mut st, None, &mut out);
            union(st.env.entry(THIS_NAME.to_string()).or_default(), done.this);
            if done.ends {
                break;
            }
        }
        if st.owner {
            out.iter_mut().for_each(|h| h.owner = true);
        }
        self.renders.clear();
        flows_of(out)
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
            if st.query_done {
                st.query_done = false;
                st.query = self.number();
            }
            self.compared = false;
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
                Stmt::AssignNumber(name) => {
                    if let Some(t) = st.env.remove(name) {
                        let t = with_sanitizer(t, Sanitizer::All);
                        st.env.insert(name.clone(), t);
                    }
                }
                Stmt::AssignAdd {
                    target,
                    path,
                    replace,
                    value,
                    line,
                } => {
                    let t = self.eval(value, st, fr, out);
                    let t = with_hop(t, self.path(fr), *line, &format!("added to ${target}"));
                    st.write(target, path, *replace, t);
                }
                Stmt::Eval { expr, .. } => {
                    let running = st.query;
                    self.eval(expr, st, fr, out);
                    /* `$db->where(..);` on its own: the query goes on. */
                    if matches!(expr, Expr::Call { .. }) && st.query == running {
                        st.query_done = false;
                    }
                }
                Stmt::Echo { parts, line } => {
                    for part in parts {
                        match part {
                            Expr::Lit(text) => st.tail = tail(&(st.tail.clone() + text), MAX_TAIL),
                            other => {
                                let t = self.eval(other, st, fr, out);
                                self.print("echo", *line, t, false, st, fr, out);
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
                    let before = std::mem::take(&mut self.compared);
                    self.eval(cond, st, fr, out);
                    let compared = std::mem::replace(&mut self.compared, before);
                    if st.query_done {
                        st.query_done = false;
                        st.query = self.number();
                    }
                    let mut a = st.clone();
                    let mut then_frame = fr.clone();
                    if methods.is_some() {
                        then_frame.methods = methods.clone();
                    }
                    self.exec(then, &mut a, &then_frame, out);
                    let mut b = st.clone();
                    self.exec(els, &mut b, fr, out);
                    for (var, sanitizer) in validates {
                        /* The branch ends, or gives the variable a new value. */
                        if (a.ended.is_some() || a.env.get(var) != st.env.get(var))
                            && let Some(t) = b.env.get(var).cloned()
                        {
                            b.env.insert(var.clone(), with_sanitizer(t, *sanitizer));
                        }
                    }
                    let owner = compared && a.ended.is_some() != b.ended.is_some();
                    let ret = st.ret.clone();
                    let known = st.owner;
                    let owned = a.owner && b.owner;
                    *st = join(a, b);
                    st.owner |= owner || known || owned;
                    if owner {
                        out.iter_mut().for_each(|h| h.owner = true);
                    }
                    union(&mut st.ret, ret);
                }
                Stmt::Loop { bind, body } => {
                    for (var, value) in bind {
                        let t = take_any(self.eval(value, st, fr, out));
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
            owner: false,
            query: 0,
            together: Taint::new(),
            print: 0,
            guided: false,
        }
    }

    fn number(&mut self) -> u32 {
        self.count += 1;
        self.count
    }

    /// A value is written to the response.
    #[allow(clippy::too_many_arguments)]
    fn print(
        &mut self,
        callee: &str,
        line: Line,
        labels: Taint,
        guided: bool,
        st: &mut State,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) {
        let labels = whole(inputs(labels));
        if !labels.is_empty() && !st.not_html {
            let mut h = self.hit(
                SinkKind::HtmlOutput,
                callee,
                line,
                fr,
                st.tail.clone(),
                labels,
            );
            h.print = self.number();
            h.guided = guided;
            st.prints.insert(h.print);
            out.push(h);
        }
        st.tail = tail(&(st.tail.clone() + "X"), MAX_TAIL);
    }

    /// The answer is not HTML: what was written so far is no output that a
    /// browser reads as a page.
    fn not_html(&self, st: &mut State, out: &mut Vec<RawHit>) {
        st.not_html = true;
        let prints = std::mem::take(&mut st.prints);
        out.retain(|h| h.print == 0 || !prints.contains(&h.print));
    }

    /// Runs a template with the keys of `values` as its variables.
    fn render(&mut self, render: Render, st: &mut State, fr: &Frame, out: &mut Vec<RawHit>) {
        for label in &render.name {
            let Origin::Template(file) = label.origin else {
                continue;
            };
            if fr.includes.contains(&file) || fr.includes.len() >= MAX_INCLUDE_DEPTH {
                continue;
            }
            let mut inner = fr.clone();
            inner.file = file;
            inner.function = None;
            inner.name = "<file>".to_string();
            inner.includes.push(file);
            let mut s = State {
                tail: st.tail.clone(),
                not_html: st.not_html || render.not_html,
                given: render.values.clone(),
                prints: st.prints.clone(),
                ..State::default()
            };
            s.env.insert(THIS_NAME.to_string(), render.this.clone());
            /* A template inside a template sees the same variables. */
            if fr.function.is_none() {
                union(&mut s.given, st.given.clone());
            }
            let program = self.program;
            self.exec(program.file_top(file), &mut s, &inner, out);
            st.tail = s.tail;
            st.prints = s.prints;
        }
        if render
            .name
            .iter()
            .any(|l| matches!(l.origin, Origin::Param(_)))
        {
            self.renders.push(render);
        }
    }

    fn eval(&mut self, expr: &Expr, st: &mut State, fr: &Frame, out: &mut Vec<RawHit>) -> Taint {
        match expr {
            Expr::Source {
                container,
                key,
                line,
            } => one(Origin::Source {
                container: *container,
                key: key.clone(),
                file: self.path(fr).to_string(),
                line: *line,
            }),
            Expr::Session => one(Origin::Session),
            Expr::Var(name) => match st.env.get(name) {
                Some(t) => t.clone(),
                None => take(st.given.clone(), name),
            },
            Expr::Lit(text) => match self.program.template(text) {
                Some(file) => one(Origin::Template(file)),
                None => Taint::new(),
            },
            Expr::Clean => Taint::new(),
            Expr::Array(items) => {
                let mut t = Taint::new();
                for (key, item) in items {
                    let item = self.eval(item, st, fr, out);
                    union(&mut t, put(item, std::slice::from_ref(key)));
                }
                t
            }
            Expr::Let {
                target,
                path,
                value,
                line,
            } => {
                let t = self.eval(value, st, fr, out);
                let hop = with_hop(
                    t.clone(),
                    self.path(fr),
                    *line,
                    &format!("assigned to ${target}"),
                );
                if path.is_empty() {
                    st.env.insert(target.clone(), hop);
                } else {
                    st.write(target, path, true, hop);
                }
                t
            }
            Expr::Test(parts) => {
                let parts: Vec<Taint> = parts.iter().map(|p| self.eval(p, st, fr, out)).collect();
                let meets = |origin| parts.iter().position(|t| has(t, origin));
                if let (Some(a), Some(b)) = (meets(&Origin::Session), meets(&Origin::Record)) {
                    self.compared |= a != b;
                }
                Taint::new()
            }
            Expr::Closure(body) => {
                let mut inner = st.clone();
                inner.ret = Taint::new();
                self.exec(body, &mut inner, fr, out);
                inner.ret
            }
            Expr::Concat(parts) => {
                let mut text = String::new();
                let mut t = Taint::new();
                for part in parts {
                    match part {
                        Expr::Lit(s) => text.push_str(s),
                        other => {
                            for mut label in whole(self.eval(other, st, fr, out)) {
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
                    Some(k) => take(t, k),
                    None => take_any(t),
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

    /// What a call does, its name in a report, and whether
    /// the guide of the project says so.
    fn kind_of(&self, callee: &Callee, fr: &Frame) -> (CallKind, String, bool) {
        match callee {
            Callee::Function(name) => {
                let said = self.program.described(fr.caller(), "", name);
                (
                    said.unwrap_or_else(|| self.program.catalogue().function(name)),
                    name.clone(),
                    said.is_some(),
                )
            }
            Callee::Method {
                name, on, written, ..
            } => {
                let said = self.program.described(fr.caller(), on, written);
                (
                    said.unwrap_or_else(|| self.program.catalogue().method(name)),
                    format!("->{name}"),
                    said.is_some(),
                )
            }
            Callee::Dynamic => (CallKind::Unknown, "a dynamic call".to_string(), false),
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
        let receiver = match callee {
            Callee::Function(name) => {
                let user = self.program.resolve_call(name);
                if !user.is_empty() {
                    return self.apply_user(&user, &arg_taints, name, line, st, fr, out);
                }
                Taint::new()
            }
            Callee::Method {
                receiver,
                on,
                written,
                ..
            } => {
                let r = self.eval(receiver, st, fr, out);
                if let Some((id, this)) = self.program.resolve_method(fr.caller(), on, written) {
                    return self.apply_method(
                        id,
                        this,
                        &arg_taints,
                        r,
                        receiver,
                        line,
                        st,
                        fr,
                        out,
                    );
                }
                r
            }
            Callee::Dynamic => Taint::new(),
        };
        let (kind, name, guided) = self.kind_of(callee, fr);
        /* The name and the value of a header, in any call that takes both. */
        let method = matches!(callee, Callee::Method { .. });
        if method && !guided && kind == CallKind::Propagate {
            self.header_pair(&name, args, &arg_taints, line, st, fr, out);
        }
        /* A content type alone is never a command or a query, even when a
         * model said so in the guide. */
        if method
            && let [Expr::Lit(only)] = args
            && other_type(&only.to_ascii_lowercase())
        {
            self.not_html(st, out);
            return Taint::new();
        }
        let all = || {
            let mut t = receiver.clone();
            for a in &arg_taints {
                union(&mut t, a.clone());
            }
            t
        };
        match kind {
            CallKind::Propagate => {
                let t = all();
                if self.program.catalogue().keeps_keys(&name) {
                    t
                } else {
                    whole(t)
                }
            }
            CallKind::Clean => Taint::new(),
            CallKind::Sanitize(sanitizer, index) => with_sanitizer(
                arg_taints.get(index).cloned().unwrap_or_default(),
                sanitizer,
            ),
            CallKind::Source(container) => one(Origin::Source {
                container,
                key: match args.first() {
                    Some(Expr::Lit(key)) if !key.is_empty() => key.clone(),
                    _ => ANY.to_string(),
                },
                file: self.path(fr).to_string(),
                line,
            }),
            CallKind::Session => one(Origin::Session),
            /* `abort_if($order->owner != $me)` ends the request sometimes. */
            CallKind::Stop if args.iter().any(|a| matches!(a, Expr::Test(_))) => {
                if self.compared {
                    st.owner = true;
                    out.iter_mut().for_each(|h| h.owner = true);
                }
                Taint::new()
            }
            CallKind::Stop => {
                st.ended = Some(End::Exit);
                Taint::new()
            }
            CallKind::Spread => {
                let t = arg_taints.first().cloned().unwrap_or_default();
                union(&mut st.given, named_values(t));
                Taint::new()
            }
            CallKind::Redirect | CallKind::RedirectStop => {
                let labels = inputs(arg_taints.first().cloned().unwrap_or_default());
                if !labels.is_empty() {
                    let mut h =
                        self.hit(SinkKind::Redirect, &name, line, fr, String::new(), labels);
                    h.redirect = true;
                    h.guided = guided;
                    out.push(h);
                }
                if kind == CallKind::RedirectStop {
                    st.ended = Some(End::Exit);
                }
                Taint::new()
            }
            CallKind::Template => {
                let mut values = Taint::new();
                for a in &arg_taints {
                    union(&mut values, named_values(a.clone()));
                }
                let render = Render {
                    name: all()
                        .into_iter()
                        .filter(|l| {
                            matches!(l.origin, Origin::Template(_))
                                || matches!(l.origin, Origin::Param(i) if i != THIS)
                                    && l.fields.is_empty()
                        })
                        .collect(),
                    values,
                    this: st.env.get(THIS_NAME).cloned().unwrap_or_default(),
                    not_html: st.not_html,
                };
                self.render(render, st, fr, out);
                Taint::new()
            }
            CallKind::Query | CallKind::Records | CallKind::Save => {
                let mut texts = Taint::new();
                let mut bound = Taint::new();
                for (i, a) in arg_taints.iter().enumerate() {
                    for label in inputs(a.clone()) {
                        /* Text around a value makes it a part of the query. */
                        let text = i == 0
                            && (kind == CallKind::Query
                                || !label.prefix.is_empty() && label.fields.is_empty());
                        insert(if text { &mut texts } else { &mut bound }, label);
                    }
                }
                if !texts.is_empty() {
                    let mut h = self.hit(SinkKind::Sql, &name, line, fr, String::new(), texts);
                    h.lookup = true;
                    h.guided = guided;
                    h.query = st.query;
                    out.push(h);
                }
                /* What is saved picks no record. */
                if kind != CallKind::Save && !bound.is_empty() {
                    out.push(self.lookup(&name, line, bound, guided, st, fr));
                }
                st.query_done = true;
                if kind == CallKind::Save {
                    st.query_done = false;
                    st.query = self.number();
                }
                one(Origin::Record)
            }
            CallKind::Sink(sink, which) => {
                let labels = whole(inputs(select(&arg_taints, which)));
                if !labels.is_empty() {
                    let mut h = self.hit(sink, &name, line, fr, String::new(), labels);
                    h.lookup = matches!(
                        sink,
                        SinkKind::Sql | SinkKind::FileRead | SinkKind::FileWrite
                    );
                    h.guided = guided;
                    if sink == SinkKind::Sql {
                        h.query = st.query;
                    }
                    out.push(h);
                }
                if sink == SinkKind::Sql {
                    st.query_done = true;
                    one(Origin::Record)
                } else {
                    Taint::new()
                }
            }
            CallKind::Output(which) => {
                let labels = select(&arg_taints, which);
                self.print(&name, line, labels, guided, st, fr, out);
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
                    let labels = inputs(arg_taints.first().cloned().unwrap_or_default());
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
                let mut labels = inputs(select(&arg_taints, which));
                union(&mut labels, inputs(receiver.clone()));
                if !labels.is_empty() {
                    out.push(self.lookup(&name, line, labels, guided, st, fr));
                }
                st.query_done = true;
                one(Origin::Record)
            }
            CallKind::Unknown => whole(all())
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

    fn lookup(
        &self,
        name: &str,
        line: Line,
        labels: Taint,
        guided: bool,
        st: &State,
        fr: &Frame,
    ) -> RawHit {
        let mut h = self.hit(SinkKind::Sql, name, line, fr, String::new(), labels);
        h.injectable = false;
        h.lookup = true;
        h.guided = guided;
        h.query = st.query;
        h
    }

    /// `->withHeader('Location', $to)` and its relatives: the header names
    /// are HTTP, whatever the method is called.
    #[allow(clippy::too_many_arguments)]
    fn header_pair(
        &self,
        name: &str,
        args: &[Expr],
        taints: &[Taint],
        line: Line,
        st: &mut State,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) {
        let Some(Expr::Lit(first)) = args.first() else {
            return;
        };
        let first = first.to_ascii_lowercase();
        let value = match args.get(1) {
            Some(second) => literal_start(second).to_ascii_lowercase(),
            None => String::new(),
        };
        if first == "content-type" && other_type(&value) {
            self.not_html(st, out);
        }
        if first == "location"
            && let Some(labels) = taints.get(1).cloned().map(inputs)
            && !labels.is_empty()
        {
            let mut h = self.hit(SinkKind::Redirect, name, line, fr, String::new(), labels);
            h.redirect = true;
            out.push(h);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_user(
        &mut self,
        ids: &[FnId],
        args: &[Taint],
        name: &str,
        line: Line,
        st: &mut State,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) -> Taint {
        let here = self.path(fr).to_string();
        let note = format!("passed to {name}()");
        let given = Given {
            args,
            this: &Taint::new(),
            hop: Some((&here, line, &note)),
        };
        let mut result = Taint::new();
        let mut ends = !ids.is_empty();
        let known = st.owner;
        let mut owner = true;
        for id in ids {
            st.owner = known;
            let done = self.apply(*id, None, &given, st, Some(fr), out);
            union(&mut result, done.ret);
            ends &= done.ends;
            owner &= st.owner;
        }
        st.owner = known || owner && !ids.is_empty();
        if ends {
            st.ended = Some(End::Exit);
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_method(
        &mut self,
        id: FnId,
        this: Option<usize>,
        args: &[Taint],
        receiver: Taint,
        written: &Expr,
        line: Line,
        st: &mut State,
        fr: &Frame,
        out: &mut Vec<RawHit>,
    ) -> Taint {
        let here = self.path(fr).to_string();
        let note = format!("passed to {}()", self.program.function(id).name);
        let given = Given {
            args,
            this: &receiver,
            hop: Some((&here, line, &note)),
        };
        let done = self.apply(id, this, &given, st, Some(fr), out);
        /* What the method stored stays in the object. */
        if !done.this.is_empty() {
            let mut path = Vec::new();
            let mut at = written;
            while let Expr::Index { base, key } = at {
                path.insert(0, key.clone().unwrap_or_else(|| ANY.to_string()));
                at = base;
            }
            match at {
                Expr::Var(name) => st.write(name, &path, false, done.this),
                /* `parent::f()` works on the same object. */
                Expr::Clean if this.is_some() && this == fr.this => {
                    st.write(THIS_NAME, &[], false, done.this);
                }
                _ => {}
            }
        }
        if done.ends {
            st.ended = Some(End::Exit);
        }
        done.ret
    }

    /// Uses the summary of a function for one call: its hits go to `out`,
    /// the rest is given back in the labels of the caller.
    fn apply(
        &mut self,
        id: FnId,
        this: Option<usize>,
        given: &Given<'_>,
        st: &mut State,
        fr: Option<&Frame>,
        out: &mut Vec<RawHit>,
    ) -> Summary {
        let summary = self.summary(id, this);
        let methods = fr.and_then(|f| f.methods.clone());
        for hit in &summary.hits {
            let labels = inputs(substitute(&hit.labels, given));
            if labels.is_empty() || out.len() >= MAX_HITS {
                continue;
            }
            if hit.kind == SinkKind::HtmlOutput && st.not_html {
                continue;
            }
            let mut h = hit.clone();
            h.labels = labels;
            h.together = substitute(&hit.together, given);
            h.owner |= st.owner;
            if h.methods.is_none() {
                h.methods = methods.clone();
            }
            if h.print != 0 {
                h.print = self.number();
                st.prints.insert(h.print);
            }
            out.push(h);
        }
        let own = Frame {
            file: id.0,
            function: Some(id.1),
            this,
            name: self.program.function(id).name.clone(),
            methods,
            includes: fr.map_or_else(|| vec![id.0], |f| f.includes.clone()),
        };
        for render in &summary.renders {
            let render = Render {
                name: substitute(&render.name, given),
                values: substitute(&render.values, given),
                this: substitute(&render.this, given),
                ..render.clone()
            };
            self.render(render, st, &own, out);
        }
        st.owner |= summary.owner;
        Summary {
            ret: substitute(&summary.ret, given),
            hits: Vec::new(),
            this: substitute(&summary.this, given),
            ends: summary.ends,
            owner: summary.owner,
            renders: Vec::new(),
        }
    }

    fn summary(&mut self, id: FnId, this: Option<usize>) -> Summary {
        let key = (id, this);
        if let Some(s) = self.summaries.get(&key) {
            return s.clone();
        }
        if self.in_progress.contains(&key) || self.in_progress.len() >= MAX_CALL_DEPTH {
            return Summary::default();
        }
        self.in_progress.push(key);
        let program = self.program;
        let function = program.function(id);
        let mut st = State {
            query: self.number(),
            ..State::default()
        };
        for (i, param) in function.params.iter().enumerate() {
            st.env.insert(param.clone(), one(Origin::Param(i)));
        }
        if this.is_some() {
            st.env
                .insert(THIS_NAME.to_string(), one(Origin::Param(THIS)));
        }
        let frame = Frame {
            file: id.0,
            function: Some(id.1),
            this,
            name: function.name.clone(),
            methods: None,
            includes: vec![id.0],
        };
        let mut hits = Vec::new();
        let renders = std::mem::take(&mut self.renders);
        let compared = std::mem::take(&mut self.compared);
        self.exec(&function.body, &mut st, &frame, &mut hits);
        self.compared = compared;
        let renders = std::mem::replace(&mut self.renders, renders);
        finish(&mut hits);
        let mut stored = st.env.remove(THIS_NAME).unwrap_or_default();
        stored.retain(|l| {
            !(l.origin == Origin::Param(THIS) && l.takes.is_empty() && l.fields.is_empty())
        });
        let summary = Summary {
            ret: st.ret,
            hits,
            this: stored,
            ends: st.ended == Some(End::Exit),
            owner: st.owner,
            renders,
        };
        self.in_progress.pop();
        if !self.truncated {
            self.summaries.insert(key, summary.clone());
        }
        summary
    }
}

/// The labels that can end in a finding or in a check of the owner.
fn inputs(t: Taint) -> Taint {
    t.into_iter()
        .filter(|l| !matches!(l.origin, Origin::Record | Origin::Template(_)))
        .collect()
}

/// Of a value handed to a template: what has a name there.
fn named_values(t: Taint) -> Taint {
    t.into_iter()
        .filter(|l| {
            !l.fields.is_empty()
                || match &l.origin {
                    Origin::Param(i) => *i != THIS,
                    Origin::Source { key, .. } => key == ANY,
                    _ => false,
                }
        })
        .collect()
}

/// Gives the lookups of one query the values of all of them.
fn finish(hits: &mut [RawHit]) {
    let mut together: BTreeMap<u32, Taint> = BTreeMap::new();
    for h in hits.iter().filter(|h| h.query != 0) {
        union(together.entry(h.query).or_default(), h.labels.clone());
    }
    for h in hits.iter_mut().filter(|h| h.query != 0) {
        if let Some(t) = together.get(&h.query) {
            union(&mut h.together, t.clone());
        }
        h.query = 0;
    }
}

fn flows_of(mut hits: Vec<RawHit>) -> Vec<FlowHit> {
    finish(&mut hits);
    let mut flows: Vec<FlowHit> = Vec::new();
    for hit in hits {
        for flow in to_flows(&hit) {
            if !flows.contains(&flow) {
                flows.push(flow);
            }
        }
    }
    flows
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
            if !matches!(
                label.origin,
                Origin::Session | Origin::Record | Origin::Template(_)
            ) && label.hops.len() < MAX_HOPS
            {
                label.hops.push((file.to_string(), line, note.to_string()));
            }
            label
        })
        .collect()
}

/// Replaces the parameter labels of a summary by what the caller gives.
fn substitute(t: &Taint, given: &Given<'_>) -> Taint {
    let mut out = Taint::new();
    let add_hop = |l: &mut Label| {
        if let Some((file, line, note)) = given.hop
            && l.hops.len() < MAX_HOPS
        {
            l.hops.push((file.to_string(), line, note.to_string()));
        }
    };
    for label in t {
        let Origin::Param(i) = &label.origin else {
            let mut l = label.clone();
            if matches!(l.origin, Origin::Source { .. }) {
                add_hop(&mut l);
            }
            insert(&mut out, l);
            continue;
        };
        let actual = if *i == THIS {
            Some(given.this)
        } else {
            given.args.get(*i)
        };
        for actual in actual.into_iter().flatten() {
            let mut taken = Some(actual.clone());
            for key in &label.takes {
                taken = taken.and_then(|l| l.take(key));
            }
            let Some(mut l) = taken else { continue };
            l = l.put(&label.fields);
            l.sanitizers.extend(label.sanitizers.iter().copied());
            if !matches!(l.origin, Origin::Session | Origin::Record) {
                add_hop(&mut l);
                for hop in &label.hops {
                    if l.hops.len() < MAX_HOPS {
                        l.hops.push(hop.clone());
                    }
                }
            }
            if l.unknown.is_none() {
                l.unknown = label.unknown.clone();
            }
            l.prefix = tail(&(label.prefix.clone() + &actual.prefix), MAX_PREFIX);
            insert(&mut out, l);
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

/// A content type that a browser does not show as a page. Only the names of
/// real types: `text/menu` may as well be a template.
fn other_type(t: &str) -> bool {
    let Some((family, name)) = t.split_once('/') else {
        return false;
    };
    let name = name.split(';').next().unwrap_or_default().trim();
    match family {
        "application" => {
            matches!(
                name,
                "json" | "pdf" | "zip" | "octet-stream" | "javascript" | "csv"
            ) || name.starts_with("vnd.")
                || name.ends_with("+json")
        }
        "text" => matches!(name, "plain" | "csv" | "css" | "javascript" | "calendar"),
        "image" => matches!(name, "png" | "jpeg" | "jpg" | "gif" | "webp"),
        "audio" | "video" => matches!(name, "mpeg" | "mp4" | "ogg" | "webm"),
        _ => false,
    }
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
                    "href" | "src" | "action" | "formaction" | "data" | "poster" => {
                        url_context(&tag[q + 1..])
                    }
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

/// A value after `/page?q=` cannot choose the scheme or the site any more;
/// one after `javascript:` is code.
fn url_context(start: &str) -> &'static str {
    let start = start.trim_start();
    if start.starts_with("javascript:") {
        return "js";
    }
    let after_site = match start.split_once("//") {
        Some((scheme, rest)) if scheme.is_empty() || scheme.ends_with(':') => rest,
        _ => start,
    };
    if after_site.contains(['/', '?', '#']) {
        "html_attr"
    } else {
        "url_attr"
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
        Sanitizer::SqlQuote => kind == SinkKind::Sql,
        Sanitizer::Shell => kind == SinkKind::Command,
        Sanitizer::Path => matches!(
            kind,
            SinkKind::FileRead | SinkKind::FileWrite | SinkKind::FileInclude
        ),
        Sanitizer::NoObjects => kind == SinkKind::Deserialize,
    }
}

fn to_flows(hit: &RawHit) -> Vec<FlowHit> {
    let owner_filter =
        hit.owner || has(&hit.labels, &Origin::Session) || has(&hit.together, &Origin::Session);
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
        let mut fixed_site = false;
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
            fixed_site =
                !(rest.is_empty() || lower == "http://" || lower == "https://" || lower == "//");
        }
        let context = context(hit.kind, label, &hit.tail);
        let covered = fixed_site
            || label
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
            guided: hit.guided,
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
        assert_eq!(html_context("<a href=\"/list?q="), "html_attr");
        assert_eq!(html_context("<a href=\"https://"), "url_attr");
        assert_eq!(html_context("<a href=\"//cdn.example/x"), "html_attr");
        assert_eq!(html_context("<a href=\"javascript:go('"), "js");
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
