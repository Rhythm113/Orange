/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The pages of a class-per-controller framework (D63, D65). The profile
 * says where controllers, settings and hooks are; this file turns them
 * into pseudo entries: for each page function a copy of its body that
 * first runs the hooks, the autoloaded libraries and the constructor. The
 * route builder then follows an entry exactly as it follows a plain PHP
 * page.
 *
 * Addresses: `routes.php` when it names the page, else folder/class/
 * function with every argument as a path parameter. The rules are those of
 * CodeIgniter 3: the class must have the file's name, functions starting
 * with `_` and functions that are not public are no pages, and `_remap()`
 * takes over a controller that has one.
 */

use std::collections::{BTreeSet, HashMap};

use orange_core::evidence::Loc;
use orange_core::ir::{Diagnostic, RouteGuard};
use orange_core::plan::{GuardKind, GuardScope, HttpMethod};

use super::facts::{
    Active, Body, ClassDef, Ctx, FileFacts, FunctionDef, FwCx, Setting, Site, SiteKind, Value,
};

/// The names of the page asked for, lower case, for checks that are
/// limited to some pages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Page {
    pub controller: String,
    pub action: String,
    pub segments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathParam {
    pub name: String,
    pub integer: bool,
}

/// One address of a page, `/course/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PageAddress {
    pub path: String,
    pub params: Vec<PathParam>,
    pub only: Option<HttpMethod>,
}

#[derive(Debug, Clone)]
pub(super) struct Entry {
    /// File and pseudo function.
    pub file: usize,
    pub function: usize,
    /// The controller class, lower case, and its file.
    pub class: String,
    pub controller_file: String,
    pub page: Page,
    pub addresses: Vec<PageAddress>,
    /// Guards the settings switch on for the page.
    pub guards: Vec<RouteGuard>,
}

#[derive(Debug, Default)]
pub(super) struct Entries {
    pub list: Vec<Entry>,
    pub explain: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
}

/// How many base classes are followed.
const MAX_PARENTS: usize = 16;

struct Controller {
    file: usize,
    class: usize,
    /// Folders below the controllers folder.
    dirs: Vec<String>,
    /// The address part: the file name with a small first letter.
    name: String,
}

/// One line of `routes.php`.
struct Rule {
    /// Address with `{}` where a group is, and whether each is a number.
    template: Vec<String>,
    groups: Vec<bool>,
    target: Vec<String>,
    only: Option<HttpMethod>,
}

/// Finds the pages and adds one pseudo entry per page to `facts`.
pub(super) fn entries(facts: &mut [FileFacts], fw: &FwCx<'_>) -> Entries {
    let mut out = Entries::default();
    let profile = fw.profile();
    let routing = &profile.routing;
    let settings = |file: &str, variable: &str| -> Vec<Setting> {
        let path = fw.app.path(file);
        facts
            .iter()
            .filter(|f| f.path == path)
            .flat_map(|f| f.settings.iter())
            .filter(|s| s.variable == variable)
            .cloned()
            .collect()
    };
    let config_file = format!("{}/config.php", profile.structure.config);
    let config = settings(&config_file, "config");
    let route_settings = settings(&routing.file, &routing.variable);
    let default_controller = last_value(&route_settings, &routing.default_controller)
        .and_then(Value::text)
        .unwrap_or("")
        .to_ascii_lowercase();

    let config_path = fw.app.path(&config_file);
    let hooks_on = match last_value(&config, &profile.lifecycle.hook_switch) {
        Some(value) => value.is_on(),
        None => !facts.iter().any(|f| f.path == config_path),
    };
    if !facts.iter().any(|f| f.path == config_path) {
        out.diagnostics.push(Diagnostic::warning(
            config_path,
            "the settings file is not in this copy; hooks are taken as switched on",
        ));
    }
    let routes_path = fw.app.path(&routing.file);
    if !facts.iter().any(|f| f.path == routes_path) {
        out.diagnostics.push(Diagnostic::warning(
            routes_path,
            "the address rules are not in this copy; pages are listed under their automatic addresses",
        ));
    }
    let before = before_the_page(fw, &settings, hooks_on);
    let rest_guards = rest_guards(fw, &settings(&profile.rest.file, "config"));
    let prefix = format!("{}{}", fw.address, index_page(&config));

    /* Classes by name, and the controllers. */
    let mut classes: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (i, file) in facts.iter().enumerate() {
        for (j, class) in file.classes.iter().enumerate() {
            classes
                .entry(class.name.to_ascii_lowercase())
                .or_default()
                .push((i, j));
        }
    }
    /* Of several classes with one name, the one its file is named after
     * is the real one; the others are mostly old copies. */
    for (name, list) in &mut classes {
        list.sort_by_key(|(f, _)| (!named_after(&facts[*f].path, name), *f));
    }
    let folder = format!("{}/", fw.app.path(&profile.structure.controllers));
    let mut controllers = Vec::new();
    for (i, file) in facts.iter().enumerate() {
        let Some(relative) = file.path.strip_prefix(&folder) else {
            continue;
        };
        let Some(stem) = relative.strip_suffix(".php") else {
            continue;
        };
        let mut dirs: Vec<String> = stem.split('/').map(str::to_string).collect();
        let name = dirs.pop().unwrap_or_default();
        match file
            .classes
            .iter()
            .position(|c| !c.namespaced && c.name.eq_ignore_ascii_case(&name))
        {
            Some(class) => controllers.push(Controller {
                file: i,
                class,
                dirs,
                name: small_first(&name),
            }),
            None => out.explain.push((
                file.path.clone(),
                "not a controller: no plain class has the name of the file".to_string(),
            )),
        }
    }

    let rules = rules(&route_settings, routing, fw, &mut out.diagnostics);

    let mut new_functions: Vec<(usize, FunctionDef)> = Vec::new();
    for controller in &controllers {
        let file = &facts[controller.file];
        let class = &file.classes[controller.class];
        let class_name = class.name.to_ascii_lowercase();
        let lineage = lineage(controller, facts, &classes, fw);
        let is_rest = fw.rest_classes.contains(&class_name);
        let remap = lineage.iter().find_map(|(f, c)| {
            facts[*f].classes[*c]
                .methods
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(&routing.remap))
                .map(|m| (*f, m))
        });
        let dynamic_remap =
            remap.is_some_and(|(f, m)| facts[f].functions[m.function].body.dynamic_call);

        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut pages = 0usize;
        for &(f, c) in &lineage {
            for method in &facts[f].classes[c].methods {
                let lower = method.name.to_ascii_lowercase();
                let is_remap = lower == routing.remap;
                if !seen.insert(lower.clone()) || !method.public {
                    continue;
                }
                let is_page = match remap {
                    Some(_) if !dynamic_remap => is_remap,
                    _ => !lower.starts_with(&routing.hidden_prefix),
                };
                if !is_page || lower == class_name {
                    continue;
                }
                let (action, only) = if is_rest {
                    match rest_action(&method.name) {
                        Some((action, verb)) => (action, Some(verb)),
                        None => continue,
                    }
                } else {
                    (method.name.clone(), None)
                };

                let params: Vec<PathParam> = method
                    .params
                    .iter()
                    .filter(|p| !p.variadic)
                    .take(if is_remap { 1 } else { usize::MAX })
                    .map(|p| PathParam {
                        name: p.name.clone(),
                        integer: p.integer,
                    })
                    .collect();
                let is_default = controller.name.eq_ignore_ascii_case(&default_controller);
                /* Arguments of a REST index and of _remap() follow the class. */
                let hides =
                    is_remap || (is_rest && action.eq_ignore_ascii_case(&routing.default_method));
                let own = automatic(controller, &action, &params, is_default, hides, routing);
                let mut addresses = named(&rules, controller, &action, &params, only, routing);
                if addresses.is_empty() {
                    addresses.push(PageAddress {
                        path: own,
                        params,
                        only,
                    });
                }
                for address in &mut addresses {
                    address.path = format!("{prefix}{}", address.path);
                    if address.path.is_empty() {
                        address.path.push('/');
                    }
                }

                let mut segments: Vec<String> = controller.dirs.clone();
                segments.push(controller.name.clone());
                segments.push(action.clone());
                let page = Page {
                    controller: class_name.clone(),
                    action: action.to_ascii_lowercase(),
                    segments: segments.iter().map(|s| s.to_ascii_lowercase()).collect(),
                };
                let origin = &facts[f].functions[method.function];
                let mut calls = before.clone();
                calls.push(format!("^{class_name}::__construct"));
                if dynamic_remap && !is_remap {
                    calls.push(format!("^{class_name}::{}", routing.remap));
                }
                let function = facts[f].functions.len()
                    + new_functions.iter().filter(|(file, _)| *file == f).count();
                new_functions.push((f, pseudo_entry(origin, method.function, &calls)));
                pages += 1;
                out.list.push(Entry {
                    file: f,
                    function,
                    class: class_name.clone(),
                    controller_file: file.path.clone(),
                    page,
                    addresses,
                    guards: if is_rest {
                        rest_guards.clone()
                    } else {
                        Vec::new()
                    },
                });
            }
        }
        out.explain.push((
            file.path.clone(),
            format!("controller {}: {pages} page function(s)", class.name),
        ));
    }
    for (file, function) in new_functions {
        facts[file].functions.push(function);
    }
    out
}

/// The class and its project base classes, as (file, class).
fn lineage(
    controller: &Controller,
    facts: &[FileFacts],
    classes: &HashMap<String, Vec<(usize, usize)>>,
    fw: &FwCx<'_>,
) -> Vec<(usize, usize)> {
    let mut out = vec![(controller.file, controller.class)];
    while out.len() < MAX_PARENTS {
        let Some(&(f, c)) = out.last() else { break };
        let class: &ClassDef = &facts[f].classes[c];
        let Some(parent) = &class.parent else { break };
        if fw.profile().lifecycle.classes.contains(parent) {
            break;
        }
        match classes.get(parent).and_then(|l| l.first()) {
            Some(&next) if !out.contains(&next) => out.push(next),
            _ => break,
        }
    }
    out
}

/// The page function's body with the calls that run before it in front:
/// each is a guard site in force for every fact of the body.
fn pseudo_entry(origin: &FunctionDef, index: usize, calls: &[String]) -> FunctionDef {
    let mut body = origin.body.clone();
    let mut before = Vec::new();
    for name in calls {
        let site = u32::try_from(body.sites.len()).unwrap_or(u32::MAX);
        before.push(Active {
            site,
            methods: None,
            when: Vec::new(),
            local: false,
            maybe: false,
        });
        body.sites.push(Site {
            kind: SiteKind::Before(name.clone()),
            line: origin.line,
            ctx: Ctx::default(),
        });
    }
    let first = body.sites.len() - calls.len();
    {
        let Body {
            reads,
            includes,
            calls,
            raw_body,
            dynamic_reads,
            sites,
            sinks,
            ..
        } = &mut body;
        reads
            .iter_mut()
            .map(|x| &mut x.ctx)
            .chain(includes.iter_mut().map(|x| &mut x.ctx))
            .chain(calls.iter_mut().map(|x| &mut x.ctx))
            .chain(raw_body.iter_mut())
            .chain(dynamic_reads.iter_mut().map(|x| &mut x.ctx))
            .chain(sites.iter_mut().take(first).map(|x| &mut x.ctx))
            .chain(sinks.iter_mut().map(|x| &mut x.ctx))
            .for_each(|ctx| ctx.after.extend(before.iter().cloned()));
    }
    for name in calls {
        body.calls.push(super::facts::Call {
            name: name.clone(),
            line: origin.line,
            ctx: Ctx::default(),
        });
    }
    /* A return ends the page function, and with it the request's code. */
    for active in &mut body.end_active {
        active.local = false;
        active.maybe = false;
    }
    before.append(&mut body.end_active);
    body.end_active = before;
    FunctionDef {
        name: origin.name.clone(),
        shown: origin.shown.clone(),
        entry_of: Some(index),
        line: origin.line,
        end: origin.end,
        body,
        params: Vec::new(),
        ir: Vec::new(),
    }
}

/// Hooks and autoloaded libraries, as calls, in the order they run.
fn before_the_page(
    fw: &FwCx<'_>,
    settings: &dyn Fn(&str, &str) -> Vec<Setting>,
    hooks_on: bool,
) -> Vec<String> {
    let life = &fw.profile().lifecycle;
    let mut hooks = Vec::new();
    let mut late = Vec::new();
    if hooks_on {
        let all = settings(&life.hook_file, &life.hook_variable);
        for point in &life.hook_points {
            for setting in all
                .iter()
                .filter(|s| s.keys.first() == Some(&Some(point.clone())))
            {
                /* One hook, or a list of hooks. */
                let found = match &setting.value {
                    Value::List(items) if items.iter().all(|(k, _)| k.is_none()) => {
                        items.iter().filter_map(|(_, v)| hook_calls(v)).collect()
                    }
                    one => hook_calls(one).into_iter().collect::<Vec<_>>(),
                };
                if point.starts_with("post_") {
                    late.extend(found.into_iter().flatten());
                } else {
                    hooks.extend(found.into_iter().flatten());
                }
            }
        }
    }
    let mut libraries = Vec::new();
    for setting in settings(&life.autoload_file, &life.autoload_variable) {
        let loads_classes = matches!(
            setting.keys.first().and_then(|k| k.as_deref()),
            Some("libraries" | "model")
        );
        if let (true, Value::List(items)) = (loads_classes, &setting.value) {
            for (key, value) in items {
                let name = key.as_deref().or(value.text()).unwrap_or("");
                let class = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
                libraries.push(format!("{class}::__construct"));
            }
        }
    }
    /* The order matters only for reading: all of them run before the page. */
    hooks.extend(libraries);
    hooks.extend(late);
    hooks
}

fn hook_calls(value: &Value) -> Option<Vec<String>> {
    let Value::List(items) = value else {
        return None;
    };
    let get = |name: &str| {
        items
            .iter()
            .find(|(k, _)| k.as_deref() == Some(name))
            .and_then(|(_, v)| v.text())
            .filter(|t| !t.is_empty())
            .map(str::to_ascii_lowercase)
    };
    let function = get("function")?;
    Some(match get("class") {
        Some(class) => vec![
            format!("{class}::__construct"),
            format!("{class}::{function}"),
        ],
        None => vec![function],
    })
}

/// Property names and classes the autoload file sets up.
pub(super) fn autoloaded(facts: &[FileFacts], fw: &FwCx<'_>) -> Vec<(String, String)> {
    let life = &fw.profile().lifecycle;
    let path = fw.app.path(&life.autoload_file);
    let mut out = Vec::new();
    for setting in facts
        .iter()
        .filter(|f| f.path == path)
        .flat_map(|f| f.settings.iter())
        .filter(|s| s.variable == life.autoload_variable)
    {
        let Value::List(items) = &setting.value else {
            continue;
        };
        for (key, value) in items {
            let Some(text) = value.text() else { continue };
            let path = key.as_deref().unwrap_or(text);
            let class = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
            let property = match key {
                Some(_) => text.to_ascii_lowercase(),
                None => class.clone(),
            };
            out.push((property, class));
        }
    }
    out
}

fn last_value<'s>(settings: &'s [Setting], key: &str) -> Option<&'s Value> {
    settings
        .iter()
        .rev()
        .find(|s| s.keys.len() == 1 && s.keys[0].as_deref() == Some(key))
        .map(|s| &s.value)
}

/// `/index.php` when addresses carry it.
fn index_page(config: &[Setting]) -> String {
    match last_value(config, "index_page").and_then(Value::text) {
        Some(page) if !page.is_empty() => format!("/{page}"),
        _ => String::new(),
    }
}

/// Guards that a REST settings file switches on for every REST page.
fn rest_guards(fw: &FwCx<'_>, config: &[Setting]) -> Vec<RouteGuard> {
    let rest = &fw.profile().rest;
    let mut out = Vec::new();
    let mut add = |switch: &str, kind: GuardKind, roles: Vec<String>| {
        let Some(setting) = config
            .iter()
            .rev()
            .find(|s| s.keys.len() == 1 && s.keys[0].as_deref() == Some(switch))
        else {
            return;
        };
        if !setting.value.is_on() {
            return;
        }
        if let Ok(at) = Loc::new(fw.app.path(&rest.file), setting.line) {
            out.push(RouteGuard {
                kind,
                roles,
                at,
                via: format!("{switch} is on for every REST page"),
                enforced: true,
                scope: GuardScope::HandlerEntry,
            });
        }
    };
    let key = last_value(config, &rest.key_name)
        .and_then(Value::text)
        .unwrap_or(&rest.key_default);
    add(
        &rest.key_switch,
        GuardKind::ApiKey,
        vec![format!("api_key:{key}")],
    );
    add(&rest.login_switch, GuardKind::Authn, Vec::new());
    out
}

/// `users_get` -> `users`, GET.
fn rest_action(name: &str) -> Option<(String, HttpMethod)> {
    let (action, verb) = name.rsplit_once('_')?;
    let method = HttpMethod::ALL
        .into_iter()
        .find(|m| m.as_str().eq_ignore_ascii_case(verb))?;
    (!action.is_empty()).then(|| (action.to_string(), method))
}

/// `a/Users.php` is named after the class users.
pub(super) fn named_after(path: &str, class: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.')
        .is_some_and(|(stem, _)| stem.eq_ignore_ascii_case(class))
}

fn small_first(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => first.to_ascii_lowercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// The address CodeIgniter gives a page by itself.
fn automatic(
    controller: &Controller,
    action: &str,
    params: &[PathParam],
    is_default: bool,
    hides_action: bool,
    routing: &crate::framework::Routing,
) -> String {
    let mut path = String::new();
    for dir in &controller.dirs {
        path.push('/');
        path.push_str(dir);
    }
    let is_index = action.eq_ignore_ascii_case(&routing.default_method);
    let short = is_index && params.is_empty();
    if !(short && is_default) {
        path.push('/');
        path.push_str(&controller.name);
    }
    if !short && !hides_action {
        path.push('/');
        path.push_str(action);
    }
    for p in params {
        path.push_str(&format!("/{{{}}}", p.name));
    }
    path
}

fn rules(
    settings: &[Setting],
    routing: &crate::framework::Routing,
    fw: &FwCx<'_>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Rule> {
    let mut out = Vec::new();
    for setting in settings {
        let Some(Some(key)) = setting.keys.first() else {
            continue;
        };
        if routing.reserved.contains(key) {
            continue;
        }
        let only = match setting.keys.get(1) {
            Some(Some(verb)) => HttpMethod::ALL
                .into_iter()
                .find(|m| m.as_str().eq_ignore_ascii_case(verb)),
            _ => None,
        };
        let parsed = setting
            .value
            .text()
            .and_then(|target| Some((target, template(key)?)));
        match parsed {
            Some((target, (template, groups))) => out.push(Rule {
                template,
                groups,
                target: target
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .collect(),
                only,
            }),
            None => diagnostics.push(Diagnostic::note(
                format!("{}:{}", fw.app.path(&routing.file), setting.line),
                "this address rule is not a plain pattern; the page is listed under its automatic address",
            )),
        }
    }
    out
}

/// An address pattern as parts, with `{}` for each group in brackets, and
/// for each group whether it takes numbers only.
fn template(key: &str) -> Option<(Vec<String>, Vec<bool>)> {
    let mut parts = Vec::new();
    let mut groups = Vec::new();
    let mut part = String::new();
    let mut chars = key.trim_matches('/').chars();
    while let Some(c) = chars.next() {
        match c {
            '/' => parts.push(std::mem::take(&mut part)),
            '(' => {
                let mut inner = String::new();
                let mut depth = 1;
                for c in chars.by_ref() {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 {
                        break;
                    }
                    inner.push(c);
                }
                if depth != 0 || inner.contains('(') {
                    return None;
                }
                let number = matches!(inner.trim_end_matches(['+', '*']), ":num" | "\\d" | "[0-9]");
                groups.push(number);
                part.push_str("{}");
            }
            '[' | ']' | '{' | '}' | '|' | '+' | '*' | '?' | '^' | '$' | '\\' | ')' => return None,
            c => part.push(c),
        }
    }
    parts.push(part);
    Some((parts, groups))
}

/// The addresses `routes.php` gives a page.
fn named(
    rules: &[Rule],
    controller: &Controller,
    action: &str,
    params: &[PathParam],
    only: Option<HttpMethod>,
    routing: &crate::framework::Routing,
) -> Vec<PageAddress> {
    let mut out: Vec<PageAddress> = Vec::new();
    for rule in rules {
        let mut own: Vec<&str> = controller.dirs.iter().map(String::as_str).collect();
        own.push(&controller.name);
        if rule.target.len() < own.len()
            || !own
                .iter()
                .zip(&rule.target)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            continue;
        }
        let rest = &rule.target[own.len()..];
        let target_action = rest.first().map_or(routing.default_method.as_str(), |a| a);
        if !target_action.eq_ignore_ascii_case(action) {
            continue;
        }
        if let (Some(a), Some(b)) = (only, rule.only)
            && a != b
        {
            continue;
        }
        /* Which argument group k feeds. */
        let mut names: Vec<Option<PathParam>> = vec![None; rule.groups.len()];
        for (position, value) in rest.iter().skip(1).enumerate() {
            let group = value
                .strip_prefix('$')
                .and_then(|n| n.parse::<usize>().ok());
            if let Some(k) = group.filter(|k| (1..=names.len()).contains(k)) {
                names[k - 1] = params.get(position).cloned();
            }
        }
        let mut list = Vec::new();
        for (k, name) in names.into_iter().enumerate() {
            let integer = rule.groups[k];
            list.push(match name {
                Some(p) => PathParam {
                    integer: p.integer || integer,
                    ..p
                },
                None => PathParam {
                    name: format!("part{}", k + 1),
                    integer,
                },
            });
        }
        let mut k = 0;
        let mut path = String::new();
        for part in &rule.template {
            path.push('/');
            let mut rest = part.as_str();
            while let Some(at) = rest.find("{}") {
                path.push_str(&rest[..at]);
                path.push_str(&format!("{{{}}}", list[k].name));
                k += 1;
                rest = &rest[at + 2..];
            }
            path.push_str(rest);
        }
        let address = PageAddress {
            path,
            params: list,
            only: only.or(rule.only),
        };
        if !out.contains(&address) {
            out.push(address);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_patterns() {
        assert_eq!(
            template("course/(:num)"),
            Some((vec!["course".into(), "{}".into()], vec![true]))
        );
        assert_eq!(
            template("a-(\\d+)/(:any)"),
            Some((vec!["a-{}".into(), "{}".into()], vec![true, false]))
        );
        assert_eq!(template("(en|fr)/x").map(|t| t.1), Some(vec![false]));
        assert_eq!(template("news/.*|old"), None);
        assert_eq!(template("a/((b))"), None);
    }

    #[test]
    fn rest_names_end_in_the_method() {
        assert_eq!(
            rest_action("user_list_get"),
            Some(("user_list".to_string(), HttpMethod::Get))
        );
        assert_eq!(rest_action("get"), None);
        assert_eq!(rest_action("user_list"), None);
    }
}
