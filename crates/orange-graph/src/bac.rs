/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The access-control rules BAC-1 to BAC-5 (PLAN 5.6, D39, D45, D47). They
 * read only the language-neutral route records: guards with scope and
 * enforcement, sinks with the guards that cover them, and the bypass a
 * front controller leaves open. Every candidate's origin is the graph.
 */

use std::collections::BTreeMap;

use orange_core::ids;
use orange_core::ir::{Route, RouteGuard, RouteSink};
use orange_core::plan::{
    AccessExpect, BodyExpect, Candidate, Check, Confidence, Evidence, EvidenceRole, GuardKind,
    GuardScope, IssueClass, Origin, Sink, Status,
};

use crate::roles::Roles;
use crate::{ROLE_ANONYMOUS, ROLE_AUTHENTICATED};

/// BAC-3 needs at least this many sibling endpoints, all guarded (D45).
const MIN_SIBLINGS: usize = 2;

/// The reason of a finding that compares two addresses of one function.
pub const OTHER_ADDRESS: &str = "same_function_has_a_check_at_another_address";

/// Path parts that mark an admin area (BAC-4).
const ADMIN_PARTS: [&str; 3] = ["admin", "superuser", "moderator"];
const ADMIN_WORDS: [&str; 4] = ["manage", "management", "backend", "backoffice"];

/// The candidates of one route. `all` is every route of the project, for
/// the sibling test of BAC-3.
pub fn candidates(
    endpoint_id: &str,
    route: &Route,
    all: &[Route],
    roles: &Roles,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    bac1(endpoint_id, route, roles, &mut out);
    bac2(endpoint_id, route, roles, &mut out);
    bac3(endpoint_id, route, all, &mut out);
    bac4(endpoint_id, route, &mut out);
    bac5(endpoint_id, route, &mut out);
    bac3_other_address(endpoint_id, route, all, &mut out);
    out
}

/// Enforced guards that count for the whole handler.
fn entry_guards(route: &Route) -> impl Iterator<Item = (usize, &RouteGuard)> {
    route.guards.iter().enumerate().filter(|(_, g)| {
        g.enforced && matches!(g.scope, GuardScope::Route | GuardScope::HandlerEntry)
    })
}

fn has_unknown(route: &Route) -> bool {
    entry_guards(route).any(|(_, g)| g.kind == GuardKind::Unknown)
}

/// BAC-1: a guard whose branch does not end the request.
fn bac1(endpoint_id: &str, route: &Route, roles: &Roles, out: &mut Vec<Candidate>) {
    for guard in route
        .guards
        .iter()
        .filter(|g| !g.enforced && g.kind != GuardKind::Unknown)
    {
        let as_role = roles.denied_role(guard);
        out.push(Candidate {
            id: ids::candidate_id(endpoint_id, IssueClass::BrokenAccessControl, None, Some("BAC-1"), Some(guard.at.file())),
            class: IssueClass::BrokenAccessControl,
            cwe: "CWE-698".to_string(),
            status: Status::Candidate,
            unresolved_reason: None,
            confidence: Confidence::High,
            confidence_reasons: vec!["guard_branch_does_not_end_request".to_string()],
            origin: graph("BAC-1"),
            source: None,
            sink: None,
            evidence: vec![evidence(guard, "the failing branch redirects or denies but does not end the request")],
            checks: vec![
                Check::InspectRedirectBody {
                    as_role: as_role.clone(),
                    expect: BodyExpect::EmptyBody,
                },
                Check::ReplayAsRole {
                    as_role: as_role.clone(),
                    expect: AccessExpect::Deny,
                },
            ],
            note: format!(
                "The {} check at {} does not stop the request, so the rest of the page still runs for {as_role}.",
                kind_word(guard.kind),
                guard.at
            ),
        });
    }
}

/// BAC-2: a state-changing sink runs before a guard of the handler.
fn bac2(endpoint_id: &str, route: &Route, roles: &Roles, out: &mut Vec<Candidate>) {
    let guards: Vec<(usize, &RouteGuard)> = entry_guards(route)
        .filter(|(_, g)| g.kind != GuardKind::Unknown)
        .collect();
    let Some(&(_, first)) = guards.first() else {
        return;
    };
    for sink in route.sinks.iter().filter(|s| s.state_changing) {
        let uncovered: Vec<&RouteGuard> = guards
            .iter()
            .filter(|(i, _)| !sink.guarded_by.contains(i))
            .map(|(_, g)| *g)
            .collect();
        let Some(late) = uncovered.first() else {
            continue;
        };
        let as_role = roles.denied_role(first);
        out.push(Candidate {
            id: ids::candidate_id(
                endpoint_id,
                IssueClass::BrokenAccessControl,
                None,
                Some(&sink.function),
                Some(&sink.callee),
            ),
            class: IssueClass::BrokenAccessControl,
            cwe: "CWE-862".to_string(),
            status: Status::Candidate,
            unresolved_reason: None,
            confidence: Confidence::Medium,
            confidence_reasons: vec!["state_changing_sink_before_guard".to_string()],
            origin: graph("BAC-2"),
            source: None,
            sink: Some(plan_sink(sink)),
            evidence: vec![
                sink_evidence(sink, "changes state before the guard runs"),
                evidence(late, "the guard runs after the sink"),
            ],
            checks: vec![Check::ReplayAsRole {
                as_role: as_role.clone(),
                expect: AccessExpect::Deny,
            }],
            note: format!(
                "{}() at {} changes state before the {} check at {}, so {as_role} can trigger it.",
                sink.callee,
                sink.at,
                kind_word(late.kind),
                late.at
            ),
        });
    }
}

/// BAC-3: a state-changing route without a guard, among guarded siblings.
fn bac3(endpoint_id: &str, route: &Route, all: &[Route], out: &mut Vec<Candidate>) {
    if entry_guards(route).next().is_some() || has_unknown(route) {
        return;
    }
    let Some(sink) = route.sinks.iter().find(|s| s.state_changing) else {
        return;
    };
    let folder = group_of(route);
    let mut siblings: BTreeMap<&str, bool> = BTreeMap::new();
    for other in all
        .iter()
        .filter(|r| r.path != route.path && group_of(r) == folder)
    {
        let guarded = entry_guards(other).any(|(_, g)| g.kind != GuardKind::Unknown);
        let slot = siblings.entry(other.path.as_str()).or_insert(true);
        *slot &= guarded;
    }
    if siblings.len() < MIN_SIBLINGS || !siblings.values().all(|g| *g) {
        return;
    }
    out.push(Candidate {
        id: ids::candidate_id(
            endpoint_id,
            IssueClass::BrokenAccessControl,
            None,
            Some(&sink.function),
            Some(&sink.callee),
        ),
        class: IssueClass::BrokenAccessControl,
        cwe: "CWE-862".to_string(),
        status: Status::Candidate,
        unresolved_reason: None,
        confidence: Confidence::Medium,
        confidence_reasons: vec![
            "state_changing_sink_without_guard".to_string(),
            "all_siblings_guarded".to_string(),
        ],
        origin: graph("BAC-3"),
        source: None,
        sink: Some(plan_sink(sink)),
        evidence: vec![sink_evidence(sink, "changes state with no guard on the route")],
        checks: vec![Check::ReplayAsRole {
            as_role: ROLE_ANONYMOUS.to_string(),
            expect: AccessExpect::Deny,
        }],
        note: format!(
            "{} changes state with no access check, while the {} other endpoints in {folder}{} all have one.",
            route.path,
            siblings.len(),
            if route.group.is_some() { "" } else { "/" }
        ),
    });
}

/// BAC-3 at a second address: the same function is guarded at one address
/// and open at this one. Only for a page no other rule names.
fn bac3_other_address(endpoint_id: &str, route: &Route, all: &[Route], out: &mut Vec<Candidate>) {
    if !out.is_empty() || entry_guards(route).next().is_some() {
        return;
    }
    let guarded = all
        .iter()
        .filter(|r| r.handler == route.handler && r.path != route.path)
        .find_map(|r| {
            let (_, guard) = entry_guards(r).find(|(_, g)| g.kind != GuardKind::Unknown)?;
            Some((r, guard))
        });
    let Some((other, guard)) = guarded else {
        return;
    };
    out.push(Candidate {
        id: ids::candidate_id(
            endpoint_id,
            IssueClass::BrokenAccessControl,
            None,
            Some("BAC-3"),
            Some(&other.path),
        ),
        class: IssueClass::BrokenAccessControl,
        cwe: "CWE-862".to_string(),
        status: Status::Candidate,
        unresolved_reason: None,
        confidence: Confidence::Medium,
        confidence_reasons: vec![OTHER_ADDRESS.to_string()],
        origin: graph("BAC-3"),
        source: None,
        sink: None,
        evidence: vec![evidence(guard, "the check at the other address")],
        checks: vec![Check::ReplayAsRole {
            as_role: ROLE_ANONYMOUS.to_string(),
            expect: AccessExpect::Deny,
        }],
        note: format!(
            "{} runs the same code as {}, which has an access check; {} has none.",
            route.path, other.path, route.path
        ),
    });
}

/// BAC-4: an admin-like route with no role guard.
fn bac4(endpoint_id: &str, route: &Route, out: &mut Vec<Candidate>) {
    if !is_admin_like(&route.path) || has_unknown(route) {
        return;
    }
    if entry_guards(route).any(|(_, g)| g.kind == GuardKind::Role) {
        return;
    }
    let authn = entry_guards(route)
        .find(|(_, g)| g.kind == GuardKind::Authn)
        .map(|(_, g)| g);
    let as_role = if authn.is_some() {
        ROLE_AUTHENTICATED
    } else {
        ROLE_ANONYMOUS
    };
    out.push(Candidate {
        id: ids::candidate_id(
            endpoint_id,
            IssueClass::BrokenAccessControl,
            None,
            Some("BAC-4"),
            None,
        ),
        class: IssueClass::BrokenAccessControl,
        cwe: "CWE-862".to_string(),
        status: Status::Candidate,
        unresolved_reason: None,
        confidence: Confidence::Low,
        confidence_reasons: vec!["admin_like_path".to_string(), "no_role_guard".to_string()],
        origin: graph("BAC-4"),
        source: None,
        sink: None,
        evidence: authn
            .map(|g| vec![evidence(g, "checks only that the user is logged in")])
            .unwrap_or_default(),
        checks: vec![Check::ReplayAsRole {
            as_role: as_role.to_string(),
            expect: AccessExpect::Deny,
        }],
        note: format!(
            "{} looks like an admin page but checks no role, so {as_role} may use it.",
            route.path
        ),
    });
}

/// BAC-5: a page a front controller guards, requested directly (D39).
fn bac5(endpoint_id: &str, route: &Route, out: &mut Vec<Candidate>) {
    let Some(bypass) = &route.bypass else {
        return;
    };
    let mut evidence_list = vec![Evidence {
        at: bypass.include_at.clone(),
        role: EvidenceRole::Propagation,
        note: format!(
            "{} includes this page after its guard",
            bypass.front_controller
        ),
    }];
    evidence_list.extend(
        bypass
            .guards
            .iter()
            .map(|g| evidence(g, "runs in the front controller only")),
    );
    out.push(Candidate {
        id: ids::candidate_id(
            endpoint_id,
            IssueClass::BrokenAccessControl,
            None,
            Some("BAC-5"),
            Some(&bypass.front_controller),
        ),
        class: IssueClass::BrokenAccessControl,
        cwe: "CWE-425".to_string(),
        status: Status::Candidate,
        unresolved_reason: None,
        confidence: Confidence::Medium,
        confidence_reasons: vec![
            "front_controller_guard_skipped_by_direct_request".to_string(),
            "page_has_no_guard".to_string(),
        ],
        origin: graph("BAC-5"),
        source: None,
        sink: None,
        evidence: evidence_list,
        checks: vec![Check::ReplayAsRole {
            as_role: ROLE_ANONYMOUS.to_string(),
            expect: AccessExpect::Deny,
        }],
        note: format!(
            "{} is guarded when reached through {}, but the file can be requested directly without that guard.",
            route.path, bypass.front_controller
        ),
    });
}

fn graph(rule: &str) -> Origin {
    Origin::Graph {
        rule: rule.to_string(),
    }
}

fn evidence(guard: &RouteGuard, note: &str) -> Evidence {
    Evidence {
        at: guard.at.clone(),
        role: EvidenceRole::Guard,
        note: format!("{} ({}): {note}", kind_word(guard.kind), guard.via),
    }
}

fn sink_evidence(sink: &RouteSink, note: &str) -> Evidence {
    Evidence {
        at: sink.at.clone(),
        role: EvidenceRole::Sink,
        note: format!("{}() in {}: {note}", sink.callee, sink.function),
    }
}

fn plan_sink(sink: &RouteSink) -> Sink {
    Sink {
        kind: sink.kind,
        callee: sink.callee.clone(),
        at: sink.at.clone(),
        context: "state_change".to_string(),
    }
}

fn kind_word(kind: GuardKind) -> &'static str {
    match kind {
        GuardKind::Authn => "login",
        GuardKind::Role => "role",
        GuardKind::Ownership => "ownership",
        GuardKind::ApiKey => "api key",
        GuardKind::Unknown => "unknown",
    }
}

/// `/admin/users.php` -> `/admin`; `/index.php` -> ``.
/// Pages that belong together: one controller, or one folder.
fn group_of(route: &Route) -> &str {
    route
        .group
        .as_deref()
        .unwrap_or_else(|| folder_of(&route.path))
}

fn folder_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("")
}

/// A path part, or a `-`/`_` separated word of it, that starts with an
/// admin word (`admin`, `administration`, `wp-admin`, `site_admin`), or is
/// one of the management words. `badminton` does not count.
fn is_admin_like(path: &str) -> bool {
    path.split('/').filter(|p| !p.is_empty()).any(|part| {
        let stem = part
            .rsplit_once('.')
            .map(|(s, _)| s)
            .unwrap_or(part)
            .to_ascii_lowercase();
        ADMIN_WORDS.contains(&stem.as_str())
            || stem
                .split(['-', '_'])
                .any(|word| ADMIN_PARTS.iter().any(|w| word.starts_with(w)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use orange_core::evidence::Loc;
    use orange_core::plan::{Handler, HttpMethod};

    fn at(path: &str, function: &str, guarded: bool) -> Route {
        Route {
            method: HttpMethod::Get,
            path: path.to_string(),
            pack: "test".to_string(),
            handler: Handler {
                file: "a.php".to_string(),
                line: 3,
                function: function.to_string(),
            },
            params: Vec::new(),
            body: None,
            guards: guarded
                .then(|| RouteGuard {
                    kind: GuardKind::Role,
                    roles: vec!["boss".to_string()],
                    at: Loc::new("g.php", 2).expect("valid"),
                    via: "test".to_string(),
                    enforced: true,
                    scope: GuardScope::Route,
                })
                .into_iter()
                .collect(),
            sinks: Vec::new(),
            bypass: None,
            flows: Vec::new(),
            group: None,
        }
    }

    #[test]
    fn one_function_guarded_at_one_address_only() {
        let all = [
            at("/staff/pay", "S::pay", true),
            at("/export/pay", "S::pay", false),
            at("/help", "S::help", false),
        ];
        let roles = Roles::build(&all, &orange_core::config::Config::default());
        let found: Vec<usize> = all
            .iter()
            .map(|r| candidates("ep_1", r, &all, &roles).len())
            .collect();
        assert_eq!(found, [0, 1, 0]);
    }

    #[test]
    fn admin_like_paths() {
        assert!(is_admin_like("/admin/stats.php"));
        assert!(is_admin_like("/site_admin.php"));
        assert!(is_admin_like("/manage/x.php"));
        assert!(is_admin_like("/wp-admin/index.php"));
        assert!(is_admin_like("/administration/x.php"));
        assert!(!is_admin_like("/badmintonclub.php"));
        assert!(!is_admin_like("/account/settings.php"));
        assert!(!is_admin_like("/managers.php"));
        assert_eq!(folder_of("/admin/users.php"), "/admin");
        assert_eq!(folder_of("/index.php"), "");
    }
}
