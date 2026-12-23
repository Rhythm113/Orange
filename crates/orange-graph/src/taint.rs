/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The taint rules (PLAN 5.6, D50, D55, D56): SQLI-1, XSS-1, RCE-1, PATH-1,
 * DESER-1, REDIR-1, CTX-1 and IDOR-1, from the flows the engine found for
 * a route. A flow no sanitizer covers is a candidate of its sink's class;
 * one whose sanitizers do not cover its context is CTX-1; one through a
 * function Orange cannot see into is unresolved (PLAN 5.7). IDOR-1 is an
 * object lookup by a request id on a login-only route with no owner
 * filter, unresolved with `--no-llm`.
 */

use orange_core::ids;
use orange_core::ir::{Flow, Route, RouteGuard};
use orange_core::plan::{
    AccessExpect, AuthRequired, Candidate, Check, Confidence, Evidence, EvidenceRole, GuardKind,
    GuardScope, InjectExpect, InjectFamily, IssueClass, ObjectOwner, Origin, ParamIn, SinkKind,
    Source, Status, UnresolvedReason,
};

use crate::roles::Roles;
use crate::{ROLE_ANONYMOUS, ROLE_AUTHENTICATED};

/// What a sink kind means as a finding.
pub(crate) struct Class {
    pub rule: &'static str,
    pub class: IssueClass,
    pub cwe: &'static str,
    pub family: InjectFamily,
    pub expect: InjectExpect,
    pub confidence: Confidence,
}

pub(crate) fn class_of(sink: SinkKind) -> Class {
    let (rule, class, cwe, family, expect, confidence) = match sink {
        SinkKind::Sql => (
            "SQLI-1",
            IssueClass::Sqli,
            "CWE-89",
            InjectFamily::Sqli,
            InjectExpect::SqlErrorOrBooleanDiff,
            Confidence::High,
        ),
        SinkKind::HtmlOutput => (
            "XSS-1",
            IssueClass::Xss,
            "CWE-79",
            InjectFamily::Xss,
            InjectExpect::ReflectedUnencoded,
            Confidence::High,
        ),
        SinkKind::Command => (
            "RCE-1",
            IssueClass::Rce,
            "CWE-78",
            InjectFamily::Rce,
            InjectExpect::CommandEffect,
            Confidence::High,
        ),
        SinkKind::CodeEval => (
            "RCE-1",
            IssueClass::Rce,
            "CWE-94",
            InjectFamily::Rce,
            InjectExpect::CommandEffect,
            Confidence::High,
        ),
        SinkKind::FileRead | SinkKind::FileWrite | SinkKind::FileInclude => (
            "PATH-1",
            IssueClass::PathTraversal,
            "CWE-22",
            InjectFamily::PathTraversal,
            InjectExpect::FileDisclosed,
            Confidence::High,
        ),
        SinkKind::Deserialize => (
            "DESER-1",
            IssueClass::Deserialization,
            "CWE-502",
            InjectFamily::Deserialization,
            InjectExpect::ObjectInstantiated,
            Confidence::High,
        ),
        SinkKind::Redirect => (
            "REDIR-1",
            IssueClass::OpenRedirect,
            "CWE-601",
            InjectFamily::OpenRedirect,
            InjectExpect::ExternalRedirect,
            Confidence::Medium,
        ),
    };
    Class {
        rule,
        class,
        cwe,
        family,
        expect,
        confidence,
    }
}

fn lower(confidence: Confidence) -> Confidence {
    match confidence {
        Confidence::High => Confidence::Medium,
        Confidence::Medium | Confidence::Low => Confidence::Low,
    }
}

pub fn candidates(endpoint_id: &str, route: &Route, roles: &Roles) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for flow in &route.flows {
        let mut found = Vec::new();
        if flow.injectable && !flow.covered {
            found.push(injection(endpoint_id, route, flow, roles));
        }
        if let Some(idor) = idor(endpoint_id, route, flow, roles) {
            found.push(idor);
        }
        for candidate in found {
            if !out.iter().any(|c| c.id == candidate.id) {
                out.push(candidate);
            }
        }
    }
    out
}

fn injection(endpoint_id: &str, route: &Route, flow: &Flow, roles: &Roles) -> Candidate {
    let class = class_of(flow.sink);
    let wrong_context = !flow.sanitizers.is_empty();
    let rule = if wrong_context { "CTX-1" } else { class.rule };
    let mut confidence = if wrong_context {
        Confidence::Medium
    } else {
        class.confidence
    };
    let mut reasons = vec![if wrong_context {
        "sanitizer_does_not_cover_context".to_string()
    } else {
        "no_sanitizer_on_path".to_string()
    }];
    if flow.guided {
        confidence = lower(confidence);
        reasons.push("sink_known_from_the_guide".to_string());
    }
    if flow.param == "*" {
        confidence = lower(confidence);
        reasons.push("parameter_name_unknown".to_string());
    }
    let (status, unresolved_reason) = match &flow.unresolved {
        Some(_) => {
            confidence = Confidence::Low;
            reasons.push("unknown_function_on_path".to_string());
            (Status::Unresolved, Some(UnresolvedReason::NoLlm))
        }
        None => (Status::Candidate, None),
    };
    let as_role = as_role(route, flow, roles);
    let mut note = format!(
        "{} {} reaches {}() in {} as {}",
        location_word(flow.location),
        flow.param,
        flow.callee,
        function_word(&flow.function),
        flow.context
    );
    if wrong_context {
        note.push_str(&format!(
            " through {}, which does not cover that context.",
            flow.sanitizers.join(", ")
        ));
    } else {
        note.push_str(" with no sanitizer.");
    }
    if let Some(name) = &flow.unresolved {
        note.push_str(&format!(
            " It passes through {name}, which Orange cannot see into."
        ));
    }
    Candidate {
        id: ids::candidate_id(
            endpoint_id,
            class.class,
            Some(&flow.param),
            Some(&flow.function),
            Some(&flow.callee),
        ),
        class: class.class,
        cwe: class.cwe.to_string(),
        status,
        unresolved_reason,
        confidence,
        confidence_reasons: reasons,
        origin: Origin::Graph {
            rule: rule.to_string(),
        },
        source: Some(source(flow)),
        sink: Some(orange_core::plan::Sink {
            kind: flow.sink,
            callee: flow.callee.clone(),
            at: flow.at.clone(),
            context: flow.context.clone(),
        }),
        evidence: evidence(flow),
        checks: vec![Check::InjectParam {
            param: flow.param.clone(),
            location: flow.location,
            family: class.family,
            context: flow.context.clone(),
            as_role,
            expect: class.expect,
        }],
        note,
    }
}

/// IDOR-1 (D56): a request id selects an object on a login-only route and
/// no session value reaches the same call.
fn idor(endpoint_id: &str, route: &Route, flow: &Flow, roles: &Roles) -> Option<Candidate> {
    if !flow.lookup || flow.owner_filter || flow.param == "*" || !id_like(&flow.param) {
        return None;
    }
    if !matches!(
        flow.location,
        ParamIn::Query | ParamIn::Path | ParamIn::Form | ParamIn::Json
    ) {
        return None;
    }
    let guards = covering_guards(route, flow);
    if guards.iter().any(|g| {
        matches!(
            g.kind,
            GuardKind::Role | GuardKind::ApiKey | GuardKind::Unknown
        )
    }) {
        return None;
    }
    if !guards.iter().any(|g| g.kind == GuardKind::Authn) {
        return None;
    }
    let as_role = as_role(route, flow, roles);
    let mut evidence_list = vec![
        Evidence {
            at: flow.source_at.clone(),
            role: EvidenceRole::Source,
            note: format!(
                "{} {} selects the object",
                location_word(flow.location),
                flow.param
            ),
        },
        Evidence {
            at: flow.at.clone(),
            role: EvidenceRole::Sink,
            note: format!(
                "{}() looks it up with no session value in the same call",
                flow.callee
            ),
        },
    ];
    evidence_list.extend(guards.iter().map(|g| Evidence {
        at: g.at.clone(),
        role: EvidenceRole::Guard,
        note: "checks the login, not who owns the object".to_string(),
    }));
    Some(Candidate {
        id: ids::candidate_id(
            endpoint_id,
            IssueClass::Idor,
            Some(&flow.param),
            Some(&flow.function),
            Some(&flow.callee),
        ),
        class: IssueClass::Idor,
        cwe: "CWE-639".to_string(),
        status: Status::Unresolved,
        unresolved_reason: Some(UnresolvedReason::NoLlm),
        confidence: Confidence::Low,
        confidence_reasons: vec![
            "object_lookup_by_request_id".to_string(),
            "no_owner_filter_in_call".to_string(),
        ],
        origin: Origin::Graph {
            rule: "IDOR-1".to_string(),
        },
        source: Some(source(flow)),
        sink: Some(orange_core::plan::Sink {
            kind: flow.sink,
            callee: flow.callee.clone(),
            at: flow.at.clone(),
            context: "object_lookup".to_string(),
        }),
        evidence: evidence_list,
        checks: vec![Check::SwapObjectId {
            param: flow.param.clone(),
            location: flow.location,
            as_role,
            object_owner: ObjectOwner::OtherUserSameRole,
            expect: AccessExpect::Deny,
        }],
        note: format!(
            "Any logged-in user may reach another user's object by changing {} {}; {}() does not filter by the session user.",
            location_word(flow.location),
            flow.param,
            flow.callee
        ),
    })
}

/// The enforced guards that cover a flow: the route's own, and those
/// covering the matching sink of the route (D41).
fn covering_guards<'r>(route: &'r Route, flow: &Flow) -> Vec<&'r RouteGuard> {
    let mut out: Vec<&RouteGuard> = route
        .guards
        .iter()
        .filter(|g| g.enforced && matches!(g.scope, GuardScope::Route | GuardScope::HandlerEntry))
        .collect();
    let sink = route
        .sinks
        .iter()
        .find(|s| s.at == flow.at && s.callee == flow.callee)
        .or_else(|| {
            route
                .sinks
                .iter()
                .find(|s| s.at.file() == flow.at.file() && s.function == flow.function)
        });
    if let Some(sink) = sink {
        for &i in &sink.guarded_by {
            if let Some(g) = route.guards.get(i)
                && !out.contains(&g)
            {
                out.push(g);
            }
        }
    }
    out
}

/// The lowest role that reaches the sink (D55).
fn as_role(route: &Route, flow: &Flow, roles: &Roles) -> String {
    let guards: Vec<RouteGuard> = covering_guards(route, flow)
        .into_iter()
        .cloned()
        .map(|mut g| {
            g.scope = GuardScope::HandlerEntry;
            g
        })
        .collect();
    match roles.access(&guards) {
        (AuthRequired::Known(true), allowed) => {
            if allowed.iter().any(|r| r == ROLE_AUTHENTICATED) {
                ROLE_AUTHENTICATED.to_string()
            } else {
                allowed
                    .first()
                    .cloned()
                    .unwrap_or_else(|| ROLE_ANONYMOUS.to_string())
            }
        }
        _ => ROLE_ANONYMOUS.to_string(),
    }
}

fn source(flow: &Flow) -> Source {
    Source {
        param: flow.param.clone(),
        location: flow.location,
        at: flow.source_at.clone(),
    }
}

fn evidence(flow: &Flow) -> Vec<Evidence> {
    let mut out = vec![Evidence {
        at: flow.source_at.clone(),
        role: EvidenceRole::Source,
        note: format!("{} {} read here", location_word(flow.location), flow.param),
    }];
    for (at, note) in &flow.hops {
        if !out.iter().any(|e| &e.at == at && &e.note == note) {
            out.push(Evidence {
                at: at.clone(),
                role: EvidenceRole::Propagation,
                note: note.clone(),
            });
        }
    }
    if !flow.sanitizers.is_empty() {
        out.push(Evidence {
            at: flow.at.clone(),
            role: EvidenceRole::Sanitizer,
            note: format!("went through {} on the way", flow.sanitizers.join(", ")),
        });
    }
    out.push(Evidence {
        at: flow.at.clone(),
        role: EvidenceRole::Sink,
        note: format!(
            "{}() in {}, {}",
            flow.callee,
            function_word(&flow.function),
            flow.context
        ),
    });
    out
}

fn id_like(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    p == "id"
        || p.ends_with("id")
        || p.ends_with("_id")
        || matches!(
            p.as_str(),
            "uuid" | "ref" | "number" | "num" | "no" | "file" | "filename" | "doc" | "path"
        )
}

fn location_word(location: ParamIn) -> &'static str {
    match location {
        ParamIn::Query => "Query parameter",
        ParamIn::Path => "Path parameter",
        ParamIn::Header => "Header",
        ParamIn::Cookie => "Cookie",
        ParamIn::Form => "Form field",
        ParamIn::Json => "JSON field",
        ParamIn::File => "Uploaded file",
    }
}

fn function_word(function: &str) -> String {
    if function == "<file>" {
        "the top-level code".to_string()
    } else {
        format!("{function}()")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use orange_core::config::Config;
    use orange_core::evidence::Loc;
    use orange_core::plan::{Handler, HttpMethod};

    fn flow(sink: SinkKind, param: &str, sanitizers: &[&str], unresolved: Option<&str>) -> Flow {
        Flow {
            sink,
            callee: "callee".to_string(),
            at: Loc::new("a.php", 9).expect("valid"),
            function: "<file>".to_string(),
            context: "ctx".to_string(),
            param: param.to_string(),
            location: ParamIn::Query,
            source_at: Loc::new("a.php", 2).expect("valid"),
            sanitizers: sanitizers.iter().map(|s| s.to_string()).collect(),
            covered: false,
            unresolved: unresolved.map(String::from),
            hops: Vec::new(),
            injectable: true,
            lookup: false,
            owner_filter: false,
            guided: false,
        }
    }

    fn route(flows: Vec<Flow>, guards: Vec<RouteGuard>) -> Route {
        Route {
            method: HttpMethod::Get,
            path: "/a.php".to_string(),
            pack: "php-plain".to_string(),
            handler: Handler {
                file: "a.php".to_string(),
                line: 1,
                function: "<file>".to_string(),
            },
            params: Vec::new(),
            body: None,
            guards,
            sinks: Vec::new(),
            bypass: None,
            flows,
            group: None,
        }
    }

    fn guard(kind: GuardKind, roles: &[&str]) -> RouteGuard {
        RouteGuard {
            kind,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            at: Loc::new("a.php", 1).expect("valid"),
            via: "test".to_string(),
            enforced: true,
            scope: GuardScope::HandlerEntry,
        }
    }

    fn rules(r: &Route) -> Vec<(String, Status, Confidence)> {
        let roles = Roles::build(std::slice::from_ref(r), &Config::default());
        candidates("ep_0000000000", r, &roles)
            .into_iter()
            .map(|c| {
                let rule = match &c.origin {
                    Origin::Graph { rule } | Origin::Llm { rule, .. } => rule.clone(),
                };
                (rule, c.status, c.confidence)
            })
            .collect()
    }

    #[test]
    fn rules_from_flows() {
        let candidate = Status::Candidate;
        let r = route(vec![flow(SinkKind::Sql, "a", &[], None)], Vec::new());
        assert_eq!(
            rules(&r),
            [("SQLI-1".to_string(), candidate, Confidence::High)]
        );
        let r = route(vec![flow(SinkKind::Redirect, "u", &[], None)], Vec::new());
        assert_eq!(
            rules(&r),
            [("REDIR-1".to_string(), candidate, Confidence::Medium)]
        );
        let r = route(
            vec![flow(SinkKind::HtmlOutput, "u", &["html_encode"], None)],
            Vec::new(),
        );
        assert_eq!(
            rules(&r),
            [("CTX-1".to_string(), candidate, Confidence::Medium)],
            "a sanitizer for another context"
        );
        let r = route(vec![flow(SinkKind::HtmlOutput, "*", &[], None)], Vec::new());
        assert_eq!(
            rules(&r),
            [("XSS-1".to_string(), candidate, Confidence::Medium)],
            "any-name source: one band lower (D50)"
        );
        let r = route(
            vec![flow(SinkKind::Command, "c", &[], Some("my_filter"))],
            Vec::new(),
        );
        assert_eq!(
            rules(&r),
            [("RCE-1".to_string(), Status::Unresolved, Confidence::Low)],
            "unknown function on the path"
        );
        let mut covered = flow(SinkKind::Sql, "a", &["numeric_or_allowlist"], None);
        covered.covered = true;
        assert!(rules(&route(vec![covered], Vec::new())).is_empty());
    }

    #[test]
    fn idor_conditions() {
        let lookup = |param: &str, owner: bool| {
            let mut f = flow(SinkKind::Sql, param, &["numeric_or_allowlist"], None);
            f.covered = true;
            f.lookup = true;
            f.owner_filter = owner;
            f
        };
        let idor = ("IDOR-1".to_string(), Status::Unresolved, Confidence::Low);
        assert_eq!(
            rules(&route(
                vec![lookup("id", false)],
                vec![guard(GuardKind::Authn, &[])]
            )),
            [idor]
        );
        assert!(
            rules(&route(
                vec![lookup("id", true)],
                vec![guard(GuardKind::Authn, &[])]
            ))
            .is_empty(),
            "owner filter"
        );
        assert!(
            rules(&route(vec![lookup("id", false)], Vec::new())).is_empty(),
            "no login: not IDOR"
        );
        assert!(
            rules(&route(
                vec![lookup("id", false)],
                vec![
                    guard(GuardKind::Authn, &[]),
                    guard(GuardKind::Role, &["admin"])
                ]
            ))
            .is_empty(),
            "role route"
        );
        assert!(
            rules(&route(
                vec![lookup("status", false)],
                vec![guard(GuardKind::Authn, &[])]
            ))
            .is_empty(),
            "not an id"
        );
    }

    #[test]
    fn id_like_names() {
        for name in ["id", "user_id", "orderId", "uid", "file"] {
            assert!(id_like(name), "{name}");
        }
        for name in ["status", "q", "page", "theme"] {
            assert!(!id_like(name), "{name}");
        }
        assert_eq!(lower(Confidence::High), Confidence::Medium);
        assert_eq!(class_of(SinkKind::CodeEval).cwe, "CWE-94");
    }
}
