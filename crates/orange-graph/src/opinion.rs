/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * What a model says about a page next to what the engine found (PLAN 7.2,
 * D70). When both name the same problem, the finding says so. A problem
 * only the model names is a finding of its own that is never "very likely
 * real". A model cannot take a finding of the engine away.
 */

use orange_core::evidence::Loc;
use orange_core::ids;
use orange_core::ir::{Flow, Route};
use orange_core::plan::{
    AccessExpect, AuthRequired, Candidate, Check, Confidence, Endpoint, Evidence, EvidenceRole,
    HttpMethod, InjectFamily, IssueClass, ObjectOwner, Origin, ParamIn, Sink, SinkKind, Source,
    Status, UnresolvedReason,
};

use crate::taint::class_of;
use crate::{ROLE_ANONYMOUS, ROLE_AUTHENTICATED};

/// Reason kept with an engine finding that a model names as well.
pub const AGREES: &str = "a_model_says_so_too";
/// The model read the page and did not name this problem.
pub const NOT_NAMED: &str = "a_model_did_not_name_it";

/// A model named a problem, but the engine followed the value and it is safe.
pub const MADE_SAFE: &str = "the_engine_saw_it_made_safe";

/// One problem a model names, its line already compared with the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opinion {
    pub class: IssueClass,
    pub at: Loc,
    /// The name of the request value, empty when there is none.
    pub value: String,
    pub sure: bool,
    pub why: String,
}

/// A value the engine followed to a call, and what it does there is safe on
/// every way: bound to a query, encoded for its place, and so on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeSafe {
    pub method: HttpMethod,
    pub path: String,
    pub class: IssueClass,
    pub param: String,
}

pub fn made_safe(routes: &[Route]) -> Vec<MadeSafe> {
    let mut out = Vec::new();
    for route in routes {
        let class = |f: &Flow| class_of(f.sink).class;
        let harmful = |f: &Flow| f.injectable && !f.covered || f.unresolved.is_some();
        for flow in route.flows.iter().filter(|f| !harmful(f)) {
            let same = |f: &&Flow| f.param == flow.param && class(f) == class(flow);
            if !route.flows.iter().filter(same).any(harmful) {
                out.push(MadeSafe {
                    method: route.method,
                    path: route.path.clone(),
                    class: class(flow),
                    param: flow.param.clone(),
                });
            }
        }
        /* Every record picked by the value is compared with the visitor. */
        for flow in route.flows.iter().filter(|f| f.lookup && f.owner_filter) {
            let mut same = route.flows.iter().filter(|f| f.param == flow.param);
            if same.all(|f| !f.lookup || f.owner_filter) {
                out.push(MadeSafe {
                    method: route.method,
                    path: route.path.clone(),
                    class: IssueClass::Idor,
                    param: flow.param.clone(),
                });
            }
        }
    }
    out
}

/// Which model, for the origin of a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Judge {
    pub provider: String,
    pub model: String,
    pub prompt_version: String,
}

fn sink_of(class: IssueClass) -> Option<SinkKind> {
    match class {
        IssueClass::Sqli => Some(SinkKind::Sql),
        IssueClass::Xss => Some(SinkKind::HtmlOutput),
        IssueClass::Rce => Some(SinkKind::Command),
        IssueClass::PathTraversal => Some(SinkKind::FileRead),
        IssueClass::Deserialization => Some(SinkKind::Deserialize),
        IssueClass::OpenRedirect => Some(SinkKind::Redirect),
        _ => None,
    }
}

/// Puts the opinions on one page next to its findings.
pub fn add(endpoint: &mut Endpoint, opinions: &[Opinion], made_safe: &[MadeSafe], judge: &Judge) {
    let mut named = vec![false; endpoint.candidates.len()];
    let mut new: Vec<Candidate> = Vec::new();
    for opinion in opinions {
        let value = opinion.value.trim_start_matches('$');
        let mut known = false;
        for (candidate, named) in endpoint.candidates.iter_mut().zip(&mut named) {
            let same_value = candidate
                .source
                .as_ref()
                .is_none_or(|s| s.param.eq_ignore_ascii_case(value) || s.param == "*");
            let same_place = candidate.sink.as_ref().is_some_and(|s| s.at == opinion.at);
            if candidate.class != opinion.class {
                /* The same value at the same line under another name. */
                known |= same_value && same_place && candidate.source.is_some();
                continue;
            }
            if !(same_value || same_place) {
                continue;
            }
            known = true;
            if !std::mem::replace(named, true) {
                candidate.confidence_reasons.push(AGREES.to_string());
                /* The question the engine could not answer. */
                if candidate.status == Status::Unresolved && opinion.sure {
                    candidate.status = Status::Candidate;
                    candidate.unresolved_reason = None;
                    candidate.confidence = Confidence::Medium;
                }
            }
        }
        if !known && let Some(mut candidate) = finding(endpoint, opinion, value, judge) {
            /* The engine saw how the value is made safe; the model did not. */
            if made_safe.iter().any(|s| {
                (s.method, &s.path, s.class) == (endpoint.method, &endpoint.path, opinion.class)
                    && s.param.eq_ignore_ascii_case(value)
            }) {
                candidate.status = Status::Dismissed;
                candidate.confidence_reasons.push(MADE_SAFE.to_string());
            }
            let same = |c: &&mut Candidate| {
                c.id == candidate.id
                    || c.class == candidate.class
                        && c.source.as_ref().map(|s| &s.param)
                            == candidate.source.as_ref().map(|s| &s.param)
            };
            match new.iter_mut().find(same) {
                Some(old) if old.confidence > candidate.confidence => *old = candidate,
                Some(_) => {}
                None => new.push(candidate),
            }
        }
    }
    for (candidate, _) in endpoint
        .candidates
        .iter_mut()
        .zip(named)
        .filter(|(_, named)| !named)
    {
        candidate.confidence_reasons.push(NOT_NAMED.to_string());
        if candidate.unresolved_reason.is_some() {
            candidate.unresolved_reason = Some(UnresolvedReason::NotSettled);
        }
    }
    endpoint.candidates.extend(new);
}

/// None when the page contradicts the opinion: whoever may see every
/// record cannot see one too many, and a page only one role can open does
/// not lack a check.
fn finding(
    endpoint: &Endpoint,
    opinion: &Opinion,
    value: &str,
    judge: &Judge,
) -> Option<Candidate> {
    let login = endpoint.auth.required == AuthRequired::Known(true);
    let roles = &endpoint.auth.roles;
    let any_login = roles.iter().any(|r| r == ROLE_AUTHENTICATED);
    let about_access = matches!(
        opinion.class,
        IssueClass::Idor | IssueClass::BrokenAccessControl
    );
    if about_access && login && !any_login && !roles.is_empty() {
        return None;
    }
    let as_role = match (login, any_login) {
        (false, _) => ROLE_ANONYMOUS.to_string(),
        (true, true) => ROLE_AUTHENTICATED.to_string(),
        (true, false) => roles
            .first()
            .cloned()
            .unwrap_or_else(|| ROLE_AUTHENTICATED.to_string()),
    };
    let source = endpoint
        .parameters
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(value))
        .map(|p| Source {
            param: p.name.clone(),
            location: p.location,
            at: p.evidence.clone(),
        });
    let kind = sink_of(opinion.class);
    /* A value that changes a query comes from somewhere. */
    if kind.is_some() && value.is_empty() {
        return None;
    }
    let (rule, cwe) = match (kind, opinion.class) {
        (Some(kind), _) => {
            let class = class_of(kind);
            (class.rule.to_string(), class.cwe.to_string())
        }
        (None, IssueClass::Idor) => ("IDOR-1".to_string(), "CWE-639".to_string()),
        _ => ("BAC".to_string(), "CWE-862".to_string()),
    };
    let param = match &source {
        Some(s) => s.param.clone(),
        None => value.to_string(),
    };
    let location = source.as_ref().map_or(ParamIn::Query, |s| s.location);
    let check = match kind {
        Some(kind) => {
            let class = class_of(kind);
            Check::InjectParam {
                param: param.clone(),
                location,
                family: class.family,
                context: context(class.family).to_string(),
                as_role,
                expect: class.expect,
            }
        }
        None if opinion.class == IssueClass::Idor && !param.is_empty() => Check::SwapObjectId {
            param: param.clone(),
            location,
            as_role,
            object_owner: ObjectOwner::OtherUserSameRole,
            expect: AccessExpect::Deny,
        },
        None => Check::ReplayAsRole {
            as_role: ROLE_ANONYMOUS.to_string(),
            expect: AccessExpect::Deny,
        },
    };
    let place = opinion.at.to_string();
    let named = (!param.is_empty()).then_some(param.as_str());
    Some(Candidate {
        id: ids::candidate_id(
            &endpoint.id,
            opinion.class,
            named,
            Some("a model"),
            Some(&place),
        ),
        class: opinion.class,
        cwe,
        status: Status::Candidate,
        unresolved_reason: None,
        /* Whether something is meant for everybody is not in the code: a
         * model alone is wrong about that too often. */
        confidence: if opinion.sure
            && !matches!(
                opinion.class,
                IssueClass::Idor | IssueClass::BrokenAccessControl
            ) {
            Confidence::Medium
        } else {
            Confidence::Low
        },
        confidence_reasons: vec!["only_a_model_says_so".to_string()],
        origin: Origin::Llm {
            rule,
            provider: judge.provider.clone(),
            model: judge.model.clone(),
            prompt_version: judge.prompt_version.clone(),
            question: "analyse".to_string(),
        },
        source: source
            .or_else(|| {
                (!param.is_empty() && opinion.class != IssueClass::BrokenAccessControl).then(|| {
                    Source {
                        param: param.clone(),
                        location,
                        at: opinion.at.clone(),
                    }
                })
            })
            .filter(|_| opinion.class != IssueClass::BrokenAccessControl),
        sink: kind.map(|kind| Sink {
            kind,
            callee: "the line shown".to_string(),
            at: opinion.at.clone(),
            context: context(class_of(kind).family).to_string(),
        }),
        evidence: vec![Evidence {
            at: opinion.at.clone(),
            role: if opinion.class == IssueClass::BrokenAccessControl {
                EvidenceRole::Guard
            } else {
                EvidenceRole::Sink
            },
            note: "the line a model named".to_string(),
        }],
        checks: vec![check],
        note: format!("A model says: {}", opinion.why),
    })
}

fn context(family: InjectFamily) -> &'static str {
    match family {
        InjectFamily::Sqli => "sql",
        InjectFamily::Xss => "html_body",
        InjectFamily::Rce => "shell",
        InjectFamily::PathTraversal => "path",
        InjectFamily::OpenRedirect => "url",
        InjectFamily::Deserialization => "serialized",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use orange_core::plan::{Auth, DecidedBy, Handler};

    fn page(login: bool, roles: &[&str]) -> Endpoint {
        Endpoint {
            id: ids::endpoint_id(HttpMethod::Get, "/a"),
            operation_id: "getA".to_string(),
            method: HttpMethod::Get,
            path: "/a".to_string(),
            pack: "model".to_string(),
            handler: Handler {
                file: "a.php".to_string(),
                line: 1,
                function: "a".to_string(),
            },
            parameters: Vec::new(),
            body: None,
            auth: Auth {
                required: AuthRequired::Known(login),
                roles: roles.iter().map(|r| r.to_string()).collect(),
                decided_by: DecidedBy::Llm,
                guards: Vec::new(),
            },
            candidates: Vec::new(),
        }
    }

    fn says(class: IssueClass, value: &str, line: u32, sure: bool) -> Opinion {
        Opinion {
            class,
            at: Loc::new("a.php", line).expect("valid"),
            value: value.to_string(),
            sure,
            why: "Because.".to_string(),
        }
    }

    /// Class, confidence and reasons of what is left on the page.
    fn after(mut page: Endpoint, opinions: &[Opinion]) -> Vec<(IssueClass, Confidence, String)> {
        add(&mut page, opinions, &[], &Judge::default());
        page.candidates
            .iter()
            .map(|c| (c.class, c.confidence, c.confidence_reasons.join(" ")))
            .collect()
    }

    #[test]
    fn a_model_alone_is_never_very_sure() {
        let two = [
            says(IssueClass::Sqli, "q", 5, false),
            says(IssueClass::Sqli, "$q", 9, true),
        ];
        assert_eq!(
            after(page(false, &["anonymous"]), &two),
            [(
                IssueClass::Sqli,
                Confidence::Medium,
                "only_a_model_says_so".to_string()
            )],
            "one value, one problem: the surer one"
        );
        let access = [says(IssueClass::BrokenAccessControl, "", 5, true)];
        let found = after(page(false, &["anonymous"]), &access);
        assert_eq!(found[0].1, Confidence::Low, "access is a guess");
        let vague = [says(IssueClass::Xss, "", 5, true)];
        assert!(after(page(false, &["anonymous"]), &vague).is_empty());
    }

    #[test]
    fn what_the_engine_saw_made_safe_is_dismissed() {
        let mut page = page(false, &["anonymous"]);
        let safe = [MadeSafe {
            method: HttpMethod::Get,
            path: "/a".to_string(),
            class: IssueClass::Sqli,
            param: "q".to_string(),
        }];
        let opinions = [
            says(IssueClass::Sqli, "q", 5, true),
            says(IssueClass::Xss, "q", 6, true),
        ];
        add(&mut page, &opinions, &safe, &Judge::default());
        let states: Vec<Status> = page.candidates.iter().map(|c| c.status).collect();
        assert_eq!(states, [Status::Dismissed, Status::Candidate]);
    }

    #[test]
    fn staff_who_see_every_record_cannot_see_too_many() {
        let idor = [says(IssueClass::Idor, "id", 5, true)];
        assert!(after(page(true, &["clerk"]), &idor).is_empty());
        assert_eq!(after(page(true, &[ROLE_AUTHENTICATED]), &idor).len(), 1);
    }

    #[test]
    fn an_engine_finding_stays_and_an_open_question_is_answered() {
        let mut with = page(true, &[ROLE_AUTHENTICATED]);
        add(
            &mut with,
            &[says(IssueClass::Idor, "id", 5, true)],
            &[],
            &Judge::default(),
        );
        with.candidates[0].confidence_reasons.clear();
        with.candidates[0].status = Status::Unresolved;
        with.candidates[0].unresolved_reason = Some(UnresolvedReason::NoLlm);
        with.candidates[0].confidence = Confidence::Low;

        let mut silent = with.clone();
        add(&mut silent, &[], &[], &Judge::default());
        assert_eq!(silent.candidates.len(), 1);
        assert_eq!(silent.candidates[0].status, Status::Unresolved);
        assert_eq!(
            silent.candidates[0].unresolved_reason,
            Some(UnresolvedReason::NotSettled)
        );
        assert_eq!(silent.candidates[0].confidence_reasons, [NOT_NAMED]);

        add(
            &mut with,
            &[says(IssueClass::Idor, "ID", 7, true)],
            &[],
            &Judge::default(),
        );
        assert_eq!(with.candidates.len(), 1);
        assert_eq!(with.candidates[0].status, Status::Candidate);
        assert_eq!(with.candidates[0].unresolved_reason, None);
        assert_eq!(with.candidates[0].confidence, Confidence::Medium);
        assert_eq!(with.candidates[0].confidence_reasons, [AGREES]);
    }
}
