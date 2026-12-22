/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Roles and effective access (PLAN 5.4, D2, D38, D44). Roles are interned
 * by name from four sources: the built-in two, `orange.toml`, role guards
 * found by the heuristics, and api_key credentials. Implication is a
 * petgraph graph; a role passes a guard for role X when it is X or
 * implies X along any path.
 */

use std::collections::{BTreeMap, BTreeSet};

use orange_core::config::Config;
use orange_core::evidence::Loc;
use orange_core::ir::{Route, RouteGuard};
use orange_core::plan::{AuthRequired, GuardKind, GuardScope, Role, RoleSource};
use petgraph::algo::has_path_connecting;
use petgraph::graph::{DiGraph, NodeIndex};

use crate::{ROLE_ANONYMOUS, ROLE_AUTHENTICATED};

/// Evidence lines kept per role; the rest add nothing for a reader.
const MAX_ROLE_EVIDENCE: usize = 5;

#[derive(Debug, Clone)]
struct RoleInfo {
    source: RoleSource,
    implies: BTreeSet<String>,
    evidence: BTreeSet<Loc>,
}

/// Every role of the project and how they imply each other.
#[derive(Debug)]
pub struct Roles {
    roles: BTreeMap<String, RoleInfo>,
    graph: DiGraph<String, ()>,
    nodes: BTreeMap<String, NodeIndex>,
}

impl Roles {
    pub fn build(routes: &[Route], config: &Config) -> Roles {
        let mut roles: BTreeMap<String, RoleInfo> = BTreeMap::new();
        for name in [ROLE_ANONYMOUS, ROLE_AUTHENTICATED] {
            roles.insert(name.to_string(), info(RoleSource::Builtin));
        }

        /* Config first: it wins over heuristics (D2). */
        for role in &config.roles {
            let entry = roles
                .entry(role.name.clone())
                .or_insert_with(|| info(RoleSource::Config));
            entry.implies.extend(role.implies.iter().cloned());
        }
        let named_in_config: Vec<String> = config
            .roles
            .iter()
            .flat_map(|r| r.implies.iter().cloned())
            .chain(config.guards.iter().flat_map(|g| g.roles.iter().cloned()))
            .collect();
        for name in named_in_config {
            roles
                .entry(name)
                .or_insert_with(|| info(RoleSource::Config));
        }

        for guard in routes
            .iter()
            .flat_map(|r| r.guards.iter().chain(bypass_guards(r)))
        {
            let source = match guard.kind {
                GuardKind::Role | GuardKind::ApiKey => RoleSource::Heuristic,
                _ => continue,
            };
            for name in &guard.roles {
                let entry = roles.entry(name.clone()).or_insert_with(|| info(source));
                if entry.source != RoleSource::Builtin {
                    entry.evidence.insert(guard.at.clone());
                }
            }
        }

        /* D44: a session role implies authenticated; a credential does not. */
        for (name, role) in roles.iter_mut() {
            if role.source != RoleSource::Builtin && !name.starts_with("api_key:") {
                role.implies.insert(ROLE_AUTHENTICATED.to_string());
            }
            role.implies.remove(name);
        }

        let mut graph = DiGraph::new();
        let mut nodes = BTreeMap::new();
        for name in roles.keys() {
            nodes.insert(name.clone(), graph.add_node(name.clone()));
        }
        for (name, role) in &roles {
            for implied in &role.implies {
                if let (Some(&from), Some(&to)) = (nodes.get(name), nodes.get(implied)) {
                    graph.add_edge(from, to, ());
                }
            }
        }
        Roles {
            roles,
            graph,
            nodes,
        }
    }

    /// The plan's role list, sorted by name.
    pub fn plan_roles(&self) -> Vec<Role> {
        self.roles
            .iter()
            .map(|(name, role)| Role {
                name: name.clone(),
                source: role.source,
                implies: role.implies.iter().cloned().collect(),
                evidence: role
                    .evidence
                    .iter()
                    .take(MAX_ROLE_EVIDENCE)
                    .cloned()
                    .collect(),
            })
            .collect()
    }

    /// `role` is `target` or implies it.
    pub fn passes(&self, role: &str, target: &str) -> bool {
        if role == target {
            return true;
        }
        match (self.nodes.get(role), self.nodes.get(target)) {
            (Some(&a), Some(&b)) => has_path_connecting(&self.graph, a, b, None),
            _ => false,
        }
    }

    /// The roles one guard lets through (PLAN 5.4 step 5).
    pub fn allowed(&self, guard: &RouteGuard) -> BTreeSet<String> {
        self.roles
            .keys()
            .filter(|r| r.as_str() != ROLE_ANONYMOUS)
            .filter(|r| match guard.kind {
                GuardKind::Authn => self.passes(r, ROLE_AUTHENTICATED),
                GuardKind::Role => guard.roles.iter().any(|t| self.passes(r, t)),
                GuardKind::ApiKey => guard.roles.contains(r),
                GuardKind::Ownership | GuardKind::Unknown => false,
            })
            .cloned()
            .collect()
    }

    /// Effective access of a route (D44): the enforced route and
    /// handler_entry guards, intersected.
    pub fn access(&self, guards: &[RouteGuard]) -> (AuthRequired, Vec<String>) {
        let counted: Vec<&RouteGuard> = guards
            .iter()
            .filter(|g| g.enforced && g.kind != GuardKind::Ownership)
            .filter(|g| matches!(g.scope, GuardScope::Route | GuardScope::HandlerEntry))
            .collect();
        if counted.is_empty() {
            return (AuthRequired::Known(false), vec![ROLE_ANONYMOUS.to_string()]);
        }
        if counted.iter().any(|g| g.kind == GuardKind::Unknown) {
            return (AuthRequired::UNKNOWN, Vec::new());
        }
        let mut allowed: Option<BTreeSet<String>> = None;
        for guard in counted {
            let these = self.allowed(guard);
            allowed = Some(match allowed {
                None => these,
                Some(before) => before.intersection(&these).cloned().collect(),
            });
        }
        (
            AuthRequired::Known(true),
            allowed.unwrap_or_default().into_iter().collect(),
        )
    }

    /// The lowest role a guard is meant to stop: the role a check replays
    /// as, expecting `deny` (D47).
    pub fn denied_role(&self, guard: &RouteGuard) -> String {
        match guard.kind {
            GuardKind::Role => ROLE_AUTHENTICATED.to_string(),
            _ => ROLE_ANONYMOUS.to_string(),
        }
    }
}

fn info(source: RoleSource) -> RoleInfo {
    RoleInfo {
        source,
        implies: BTreeSet::new(),
        evidence: BTreeSet::new(),
    }
}

fn bypass_guards(route: &Route) -> impl Iterator<Item = &RouteGuard> {
    route.bypass.iter().flat_map(|b| b.guards.iter())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(kind: GuardKind, roles: &[&str], scope: GuardScope, enforced: bool) -> RouteGuard {
        RouteGuard {
            kind,
            roles: roles.iter().map(|r| r.to_string()).collect(),
            at: Loc::new("a.php", 3).expect("valid"),
            via: "test".to_string(),
            enforced,
            scope,
        }
    }

    fn route(guards: Vec<RouteGuard>) -> Route {
        Route {
            method: orange_core::plan::HttpMethod::Get,
            path: "/a.php".to_string(),
            pack: "php-plain".to_string(),
            handler: orange_core::plan::Handler {
                file: "a.php".to_string(),
                line: 1,
                function: "<file>".to_string(),
            },
            params: Vec::new(),
            body: None,
            guards,
            sinks: Vec::new(),
            bypass: None,
            flows: Vec::new(),
            group: None,
        }
    }

    #[test]
    fn access_intersects_and_follows_implication() {
        let authn = guard(GuardKind::Authn, &[], GuardScope::HandlerEntry, true);
        let admin = guard(GuardKind::Role, &["admin"], GuardScope::HandlerEntry, true);
        let key = guard(
            GuardKind::ApiKey,
            &["api_key:X-Key"],
            GuardScope::HandlerEntry,
            true,
        );
        let editor = guard(GuardKind::Role, &["editor"], GuardScope::Branch, true);
        let config =
            Config::parse("[[roles]]\nname = \"owner\"\nimplies = [\"admin\"]\n").expect("valid");
        let roles = Roles::build(
            &[route(vec![
                authn.clone(),
                admin.clone(),
                key.clone(),
                editor,
            ])],
            &config,
        );

        assert_eq!(
            roles.access(std::slice::from_ref(&authn)).1,
            ["admin", "authenticated", "editor", "owner"]
        );
        assert_eq!(
            roles.access(&[authn.clone(), admin.clone()]).1,
            ["admin", "owner"]
        );
        assert_eq!(
            roles.access(std::slice::from_ref(&key)).1,
            ["api_key:X-Key"]
        );
        assert_eq!(
            roles.access(&[]),
            (AuthRequired::Known(false), vec!["anonymous".to_string()])
        );

        let branch = guard(GuardKind::Authn, &[], GuardScope::Branch, true);
        let loose = guard(GuardKind::Authn, &[], GuardScope::HandlerEntry, false);
        assert_eq!(
            roles.access(&[branch, loose]).0,
            AuthRequired::Known(false),
            "branch and unenforced guards do not count"
        );
        let unknown = guard(GuardKind::Unknown, &[], GuardScope::HandlerEntry, true);
        assert_eq!(
            roles.access(&[authn, unknown]),
            (AuthRequired::UNKNOWN, Vec::new())
        );

        let plan = roles.plan_roles();
        /* Named in the config (owner implies admin): config wins (D2). */
        let admin_role = plan.iter().find(|r| r.name == "admin").expect("admin");
        assert_eq!(admin_role.source, RoleSource::Config);
        assert_eq!(admin_role.implies, ["authenticated"]);
        let editor_role = plan.iter().find(|r| r.name == "editor").expect("editor");
        assert_eq!(editor_role.source, RoleSource::Heuristic);
        assert_eq!(editor_role.implies, ["authenticated"]);
        assert_eq!(editor_role.evidence.len(), 1);
        let owner = plan.iter().find(|r| r.name == "owner").expect("owner");
        assert_eq!(owner.source, RoleSource::Config);
        assert_eq!(owner.implies, ["admin", "authenticated"]);
        let key_role = plan
            .iter()
            .find(|r| r.name == "api_key:X-Key")
            .expect("key");
        assert!(
            key_role.implies.is_empty(),
            "a credential does not imply a session"
        );
    }
}
