/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The analysis stage between the language packs and the outputs (PLAN 4.3,
 * 5). In Phase 1 it turns the packs' routes into plan endpoints: stable
 * ids, unique operation ids, and auth marked unknown because guards are
 * not looked for until Phase 2 (D21). The petgraph code graph, guards and
 * roles arrive in Phase 2, taint and the candidate rules in Phase 3.
 */

use std::collections::BTreeMap;

use orange_core::ids;
use orange_core::ir::{Route, SourceFile};
use orange_core::plan::{Auth, AuthRequired, DecidedBy, Endpoint, Role, RoleSource};

/// Role every request has when it carries no session.
pub const ROLE_ANONYMOUS: &str = "anonymous";
/// Role of any logged-in user, whatever else they are.
pub const ROLE_AUTHENTICATED: &str = "authenticated";

/// What the graph stage hands to the emitters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub roles: Vec<Role>,
    pub endpoints: Vec<Endpoint>,
}

pub fn analyse(_files: &[SourceFile], routes: &[Route]) -> Analysis {
    let mut routes: Vec<&Route> = routes.iter().collect();
    routes.sort_by(|a, b| (a.path.as_str(), a.method).cmp(&(b.path.as_str(), b.method)));

    let mut taken: BTreeMap<String, usize> = BTreeMap::new();
    let endpoints = routes
        .into_iter()
        .map(|route| Endpoint {
            id: ids::endpoint_id(route.method, &route.path),
            operation_id: unique_operation_id(route, &mut taken),
            method: route.method,
            path: route.path.clone(),
            pack: route.pack.clone(),
            handler: route.handler.clone(),
            parameters: route.params.clone(),
            body: route.body.clone(),
            auth: Auth {
                required: AuthRequired::UNKNOWN,
                roles: Vec::new(),
                decided_by: DecidedBy::Graph,
                guards: Vec::new(),
            },
            candidates: Vec::new(),
        })
        .collect();

    Analysis {
        roles: builtin_roles(),
        endpoints,
    }
}

/// `get_api_orders_php` for GET /api/orders.php. Two paths that clean to
/// the same name get `_2`, `_3`, in sorted order, so the result is stable.
fn unique_operation_id(route: &Route, taken: &mut BTreeMap<String, usize>) -> String {
    let mut base = route.method.as_str().to_ascii_lowercase();
    let mut last_was_sep = false;
    base.push('_');
    for c in route.path.chars() {
        if c.is_ascii_alphanumeric() {
            base.push(c.to_ascii_lowercase());
            last_was_sep = false;
        } else if !last_was_sep && !base.ends_with('_') {
            base.push('_');
            last_was_sep = true;
        }
    }
    let base = base.trim_end_matches('_').to_string();
    let count = taken.entry(base.clone()).or_insert(0);
    *count += 1;
    if *count == 1 {
        base
    } else {
        format!("{base}_{count}")
    }
}

/* The two roles that exist in every project (PLAN 5.4 step 1, D15). */
fn builtin_roles() -> Vec<Role> {
    [ROLE_ANONYMOUS, ROLE_AUTHENTICATED]
        .into_iter()
        .map(|name| Role {
            name: name.to_string(),
            source: RoleSource::Builtin,
            implies: Vec::new(),
            evidence: Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use orange_core::plan::{Handler, HttpMethod};

    use super::*;

    fn route(method: HttpMethod, path: &str) -> Route {
        Route {
            method,
            path: path.to_string(),
            pack: "php-plain".to_string(),
            handler: Handler {
                file: "x.php".to_string(),
                line: 1,
                function: "<file>".to_string(),
            },
            params: Vec::new(),
            body: None,
        }
    }

    #[test]
    fn empty_project_has_builtin_roles_and_no_endpoints() {
        let analysis = analyse(&[], &[]);
        let names: Vec<&str> = analysis.roles.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, [ROLE_ANONYMOUS, ROLE_AUTHENTICATED]);
        assert!(analysis.endpoints.is_empty());
    }

    #[test]
    fn operation_ids_are_clean_and_unique() {
        let analysis = analyse(
            &[],
            &[
                route(HttpMethod::Get, "/invoice.php"),
                route(HttpMethod::Get, "/a-b.php"),
                route(HttpMethod::Get, "/a_b.php"),
                route(HttpMethod::Post, "/api/orders.php"),
            ],
        );
        let ids: Vec<&str> = analysis
            .endpoints
            .iter()
            .map(|e| e.operation_id.as_str())
            .collect();
        /* In path order: "/a-b.php" < "/a_b.php" < "/api/..." < "/invoice.php". */
        assert_eq!(
            ids,
            [
                "get_a_b_php",
                "get_a_b_php_2",
                "post_api_orders_php",
                "get_invoice_php"
            ]
        );
        assert!(
            analysis
                .endpoints
                .iter()
                .all(|e| e.auth.required == AuthRequired::UNKNOWN)
        );
    }
}
