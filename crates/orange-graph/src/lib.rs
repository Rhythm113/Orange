/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The analysis stage between the language packs and the outputs (PLAN 4.3,
 * 5). From the packs' language-neutral routes it builds the plan
 * endpoints: stable ids, unique operation ids, roles and effective access
 * (D44), the access-control candidates BAC-1 to BAC-5 (D47), and the code
 * graph that `orange graph` dumps (D40). Taint and the other candidate
 * rules arrive in Phase 3.
 */

pub mod bac;
pub mod dump;
pub mod opinion;
mod roles;
mod taint;

use std::collections::BTreeMap;

use orange_core::config::Config;
use orange_core::ids;
use orange_core::ir::{CodeModel, Route, SourceFile};
use orange_core::plan::{Auth, DecidedBy, Endpoint, Guard, Role};

pub use dump::CodeGraph;

/// Role every request has when it carries no session.
pub const ROLE_ANONYMOUS: &str = "anonymous";
/// Role of any logged-in user, whatever else they are.
pub const ROLE_AUTHENTICATED: &str = "authenticated";

/// What the graph stage hands to the emitters.
#[derive(Debug)]
pub struct Analysis {
    pub roles: Vec<Role>,
    pub endpoints: Vec<Endpoint>,
    pub graph: CodeGraph,
}

pub fn analyse(
    files: &[SourceFile],
    routes: &[Route],
    model: &CodeModel,
    config: &Config,
) -> Analysis {
    let mut routes: Vec<Route> = routes.to_vec();
    routes.sort_by(|a, b| (a.path.as_str(), a.method).cmp(&(b.path.as_str(), b.method)));
    let roles = roles::Roles::build(&routes, config);

    let mut taken: BTreeMap<String, usize> = BTreeMap::new();
    let endpoints: Vec<Endpoint> = routes
        .iter()
        .map(|route| {
            let id = ids::endpoint_id(route.method, &route.path);
            let (required, allowed) = roles.access(&route.guards);
            Endpoint {
                candidates: {
                    let mut list = bac::candidates(&id, route, &routes, &roles);
                    list.extend(taint::candidates(&id, route, &roles));
                    list
                },
                id,
                operation_id: unique_operation_id(route, &mut taken),
                method: route.method,
                path: route.path.clone(),
                pack: route.pack.clone(),
                handler: route.handler.clone(),
                parameters: route.params.clone(),
                body: route.body.clone(),
                auth: Auth {
                    required,
                    roles: allowed,
                    decided_by: DecidedBy::Graph,
                    guards: route
                        .guards
                        .iter()
                        .map(|g| Guard {
                            kind: g.kind,
                            at: g.at.clone(),
                            via: g.via.clone(),
                            enforced: g.enforced,
                            roles: g.roles.clone(),
                            scope: Some(g.scope),
                        })
                        .collect(),
                },
            }
        })
        .collect();

    let plan_roles = roles.plan_roles();
    let graph = CodeGraph::build(files, model, &routes, &endpoints, &plan_roles);
    Analysis {
        roles: plan_roles,
        endpoints,
        graph,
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

#[cfg(test)]
mod tests {
    use orange_core::plan::{AuthRequired, Handler, HttpMethod};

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
            guards: Vec::new(),
            sinks: Vec::new(),
            bypass: None,
            flows: Vec::new(),
            group: None,
        }
    }

    #[test]
    fn empty_project_has_builtin_roles_and_no_endpoints() {
        let analysis = analyse(&[], &[], &CodeModel::default(), &Config::default());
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
            &CodeModel::default(),
            &Config::default(),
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
                .all(|e| e.auth.required == AuthRequired::Known(false)
                    && e.auth.roles == ["anonymous"]),
            "no guard: public (D44)"
        );
    }
}
