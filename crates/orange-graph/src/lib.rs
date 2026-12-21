/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The analysis stage between the language packs and the outputs (PLAN 4.3,
 * 5). In Phase 0 it is the pipeline slot only: it takes the files the
 * packs read and returns the built-in roles and no endpoints. Routes
 * arrive in Phase 1, the petgraph code graph, guards and roles in Phase 2,
 * taint and the candidate rules in Phase 3.
 */

use orange_core::ir::SourceFile;
use orange_core::plan::{Endpoint, Role, RoleSource};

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

pub fn analyse(_files: &[SourceFile]) -> Analysis {
    Analysis {
        roles: builtin_roles(),
        endpoints: Vec::new(),
    }
}

/* The two roles that exist in every project (PLAN 5.4 step 1). */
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
    use super::*;

    #[test]
    fn empty_project_has_builtin_roles_and_no_endpoints() {
        let analysis = analyse(&[]);
        let names: Vec<&str> = analysis.roles.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, [ROLE_ANONYMOUS, ROLE_AUTHENTICATED]);
        assert!(analysis.endpoints.is_empty());
    }
}
