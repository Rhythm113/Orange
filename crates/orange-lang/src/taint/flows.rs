/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * From what the engine found on a page to the flows of one route.
 */

use orange_core::evidence::Loc;
use orange_core::ir::Flow;
use orange_core::plan::{HttpMethod, ParamIn};

use super::engine::FlowHit;
use super::ir::Container;

/// The engine's flows for one method: limited to it, with the source
/// mapped to a parameter location as D25 does for parameters.
pub fn route_flows(hits: &[FlowHit], method: HttpMethod) -> Vec<Flow> {
    let has_body = matches!(
        method,
        HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch
    );
    let mut out: Vec<Flow> = Vec::new();
    for hit in hits {
        if !hit.methods.as_ref().is_none_or(|m| m.contains(&method)) {
            continue;
        }
        let explicit = hit.methods.is_some();
        let body_allowed = explicit || has_body;
        let location = match hit.container {
            Container::Query => ParamIn::Query,
            Container::Cookie => ParamIn::Cookie,
            Container::Header => ParamIn::Header,
            Container::Form if body_allowed => ParamIn::Form,
            Container::File if body_allowed => ParamIn::File,
            Container::Json if body_allowed => ParamIn::Json,
            Container::Request if has_body => ParamIn::Form,
            Container::Request => ParamIn::Query,
            Container::Path => ParamIn::Path,
            Container::Form | Container::File | Container::Json => continue,
        };
        let (Ok(at), Ok(source_at)) = (
            Loc::new(hit.file.clone(), hit.line),
            Loc::new(hit.source_file.clone(), hit.source_line),
        ) else {
            continue;
        };
        let flow = Flow {
            sink: hit.sink,
            callee: hit.callee.clone(),
            at,
            function: hit.function.clone(),
            context: hit.context.clone(),
            param: hit.key.clone(),
            location,
            source_at,
            sanitizers: hit
                .sanitizers
                .iter()
                .map(|s| s.as_str().to_string())
                .collect(),
            covered: hit.covered,
            unresolved: hit.unresolved.clone(),
            hops: hit
                .hops
                .iter()
                .filter_map(|(file, line, note)| {
                    Loc::new(file.clone(), *line)
                        .ok()
                        .map(|l| (l, note.clone()))
                })
                .collect(),
            injectable: hit.injectable,
            lookup: hit.lookup,
            owner_filter: hit.owner_filter,
            guided: hit.guided,
        };
        /* The same value at the same sink from two paths: keep the worst
         * (uncovered before covered, resolved before unresolved). */
        let same = out.iter_mut().find(|f| {
            f.at == flow.at
                && f.callee == flow.callee
                && f.param == flow.param
                && f.location == flow.location
                && f.context == flow.context
                && f.injectable == flow.injectable
        });
        match same {
            Some(existing) => {
                let worse = (existing.covered && !flow.covered)
                    || (existing.unresolved.is_some()
                        && flow.unresolved.is_none()
                        && !flow.covered);
                if worse {
                    *existing = flow;
                } else if existing.lookup && !flow.owner_filter {
                    existing.owner_filter &= flow.owner_filter;
                }
            }
            None => out.push(flow),
        }
    }
    out
}
