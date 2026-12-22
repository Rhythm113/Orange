/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The code graph of PLAN 5.2 and 5.3 as Phase 2 builds it, held in a
 * petgraph graph, and its two dumps (D40): DOT for Graphviz and JSON for
 * tools. Nodes and edges are added in a fixed order from sorted inputs and
 * written in that order, so a dump is byte-stable.
 *
 * Built in Phase 2: File, Function, Route, Param, Guard, Role, Sink;
 * Contains, Includes, Calls, Handles, HasParam, GuardedBy, Requires,
 * Implies. Class, Port, CallSite, Source and Sanitizer come with taint in
 * Phase 3.
 */

use std::collections::{BTreeMap, HashMap};

use orange_core::ir::{CodeModel, Route, SourceFile};
use orange_core::plan::{Endpoint, GuardKind, Role};
use petgraph::graph::{DiGraph, NodeIndex};
use serde_json::{Map, Value, json};

use crate::ROLE_AUTHENTICATED;

/// Version of the JSON dump's own shape.
pub const GRAPH_JSON_VERSION: &str = "orange-graph/1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub kind: &'static str,
    /// Unique and stable: kind plus what the node is.
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub kind: &'static str,
    pub attrs: Vec<(&'static str, String)>,
}

/// The code graph.
#[derive(Debug, Default)]
pub struct CodeGraph {
    graph: DiGraph<Node, Edge>,
    index: HashMap<String, NodeIndex>,
}

impl CodeGraph {
    pub fn build(
        files: &[SourceFile],
        model: &CodeModel,
        routes: &[Route],
        endpoints: &[Endpoint],
        roles: &[Role],
    ) -> CodeGraph {
        let mut g = CodeGraph::default();

        for file in files {
            g.node("file", format!("file:{}", file.path), file.path.clone());
        }
        let mut function_ids = Vec::with_capacity(model.functions.len());
        for function in &model.functions {
            let id = format!("fn:{}#{}", function.file, function.name);
            let label = if function.name == "<file>" {
                format!("{} (top level)", function.file)
            } else {
                format!("{}()", function.name)
            };
            g.node("function", id.clone(), label);
            g.edge(
                &format!("file:{}", function.file),
                &id,
                "contains",
                Vec::new(),
            );
            function_ids.push(id);
        }
        for include in &model.includes {
            let from = format!("file:{}", include.from_file);
            match &include.to_file {
                Some(to) => g.edge(
                    &from,
                    &format!("file:{to}"),
                    "includes",
                    vec![("line", include.line.to_string())],
                ),
                None => {
                    let id = format!("unresolved:{}:{}", include.from_file, include.line);
                    g.node(
                        "unresolved_include",
                        id.clone(),
                        format!("? ({}:{})", include.from_file, include.line),
                    );
                    g.edge(
                        &from,
                        &id,
                        "includes",
                        vec![
                            ("line", include.line.to_string()),
                            ("resolved", "no".to_string()),
                        ],
                    );
                }
            }
        }
        for call in &model.calls {
            if let (Some(from), Some(to)) = (function_ids.get(call.from), function_ids.get(call.to))
            {
                g.edge(from, to, "calls", vec![("line", call.line.to_string())]);
            }
        }

        for role in roles {
            g.node("role", format!("role:{}", role.name), role.name.clone());
        }
        for role in roles {
            for implied in &role.implies {
                g.edge(
                    &format!("role:{}", role.name),
                    &format!("role:{implied}"),
                    "implies",
                    Vec::new(),
                );
            }
        }

        let by_key: BTreeMap<(String, &str), &Endpoint> = endpoints
            .iter()
            .map(|e| ((e.path.clone(), e.method.as_str()), e))
            .collect();
        for route in routes {
            let Some(endpoint) = by_key.get(&(route.path.clone(), route.method.as_str())) else {
                continue;
            };
            let route_id = format!("route:{} {}", route.method.as_str(), route.path);
            g.node(
                "route",
                route_id.clone(),
                format!("{} {}", route.method.as_str(), route.path),
            );
            g.edge(
                &route_id,
                &format!("fn:{}#<file>", route.handler.file),
                "handles",
                vec![("endpoint", endpoint.id.clone())],
            );
            for param in &route.params {
                let id = format!(
                    "param:{route_id}#{}:{}",
                    location_word(param.location),
                    param.name
                );
                g.node(
                    "param",
                    id.clone(),
                    format!("{} ({})", param.name, location_word(param.location)),
                );
                g.edge(
                    &route_id,
                    &id,
                    "has_param",
                    vec![("required", param.required.to_string())],
                );
            }
            let mut guard_ids = Vec::new();
            for guard in &route.guards {
                let id = format!(
                    "guard:{}@{}:{}",
                    kind_name(guard.kind),
                    guard.at,
                    guard.roles.join(",")
                );
                let mut label = format!("{} guard {}", kind_name(guard.kind), guard.at);
                if !guard.enforced {
                    label.push_str(" (not enforced)");
                }
                g.node("guard", id.clone(), label);
                g.edge(
                    &route_id,
                    &id,
                    "guarded_by",
                    vec![
                        ("scope", scope_name(guard.scope).to_string()),
                        ("enforced", guard.enforced.to_string()),
                    ],
                );
                let required: Vec<String> = match guard.kind {
                    GuardKind::Authn => vec![ROLE_AUTHENTICATED.to_string()],
                    _ => guard.roles.clone(),
                };
                for role in required {
                    g.edge(
                        &id,
                        &format!("role:{role}"),
                        "requires",
                        vec![("mode", "allow".to_string())],
                    );
                }
                guard_ids.push(id);
            }
            for sink in &route.sinks {
                let id = format!("sink:{}@{}", sink.callee, sink.at);
                g.node(
                    "sink",
                    id.clone(),
                    format!("{} {}() {}", sink_name(sink.kind), sink.callee, sink.at),
                );
                g.edge(
                    &format!("fn:{}#{}", sink.at.file(), sink.function),
                    &id,
                    "contains",
                    Vec::new(),
                );
                for &i in &sink.guarded_by {
                    if let Some(guard_id) = guard_ids.get(i) {
                        g.edge(
                            &id,
                            guard_id,
                            "guarded_by",
                            vec![("scope", "dominates_sink".to_string())],
                        );
                    }
                }
            }
        }
        g
    }

    fn node(&mut self, kind: &'static str, id: String, label: String) {
        if self.index.contains_key(&id) {
            return;
        }
        let index = self.graph.add_node(Node {
            kind,
            id: id.clone(),
            label,
        });
        self.index.insert(id, index);
    }

    /// Adds an edge between two known nodes, once.
    fn edge(
        &mut self,
        from: &str,
        to: &str,
        kind: &'static str,
        attrs: Vec<(&'static str, String)>,
    ) {
        let (Some(&a), Some(&b)) = (self.index.get(from), self.index.get(to)) else {
            return;
        };
        let duplicate = self
            .graph
            .edges_connecting(a, b)
            .any(|e| e.weight().kind == kind && e.weight().attrs == attrs);
        if !duplicate {
            self.graph.add_edge(a, b, Edge { kind, attrs });
        }
    }

    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    /// Graphviz DOT, one node or edge per line.
    pub fn to_dot(&self) -> String {
        let mut out = String::from(
            "digraph orange {\n  rankdir=LR;\n  node [fontname=\"Helvetica\", fontsize=10];\n",
        );
        for index in self.graph.node_indices() {
            let node = &self.graph[index];
            out.push_str(&format!(
                "  n{} [label=\"{}\", shape={}, tooltip=\"{}\"];\n",
                index.index(),
                escape(&node.label),
                shape(node.kind),
                escape(&node.id)
            ));
        }
        for edge in self.graph.edge_indices() {
            let Some((a, b)) = self.graph.edge_endpoints(edge) else {
                continue;
            };
            let weight = &self.graph[edge];
            let mut label = weight.kind.to_string();
            for (key, value) in &weight.attrs {
                label.push_str(&format!(" {key}={value}"));
            }
            let style = match weight.kind {
                "guarded_by"
                    if weight
                        .attrs
                        .iter()
                        .any(|(k, v)| *k == "enforced" && v == "false") =>
                {
                    ", style=dashed"
                }
                _ => "",
            };
            out.push_str(&format!(
                "  n{} -> n{} [label=\"{}\"{style}];\n",
                a.index(),
                b.index(),
                escape(&label)
            ));
        }
        out.push_str("}\n");
        out
    }

    /// JSON: nodes, edges and counts by kind.
    pub fn to_json(&self) -> String {
        let nodes: Vec<Value> = self
            .graph
            .node_indices()
            .map(|i| {
                let n = &self.graph[i];
                json!({"id": n.id, "kind": n.kind, "label": n.label})
            })
            .collect();
        let edges: Vec<Value> = self
            .graph
            .edge_indices()
            .filter_map(|e| {
                let (a, b) = self.graph.edge_endpoints(e)?;
                let w = &self.graph[e];
                let mut item = Map::new();
                item.insert("from".to_string(), Value::String(self.graph[a].id.clone()));
                item.insert("to".to_string(), Value::String(self.graph[b].id.clone()));
                item.insert("kind".to_string(), Value::String(w.kind.to_string()));
                for (key, value) in &w.attrs {
                    item.insert((*key).to_string(), Value::String(value.clone()));
                }
                Some(Value::Object(item))
            })
            .collect();
        let mut node_kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for i in self.graph.node_indices() {
            *node_kinds.entry(self.graph[i].kind).or_default() += 1;
        }
        let mut edge_kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for e in self.graph.edge_indices() {
            *edge_kinds.entry(self.graph[e].kind).or_default() += 1;
        }
        let value = json!({
            "format": GRAPH_JSON_VERSION,
            "counts": {
                "nodes": self.node_count(),
                "edges": self.edge_count(),
                "node_kinds": node_kinds,
                "edge_kinds": edge_kinds,
            },
            "nodes": nodes,
            "edges": edges,
        });
        let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
        text.push('\n');
        text
    }
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn shape(kind: &str) -> &'static str {
    match kind {
        "file" => "folder",
        "function" => "box",
        "route" => "cds",
        "param" => "note",
        "guard" => "octagon",
        "role" => "ellipse",
        "sink" => "box3d",
        _ => "plaintext",
    }
}

fn kind_name(kind: GuardKind) -> &'static str {
    match kind {
        GuardKind::Authn => "authn",
        GuardKind::Role => "role",
        GuardKind::Ownership => "ownership",
        GuardKind::ApiKey => "api_key",
        GuardKind::Unknown => "unknown",
    }
}

fn scope_name(scope: orange_core::plan::GuardScope) -> &'static str {
    match scope {
        orange_core::plan::GuardScope::Route => "route",
        orange_core::plan::GuardScope::HandlerEntry => "handler_entry",
        orange_core::plan::GuardScope::Branch => "branch",
    }
}

fn location_word(location: orange_core::plan::ParamIn) -> &'static str {
    use orange_core::plan::ParamIn;
    match location {
        ParamIn::Query => "query",
        ParamIn::Path => "path",
        ParamIn::Header => "header",
        ParamIn::Cookie => "cookie",
        ParamIn::Form => "form",
        ParamIn::Json => "json",
        ParamIn::File => "file",
    }
}

fn sink_name(kind: orange_core::plan::SinkKind) -> &'static str {
    use orange_core::plan::SinkKind;
    match kind {
        SinkKind::Sql => "sql",
        SinkKind::Command => "command",
        SinkKind::CodeEval => "code_eval",
        SinkKind::FileRead => "file_read",
        SinkKind::FileWrite => "file_write",
        SinkKind::FileInclude => "file_include",
        SinkKind::HtmlOutput => "html_output",
        SinkKind::Deserialize => "deserialize",
        SinkKind::Redirect => "redirect",
    }
}
