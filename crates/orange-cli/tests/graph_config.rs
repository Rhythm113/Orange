/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Phase 2 acceptance tests for `orange.toml` (AC2.4) and `orange graph`
 * (AC2.6), run through the real binary.
 */

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    fs::create_dir_all(&dir).expect("test folder");
    dir
}

fn orange(args: &[&str], dirs: &[&Path]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_orange"));
    command.args(args);
    for dir in dirs {
        command.arg(dir);
    }
    command.output().expect("the orange binary runs")
}

/// A copy of the acl fixture, with or without its orange.toml, or with
/// the given text as orange.toml.
fn acl_copy(name: &str, config: Option<&str>) -> PathBuf {
    let dir = fresh_dir(name);
    let project = dir.join("acl");
    fs::create_dir_all(&project).expect("project folder");
    for file in ["report.php", "lib.php"] {
        fs::copy(
            repo_file(&format!("fixtures/php-plain/acl/{file}")),
            project.join(file),
        )
        .expect("copy");
    }
    if let Some(text) = config {
        fs::write(project.join("orange.toml"), text).expect("config");
    }
    project
}

fn scan_plan(project: &Path, out: &Path) -> (Output, serde_json::Value) {
    let result = orange(&["scan", "--no-llm", "--out"], &[out, project]);
    let plan = if result.status.success() {
        let text = fs::read_to_string(out.join("orange-plan.yaml")).expect("plan written");
        serde_saphyr::from_str(&text).expect("valid YAML")
    } else {
        serde_json::Value::Null
    };
    (result, plan)
}

#[test]
fn orange_toml_config() {
    /* Without orange.toml: the guard cannot be read, auth is unknown. */
    let bare = acl_copy("acl_bare", None);
    let (result, plan) = scan_plan(&bare, &bare.parent().expect("parent").join("out"));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let endpoint = &plan["endpoints"][0];
    assert_eq!(endpoint["path"], "/report.php");
    assert_eq!(endpoint["auth"]["required"], "unknown");
    assert_eq!(endpoint["auth"]["roles"], serde_json::json!([]));
    assert_eq!(endpoint["auth"]["guards"][0]["kind"], "unknown");

    /* With the fixture's orange.toml: role staff, and manager implies it. */
    let config =
        fs::read_to_string(repo_file("fixtures/php-plain/acl/orange.toml")).expect("config");
    let configured = acl_copy("acl_config", Some(&config));
    let (result, plan) = scan_plan(
        &configured,
        &configured.parent().expect("parent").join("out"),
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let endpoint = &plan["endpoints"][0];
    assert_eq!(endpoint["auth"]["required"], true);
    assert_eq!(
        endpoint["auth"]["roles"],
        serde_json::json!(["manager", "staff"])
    );
    let guard = &endpoint["auth"]["guards"][0];
    assert_eq!(guard["kind"], "role");
    assert_eq!(guard["roles"], serde_json::json!(["staff"]));
    assert_eq!(
        guard["at"], "lib.php:8",
        "points at the function the config names"
    );
    assert!(
        guard["via"].as_str().unwrap_or("").contains("orange.toml"),
        "{guard}"
    );
    let roles: Vec<(String, String)> = plan["roles"]
        .as_array()
        .expect("roles")
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap_or("").to_string(),
                r["source"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert!(
        roles.contains(&("manager".to_string(), "config".to_string())),
        "{roles:?}"
    );
    assert!(
        roles.contains(&("staff".to_string(), "config".to_string())),
        "{roles:?}"
    );

    /* Malformed and misspelt configs are usage errors naming the line. */
    for (name, text, needle) in [
        ("acl_broken", "[[roles]\nname = \"x\"\n", "line 1"),
        (
            "acl_typo",
            "[[guards]]\nfunction = \"f\"\nknd = \"authn\"\n",
            "line 3",
        ),
        (
            "acl_invalid",
            "[[guards]]\nfunction = \"f\"\nkind = \"role\"\n",
            "lists no roles",
        ),
    ] {
        let project = acl_copy(name, Some(text));
        let (result, _) = scan_plan(&project, &project.parent().expect("parent").join("out"));
        assert_eq!(result.status.code(), Some(1), "{name}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("orange.toml") && stderr.contains(needle),
            "{name}: {stderr}"
        );
    }
}

#[test]
fn graph_dump() {
    let shop = repo_file("fixtures/php-plain/shop");
    let json_a = orange(&["graph", "--dump", "json"], &[&shop]);
    let json_b = orange(&["graph", "--dump", "json"], &[&shop]);
    assert!(
        json_a.status.success(),
        "{}",
        String::from_utf8_lossy(&json_a.stderr)
    );
    assert_eq!(json_a.stdout, json_b.stdout, "the JSON dump is byte-stable");

    let graph: serde_json::Value = serde_json::from_slice(&json_a.stdout).expect("valid JSON");
    assert_eq!(graph["format"], "orange-graph/1");
    for kind in [
        "file", "function", "route", "param", "guard", "role", "sink",
    ] {
        assert!(
            graph["counts"]["node_kinds"][kind].as_u64().unwrap_or(0) > 0,
            "no {kind} nodes"
        );
    }
    for kind in [
        "contains",
        "includes",
        "calls",
        "handles",
        "has_param",
        "guarded_by",
        "requires",
        "implies",
    ] {
        assert!(
            graph["counts"]["edge_kinds"][kind].as_u64().unwrap_or(0) > 0,
            "no {kind} edges"
        );
    }
    let nodes = graph["nodes"].as_array().expect("nodes");
    let edges = graph["edges"].as_array().expect("edges");
    assert_eq!(graph["counts"]["nodes"].as_u64(), Some(nodes.len() as u64));
    assert_eq!(graph["counts"]["edges"].as_u64(), Some(edges.len() as u64));
    /* Every edge joins two nodes of the dump. */
    let ids: std::collections::BTreeSet<&str> =
        nodes.iter().filter_map(|n| n["id"].as_str()).collect();
    for edge in edges {
        assert!(
            ids.contains(edge["from"].as_str().unwrap_or(""))
                && ids.contains(edge["to"].as_str().unwrap_or("")),
            "{edge}"
        );
    }
    /* The admin page's role guard requires the admin role. */
    assert!(
        edges
            .iter()
            .any(|e| e["kind"] == "requires" && e["to"] == "role:admin")
    );
    assert!(
        edges.iter().any(|e| e["kind"] == "guarded_by"
            && e["enforced"] == "false"
            && e["from"] == "route:GET /export.php"),
        "the unenforced guard of export.php is in the graph"
    );

    let dot_a = orange(&["graph", "--dump", "dot"], &[&shop]);
    let dot_b = orange(&["graph", "--dump", "dot"], &[&shop]);
    assert!(dot_a.status.success());
    assert_eq!(dot_a.stdout, dot_b.stdout, "the DOT dump is byte-stable");
    let dot = String::from_utf8(dot_a.stdout).expect("text");
    assert!(dot.starts_with("digraph orange {\n") && dot.ends_with("}\n"));
    assert_eq!(
        dot.lines().filter(|l| l.contains(" -> ")).count(),
        edges.len()
    );
    assert_eq!(
        dot.lines()
            .filter(|l| l.trim_start().starts_with('n')
                && l.contains("[label=")
                && !l.contains(" -> "))
            .count(),
        nodes.len()
    );

    let out = fresh_dir("graph_out").join("g.dot");
    let to_file = orange(
        &[
            "graph",
            "--dump",
            "dot",
            "--out",
            out.to_str().expect("utf8"),
        ],
        &[&shop],
    );
    assert!(to_file.status.success() && to_file.stdout.is_empty());
    assert_eq!(fs::read_to_string(&out).expect("written"), dot);

    let bad = orange(&["graph", "--dump", "svg"], &[&shop]);
    assert_eq!(bad.status.code(), Some(1));
}
