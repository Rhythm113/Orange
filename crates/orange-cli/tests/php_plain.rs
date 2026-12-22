/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Phase 1 and 2 acceptance tests (PLAN 8.1, 8.5): the real `orange` binary
 * scans fixtures/php-plain/shop and the result is compared with the
 * fixture's hand-written expected.yaml. Every mismatch is printed with its
 * endpoint and parameter, so a failure says exactly what was missed or
 * invented.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::Deserialize;

const FIXTURE: &str = "fixtures/php-plain/shop";
const OPENAPI_SCHEMA_FILE: &str = "schemas/openapi-3.1-schema-2022-10-07.json";
const PLAN_SCHEMA_FILE: &str = "schemas/orange-plan.schema.json";

/// AC1.4: at least this share of the fixture's parameters must be found.
const MIN_PARAM_RECALL: f64 = 0.95;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    web_root: String,
    files_scanned: u64,
    warnings: u64,
    endpoints: Vec<ExpectedEndpoint>,
    not_endpoints: Vec<NotEndpoint>,
    skipped: Vec<String>,
    vulns: Vec<RuleCase>,
    safe: Vec<RuleCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedEndpoint {
    method: String,
    path: String,
    #[serde(default)]
    body: Option<String>,
    auth: ExpectedAuth,
    params: Vec<ExpectedParam>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedAuth {
    required: bool,
    roles: Vec<String>,
}

/// A rule and the endpoint (`METHOD /path`) it must or must not fire on.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleCase {
    rule: String,
    endpoint: String,
    #[serde(default)]
    param: Option<String>,
    #[allow(dead_code)]
    why: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedParam {
    name: String,
    #[serde(rename = "in")]
    location: String,
    #[serde(rename = "type")]
    ty: String,
    required: bool,
    #[serde(default)]
    values: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotEndpoint {
    file: String,
    reason: String,
}

fn repo_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn out_dir(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    dir
}

fn scan(fixture: &Path, out: &Path, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_orange"))
        .arg("scan")
        .arg(fixture)
        .arg("--out")
        .arg(out)
        .arg("--no-llm")
        .args(extra)
        .output()
        .expect("the orange binary runs")
}

fn yaml_as_json(path: &Path) -> serde_json::Value {
    serde_saphyr::from_str(&read(path))
        .unwrap_or_else(|e| panic!("{} is not valid YAML: {e}", path.display()))
}

fn expected() -> Expected {
    serde_saphyr::from_str(&read(&repo_file(&format!("{FIXTURE}/expected.yaml"))))
        .expect("expected.yaml parses")
}

/// The scan of the shop fixture, as JSON, and its stderr.
fn shop_plan(test: &str) -> (serde_json::Value, String) {
    let out = out_dir(test);
    let result = scan(&repo_file(FIXTURE), &out, &[]);
    let stderr = String::from_utf8_lossy(&result.stderr).to_string();
    assert!(result.status.success(), "scan failed: {stderr}");
    (yaml_as_json(&out.join("orange-plan.yaml")), stderr)
}

fn endpoint_key(e: &serde_json::Value) -> (String, String) {
    (
        e["method"].as_str().unwrap_or_default().to_string(),
        e["path"].as_str().unwrap_or_default().to_string(),
    )
}

fn found_endpoints(plan: &serde_json::Value) -> BTreeMap<(String, String), &serde_json::Value> {
    plan["endpoints"]
        .as_array()
        .expect("endpoints is a list")
        .iter()
        .map(|e| (endpoint_key(e), e))
        .collect()
}

#[test]
fn php_plain_endpoints() {
    let (plan, _) = shop_plan("php_plain_endpoints");
    let expected = expected();
    let want: BTreeSet<(String, String)> = expected
        .endpoints
        .iter()
        .map(|e| (e.method.clone(), e.path.clone()))
        .collect();
    let got: BTreeSet<(String, String)> = found_endpoints(&plan).keys().cloned().collect();

    let missed: Vec<_> = want.difference(&got).collect();
    let invented: Vec<_> = got.difference(&want).collect();
    assert!(
        missed.is_empty() && invented.is_empty(),
        "endpoints missed: {missed:?}\nendpoints not in the fixture: {invented:?}"
    );

    assert_eq!(
        plan["run"]["web_root"],
        expected.web_root.as_str(),
        "D19 auto-detection"
    );
    assert_eq!(plan["run"]["files_scanned"], expected.files_scanned);
    assert_eq!(plan["run"]["warnings"], expected.warnings);
}

#[test]
fn php_plain_decoys_are_not_endpoints() {
    /* AC1.2: include-only files, guarded files, denied folders and vendor
     * code never become endpoints. */
    let (plan, stderr) = shop_plan("php_plain_decoys");
    let expected = expected();
    let handlers: BTreeSet<&str> = plan["endpoints"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["handler"]["file"].as_str())
        .collect();
    for decoy in expected
        .not_endpoints
        .iter()
        .map(|n| n.file.as_str())
        .chain(expected.skipped.iter().map(String::as_str))
    {
        assert!(!handlers.contains(decoy), "{decoy} must not be an endpoint");
    }
    /* Skipped files are not read at all: not counted, no evidence. */
    let text = serde_json::to_string(&plan).expect("serialises");
    for skipped in &expected.skipped {
        assert!(
            !text.contains(skipped.as_str()),
            "{skipped} appears in the plan"
        );
    }
    assert!(
        stderr.contains(
            "note: public/admin/backup/: 1 PHP file(s) here are not endpoints: a .htaccess denies the folder"
        ),
        "stderr: {stderr}"
    );
}

#[test]
fn php_plain_methods() {
    /* AC1.3 is covered by the endpoint set, which is method and path. This
     * test states the per-file method sets so a failure names the file. */
    let (plan, _) = shop_plan("php_plain_methods");
    let expected = expected();
    let mut want: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for e in &expected.endpoints {
        want.entry(e.path.as_str())
            .or_default()
            .insert(e.method.as_str());
    }
    let mut got: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (method, path) in found_endpoints(&plan).keys() {
        got.entry(path.clone()).or_default().insert(method.clone());
    }
    for (path, methods) in &want {
        let found: BTreeSet<&str> = got
            .get(*path)
            .map(|s| s.iter().map(String::as_str).collect())
            .unwrap_or_default();
        assert_eq!(&found, methods, "methods of {path}");
    }
}

#[test]
fn php_plain_params() {
    /* AC1.4: parameter names and locations, recall at least 95%, and every
     * miss and every extra named. Required, type and values are compared
     * too and must match exactly; they are what Part 2 builds requests
     * from. */
    let (plan, _) = shop_plan("php_plain_params");
    let expected = expected();
    let found = found_endpoints(&plan);

    let mut total = 0usize;
    let mut hits = 0usize;
    let mut problems: Vec<String> = Vec::new();

    for e in &expected.endpoints {
        let key = (e.method.clone(), e.path.clone());
        let Some(endpoint) = found.get(&key) else {
            total += e.params.len();
            problems.push(format!("{} {}: endpoint missing", e.method, e.path));
            continue;
        };
        let got: Vec<&serde_json::Value> = endpoint["parameters"]
            .as_array()
            .expect("list")
            .iter()
            .collect();
        let lookup = |name: &str, location: &str| {
            got.iter()
                .find(|p| p["name"] == name && p["in"] == location)
                .copied()
        };
        for want in &e.params {
            total += 1;
            match lookup(&want.name, &want.location) {
                None => problems.push(format!(
                    "{} {}: missed {} in {}",
                    e.method, e.path, want.name, want.location
                )),
                Some(p) => {
                    hits += 1;
                    if p["type"] != want.ty.as_str() {
                        problems.push(format!(
                            "{} {}: {} has type {} (want {})",
                            e.method, e.path, want.name, p["type"], want.ty
                        ));
                    }
                    if p["required"] != want.required {
                        problems.push(format!(
                            "{} {}: {} required is {} (want {})",
                            e.method, e.path, want.name, p["required"], want.required
                        ));
                    }
                    let values: Vec<String> = p
                        .get("values")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(String::from))
                                .collect()
                        })
                        .unwrap_or_default();
                    if values != want.values {
                        problems.push(format!(
                            "{} {}: {} values {values:?} (want {:?})",
                            e.method, e.path, want.name, want.values
                        ));
                    }
                    if p["evidence"].as_str().is_none_or(|ev| !ev.contains(':')) {
                        problems.push(format!(
                            "{} {}: {} has no file:line evidence",
                            e.method, e.path, want.name
                        ));
                    }
                }
            }
        }
        for p in &got {
            let known = e
                .params
                .iter()
                .any(|w| p["name"] == w.name.as_str() && p["in"] == w.location.as_str());
            if !known {
                problems.push(format!(
                    "{} {}: extra parameter {} in {}",
                    e.method, e.path, p["name"], p["in"]
                ));
            }
        }
        let body = endpoint["body"]["content_type"].as_str().map(String::from);
        if body != e.body {
            problems.push(format!(
                "{} {}: body {body:?} (want {:?})",
                e.method, e.path, e.body
            ));
        }
    }

    let recall = hits as f64 / total.max(1) as f64;
    eprintln!("parameter recall {hits}/{total} = {:.1}%", recall * 100.0);
    assert!(
        recall >= MIN_PARAM_RECALL,
        "recall {recall:.3} under {MIN_PARAM_RECALL}; {problems:#?}"
    );
    assert!(
        problems.is_empty(),
        "{} problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn php_plain_auth() {
    /* AC2.1: auth.required and the exact role set of every endpoint. */
    let (plan, _) = shop_plan("php_plain_auth");
    let expected = expected();
    let found = found_endpoints(&plan);
    let mut problems = Vec::new();
    for e in &expected.endpoints {
        let Some(endpoint) = found.get(&(e.method.clone(), e.path.clone())) else {
            problems.push(format!("{} {}: endpoint missing", e.method, e.path));
            continue;
        };
        let auth = &endpoint["auth"];
        if auth["required"] != e.auth.required {
            problems.push(format!(
                "{} {}: required {} (want {})",
                e.method, e.path, auth["required"], e.auth.required
            ));
        }
        let roles: Vec<&str> = auth["roles"]
            .as_array()
            .expect("roles")
            .iter()
            .filter_map(|r| r.as_str())
            .collect();
        if roles != e.auth.roles {
            problems.push(format!(
                "{} {}: roles {roles:?} (want {:?})",
                e.method, e.path, e.auth.roles
            ));
        }
        if auth["decided_by"] != "graph" {
            problems.push(format!(
                "{} {}: decided_by {}",
                e.method, e.path, auth["decided_by"]
            ));
        }
    }
    let matched = expected.endpoints.len() - problems.len();
    eprintln!("auth matches {matched}/{}", expected.endpoints.len());
    assert!(
        problems.is_empty(),
        "{} problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );

    /* The role list: built-in, heuristic admin, the api key credential. */
    let roles: Vec<(&str, &str)> = plan["roles"]
        .as_array()
        .expect("roles")
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap_or(""),
                r["source"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        roles,
        [
            ("admin", "heuristic"),
            ("anonymous", "builtin"),
            ("api_key:X-Api-Key", "heuristic"),
            ("authenticated", "builtin")
        ]
    );
}

#[test]
fn php_plain_candidates() {
    /* AC2.5, AC3.1, AC3.2, AC3.3: every seeded issue is found with its
     * rule, endpoint and source parameter; no safe look-alike is flagged;
     * no other candidate is emitted (precision 100%). */
    let (plan, _) = shop_plan("php_plain_candidates");
    let expected = expected();
    type Key = (String, String, Option<String>);
    let mut fired: BTreeSet<Key> = BTreeSet::new();
    for endpoint in plan["endpoints"].as_array().expect("list") {
        let key = format!(
            "{} {}",
            endpoint["method"].as_str().unwrap_or(""),
            endpoint["path"].as_str().unwrap_or("")
        );
        for candidate in endpoint["candidates"].as_array().expect("candidates") {
            assert_eq!(candidate["origin"]["kind"], "graph");
            let rule = candidate["origin"]["rule"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let checks = candidate["checks"].as_array().expect("checks");
            assert!(
                !checks.is_empty(),
                "every candidate says what Part 2 should check"
            );
            let param = candidate["source"]["param"].as_str().map(String::from);
            if !rule.starts_with("BAC-") {
                /* AC3.3: source, sink with context, evidence, typed check. */
                assert!(param.is_some(), "{rule} on {key} has a source");
                assert!(
                    candidate["sink"]["context"]
                        .as_str()
                        .is_some_and(|c| !c.is_empty())
                );
                let evidence = candidate["evidence"].as_array().expect("evidence");
                assert!(evidence.iter().any(|e| e["role"] == "source"));
                assert!(evidence.iter().any(|e| e["role"] == "sink"));
                assert!(
                    evidence
                        .iter()
                        .all(|e| e["at"].as_str().is_some_and(|a| a.contains(':')))
                );
                assert_eq!(checks[0]["param"], candidate["source"]["param"]);
            }
            if rule == "IDOR-1" {
                assert_eq!(
                    candidate["status"], "unresolved",
                    "no LLM: IDOR stays unresolved (D56)"
                );
                assert_eq!(candidate["unresolved_reason"], "no_llm");
            }
            fired.insert((rule, key.clone(), param));
        }
    }
    let want: BTreeSet<Key> = expected
        .vulns
        .iter()
        .map(|v| (v.rule.clone(), v.endpoint.clone(), v.param.clone()))
        .collect();
    let missed: Vec<_> = want.difference(&fired).collect();
    let extra: Vec<_> = fired.difference(&want).collect();
    let false_positive: Vec<_> = expected
        .safe
        .iter()
        .filter(|s| {
            fired.iter().any(|(r, e, p)| {
                r == &s.rule && e == &s.endpoint && (s.param.is_none() || p == &s.param)
            })
        })
        .collect();
    eprintln!(
        "candidates: {}/{} seeded found, {} not in the truth, {} of {} safe look-alikes flagged",
        want.len() - missed.len(),
        want.len(),
        extra.len(),
        false_positive.len(),
        expected.safe.len()
    );
    assert!(
        missed.is_empty() && extra.is_empty() && false_positive.is_empty(),
        "missed {missed:#?}\nnot in the truth {extra:#?}\nfired on safe cases {false_positive:#?}"
    );
    /* AC3.1: every rule seeded twice with two look-alikes (BAC rules once). */
    for rule in [
        "SQLI-1", "XSS-1", "RCE-1", "PATH-1", "DESER-1", "REDIR-1", "CTX-1", "IDOR-1",
    ] {
        assert!(
            want.iter().filter(|(r, _, _)| r == rule).count() >= 2,
            "{rule} is seeded fewer than twice"
        );
        assert!(
            expected.safe.iter().filter(|s| s.rule == rule).count() >= 2,
            "{rule} has fewer than two look-alikes"
        );
    }
    for rule in ["BAC-1", "BAC-2", "BAC-3", "BAC-4", "BAC-5"] {
        assert!(
            want.iter().any(|(r, _, _)| r == rule),
            "{rule} is not seeded"
        );
        assert!(
            expected.safe.iter().any(|s| s.rule == rule),
            "{rule} has no safe look-alike"
        );
    }
}

#[test]
fn openapi_valid_shop() {
    /* AC1.5, first half: the official OpenAPI 3.1 schema. The second
     * validator (redocly lint) runs in `ci/ci.sh openapi`. */
    let out = out_dir("openapi_valid_shop");
    assert!(scan(&repo_file(FIXTURE), &out, &[]).status.success());
    let api = yaml_as_json(&out.join("openapi.yaml"));
    let schema: serde_json::Value =
        serde_json::from_str(&read(&repo_file(OPENAPI_SCHEMA_FILE))).expect("JSON");
    let validator = jsonschema::validator_for(&schema).expect("compiles");
    let errors: Vec<String> = validator
        .iter_errors(&api)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");

    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    let plan_schema: serde_json::Value =
        serde_json::from_str(&read(&repo_file(PLAN_SCHEMA_FILE))).expect("JSON");
    let plan_validator = jsonschema::validator_for(&plan_schema).expect("compiles");
    assert!(
        plan_validator.is_valid(&plan),
        "the shop plan must validate against the plan schema"
    );

    /* Every plan endpoint is in the OpenAPI file under the same id. */
    let paths_in_api = api["paths"].as_object().expect("paths").len();
    let paths_expected: BTreeSet<String> = expected()
        .endpoints
        .iter()
        .map(|e| e.path.clone())
        .collect();
    assert_eq!(
        paths_in_api,
        paths_expected.len(),
        "one OpenAPI path per distinct fixture path"
    );
    for endpoint in plan["endpoints"].as_array().expect("list") {
        let method = endpoint["method"]
            .as_str()
            .expect("method")
            .to_ascii_lowercase();
        let operation = &api["paths"][endpoint["path"].as_str().expect("path")][method.as_str()];
        assert_eq!(operation["operationId"], endpoint["operation_id"]);
        assert_eq!(operation["x-orange-endpoint-id"], endpoint["id"]);
        assert_eq!(operation["x-orange-roles"], endpoint["auth"]["roles"]);
        /* AC2.7: auth decided for every endpoint, so security is always
         * set; an empty list means public. */
        assert!(
            operation.get("x-orange-auth").is_none(),
            "no unknown auth in the fixture"
        );
        let security = operation["security"].as_array().expect("security is set");
        assert_eq!(security.is_empty(), endpoint["auth"]["required"] == false);
    }
    let download = &api["paths"]["/download.php"]["get"]["security"];
    assert_eq!(
        download,
        &serde_json::json!([{"api_key_X-Api-Key": []}]),
        "D38"
    );
    assert_eq!(
        api["components"]["securitySchemes"]["api_key_X-Api-Key"],
        serde_json::json!({"type": "apiKey", "in": "header", "name": "X-Api-Key", "x-orange-inferred": true})
    );
    assert_eq!(
        api["paths"]["/admin/users.php"]["get"]["security"],
        serde_json::json!([{"session": []}])
    );
    let page = &api["paths"]["/index.php"]["get"]["parameters"]
        .as_array()
        .expect("list")
        .iter()
        .find(|p| p["name"] == "page")
        .cloned()
        .expect("page parameter");
    let want_values = expected()
        .endpoints
        .iter()
        .find(|e| e.path == "/index.php")
        .and_then(|e| e.params.iter().find(|p| p.name == "page"))
        .map(|p| p.values.clone())
        .expect("page values in expected.yaml");
    assert_eq!(page["schema"]["enum"], serde_json::json!(want_values));
}

#[test]
fn php_parse_error_continues() {
    /* AC1.6: a broken file is a warning with file:line; the rest of the
     * project is still scanned and its endpoints written. */
    let out = out_dir("php_parse_error_continues");
    let result = scan(&repo_file("fixtures/php-smoke"), &out, &[]);
    assert!(result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("warning: inc/broken.php:7: syntax error"),
        "stderr: {stderr}"
    );
    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    let paths: Vec<&str> = plan["endpoints"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert_eq!(
        paths,
        ["/hello.php"],
        "the clean file next to the broken one is still an endpoint"
    );
}

#[test]
fn web_root_flag_and_vendor_flag() {
    let fixture = repo_file(FIXTURE);

    /* --web-root . : every PHP file is under the web root, so the URLs
     * keep the public/ prefix and inc/ files are judged too. */
    let out = out_dir("web_root_dot");
    let result = scan(&fixture, &out, &["--web-root", "."]);
    assert!(result.status.success());
    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    assert_eq!(plan["run"]["web_root"], ".");
    let paths: BTreeSet<&str> = plan["endpoints"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(paths.contains("/public/index.php"), "{paths:?}");
    assert!(
        !String::from_utf8_lossy(&result.stderr).contains("as the web root"),
        "no auto-detect note with the flag"
    );

    /* --include-vendor reads vendor/ and node_modules/ again (D18). */
    let out = out_dir("include_vendor");
    assert!(scan(&fixture, &out, &["--include-vendor"]).status.success());
    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    let paths: BTreeSet<&str> = plan["endpoints"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["path"].as_str())
        .collect();
    assert!(
        paths.contains("/vendor/acme/widget/src/Widget.php"),
        "{paths:?}"
    );
    assert!(paths.contains("/node_modules/demo/demo.php"), "{paths:?}");

    /* A web root outside the scan root, or one that does not exist, is a
     * usage error. */
    for bad in ["../other", "/etc", "nope", "C:/Windows"] {
        let out = out_dir("bad_web_root");
        let result = scan(&fixture, &out, &["--web-root", bad]);
        assert_eq!(result.status.code(), Some(1), "--web-root {bad}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("--web-root"),
            "--web-root {bad}"
        );
    }
}

#[test]
fn explain_gives_every_file_a_verdict() {
    let out = out_dir("explain");
    let result = scan(&repo_file(FIXTURE), &out, &["--explain"]);
    assert!(result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    let expected = expected();
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with("explain: "))
        .collect();
    assert_eq!(
        lines.len() as u64,
        expected.files_scanned,
        "one line per parsed file"
    );
    for decoy in &expected.not_endpoints {
        let line = format!("explain: {}: not an endpoint: {}", decoy.file, decoy.reason);
        assert!(lines.contains(&line.as_str()), "missing `{line}`\n{stderr}");
    }
    assert!(
        lines.contains(&"explain: public/api/orders.php: endpoint: GET, POST, DELETE"),
        "{stderr}"
    );
    assert!(
        lines.contains(
            &"explain: inc/db.php: not an endpoint: outside the web root (read for includes)"
        ),
        "{stderr}"
    );
    assert!(
        lines.contains(
            &"explain: inc/copyright.inc: not an endpoint: not a .php file (read for includes)"
        ),
        "{stderr}"
    );
    /* Without the flag there are no explain lines. */
    let quiet = scan(&repo_file(FIXTURE), &out_dir("explain_off"), &[]);
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains("explain: "));
}

#[test]
fn shop_scan_is_deterministic() {
    let a = out_dir("shop_deterministic_a");
    let b = out_dir("shop_deterministic_b");
    assert!(scan(&repo_file(FIXTURE), &a, &[]).status.success());
    assert!(scan(&repo_file(FIXTURE), &b, &[]).status.success());
    for name in ["orange-plan.yaml", "openapi.yaml"] {
        assert!(
            fs::read(a.join(name)).expect("a") == fs::read(b.join(name)).expect("b"),
            "{name} differs"
        );
    }
}
