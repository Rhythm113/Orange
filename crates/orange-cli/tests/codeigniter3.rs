/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Phase 3b acceptance tests (PLAN 8.10): the real `orange` binary scans
 * fixtures/php-codeigniter3/campus, finds out by itself that it is
 * CodeIgniter 3, and the result is compared field by field with the
 * hand-written expected.yaml. The other tests change one thing in a copy
 * of the app and check that the result changes with it.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    files_scanned: u64,
    endpoints: Vec<Endpoint>,
    not_endpoints: Vec<NotEndpoint>,
    vulns: Vec<Case>,
    safe: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    method: String,
    path: String,
    auth: Auth,
    params: Vec<Param>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    required: bool,
    roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Param {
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
    handler: String,
    why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    rule: String,
    endpoint: String,
    why: String,
}

fn campus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/php-codeigniter3/campus")
}

fn fresh(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ci3-{test}"));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    fs::create_dir_all(&dir).expect("test folder");
    dir
}

fn copy(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("folder");
    for entry in fs::read_dir(from).expect("readable").flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy");
        }
    }
}

fn scan(project: &Path, out: &Path) -> (Value, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_orange"))
        .arg("scan")
        .arg(project)
        .arg("--out")
        .arg(out)
        .arg("--no-llm")
        .output()
        .expect("orange runs");
    let screen = String::from_utf8_lossy(&done.stderr).into_owned();
    assert!(done.status.success(), "{screen}");
    let text = fs::read_to_string(out.join("orange-plan.yaml")).expect("plan");
    (serde_saphyr::from_str(&text).expect("valid YAML"), screen)
}

/// Every endpoint as `METHOD /path`.
fn endpoints(plan: &Value) -> BTreeMap<String, &Value> {
    plan["endpoints"]
        .as_array()
        .expect("list")
        .iter()
        .map(|e| {
            let name = format!(
                "{} {}",
                e["method"].as_str().unwrap_or(""),
                e["path"].as_str().unwrap_or("")
            );
            (name, e)
        })
        .collect()
}

fn roles(endpoint: &Value) -> Vec<String> {
    endpoint["auth"]["roles"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|r| r.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A changed copy of the app: (file, old text, new text) per change.
fn changed(test: &str, changes: &[(&str, &str, &str)]) -> (Value, String) {
    let dir = fresh(test);
    let app = dir.join("app");
    copy(&campus(), &app);
    for (file, old, new) in changes {
        let path = app.join(file);
        let text = fs::read_to_string(&path).expect("fixture file");
        assert!(text.contains(old), "{file} has no {old:?}");
        fs::write(&path, text.replace(old, new)).expect("write");
    }
    scan(&app, &dir.join("out"))
}

#[test]
fn campus_matches_its_answer_key_field_by_field() {
    let text = fs::read_to_string(campus().join("expected.yaml")).expect("key");
    let expected: Expected = serde_saphyr::from_str(&text).expect("key parses");
    let (plan, screen) = scan(&campus(), &fresh("key"));
    assert!(screen.contains("this is CodeIgniter 3"), "{screen}");
    assert_eq!(plan["run"]["files_scanned"], expected.files_scanned);
    assert_eq!(plan["run"]["warnings"], 0);

    let got = endpoints(&plan);
    let want: BTreeSet<String> = expected
        .endpoints
        .iter()
        .map(|e| format!("{} {}", e.method, e.path))
        .collect();
    let names: BTreeSet<String> = got.keys().cloned().collect();
    assert_eq!(names, want, "endpoints found, and in the key");

    let mut wrong = Vec::new();
    for e in &expected.endpoints {
        let name = format!("{} {}", e.method, e.path);
        let found = got[&name];
        if found["auth"]["required"] != e.auth.required || roles(found) != e.auth.roles {
            wrong.push(format!("{name}: auth is {}", found["auth"]));
        }
        let list = |v: &Value| -> BTreeSet<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .map(|p| {
                    format!(
                        "{} {} {} required={} {}",
                        p["name"], p["in"], p["type"], p["required"], p["values"]
                    )
                })
                .collect()
        };
        let want: Vec<Value> = e
            .params
            .iter()
            .map(|p| {
                let mut v = serde_json::json!({
                    "name": p.name, "in": p.location, "type": p.ty, "required": p.required,
                });
                if !p.values.is_empty() {
                    v["values"] = p.values.clone().into();
                }
                v
            })
            .collect();
        let (is, should) = (list(&found["parameters"]), list(&Value::Array(want)));
        if is != should {
            wrong.push(format!(
                "{name}: parameters are {is:?}, the key says {should:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let handlers: BTreeSet<&str> = got
        .values()
        .filter_map(|e| e["handler"]["function"].as_str())
        .collect();
    for no in &expected.not_endpoints {
        assert!(
            !handlers.contains(no.handler.as_str()),
            "{}: {}",
            no.handler,
            no.why
        );
    }

    let fired: BTreeSet<(String, String)> = got
        .iter()
        .flat_map(|(name, e)| {
            e["candidates"].as_array().into_iter().flatten().map(|c| {
                (
                    c["origin"]["rule"].as_str().unwrap_or("").to_string(),
                    name.clone(),
                )
            })
        })
        .collect();
    let want: BTreeSet<(String, String)> = expected
        .vulns
        .iter()
        .map(|c| (c.rule.clone(), c.endpoint.clone()))
        .collect();
    assert_eq!(fired, want, "candidates found, and in the key");
    for case in &expected.safe {
        let key = (case.rule.clone(), case.endpoint.clone());
        assert!(
            !fired.contains(&key),
            "{} {}: {}",
            case.rule,
            case.endpoint,
            case.why
        );
    }
}

#[test]
fn a_hook_counts_only_when_it_is_in_force() {
    let config = "application/config/config.php";
    let (plan, _) = changed(
        "hook-off",
        &[(config, "enable_hooks'] = TRUE", "enable_hooks'] = FALSE")],
    );
    assert_eq!(roles(endpoints(&plan)["GET /finance"]), ["anonymous"]);

    /* The commented-out hook put back in force: it guards every page. */
    let (plan, _) = changed(
        "hook-on",
        &[
            ("application/config/hooks.php", "/*\n$hook", "$hook"),
            ("application/config/hooks.php", ");\n*/", ");"),
        ],
    );
    let all = endpoints(&plan);
    assert!(!roles(all["GET /payroll"]).contains(&"anonymous".to_string()));
    assert!(!roles(all["GET /"]).contains(&"anonymous".to_string()));
}

#[test]
fn a_hook_with_a_list_of_open_pages_guards_the_others() {
    let gate = "application/hooks/Portal_gate.php";
    let old = "if ($class === 'finance' && !$this->CI->session->userdata('user_id')) {";
    for (test, new) in [
        (
            "open-list-return",
            "$open = array('welcome', 'auth');\n        if (in_array($class, $open)) {\n            return;\n        }\n        if (!$this->CI->session->userdata('user_id')) {",
        ),
        (
            "open-list-and",
            "if (!in_array($class, array('welcome', 'auth')) && !$this->CI->session->userdata('user_id')) {",
        ),
    ] {
        let (plan, _) = changed(test, &[(gate, old, new)]);
        let all = endpoints(&plan);
        for open in ["GET /", "GET /login"] {
            assert_eq!(roles(all[open]), ["anonymous"], "{test} {open}");
        }
        for closed in ["GET /payroll", "GET /courses", "GET /finance"] {
            assert_eq!(all[closed]["auth"]["required"], true, "{test} {closed}");
        }
    }
}

#[test]
fn a_check_in_the_base_controller_needs_the_parent_call() {
    let (plan, _) = changed(
        "parent-call",
        &[(
            "application/controllers/admin/Setup.php",
            "$this->started = time();",
            "parent::__construct();",
        )],
    );
    assert_eq!(
        roles(endpoints(&plan)["GET /admin/setup"]),
        ["admin", "staff"]
    );
}

#[test]
fn a_loaded_library_guards_only_when_it_is_called() {
    let grades = "application/controllers/Grades.php";
    let (plan, _) = changed(
        "library-off",
        &[(grades, "$this->gate->require_login();", "")],
    );
    assert_eq!(roles(endpoints(&plan)["GET /grades"]), ["anonymous"]);
}

#[test]
fn an_app_in_a_sub_folder_is_found_and_addressed_there() {
    let dir = fresh("sub-folder");
    copy(&campus(), &dir.join("site/portal"));
    let (plan, _) = scan(&dir.join("site"), &dir.join("out"));
    let all = endpoints(&plan);
    assert!(all.contains_key("GET /portal/course/{id}"));
    assert!(all.contains_key("GET /portal/legacy/index.php"));
    assert_eq!(all.len(), 48);
}

#[test]
fn two_scans_give_the_same_bytes() {
    let (a, b) = (fresh("same-a"), fresh("same-b"));
    scan(&campus(), &a);
    scan(&campus(), &b);
    for file in ["orange-plan.yaml", "openapi.yaml"] {
        assert_eq!(
            fs::read(a.join(file)).expect("a"),
            fs::read(b.join(file)).expect("b")
        );
    }
}

/* The body of Portal_gate::check() replaced; the hook guards /finance. */
fn with_hook(test: &str, new: &str) -> Value {
    let old = "if ($class === 'finance' && !$this->CI->session->userdata('user_id')) {\n            redirect('login');\n        }";
    changed(test, &[("application/hooks/Portal_gate.php", old, new)]).0
}

const LOGIN: &str =
    "if (!$this->CI->session->userdata('user_id')) {\n            redirect('login');\n        }";

#[test]
fn a_check_that_may_be_skipped_is_unknown_not_a_login() {
    /* A list of open pages that is not in this copy, and a loop. */
    for (test, skip) in [
        (
            "skip-table",
            "if (isset($open[$class])) {\n            return;\n        }\n",
        ),
        (
            "skip-loop",
            "foreach ($open as $o) {\n            if ($o == $class) {\n                return;\n            }\n        }\n",
        ),
    ] {
        let plan = with_hook(test, &format!("{skip}{LOGIN}"));
        let all = endpoints(&plan);
        assert_eq!(all["GET /finance"]["auth"]["required"], "unknown", "{test}");
        /* One unreadable check makes the page unknown (PLAN 5.4), but the
         * constructor's own login check stays in the evidence. */
        let guards = all["GET /grades"]["auth"]["guards"].as_array();
        assert!(
            guards.into_iter().flatten().any(|g| g["kind"] == "authn"),
            "{test}"
        );
    }
    /* The same check with nothing before it holds for every page. */
    let plan = with_hook("skip-none", LOGIN);
    assert_eq!(endpoints(&plan)["GET /finance"]["auth"]["required"], true);
}

#[test]
fn a_check_around_the_whole_page_counts_and_a_part_does_not() {
    let reports = "application/controllers/Reports.php";
    let old = "$this->load->view('reports');";
    let body = "if ($this->session->userdata('user_id')) {\n            $this->load->view('reports');\n        }";
    let (plan, _) = changed("whole-page", &[(reports, old, body)]);
    assert_eq!(endpoints(&plan)["GET /reports"]["auth"]["required"], true);

    let more = format!("{body}\n        $this->load->view('footer');");
    let (plan, _) = changed("part-page", &[(reports, old, &more)]);
    assert_eq!(roles(endpoints(&plan)["GET /reports"]), ["anonymous"]);
}

#[test]
fn a_last_branch_that_ends_the_request_proves_only_what_it_tests() {
    let reports = "application/controllers/Reports.php";
    let old = "$this->load->view('reports');";
    let page = |test: &str| {
        format!(
            "if ({test}) {{\n            $this->load->view('reports');\n            exit;\n        }}"
        )
    };
    let kind = page("$this->input->get('kind') == 'full'");
    let (plan, _) = changed("last-kind", &[(reports, old, &kind)]);
    assert_eq!(roles(endpoints(&plan)["GET /reports"]), ["anonymous"]);

    let login = page("$this->session->userdata('user_id')");
    let (plan, _) = changed("last-login", &[(reports, old, &login)]);
    assert_eq!(endpoints(&plan)["GET /reports"]["auth"]["required"], true);
}

#[test]
fn a_list_of_roles_in_a_variable_is_read() {
    let old = "$this->load->view('reports');";
    let page = |key: &str| {
        format!(
            "$access = array(1, 5);\n        if (!in_array(intval($_SESSION['{key}']), $access)) {{\n            redirect('login');\n        }}\n        {old}"
        )
    };
    let reports = "application/controllers/Reports.php";
    let (plan, _) = changed("role-list", &[(reports, old, &page("user_type"))]);
    assert_eq!(
        roles(endpoints(&plan)["GET /reports"]),
        ["user_type=1", "user_type=5"]
    );

    /* A captcha in the session says nothing about who is asking. */
    let (plan, _) = changed("role-captcha", &[(reports, old, &page("captcha"))]);
    assert_eq!(roles(endpoints(&plan)["GET /reports"]), ["anonymous"]);
}

#[test]
fn a_class_in_a_namespace_is_no_controller() {
    let (plan, _) = changed(
        "namespace",
        &[(
            "application/controllers/Reports.php",
            "class Reports",
            "namespace logic;\n\nclass Reports",
        )],
    );
    assert!(!endpoints(&plan).contains_key("GET /reports"));
}

#[test]
fn missing_settings_files_are_said_out_loud() {
    let dir = fresh("no-settings");
    let app = dir.join("app");
    copy(&campus(), &app);
    fs::remove_file(app.join("application/config/config.php")).expect("copy");
    fs::remove_file(app.join("application/config/routes.php")).expect("copy");
    let (plan, screen) = scan(&app, &dir.join("out"));
    assert!(screen.contains("this is CodeIgniter 3"), "{screen}");
    assert!(
        screen.contains("hooks are taken as switched on"),
        "{screen}"
    );
    assert!(
        screen.contains("address rules are not in this copy"),
        "{screen}"
    );
    /* The hook still guards the page it names. */
    assert_eq!(endpoints(&plan)["GET /finance"]["auth"]["required"], true);
}
