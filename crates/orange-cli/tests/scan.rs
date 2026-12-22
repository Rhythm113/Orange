/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * End-to-end tests of the `orange` binary (PLAN 8.0, AC0.3, AC0.6, AC0.7).
 * Each test runs the real executable on a fixture and checks the files it
 * writes, so what passes here is what a user gets.
 */

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PLAN_SCHEMA_FILE: &str = "schemas/orange-plan.schema.json";
const OPENAPI_SCHEMA_FILE: &str = "schemas/openapi-3.1-schema-2022-10-07.json";

/* Crates that open network connections. None may be in the dependency
 * tree before Phase 5, when orange-llm gets its adapters; this list is
 * revisited then (PLAN 4.4). */
const NETWORK_CRATES: [&str; 12] = [
    "reqwest",
    "hyper",
    "ureq",
    "tokio",
    "mio",
    "socket2",
    "rustls",
    "native-tls",
    "openssl",
    "curl",
    "h2",
    "isahc",
];

fn repo_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/* A fresh output folder per test, under cargo's own temp folder. */
fn out_dir(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    dir
}

fn orange() -> Command {
    Command::new(env!("CARGO_BIN_EXE_orange"))
}

fn scan(fixture: &str, out: &Path) -> Output {
    orange()
        .arg("scan")
        .arg(repo_file(fixture))
        .arg("--out")
        .arg(out)
        .arg("--no-llm")
        .output()
        .expect("the orange binary runs")
}

fn yaml_as_json(path: &Path) -> serde_json::Value {
    serde_saphyr::from_str(&read(path))
        .unwrap_or_else(|e| panic!("{} is not valid YAML: {e}", path.display()))
}

fn schema_errors(schema_file: &str, instance: &serde_json::Value) -> Vec<String> {
    let schema: serde_json::Value =
        serde_json::from_str(&read(&repo_file(schema_file))).expect("schema is JSON");
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    validator
        .iter_errors(instance)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect()
}

#[test]
fn plan_schema_valid_empty() {
    let out = out_dir("plan_schema_valid_empty");
    let result = scan("fixtures/empty", &out);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    let errors = schema_errors(PLAN_SCHEMA_FILE, &plan);
    assert!(errors.is_empty(), "schema errors: {errors:#?}");

    assert_eq!(
        plan["schema_version"],
        serde_json::Value::String(orange_core::SCHEMA_VERSION.to_string()),
        "the version must stay a string, not a number like 1.1"
    );
    assert_eq!(plan["generator"]["name"], "orange");
    assert_eq!(plan["generator"]["prompt_version"], serde_json::Value::Null);
    assert_eq!(plan["run"]["mode"], "no-llm");
    assert_eq!(plan["run"]["root"], ".");
    assert_eq!(plan["run"]["commit"], serde_json::Value::Null);
    assert_eq!(plan["run"]["files_scanned"], 0);
    assert_eq!(plan["run"]["warnings"], 0);
    assert!(
        plan["run"].get("llm").is_none(),
        "no llm block with --no-llm"
    );
    assert_eq!(plan["endpoints"], serde_json::json!([]));
    let roles: Vec<&str> = plan["roles"]
        .as_array()
        .expect("roles is a list")
        .iter()
        .map(|r| r["name"].as_str().expect("role name"))
        .collect();
    assert_eq!(roles, ["anonymous", "authenticated"]);
}

#[test]
fn openapi_valid_empty() {
    let out = out_dir("openapi_valid_empty");
    let result = scan("fixtures/empty", &out);
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );

    let api = yaml_as_json(&out.join("openapi.yaml"));
    let errors = schema_errors(OPENAPI_SCHEMA_FILE, &api);
    assert!(errors.is_empty(), "OpenAPI 3.1 schema errors: {errors:#?}");
    assert_eq!(api["openapi"], "3.1.0");
    assert_eq!(api["paths"], serde_json::json!({}));
    assert!(api.get("servers").is_none(), "no server is guessed");
}

#[test]
fn scan_deterministic() {
    for fixture in ["fixtures/empty", "fixtures/php-smoke"] {
        let first = out_dir("scan_deterministic_a");
        let second = out_dir("scan_deterministic_b");
        assert!(scan(fixture, &first).status.success());
        assert!(scan(fixture, &second).status.success());
        for name in ["orange-plan.yaml", "openapi.yaml"] {
            let a = fs::read(first.join(name)).expect("first output");
            let b = fs::read(second.join(name)).expect("second output");
            assert!(!a.is_empty());
            assert!(a == b, "{name} differs between two runs on {fixture}");
            assert!(!a.contains(&b'\r'), "{name} must be LF only");
            assert!(a.is_ascii(), "{name} of a fixture scan is plain ASCII");
        }
    }
}

#[test]
fn scan_no_env_no_network() {
    /* With every environment variable removed there is no API key to read.
     * SystemRoot is kept because Windows needs it to start a process. */
    let with_env = out_dir("scan_no_env_with");
    let without_env = out_dir("scan_no_env_without");
    assert!(scan("fixtures/php-smoke", &with_env).status.success());

    let mut bare = orange();
    bare.env_clear();
    if let Ok(system_root) = std::env::var("SystemRoot") {
        bare.env("SystemRoot", system_root);
    }
    let result = bare
        .arg("scan")
        .arg(repo_file("fixtures/php-smoke"))
        .arg("--out")
        .arg(&without_env)
        .output()
        .expect("the orange binary runs with an empty environment");
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    for name in ["orange-plan.yaml", "openapi.yaml"] {
        assert!(
            fs::read(with_env.join(name)).expect("output")
                == fs::read(without_env.join(name)).expect("output"),
            "{name} depends on the environment"
        );
    }
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("running as --no-llm"), "stderr: {stderr}");
}

/// The section of a package in Cargo.lock: the names it depends on.
fn dependencies<'a>(lock: &'a str, package: &str) -> Vec<&'a str> {
    let head = format!("\nname = \"{package}\"\n");
    let start = lock
        .find(&head)
        .unwrap_or_else(|| panic!("{package} is locked"));
    let section = lock[start..].split("\n\n").next().unwrap_or_default();
    section
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"')?.split(['"', ' ']).next())
        .collect()
}

/// Only the model layer can open a connection (PLAN 4.4): no other crate of
/// Orange may reach a network crate except through it.
#[test]
fn only_the_model_layer_depends_on_network_crates() {
    let lock = read(&repo_file("Cargo.lock"));
    for package in ["orange-core", "orange-lang", "orange-graph", "orange-cli"] {
        let mut pending = vec![package];
        let mut seen = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if name == "orange-llm" || !seen.insert(name) {
                continue;
            }
            assert!(!NETWORK_CRATES.contains(&name), "{package} reaches {name}");
            pending.extend(dependencies(&lock, name));
        }
        assert!(seen.len() > 5, "{package}: the lock file was read");
    }
    assert!(dependencies(&lock, "orange-llm").contains(&"reqwest"));
}

#[test]
fn scan_counts_files_and_reports_syntax_errors() {
    let out = out_dir("scan_counts_files");
    let result = scan("fixtures/php-smoke", &out);
    assert!(
        result.status.success(),
        "a syntax error in a scanned file is not a failure"
    );

    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("warning: inc/broken.php:7: syntax error"),
        "the warning names the file and line with forward slashes; stderr: {stderr}"
    );

    let plan = yaml_as_json(&out.join("orange-plan.yaml"));
    assert_eq!(
        plan["run"]["files_scanned"], 2,
        "two .php files; notes.txt is not a source file"
    );
    assert_eq!(plan["run"]["warnings"], 1);
    assert_eq!(plan["run"]["packs"], serde_json::json!(["php-plain"]));
    assert!(schema_errors(PLAN_SCHEMA_FILE, &plan).is_empty());
}

#[test]
fn scan_skips_its_own_output_folder() {
    /* A project scanned twice with --out inside it must not read its own
     * output or count it. */
    let project = out_dir("scan_skips_output");
    fs::create_dir_all(project.join("orange-out")).expect("folders");
    fs::write(project.join("index.php"), "<?php echo 1;\n").expect("fixture file");
    fs::write(
        project.join("orange-out").join("old.php"),
        "<?php echo 2;\n",
    )
    .expect("stale file");

    let result = orange()
        .arg("scan")
        .arg(&project)
        .arg("--out")
        .arg(project.join("orange-out"))
        .arg("--no-llm")
        .output()
        .expect("runs");
    assert!(result.status.success());
    let plan = yaml_as_json(&project.join("orange-out").join("orange-plan.yaml"));
    assert_eq!(plan["run"]["files_scanned"], 1);
}

#[test]
fn usage_errors_exit_with_1() {
    let missing = orange()
        .arg("scan")
        .arg(repo_file("fixtures/does-not-exist"))
        .output()
        .expect("runs");
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("is not a folder"));

    let bad_flag = orange().arg("scan").arg("--nope").output().expect("runs");
    assert_eq!(bad_flag.status.code(), Some(1));

    let help = orange().arg("--help").output().expect("runs");
    assert_eq!(help.status.code(), Some(0));
}

#[test]
fn scan_reads_the_commit_from_git_files() {
    const ID: &str = "0123456789abcdef0123456789abcdef01234567";
    struct Case {
        name: &'static str,
        head: String,
        /* One more file under .git: (relative path, content). */
        extra: Option<(&'static str, String)>,
        expected: Option<&'static str>,
    }
    let on_main = "ref: refs/heads/main\n".to_string();
    let cases = [
        Case {
            name: "loose",
            head: on_main.clone(),
            extra: Some(("refs/heads/main", format!("{ID}\n"))),
            expected: Some("0123456"),
        },
        Case {
            name: "packed",
            head: on_main.clone(),
            extra: Some((
                "packed-refs",
                format!("# pack-refs with: peeled\n{ID} refs/heads/main\n"),
            )),
            expected: Some("0123456"),
        },
        Case {
            name: "detached",
            head: format!("{ID}\n"),
            extra: None,
            expected: Some("0123456"),
        },
        /* A ref that tries to leave .git is ignored, not followed: the
         * decoy file `secret` next to .git holds a valid id. */
        Case {
            name: "escape",
            head: "ref: ../secret\n".to_string(),
            extra: None,
            expected: None,
        },
        Case {
            name: "garbage",
            head: on_main,
            extra: Some(("refs/heads/main", "not a commit id\n".to_string())),
            expected: None,
        },
    ];

    for case in cases {
        let name = case.name;
        let expected = match case.expected {
            Some(short) => serde_json::json!(short),
            None => serde_json::Value::Null,
        };
        let project = out_dir(&format!("scan_commit_{name}"));
        let git = project.join(".git");
        fs::create_dir_all(git.join("refs/heads")).expect("folders");
        fs::write(project.join("secret"), format!("{ID}\n")).expect("decoy outside .git");
        fs::write(git.join("HEAD"), case.head).expect("HEAD");
        if let Some((file, text)) = case.extra {
            fs::write(git.join(file), text).expect("ref file");
        }
        let out = out_dir(&format!("scan_commit_{name}_out"));
        let result = orange()
            .arg("scan")
            .arg(&project)
            .arg("--out")
            .arg(&out)
            .arg("--no-llm")
            .output()
            .expect("runs");
        assert!(result.status.success(), "case {name}");
        let plan = yaml_as_json(&out.join("orange-plan.yaml"));
        assert_eq!(plan["run"]["commit"], expected, "case {name}");
        assert_eq!(
            plan["run"]["files_scanned"], 0,
            "nothing under .git is scanned"
        );
    }
}

#[test]
fn schema_command_prints_the_schema_file() {
    let printed = orange().arg("schema").output().expect("runs");
    assert!(printed.status.success());
    let on_disk = read(&repo_file(PLAN_SCHEMA_FILE));
    assert!(
        String::from_utf8_lossy(&printed.stdout) == on_disk,
        "`orange schema` and {PLAN_SCHEMA_FILE} differ"
    );
}
