/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * End-to-end tests of `orange audit` (D58): the plain-words report.
 */

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/* Runs the audit; returns what it printed and the report. */
fn audit(project: &Path, out: &Path) -> (String, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_orange"))
        .arg("audit")
        .arg(project)
        .arg("--out")
        .arg(out)
        .output()
        .expect("orange runs");
    let screen = String::from_utf8_lossy(&done.stderr).into_owned();
    assert!(done.status.success(), "{screen}");
    let report = fs::read_to_string(out.join("report.html")).expect("report.html is written");
    (screen, report)
}

fn fresh(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    fs::create_dir_all(&dir).expect("test folder");
    dir
}

#[test]
fn shop_report_counts_rce_and_names_the_code() {
    let shop = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/php-plain/shop");
    let out = fresh("audit-shop");
    let (screen, report) = audit(&shop, &out);
    let rce = screen
        .lines()
        .find(|l| l.contains("(RCE)"))
        .expect("an RCE line");
    let numbers: Vec<&str> = rce.split_whitespace().rev().take(2).collect();
    assert_eq!(numbers, ["0", "2"], "2 likely, 0 to check: {rce}");
    assert!(report.contains("GET /tools/ping.php"));
    assert!(report.contains("public/tools/calc.php:9"));
    assert!(report.contains("For a person to check"), "IDOR items");
    assert!(!report.contains("<script"), "the report runs no script");
    assert!(!report.contains("What was not checked"));
    assert!(out.join("orange-plan.yaml").is_file());
}

#[test]
fn a_framework_orange_cannot_read_is_never_a_clean_result() {
    for (test, marker, title) in [
        ("laravel", "artisan", "Laravel"),
        ("symfony", "bin/console", "Symfony"),
        ("wordpress", "wp-config.php", "WordPress"),
    ] {
        let project = fresh(&format!("audit-{test}"));
        let file = project.join(marker);
        fs::create_dir_all(file.parent().expect("folder")).expect("folder");
        fs::write(file, "<?php\n").expect("file");
        fs::write(project.join("index.php"), "<?php\necho 1;\n").expect("file");
        let (screen, report) = audit(&project, &project.join("result"));
        assert!(
            screen.contains(&format!(
                "NOTE: This project uses {title}. Orange cannot find"
            )),
            "{screen}"
        );
        assert!(report.contains("What was not checked"));
        assert!(report.contains("does not mean the project is safe"));
    }
}

/// Orange must notice what it cannot read without knowing its name.
#[test]
fn an_unknown_project_is_never_a_clean_result() {
    let page = "<?php\necho htmlspecialchars($_GET['q']);\n";
    let class = "<?php\nclass C { function run($id) { return $id; } }\n";
    for (test, files, words) in [
        (
            "front",
            &[
                (
                    "public/index.php",
                    "<?php\n$app = Kernel::make();\n$app->run();\n",
                ),
                ("src/A.php", class),
            ][..],
            "found no page in this project, so NOTHING was checked",
        ),
        (
            "classes",
            &[
                ("index.php", page),
                ("src/A.php", class),
                ("src/B.php", class),
                ("src/C.php", class),
            ],
            "3 of 4 PHP files belong to no page",
        ),
        (
            "python",
            &[("app.py", "x = 1\n")],
            "Python code was NOT checked (1 files)",
        ),
        (
            "node",
            &[("app.js", "x = 1\n")],
            "JavaScript code was NOT checked",
        ),
        (
            "mixed",
            &[("index.php", page), ("api/main.go", "x\n")],
            "Go code was NOT checked",
        ),
        ("nothing", &[("notes.txt", "x\n")], "NOTHING was checked"),
    ] {
        let project = fresh(&format!("audit-unknown-{test}"));
        for (name, text) in files {
            let file = project.join(name);
            fs::create_dir_all(file.parent().expect("folder")).expect("folder");
            fs::write(file, text).expect("file");
        }
        let (screen, report) = audit(&project, &fresh(&format!("audit-unknown-{test}-out")));
        assert!(screen.contains(words), "{test}: {screen}");
        assert!(report.contains("What was not checked"), "{test}");
        assert!(
            report.contains("does not mean the project is safe"),
            "{test}"
        );
    }

    /* A page and its own script for the browser: nothing to warn about. */
    let project = fresh("audit-known");
    fs::write(project.join("index.php"), page).expect("file");
    fs::write(project.join("menu.js"), "x = 1\n").expect("file");
    let (_, report) = audit(&project, &fresh("audit-known-out"));
    assert!(!report.contains("What was not checked"));
}

#[test]
fn a_codeigniter_report_says_what_was_and_was_not_checked() {
    let campus =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/php-codeigniter3/campus");
    let (screen, report) = audit(&campus, &fresh("audit-campus"));
    assert!(screen.contains("uses CodeIgniter 3. Its pages and access checks were read"));
    assert!(screen.contains("a 0 there means not checked"));
    assert!(screen.contains("Part of this project was not checked."));
    assert!(report.contains("What was not checked"));
    assert!(report.contains("GET /reports"), "the open report page");
}
