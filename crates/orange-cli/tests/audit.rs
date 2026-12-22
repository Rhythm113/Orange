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
    let project = fresh("audit-ci3");
    fs::create_dir_all(project.join("application/controllers")).expect("folder");
    fs::write(project.join("index.php"), "<?php\necho 1;\n").expect("file");
    let (screen, report) = audit(&project, &project.join("result"));
    assert!(screen.contains("NOTE: This project uses CodeIgniter."));
    assert!(report.contains("What was not checked"));
    assert!(report.contains("does not mean the project is safe"));
}
