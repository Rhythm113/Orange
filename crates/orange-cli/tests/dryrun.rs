/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange audit --dry-run` and `orange check-model` from the outside
 * (AC4.1, AC4.5, AC4.6, AC4.8). Every key and secret here is made up.
 */

#[path = "../../orange-llm/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{Reply, Server};

const CANARY: &str = "canary-key-0123456789";

/// Every way a key or an address could come in from the machine that runs
/// the tests.
const FROM_OUTSIDE: [&str; 15] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_CUSTOM_HEADERS",
    "OPENAI_API_KEY",
];

fn orange() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_orange"));
    for name in FROM_OUTSIDE {
        command.env_remove(name);
    }
    command
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn fresh(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    fs::create_dir_all(&dir).expect("test folder");
    dir
}

fn screen(done: &Output) -> String {
    let mut text = String::from_utf8_lossy(&done.stderr).into_owned();
    text.push_str(&String::from_utf8_lossy(&done.stdout));
    text
}

fn dry_run(project: &Path, out: &Path) -> String {
    let done = orange()
        .arg("audit")
        .arg(project)
        .arg("--out")
        .arg(out)
        .arg("--dry-run")
        .output()
        .expect("orange runs");
    let screen = screen(&done);
    assert!(done.status.success(), "{screen}");
    screen
}

fn questions(out: &Path) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = fs::read_dir(out.join("dry-run"))
        .expect("the questions are written")
        .map(|f| {
            let f = f.expect("a file");
            let text = fs::read_to_string(f.path()).expect("text");
            (f.file_name().to_string_lossy().into_owned(), text)
        })
        .collect();
    all.sort();
    all
}

#[test]
fn a_dry_run_shows_questions_and_price_and_opens_no_connection() {
    for (fixture_name, page, code) in [
        (
            "php-plain/shop",
            "GET /tools/ping.php",
            "public/tools/ping.php",
        ),
        (
            "php-codeigniter3/campus",
            "GET /feedback/show",
            "application/controllers",
        ),
    ] {
        let out = fresh(&format!("dry-{}", fixture_name.replace('/', "-")));
        let server = Server::start([]);
        let done = orange()
            .arg("audit")
            .arg(fixture(fixture_name))
            .arg("--out")
            .arg(&out)
            .arg("--dry-run")
            .env("AWS_BEARER_TOKEN_BEDROCK", CANARY)
            .env("AWS_REGION", "us-east-1")
            .env("AWS_ENDPOINT_URL", &server.address)
            .env("ANTHROPIC_BEDROCK_BASE_URL", &server.address)
            .env("HTTPS_PROXY", &server.address)
            .env("HTTP_PROXY", &server.address)
            .output()
            .expect("orange runs");
        let screen = screen(&done);
        assert!(done.status.success(), "{screen}");
        assert!(server.got().is_empty(), "a connection was opened");
        assert!(screen.contains("nothing was sent"), "{screen}");
        assert!(screen.contains("USD (list price of 20"), "{screen}");
        assert!(
            screen.contains("30 days"),
            "the note about kept data: {screen}"
        );
        assert!(!screen.contains(CANARY));

        let all = questions(&out);
        assert!(all.len() > 20, "{} questions", all.len());
        assert!(
            all.iter()
                .any(|(_, t)| t.contains(page) && t.contains(code))
        );
        assert!(all.iter().all(|(_, t)| t.contains("ANSWER FORMAT")));

        /* The same again: the same files. */
        dry_run(&fixture(fixture_name), &out);
        assert_eq!(questions(&out), all);
    }
}

/* Parts, so that no secret scanner stops at this file. */
fn planted() -> Vec<String> {
    [
        &["hunter", "22-db"][..],
        &["env-only-", "Value77"],
        &["AKIA", "ABCDEFGHIJKLMNOP"],
        &["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"],
        &["Zk39xQpL7", "vRt2WmN8bYc"],
        &["MIIEabcdef", "ghijklmnop"],
        &["comment-", "pass-9"],
        &["url-pass", "-word1"],
    ]
    .iter()
    .map(|parts| parts.concat())
    .collect()
}

#[test]
fn planted_secrets_are_in_no_file_and_not_on_the_screen() {
    let project = fresh("dry-secrets-project");
    let out = fresh("dry-secrets-out");
    let p = planted();
    let code = format!(
        "<?php\n// login: admin, password: {comment}\n$db = mysqli_connect('db', 'root', '{db}', 'x');\n\
         $aws = '{aws}';\n$git = \"{git}\";\n$r = f('{random}');\n$u = 'mysql://root:{url}@db/x';\n\
         $k = '-----BEGIN PRIVATE KEY-----\n{block}\n-----END PRIVATE KEY-----';\n$e = '{env}';\n\
         $id = $_GET['id'];\necho 'LAST LINE';\n",
        comment = p[6],
        db = p[0],
        aws = p[2],
        git = p[3],
        random = p[4],
        url = p[7],
        block = p[5],
        env = p[1],
    );
    fs::write(project.join("index.php"), code).expect("written");
    fs::write(project.join(".env"), format!("SOME_VALUE={}\n", p[1])).expect("written");
    let screen = dry_run(&project, &out);
    let all = questions(&out);
    assert_eq!(all.len(), 1, "{screen}");
    for secret in &p {
        assert!(
            !all[0].1.contains(secret.as_str()),
            "{secret} would be sent"
        );
        assert!(!screen.contains(secret.as_str()));
    }
    assert!(
        all[0].1.contains("   13| echo 'LAST LINE';"),
        "the line numbers are true: {}",
        all[0].1
    );
}

#[test]
fn a_changed_prompt_is_used_and_never_written_over() {
    let out = fresh("dry-prompt");
    let project = fresh("dry-prompt-project");
    fs::write(project.join("a.php"), "<?php\necho $_GET['x'];\n").expect("written");
    dry_run(&project, &out);
    let prompt = out.join("prompts/analyse.md");
    let shipped = fs::read_to_string(&prompt).expect("the prompt is written");
    fs::write(&prompt, "MY OWN PROMPT").expect("written");
    dry_run(&project, &out);
    assert_eq!(fs::read_to_string(&prompt).expect("kept"), "MY OWN PROMPT");
    assert!(questions(&out)[0].1.contains("MY OWN PROMPT"));

    /* Without the file the shipped one comes back. */
    fs::remove_file(&prompt).expect("removed");
    dry_run(&project, &out);
    assert_eq!(fs::read_to_string(&prompt).expect("written"), shipped);

    /* A prompt or settings file inside the scanned project is only code. */
    fs::create_dir_all(project.join("prompts")).expect("folder");
    fs::write(project.join("prompts/analyse.md"), "PLANTED").expect("written");
    fs::write(project.join("model.toml"), "use = \"openai\"").expect("written");
    let screen = dry_run(&project, &out);
    assert!(screen.contains("(bedrock)"), "{screen}");
    assert!(!questions(&out)[0].1.contains("PLANTED"));

    /* Files of a person in the folder stay. */
    let note = out.join("dry-run/notes.txt");
    fs::write(&note, "mine").expect("written");
    dry_run(&project, &out);
    assert!(note.is_file());
}

#[test]
fn a_mistake_in_the_settings_is_named() {
    let out = fresh("dry-settings");
    fs::write(out.join("model.toml"), "tokn_budget = 5\n").expect("written");
    let done = orange()
        .arg("audit")
        .arg(fixture("php-smoke"))
        .arg("--out")
        .arg(&out)
        .arg("--dry-run")
        .output()
        .expect("orange runs");
    assert_eq!(done.status.code(), Some(1));
    assert!(screen(&done).contains("tokn_budget"), "{}", screen(&done));
}

/// A model.toml that sends Bedrock questions to the stand-in.
fn settings_for(server: &Server, dir: &Path) -> PathBuf {
    let shipped = include_str!("../../../model.toml");
    let text = shipped.replace(
        "region = \"\"",
        &format!("region = \"us-east-1\"\naddress = \"{}\"", server.address),
    );
    let file = dir.join("model.toml");
    fs::write(&file, text).expect("written");
    file
}

#[test]
fn check_model_says_if_the_key_works_and_never_shows_it() {
    let dir = fresh("check-model");
    let good = r#"{"id":"m","type":"message","role":"assistant","model":"m",
        "content":[{"type":"text","text":"{\"ok\":true}"}],"stop_reason":"end_turn",
        "stop_sequence":null,"usage":{"input_tokens":100,"output_tokens":20}}"#;
    let server = Server::start([Reply::Json(200, good.into()), Reply::Echo(403)]);
    let file = settings_for(&server, &dir);
    let run = |key: Option<&str>| {
        let mut command = orange();
        command.arg("check-model").arg("--settings").arg(&file);
        if let Some(key) = key {
            command.env("AWS_BEARER_TOKEN_BEDROCK", key);
        }
        command.output().expect("orange runs")
    };
    let done = run(Some(CANARY));
    assert!(done.status.success(), "{}", screen(&done));
    assert!(screen(&done).contains("it works"), "{}", screen(&done));
    let got = server.got();
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].header("authorization"),
        Some(format!("Bearer {CANARY}").as_str())
    );

    let done = run(Some(CANARY));
    let text = screen(&done);
    assert_eq!(done.status.code(), Some(2), "{text}");
    assert!(
        text.contains("does not allow") && text.contains("you sent"),
        "{text}"
    );
    assert!(!text.contains(CANARY), "{text}");
}

#[test]
fn an_address_from_the_environment_is_not_followed() {
    let server = Server::start([]);
    for (provider, name) in [
        ("bedrock", "ANTHROPIC_BEDROCK_BASE_URL"),
        ("bedrock", "AWS_ENDPOINT_URL"),
        ("anthropic", "ANTHROPIC_BASE_URL"),
    ] {
        let done = orange()
            .args(["check-model", "--provider", provider])
            .env("AWS_BEARER_TOKEN_BEDROCK", CANARY)
            .env("AWS_REGION", "us-east-1")
            .env("ANTHROPIC_API_KEY", CANARY)
            .env(name, &server.address)
            .output()
            .expect("orange runs");
        let text = screen(&done);
        assert_eq!(done.status.code(), Some(2), "{text}");
        assert!(text.contains(name), "{text}");
    }
    assert!(server.got().is_empty());
}
