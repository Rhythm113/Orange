/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The same tests for every connection (AC4.2 to AC4.7), against a stand-in
 * on this machine. The keys are made up.
 */

mod common;

use std::path::PathBuf;
use std::time::Duration;

use common::{Got, Reply, Server};
use orange_core::plan::UnresolvedReason;
use orange_llm::answers::{PageAnswer, page_schema};
use orange_llm::ask::{Answer, Asker, Unresolved};
use orange_llm::cache::Cache;
use orange_llm::prompts::Prompt;
use orange_llm::provider::Access;
use orange_llm::redact::Redactor;
use orange_llm::request::Request;
use orange_llm::secret::Secret;
use orange_llm::settings::{Effort, ProviderKind, SHIPPED, Settings};
use serde_json::{Value, json};

const CANARY: &str = "canary-key-0123456789";
const GOOD: &str = r#"{"findings":[]}"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    /// Claude on Bedrock with a Bedrock API key.
    BedrockKey,
    /// Claude on Bedrock with an AWS access key.
    BedrockAws,
    /// Another model on Bedrock, both sign-ins.
    OtherKey,
    OtherAws,
    Anthropic,
    OpenAi,
}

use Service::{Anthropic, BedrockAws, BedrockKey, OpenAi, OtherAws, OtherKey};

const ALL: [Service; 6] = [
    BedrockKey, BedrockAws, OtherKey, OtherAws, Anthropic, OpenAi,
];

impl Service {
    fn settings(self, server: &Server) -> Settings {
        let (provider, model) = match self {
            BedrockKey | BedrockAws => (ProviderKind::Bedrock, None),
            OtherKey | OtherAws => (ProviderKind::Bedrock, Some("maker.model-1")),
            Anthropic => (ProviderKind::Anthropic, None),
            OpenAi => (ProviderKind::Openai, Some("model-1")),
        };
        let mut s = Settings::parse(SHIPPED, Some(provider), model).expect("valid settings");
        s.address = Some(server.address.clone());
        s.region = Some("us-east-1".into());
        s.timeout_seconds = 20;
        s.fallback_model = None;
        if self == OpenAi {
            /* The file names OpenAI itself, which can do it. */
            s.strict_answers = false;
        }
        s
    }

    fn access(self) -> Access {
        match self {
            BedrockAws | OtherAws => Access::AwsKeys {
                id: Secret::new("CANARYID0123"),
                secret: Secret::new(CANARY),
            },
            _ => Access::Key(Secret::new(CANARY)),
        }
    }

    fn asker(self, server: &Server) -> Asker {
        Asker::new(self.settings(server), self.access(), None).expect("starts")
    }

    /// A reply of this service. `stop` is one of done, cut, refused.
    fn reply(self, text: &str, stop: &str) -> Reply {
        let body = match self {
            BedrockKey | BedrockAws | Anthropic => {
                let stop = match stop {
                    "cut" => "max_tokens",
                    "refused" => "refusal",
                    _ => "end_turn",
                };
                json!({
                    "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
                    "content": [{ "type": "text", "text": text }],
                    "stop_reason": stop, "stop_sequence": null,
                    "usage": {
                        "input_tokens": 90, "output_tokens": 20,
                        "cache_read_input_tokens": 10, "cache_creation_input_tokens": 0
                    }
                })
            }
            OtherKey | OtherAws => {
                let stop = match stop {
                    "cut" => "max_tokens",
                    "refused" => "content_filtered",
                    _ => "end_turn",
                };
                json!({
                    "output": { "message": { "role": "assistant", "content": [{ "text": text }] } },
                    "stopReason": stop,
                    "usage": { "inputTokens": 100, "outputTokens": 20, "totalTokens": 120 },
                    "metrics": { "latencyMs": 1 }
                })
            }
            OpenAi => {
                let stop = match stop {
                    "cut" => "length",
                    "refused" => "content_filter",
                    _ => "stop",
                };
                json!({
                    "choices": [{
                        "message": { "role": "assistant", "content": text },
                        "finish_reason": stop
                    }],
                    "usage": { "prompt_tokens": 100, "completion_tokens": 20 }
                })
            }
        };
        Reply::Json(200, body.to_string())
    }
}

/// Runs one check for every service at the same time.
fn for_all(check: impl Fn(Service) + Sync) {
    std::thread::scope(|scope| {
        for service in ALL {
            let check = &check;
            scope.spawn(move || check(service));
        }
    });
}

fn question(text: &str) -> Request {
    Request::new(
        Prompt::from_file("Find mistakes."),
        text,
        page_schema(),
        1000,
        &Redactor::default(),
    )
}

fn ask(asker: &mut Asker) -> Result<Answer<PageAnswer>, Unresolved> {
    asker.ask(&question("CODE: one line"), |_| Ok(()))
}

fn error_body(text: &str) -> String {
    json!({
        "type": "error", "message": text, "__type": "ThrottlingException",
        "error": { "type": "api_error", "message": text }
    })
    .to_string()
}

fn fresh(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("old test output can be removed");
    }
    dir
}

#[test]
fn a_question_arrives_signed_and_the_answer_comes_back() {
    for_all(|service| {
        let server = Server::start([service.reply(GOOD, "done")]);
        let mut asker = service.asker(&server);
        let answer = ask(&mut asker).unwrap_or_else(|e| panic!("{service:?}: {e}"));
        assert!(answer.value.findings.is_empty() && !answer.cached);
        let usage = asker.counts.usage;
        assert_eq!(
            (usage.tokens_in, usage.tokens_out),
            (100, 20),
            "{service:?}"
        );
        assert_eq!(asker.budget.used, 120);

        let got = server.got();
        assert_eq!(got.len(), 1, "{service:?}");
        check_request(service, &got[0]);
    });
}

fn check_request(service: Service, got: &Got) {
    let body: Value = serde_json::from_str(&got.body).expect("a JSON body");
    let path = match service {
        BedrockKey | BedrockAws => "/model/global.anthropic.claude-opus-5-6/invoke",
        OtherKey | OtherAws => "/model/maker.model-1/converse",
        Anthropic => "/v1/messages",
        OpenAi => "/chat/completions",
    };
    assert_eq!(got.line, format!("POST {path}"), "{service:?}");

    let sign_in = got.header("authorization").unwrap_or_default();
    match service {
        BedrockKey | OtherKey | Anthropic | OpenAi => {
            assert_eq!(sign_in, format!("Bearer {CANARY}"))
        }
        BedrockAws | OtherAws => {
            assert!(
                sign_in.starts_with("AWS4-HMAC-SHA256 Credential=CANARYID0123/"),
                "{service:?}: {sign_in}"
            );
            assert!(sign_in.contains("/us-east-1/bedrock/"), "{sign_in}");
        }
    }

    let schema = page_schema();
    match service {
        BedrockKey | BedrockAws | Anthropic => {
            assert_eq!(body["max_tokens"], 1000);
            assert_eq!(body["output_config"]["effort"], "medium");
            assert_eq!(body["output_config"]["format"]["schema"], schema);
            assert_eq!(body["system"][0]["text"], "Find mistakes.");
            assert_eq!(body["system"][0]["cache_control"]["type"], "ephemeral");
        }
        OtherKey | OtherAws => {
            assert_eq!(body["inferenceConfig"]["maxTokens"], 1000);
            assert_eq!(body["system"][0]["text"], "Find mistakes.");
            assert!(body.get("outputConfig").is_none(), "not every model can");
        }
        OpenAi => {
            assert_eq!(body["max_tokens"], 1000);
            assert_eq!(body["messages"][0]["content"], "Find mistakes.");
            assert_eq!(body["response_format"]["type"], "json_object");
        }
    }
    assert!(got.body.contains("CODE: one line"), "{service:?}");
}

#[test]
fn strict_answers_can_be_switched_on() {
    for service in [OtherKey, OpenAi] {
        let server = Server::start([service.reply(GOOD, "done")]);
        let mut settings = service.settings(&server);
        settings.strict_answers = true;
        let mut asker = Asker::new(settings, service.access(), None).expect("starts");
        ask(&mut asker).unwrap_or_else(|e| panic!("{service:?}: {e}"));
        let body: Value = serde_json::from_str(&server.got()[0].body).expect("JSON");
        if service == OpenAi {
            let format = &body["response_format"]["json_schema"];
            assert_eq!(format["schema"], page_schema());
            assert_eq!(format["strict"], true);
        } else {
            let schema = &body["outputConfig"]["textFormat"]["structure"]["jsonSchema"]["schema"];
            let schema: Value =
                serde_json::from_str(schema.as_str().expect("a text")).expect("JSON");
            assert_eq!(schema, page_schema());
        }
    }
}

#[test]
fn a_broken_answer_is_asked_for_once_more() {
    for_all(|service| {
        let wrong = r#"{"findings":[],"extra":1}"#;
        let fenced = format!("Here it is:\n```json\n{GOOD}\n```");
        let server = Server::start([service.reply(wrong, "done"), service.reply(&fenced, "done")]);
        let mut asker = service.asker(&server);
        ask(&mut asker).unwrap_or_else(|e| panic!("{service:?}: {e}"));
        let got = server.got();
        assert_eq!(got.len(), 2, "{service:?}");
        assert!(got[1].body.contains("could not be used: unknown field"));

        let server = Server::start([
            service.reply("no idea", "done"),
            service.reply(wrong, "done"),
            service.reply(GOOD, "done"),
        ]);
        let mut asker = service.asker(&server);
        let error = ask(&mut asker).expect_err("two broken answers");
        assert_eq!(error.reason, UnresolvedReason::InvalidOutput);
        assert_eq!(server.got().len(), 2, "{service:?}: no third try");
        assert_eq!(asker.counts.unresolved, 1);
    });
}

#[test]
fn an_answer_that_fails_the_check_is_broken_too() {
    let server = Server::start([OpenAi.reply(GOOD, "done"), OpenAi.reply(GOOD, "done")]);
    let mut asker = OpenAi.asker(&server);
    let result: Result<Answer<PageAnswer>, _> =
        asker.ask(&question("x"), |_| Err("line 7 was not shown".into()));
    assert_eq!(
        result.expect_err("refused by the check").reason,
        UnresolvedReason::InvalidOutput
    );
    assert!(server.got()[1].body.contains("line 7 was not shown"));
}

#[test]
fn a_cut_off_answer_and_a_refusal_are_not_repeated() {
    for_all(|service| {
        for (stop, reason) in [
            ("cut", UnresolvedReason::InvalidOutput),
            ("refused", UnresolvedReason::Refusal),
        ] {
            let server = Server::start([service.reply(GOOD, stop), service.reply(GOOD, "done")]);
            let mut asker = service.asker(&server);
            let error = ask(&mut asker).expect_err("no answer");
            assert_eq!(error.reason, reason, "{service:?} {stop}");
            assert_eq!(server.got().len(), 1, "{service:?} {stop}");
            assert_eq!(asker.budget.used, 120, "it was paid for");
        }
    });
}

#[test]
fn a_refusal_goes_to_the_fallback_model_once() {
    let server = Server::start([
        BedrockKey.reply("", "refused"),
        BedrockKey.reply(GOOD, "done"),
    ]);
    let mut settings = BedrockKey.settings(&server);
    settings.fallback_model = Some("global.anthropic.claude-opus-4-8".into());
    let mut asker = Asker::new(settings, BedrockKey.access(), None).expect("starts");
    let answer = ask(&mut asker).expect("the fallback answers");
    assert_eq!(answer.model, "global.anthropic.claude-opus-4-8");
    assert_eq!(asker.counts.by_fallback, 1);
    assert!(server.got()[1].line.contains("claude-opus-4-8"));
}

#[test]
fn a_busy_service_is_tried_three_times() {
    for_all(|service| {
        let busy = Reply::Json(429, error_body("slow down"));
        let server = Server::start([busy.clone(), service.reply(GOOD, "done")]);
        ask(&mut service.asker(&server)).unwrap_or_else(|e| panic!("{service:?}: {e}"));
        assert_eq!(server.got().len(), 2, "{service:?}");

        let server = Server::start(vec![busy; 9]);
        let error = ask(&mut service.asker(&server)).expect_err("busy");
        assert_eq!(error.reason, UnresolvedReason::ProviderError);
        assert!(error.detail.contains("busy"), "{service:?}: {error}");
        assert_eq!(server.got().len(), 3, "{service:?}");
    });
}

#[test]
fn a_server_error_ends_one_question_and_the_run_goes_on() {
    for_all(|service| {
        for status in [500, 503] {
            let broken = Reply::Json(status, error_body("out of order"));
            let mut replies = vec![broken; 3];
            replies.push(service.reply(GOOD, "done"));
            let server = Server::start(replies);
            let mut asker = service.asker(&server);
            let error = ask(&mut asker).expect_err("a server error");
            assert_eq!(error.reason, UnresolvedReason::ProviderError);
            assert_eq!(server.got().len(), 3, "{service:?} {status}");
            ask(&mut asker).unwrap_or_else(|e| panic!("{service:?} {status}: {e}"));
            assert_eq!((asker.counts.questions, asker.counts.unresolved), (2, 1));
        }
    });
}

#[test]
fn no_access_stops_the_run_and_the_key_is_never_shown() {
    for_all(|service| {
        for status in [401, 403, 404] {
            let server = Server::start([Reply::Echo(status), service.reply(GOOD, "done")]);
            let mut asker = service.asker(&server);
            for _ in 0..2 {
                let error = ask(&mut asker).expect_err("no access");
                assert_eq!(error.reason, UnresolvedReason::ProviderError);
                assert!(
                    error.detail.contains("does not allow"),
                    "{service:?} {status}: {error}"
                );
                assert!(error.detail.contains("you sent"), "{service:?}: {error}");
                let all = format!("{error} {error:?} {asker:?}");
                assert!(!all.contains(CANARY), "{service:?} {status}");
                assert!(!all.contains("CANARYID0123"), "{service:?} {status}");
            }
            assert_eq!(server.got().len(), 1, "the second question is not sent");
        }
    });
}

#[test]
fn silence_a_closed_port_and_a_wrong_reply_are_failures_with_a_reason() {
    for_all(|service| {
        let server = Server::start(vec![Reply::Stall(Duration::from_secs(4)); 3]);
        let mut settings = service.settings(&server);
        settings.timeout_seconds = 1;
        let mut asker = Asker::new(settings, service.access(), None).expect("starts");
        let error = ask(&mut asker).expect_err("silence");
        assert_eq!(error.reason, UnresolvedReason::ProviderError);
        assert!(error.detail.contains("in time"), "{service:?}: {error}");

        let server = Server::start(vec![Reply::Json(200, "[1]".into()); 3]);
        let error = ask(&mut service.asker(&server)).expect_err("a wrong reply");
        assert!(
            matches!(
                error.reason,
                UnresolvedReason::ProviderError | UnresolvedReason::InvalidOutput
            ),
            "{service:?}: {error}"
        );

        let mut settings = service.settings(&server);
        settings.address = Some("http://127.0.0.1:9".into());
        let mut asker = Asker::new(settings, service.access(), None).expect("starts");
        let error = ask(&mut asker).expect_err("nobody listens");
        assert!(
            error.detail.contains("could not be reached") || error.detail.contains("in time"),
            "{service:?}: {error}"
        );
    });
}

#[test]
fn a_cloud_model_behind_a_local_address_gets_no_code() {
    let models = r#"{"models":[
        {"name":"model-1:latest","remote_host":"https://elsewhere.example"},
        {"name":"model-2:latest"}]}"#;
    let own = json!({
        "message": { "role": "assistant", "content": GOOD }, "done_reason": "stop",
        "prompt_eval_count": 100, "eval_count": 20
    });
    let cut = json!({ "message": { "content": GOOD }, "done_reason": "length" });
    let replies = [
        Reply::Json(200, own.to_string()),
        Reply::Json(200, cut.to_string()),
    ];
    let server = Server::with_models(replies, models);
    let error = ask(&mut OpenAi.asker(&server)).expect_err("it runs elsewhere");
    assert!(error.detail.contains("elsewhere.example"), "{error}");
    assert!(server.got().is_empty(), "nothing was sent");

    let mut settings = OpenAi.settings(&server);
    settings.model = "model-2".into();
    settings.effort = Effort::Low;
    let mut asker = Asker::new(settings, OpenAi.access(), None).expect("starts");
    ask(&mut asker).expect("this one runs here");
    assert_eq!(asker.budget.used, 120);

    /* Ollama is told how much room the question needs. */
    let got = server.got();
    assert_eq!(got[0].line, "POST /api/chat");
    let body: Value = serde_json::from_str(&got[0].body).expect("JSON");
    assert_eq!(body["options"]["num_ctx"], 12_000 + 16_000);
    assert_eq!(body["options"]["num_predict"], 1000);
    assert_eq!(body["format"], page_schema());
    assert_eq!(body["think"], false);
    let error = ask(&mut asker).expect_err("cut off");
    assert_eq!(error.reason, UnresolvedReason::InvalidOutput);
}

#[test]
fn a_question_the_service_cut_is_never_an_answer() {
    /* The stand-in says it read 100 tokens. */
    let server = Server::start(vec![OpenAi.reply(GOOD, "done"); 2]);
    let mut asker = OpenAi.asker(&server);
    let long = question(&"$a = f($b);\n".repeat(1000));
    let result: Result<Answer<PageAnswer>, _> = asker.ask(&long, |_| Ok(()));
    let error = result.expect_err("most of it was not read");
    assert_eq!(error.reason, UnresolvedReason::ProviderError);
    assert!(error.detail.contains("read only 100 tokens"), "{error}");
}

#[test]
fn a_redirect_is_not_followed() {
    let other = Server::start([OpenAi.reply(GOOD, "done")]);
    let server = Server::start([Reply::Redirect(format!("{}/x", other.address))]);
    ask(&mut OpenAi.asker(&server)).expect_err("a redirect is no answer");
    assert!(other.got().is_empty(), "code and key stay with the address");
}

#[test]
fn an_answer_is_paid_for_once() {
    let out = fresh("cache");
    let server = Server::start([
        BedrockKey.reply(GOOD, "done"),
        BedrockKey.reply(GOOD, "done"),
        BedrockKey.reply(GOOD, "done"),
        BedrockKey.reply(GOOD, "done"),
    ]);
    let asker = |model: Option<&str>| {
        let mut settings = BedrockKey.settings(&server);
        if let Some(model) = model {
            settings.model = model.into();
        }
        Asker::new(settings, BedrockKey.access(), Some(Cache::new(&out))).expect("starts")
    };
    ask(&mut asker(None)).expect("asked");
    let mut second = asker(None);
    assert!(ask(&mut second).expect("from the cache").cached);
    assert_eq!((second.counts.cache_hits, second.budget.used), (1, 0));
    assert_eq!(server.got().len(), 1);

    /* Another model, other code, another prompt: another question. */
    ask(&mut asker(Some("global.anthropic.claude-opus-5-5"))).expect("asked");
    let check = |_: &PageAnswer| Ok(());
    asker(None)
        .ask(&question("CODE: changed"), check)
        .expect("asked");
    let mut changed = question("CODE: one line");
    changed.prompt = Prompt::from_file("Find more mistakes.");
    asker(None).ask(&changed, check).expect("asked");
    assert_eq!(server.got().len(), 4);

    /* No key and no code in the cache. */
    for file in std::fs::read_dir(out.join(".orange-cache")).expect("a cache") {
        let text = std::fs::read_to_string(file.expect("a file").path()).expect("text");
        assert!(!text.contains(CANARY) && !text.contains("CODE"), "{text}");
    }
}

#[test]
fn a_damaged_cache_file_is_asked_again() {
    let out = fresh("cache-damaged");
    let server = Server::start(vec![OpenAi.reply(GOOD, "done"); 2]);
    let asker = || {
        Asker::new(
            OpenAi.settings(&server),
            OpenAi.access(),
            Some(Cache::new(&out)),
        )
        .expect("starts")
    };
    ask(&mut asker()).expect("asked");
    for file in std::fs::read_dir(out.join(".orange-cache")).expect("a cache") {
        std::fs::write(file.expect("a file").path(), "{\"half").expect("written");
    }
    assert!(!ask(&mut asker()).expect("asked again").cached);
    assert_eq!(server.got().len(), 2);
}

#[test]
fn the_budget_stops_before_it_is_passed() {
    let server = Server::start(vec![OpenAi.reply(GOOD, "done"); 9]);
    let request = question("CODE: one line");
    let worst = request.estimated_tokens() + u64::from(request.max_answer_tokens);
    let mut settings = OpenAi.settings(&server);
    /* Each answer uses 120 tokens; the worst case fits twice. */
    settings.token_budget = worst + 120;
    let limit = settings.token_budget;
    let mut asker = Asker::new(settings, OpenAi.access(), None).expect("starts");
    ask(&mut asker).expect("fits");
    ask(&mut asker).expect("fits exactly");
    let error = ask(&mut asker).expect_err("no room for the worst case");
    assert_eq!(error.reason, UnresolvedReason::Budget);
    assert_eq!(server.got().len(), 2);
    assert!(asker.budget.used <= limit);
}
