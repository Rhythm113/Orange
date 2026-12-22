/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Any service that speaks the OpenAI chat format: OpenAI, others by their
 * address, and a model on this machine (Ollama, llama.cpp, vLLM, LM Studio).
 *
 * No redirect is followed, because it would carry the code and the key to an
 * address nobody chose. A local address never goes through a proxy.
 */

use std::time::Duration;

use reqwest::redirect::Policy;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Access, CONNECT, RETRIES, error_text, kind_of_status, setup, tokens};
use crate::request::{Failure, FailureKind, Request, Response, Stop, Usage};
use crate::secret::Secret;
use crate::settings::{Settings, is_local, is_openai_itself};

/// A larger reply is not an answer.
const MAX_REPLY: usize = 8 * 1024 * 1024;
/// The longest wait a service may ask for between two tries.
const MAX_WAIT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) struct OpenAi {
    client: reqwest::Client,
    url: String,
    key: Option<Secret>,
    model: String,
    strict: bool,
    /// OpenAI itself renamed the length limit; the others keep the old name.
    new_limit_name: bool,
}

#[derive(Deserialize)]
struct Reply {
    choices: Vec<Choice>,
    #[serde(default)]
    usage: Option<ReplyUsage>,
}

#[derive(Deserialize)]
struct Choice {
    message: ReplyMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ReplyMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    refusal: Option<String>,
}

#[derive(Deserialize)]
struct ReplyUsage {
    #[serde(default)]
    prompt_tokens: i64,
    #[serde(default)]
    completion_tokens: i64,
}

impl OpenAi {
    pub fn open(settings: &Settings, model: &str, access: &Access) -> Result<Self, Failure> {
        let Some(address) = &settings.address else {
            return Err(setup(
                "no address is set in the [openai] part of model.toml",
            ));
        };
        let local = is_local(address);
        let key = match access {
            Access::Key(key) => Some(key.clone()),
            Access::Environment => settings.key_variable.as_deref().and_then(Secret::from_env),
            Access::AwsKeys { .. } => return Err(setup("AWS keys do not work here")),
        };
        if key.is_none() && !local {
            return Err(setup(format!(
                "no key; set the environment variable {}",
                settings
                    .key_variable
                    .as_deref()
                    .unwrap_or("named in key_variable")
            )));
        }
        let mut builder = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT)
            .timeout(Duration::from_secs(settings.timeout_seconds));
        if local {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|e| setup(e.to_string()))?;
        Ok(Self {
            client,
            url: format!("{}/chat/completions", address.trim_end_matches('/')),
            key,
            model: model.to_string(),
            strict: settings.strict_answers,
            new_limit_name: is_openai_itself(address),
        })
    }

    fn body(&self, request: &Request) -> Value {
        let limit = if self.new_limit_name {
            "max_completion_tokens"
        } else {
            "max_tokens"
        };
        let format = if self.strict {
            json!({
                "type": "json_schema",
                "json_schema": { "name": "answer", "strict": true, "schema": request.schema }
            })
        } else {
            json!({ "type": "json_object" })
        };
        json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": request.prompt.text },
                { "role": "user", "content": request.user.as_str() }
            ],
            limit: request.max_answer_tokens,
            "response_format": format
        })
    }

    pub async fn complete(&self, request: &Request) -> Result<Response, Failure> {
        let body = self.body(request);
        let mut tried = 0;
        loop {
            let (failure, wait) = match self.send(&body).await {
                Ok(response) => return Ok(response),
                Err(failed) => failed,
            };
            let worth_it = matches!(
                failure.kind,
                FailureKind::Busy | FailureKind::Timeout | FailureKind::Unreachable
            ) || (failure.kind == FailureKind::Other && wait.is_some());
            if tried == RETRIES || !worth_it {
                return Err(failure);
            }
            let wait = wait.unwrap_or_else(|| Duration::from_millis(500 << tried));
            tokio::time::sleep(wait.min(MAX_WAIT)).await;
            tried += 1;
        }
    }

    /// One try. The second value is the wait before another one, when the
    /// service asked for it or the error is one that passes.
    async fn send(&self, body: &Value) -> Result<Response, (Failure, Option<Duration>)> {
        let mut call = self.client.post(&self.url).json(body);
        if let Some(key) = &self.key {
            call = call.bearer_auth(key.expose());
        }
        let mut reply = call.send().await.map_err(|e| (network(&e), None))?;
        let status = reply.status().as_u16();
        let mut wait = reply
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()?.trim().parse().ok())
            .map(Duration::from_secs);
        if status >= 500 && wait.is_none() {
            wait = Some(Duration::from_millis(500));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(|e| (network(&e), None))? {
            if bytes.len() + chunk.len() > MAX_REPLY {
                let failure = Failure::new(FailureKind::Other, "the reply is far too long");
                return Err((failure, None));
            }
            bytes.extend_from_slice(&chunk);
        }
        if !(200..300).contains(&status) {
            let text = error_text(&bytes).unwrap_or_else(|| format!("status {status}"));
            return Err((Failure::new(kind_of_status(status), text), wait));
        }
        let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| {
            let text = "the reply is not in the OpenAI chat format";
            (Failure::new(FailureKind::Other, text), None)
        })?;
        let usage = reply.usage.map_or(Usage::default(), |u| Usage {
            tokens_in: tokens(u.prompt_tokens),
            tokens_out: tokens(u.completion_tokens),
        });
        let Some(choice) = reply.choices.into_iter().next() else {
            let failure = Failure::new(FailureKind::Other, "the reply holds no answer");
            return Err((failure, None));
        };
        let refused = choice.message.refusal.is_some_and(|r| !r.is_empty());
        let stop = match choice.finish_reason.as_deref() {
            _ if refused => Stop::Refused,
            Some("content_filter") => Stop::Refused,
            Some("length") => Stop::CutOff,
            _ => Stop::Done,
        };
        Ok(Response {
            text: choice.message.content.unwrap_or_default(),
            usage,
            stop,
        })
    }
}

fn network(error: &reqwest::Error) -> Failure {
    let kind = if error.is_timeout() {
        FailureKind::Timeout
    } else if error.is_builder() {
        FailureKind::Setup
    } else {
        FailureKind::Unreachable
    };
    let text = if error.is_connect() {
        "no connection to the address"
    } else {
        "the connection broke or took too long"
    };
    Failure::new(kind, text)
}
