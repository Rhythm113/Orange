/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The connections to model services (PLAN 7.8, D73, D76). Each one turns a
 * `Request` into the call of its service and the reply into a `Response`;
 * everything else (check, retry of a broken answer, cache, budget) is the
 * same for all and lives in `ask.rs`.
 *
 * Keys come from the environment and go to the service only. The settings
 * file never holds one.
 */

mod claude;
mod converse;
mod openai;

use std::time::Duration;

use crate::request::{Failure, FailureKind, Request, Response};
use crate::secret::Secret;
use crate::settings::{ProviderKind, Settings, claude_name, is_local};

/// Retries of a request the service was too busy for or did not answer.
const RETRIES: u32 = 2;
/// Longest wait for a connection.
const CONNECT: Duration = Duration::from_secs(20);

/// Where the key comes from.
#[derive(Debug, Clone)]
pub enum Access {
    /// The usual places: environment variables, and for AWS also its
    /// profiles.
    Environment,
    /// A Bedrock API key, an Anthropic key or the key of an OpenAI-style
    /// service.
    Key(Secret),
    /// An AWS access key.
    AwsKeys { id: Secret, secret: Secret },
}

impl Access {
    /// Every value that must not show up in a message, whatever a service
    /// sends back.
    pub fn secrets(&self, settings: &Settings) -> Vec<Secret> {
        match self {
            Self::Key(key) => vec![key.clone()],
            Self::AwsKeys { id, secret } => vec![id.clone(), secret.clone()],
            Self::Environment => [
                "AWS_ACCESS_KEY_ID",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "AWS_BEARER_TOKEN_BEDROCK",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
            ]
            .into_iter()
            .chain(settings.key_variable.as_deref())
            .filter_map(Secret::from_env)
            .collect(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Connection {
    /// Claude, on Bedrock or at Anthropic, through Anthropic's own library.
    Claude(claude::Claude),
    /// Every other model on Bedrock, through Amazon's Converse API.
    Converse(converse::Converse),
    OpenAi(openai::OpenAi),
}

impl Connection {
    pub async fn open(settings: &Settings, model: &str, access: &Access) -> Result<Self, Failure> {
        if matches!(access, Access::Environment)
            && settings.address.is_none()
            && let Some(name) = other_address(settings.provider)
        {
            return Err(setup(format!(
                "the environment variable {name} sends requests to another address. Write that \
                 address in model.toml if you want it, or remove the variable"
            )));
        }
        match settings.provider {
            ProviderKind::Bedrock if claude_name(model).is_some() => {
                claude::Claude::bedrock(settings, model, access).map(Self::Claude)
            }
            ProviderKind::Bedrock => converse::Converse::open(settings, model, access)
                .await
                .map(Self::Converse),
            ProviderKind::Anthropic => {
                claude::Claude::anthropic(settings, model, access).map(Self::Claude)
            }
            ProviderKind::Openai => {
                let mut connection = openai::OpenAi::open(settings, model, access)?;
                if settings.address.as_deref().is_some_and(is_local) {
                    connection.look(settings).await?;
                }
                Ok(Self::OpenAi(connection))
            }
        }
    }

    pub async fn complete(&self, request: &Request) -> Result<Response, Failure> {
        match self {
            Self::Claude(c) => c.complete(request).await,
            Self::Converse(c) => c.complete(request).await,
            Self::OpenAi(c) => c.complete(request).await,
        }
    }
}

/// Variables the libraries would follow without a word. Where code goes is
/// decided in model.toml only, where a person sees it.
fn other_address(provider: ProviderKind) -> Option<&'static str> {
    let names: &[&str] = match provider {
        ProviderKind::Bedrock => &[
            "ANTHROPIC_BEDROCK_BASE_URL",
            "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
            "AWS_ENDPOINT_URL",
        ],
        ProviderKind::Anthropic => &["ANTHROPIC_BASE_URL"],
        ProviderKind::Openai => &[],
    };
    names
        .iter()
        .copied()
        .find(|name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
}

/// What an HTTP status means for the run.
fn kind_of_status(status: u16) -> FailureKind {
    match status {
        /* 404: the model is unknown or not open to this account. */
        401..=404 => FailureKind::NoAccess,
        408 | 504 => FailureKind::Timeout,
        429 | 503 | 529 => FailureKind::Busy,
        _ => FailureKind::Other,
    }
}

/// The message in an error reply, wherever the service puts it.
fn error_text(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let error = &value["error"];
    [
        &error["message"],
        error,
        &value["message"],
        &value["Message"],
    ]
    .into_iter()
    .find_map(|v| v.as_str())
    .map(str::to_string)
}

fn setup(text: impl Into<String>) -> Failure {
    Failure::new(FailureKind::Setup, text)
}

fn tokens(count: i64) -> u64 {
    u64::try_from(count).unwrap_or(0)
}
