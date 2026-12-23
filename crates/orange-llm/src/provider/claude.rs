/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Claude through Anthropic's official library: on Amazon Bedrock (the
 * `bedrock-runtime` address, signed with AWS keys or with a Bedrock API key)
 * and at Anthropic itself. Both speak the same request format.
 */

use std::time::Duration;

use anthropic::platforms::bedrock;
use anthropic::types::messages::{
    CacheControl, EffortLevel, JsonOutputFormat, Message, MessageCreateParams, MessageParam,
    OutputConfig, StopReason, TextBlockParam,
};
use anthropic::{CallError, ClientBuilder};
use aws_sdk_bedrockruntime::config::Credentials;

use super::{Access, CONNECT, RETRIES, kind_of_status, setup, tokens};
use crate::request::{Failure, FailureKind, Request, Response, Stop, Usage};
use crate::settings::{Effort, Settings};

/// What Bedrock says in a 400 when the answer broke the format. Elsewhere it
/// is a stop reason.
const FORMAT_FAILED: &str = "schema_enforcement_failed";

enum Client {
    Bedrock(bedrock::Client),
    Anthropic(anthropic::Client),
}

pub(crate) struct Claude {
    client: Client,
    model: String,
    effort: Effort,
    strict: bool,
}

impl std::fmt::Debug for Claude {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Claude({})", self.model)
    }
}

impl Claude {
    pub fn bedrock(settings: &Settings, model: &str, access: &Access) -> Result<Self, Failure> {
        /* A key that was handed over is used alone, whatever is set in the
         * environment. */
        let builder = match access {
            Access::Environment => bedrock::ClientBuilder::from_env(),
            _ => bedrock::ClientBuilder::new(),
        };
        let mut builder = builder
            .timeout(Duration::from_secs(settings.timeout_seconds))
            .connect_timeout(CONNECT)
            .max_retries(RETRIES);
        builder = match access {
            Access::Environment => builder,
            Access::Key(key) => builder.auth(bedrock::Auth::ApiKey(key.expose().to_string())),
            Access::AwsKeys { id, secret } => builder.auth(Credentials::new(
                id.expose(),
                secret.expose(),
                None,
                None,
                "orange",
            )),
        };
        if let Some(region) = &settings.region {
            builder = builder.region(region);
        }
        if let Some(address) = &settings.address {
            builder = builder.base_url(address);
        }
        let client = builder.build().map_err(|e| {
            setup(format!(
                "{e}. Bedrock needs a region (AWS_REGION, or region in model.toml) and a sign-in: \
                 AWS_BEARER_TOKEN_BEDROCK, or AWS keys or a profile"
            ))
        })?;
        Ok(Self::with(Client::Bedrock(client), settings, model))
    }

    pub fn anthropic(settings: &Settings, model: &str, access: &Access) -> Result<Self, Failure> {
        let builder = match access {
            Access::Environment => ClientBuilder::from_env(),
            _ => ClientBuilder::new(),
        };
        let mut builder = builder
            .timeout(Duration::from_secs(settings.timeout_seconds))
            .connect_timeout(CONNECT)
            .max_retries(RETRIES);
        builder = match access {
            Access::Environment => builder,
            Access::Key(key) => builder.api_key(key.expose()),
            Access::AwsKeys { .. } => return Err(setup("AWS keys do not work at Anthropic")),
        };
        if let Some(address) = &settings.address {
            builder = builder.base_url(address);
        }
        let client = builder
            .build()
            .map_err(|e| setup(format!("{e}. Set ANTHROPIC_API_KEY")))?;
        Ok(Self::with(Client::Anthropic(client), settings, model))
    }

    fn with(client: Client, settings: &Settings, model: &str) -> Self {
        Self {
            client,
            model: model.to_string(),
            effort: settings.effort,
            strict: settings.strict_answers,
        }
    }

    pub async fn complete(&self, request: &Request) -> Result<Response, Failure> {
        let mut output = OutputConfig::new().effort(match self.effort {
            Effort::Low => EffortLevel::Low,
            Effort::Medium => EffortLevel::Medium,
            Effort::High => EffortLevel::High,
        });
        if self.strict {
            output = output.format(JsonOutputFormat::new(request.schema_without_limits()));
        }
        /* The prompt is the same for every page, so the service may keep it. */
        let system = TextBlockParam::new(request.prompt.text.as_str())
            .cache_control(CacheControl::ephemeral());
        let params = MessageCreateParams::new(
            self.model.as_str(),
            [MessageParam::user(request.user.as_str())],
            i64::from(request.max_answer_tokens),
        )
        .system([system])
        .output_config(output);
        let reply = match &self.client {
            Client::Bedrock(c) => c.messages().create(params).await,
            Client::Anthropic(c) => c.messages().create(params).await,
        };
        response(&reply.map_err(|e| failure(&e))?)
    }
}

fn response(message: &Message) -> Result<Response, Failure> {
    let usage = &message.usage;
    let cached =
        usage.cache_read_input_tokens.unwrap_or(0) + usage.cache_creation_input_tokens.unwrap_or(0);
    let stop = match &message.stop_reason {
        Some(StopReason::Refusal) => Stop::Refused,
        Some(StopReason::MaxTokens | StopReason::ModelContextWindowExceeded) => Stop::CutOff,
        Some(StopReason::SchemaEnforcementFailed) => {
            return Err(Failure::new(FailureKind::BadFormat, FORMAT_FAILED));
        }
        _ => Stop::Done,
    };
    Ok(Response {
        text: message.text().to_string(),
        usage: Usage {
            tokens_in: tokens(usage.input_tokens + cached),
            tokens_out: tokens(usage.output_tokens),
        },
        stop,
    })
}

fn failure(error: &CallError) -> Failure {
    let text = error.to_string();
    let kind = match error {
        CallError::Api(_) if text.contains(FORMAT_FAILED) => FailureKind::BadFormat,
        CallError::Api(e) => kind_of_status(e.status().as_u16()),
        CallError::Request(_) => FailureKind::Setup,
        CallError::Timeout(_) => FailureKind::Timeout,
        CallError::Connection(_) => FailureKind::Unreachable,
        _ => FailureKind::Other,
    };
    Failure::new(kind, text)
}
