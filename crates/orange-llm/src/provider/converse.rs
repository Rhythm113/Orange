/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Models on Amazon Bedrock that are not Claude (D76), through the Converse
 * API of Amazon's own library, which looks the same for every model.
 */

use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_sdk_bedrockruntime::Client;
use aws_sdk_bedrockruntime::config::retry::RetryConfig;
use aws_sdk_bedrockruntime::config::timeout::TimeoutConfig;
use aws_sdk_bedrockruntime::config::{Credentials, Region, Token};
use aws_sdk_bedrockruntime::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_bedrockruntime::operation::converse::ConverseError;
use aws_sdk_bedrockruntime::types::{
    ContentBlock, ConversationRole, InferenceConfiguration, JsonSchemaDefinition, Message,
    OutputConfig, OutputFormat, OutputFormatStructure, OutputFormatType, StopReason,
    SystemContentBlock,
};

use super::{Access, CONNECT, RETRIES, error_text, kind_of_status, setup, tokens};
use crate::request::{Failure, FailureKind, Request, Response, Stop, Usage};
use crate::settings::Settings;

pub(crate) struct Converse {
    client: Client,
    model: String,
    strict: bool,
}

/* Amazon's client would print the id of the access key. */
impl std::fmt::Debug for Converse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Converse({})", self.model)
    }
}

impl Converse {
    pub async fn open(settings: &Settings, model: &str, access: &Access) -> Result<Self, Failure> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .retry_config(RetryConfig::standard().with_max_attempts(RETRIES + 1))
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(CONNECT)
                    .operation_attempt_timeout(Duration::from_secs(settings.timeout_seconds))
                    .build(),
            );
        if let Some(region) = &settings.region {
            loader = loader.region(Region::new(region.clone()));
        }
        if let Some(address) = &settings.address {
            loader = loader.endpoint_url(address);
        }
        loader = match access {
            Access::Environment => loader,
            Access::Key(key) => loader.token_provider(Token::new(key.expose(), None)),
            Access::AwsKeys { id, secret } => loader.credentials_provider(Credentials::new(
                id.expose(),
                secret.expose(),
                None,
                None,
                "orange",
            )),
        };
        let config = loader.load().await;
        if config.region().is_none() {
            return Err(setup(
                "no AWS region; set AWS_REGION, or region in model.toml",
            ));
        }
        let mut config = aws_sdk_bedrockruntime::config::Builder::from(&config);
        if matches!(access, Access::Key(_)) {
            config = config.auth_scheme_preference(["httpBearerAuth".into()]);
        }
        Ok(Self {
            client: Client::from_conf(config.build()),
            model: model.to_string(),
            strict: settings.strict_answers,
        })
    }

    pub async fn complete(&self, request: &Request) -> Result<Response, Failure> {
        let wrong = |e: &dyn std::fmt::Display| Failure::new(FailureKind::Other, e.to_string());
        let question = Message::builder()
            .role(ConversationRole::User)
            .content(ContentBlock::Text(request.user.as_str().to_string()))
            .build()
            .map_err(|e| wrong(&e))?;
        let limit = i32::try_from(request.max_answer_tokens).unwrap_or(i32::MAX);
        let mut call = self
            .client
            .converse()
            .model_id(&self.model)
            .system(SystemContentBlock::Text(request.prompt.text.clone()))
            .messages(question)
            .inference_config(InferenceConfiguration::builder().max_tokens(limit).build());
        if self.strict {
            let schema = JsonSchemaDefinition::builder()
                .name("answer")
                .schema(request.schema_without_limits().to_string())
                .build()
                .map_err(|e| wrong(&e))?;
            let format = OutputFormat::builder()
                .r#type(OutputFormatType::JsonSchema)
                .structure(OutputFormatStructure::JsonSchema(schema))
                .build()
                .map_err(|e| wrong(&e))?;
            call = call.output_config(OutputConfig::builder().text_format(format).build());
        }
        let reply = call.send().await.map_err(|e| failure(&e))?;
        let text = reply
            .output()
            .and_then(|o| o.as_message().ok())
            .map(|m| {
                m.content()
                    .iter()
                    .filter_map(|b| b.as_text().ok().map(String::as_str))
                    .collect::<String>()
            })
            .unwrap_or_default();
        let usage = reply.usage().map_or(Usage::default(), |u| Usage {
            tokens_in: tokens(
                i64::from(u.input_tokens())
                    + i64::from(u.cache_read_input_tokens().unwrap_or(0))
                    + i64::from(u.cache_write_input_tokens().unwrap_or(0)),
            ),
            tokens_out: tokens(i64::from(u.output_tokens())),
        });
        let stop = match reply.stop_reason() {
            StopReason::ContentFiltered | StopReason::GuardrailIntervened => Stop::Refused,
            StopReason::MaxTokens | StopReason::ModelContextWindowExceeded => Stop::CutOff,
            StopReason::MalformedModelOutput => {
                return Err(Failure::new(FailureKind::BadFormat, "malformed output"));
            }
            _ => Stop::Done,
        };
        Ok(Response { text, usage, stop })
    }
}

fn failure(error: &SdkError<ConverseError>) -> Failure {
    let (kind, fallback) = match error {
        SdkError::TimeoutError(_) => (FailureKind::Timeout, "no answer in time"),
        SdkError::DispatchFailure(e) if e.is_timeout() => {
            (FailureKind::Timeout, "no answer in time")
        }
        SdkError::DispatchFailure(e) if e.is_io() => (FailureKind::Unreachable, "no connection"),
        /* Signing happens here too: no AWS sign-in was found. */
        SdkError::DispatchFailure(_) | SdkError::ConstructionFailure(_) => (
            FailureKind::Setup,
            "no AWS sign-in found; set AWS_BEARER_TOKEN_BEDROCK, or AWS keys or a profile",
        ),
        SdkError::ServiceError(e) => (
            kind_of_status(e.raw().status().as_u16()),
            "the service gave no reason",
        ),
        _ => (FailureKind::Other, "the reply could not be read"),
    };
    /* An error type the library does not know has its message only in the
     * reply itself. */
    let in_reply = || error_text(error.raw_response()?.body().bytes()?);
    let text = error.message().map(str::to_string).or_else(in_reply);
    Failure::new(kind, text.unwrap_or_else(|| fallback.to_string()))
}
