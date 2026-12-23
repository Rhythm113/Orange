/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * What is sent to a model and what comes back, the same for every
 * provider (PLAN 4.4, 7.4).
 */

use serde_json::Value;

use crate::prompts::Prompt;
use crate::redact::{Redacted, Redactor};

/// One question. The user part can only be redacted text.
#[derive(Debug, Clone)]
pub struct Request {
    /// The prompt file: the same for every question of a job.
    pub prompt: Prompt,
    /// Facts, code and the answer format.
    pub user: Redacted,
    /// JSON Schema of the answer.
    pub schema: Value,
    pub max_answer_tokens: u32,
}

impl Request {
    /// Puts the answer format under the question, so that a service without
    /// native support for formats knows it too.
    pub fn new(
        prompt: Prompt,
        question: &str,
        schema: Value,
        max_answer_tokens: u32,
        redactor: &Redactor,
    ) -> Self {
        let user = format!(
            "{}\n\nANSWER FORMAT: one JSON object that matches this JSON Schema, and nothing else.\n{schema}\n",
            question.trim_end()
        );
        Self {
            prompt,
            user: redactor.redact(&user),
            schema,
            max_answer_tokens,
        }
    }

    /// The same with the question after the facts: a small model forgets
    /// what stands before a lot of code.
    pub fn with_question_last(
        prompt: Prompt,
        facts: &str,
        question: &str,
        schema: Value,
        max_answer_tokens: u32,
        redactor: &Redactor,
    ) -> Self {
        let user = format!(
            "{}\n\nANSWER FORMAT: one JSON object that matches this JSON Schema, and nothing else.\n{schema}\n\nQUESTION:\n{question}\n",
            facts.trim_end()
        );
        Self {
            prompt,
            user: redactor.redact(&user),
            schema,
            max_answer_tokens,
        }
    }

    /// The question again, with what was wrong with the last answer.
    pub(crate) fn again(&self, problem: &str, redactor: &Redactor) -> Self {
        let user = format!(
            "{}\n\nYour last answer could not be used: {problem}\nAnswer again in the format above.\n",
            self.user.as_str()
        );
        Self {
            user: redactor.redact(&user),
            ..self.clone()
        }
    }

    /// The schema for services that take no limits on lengths. The answer
    /// format in the question still names them.
    pub(crate) fn schema_without_limits(&self) -> Value {
        fn strip(value: &mut Value) {
            match value {
                Value::Object(map) => {
                    map.retain(|key, v| {
                        !(matches!(key.as_str(), "maxLength" | "maxItems") && v.is_number())
                    });
                    map.values_mut().for_each(strip);
                }
                Value::Array(items) => items.iter_mut().for_each(strip),
                _ => {}
            }
        }
        let mut schema = self.schema.clone();
        strip(&mut schema);
        schema
    }

    /// Upper-leaning estimate: three bytes per token (PLAN 7.6).
    pub fn estimated_tokens(&self) -> u64 {
        estimate(&self.prompt.text) + estimate(self.user.as_str())
    }
}

pub(crate) fn estimate(text: &str) -> u64 {
    u64::try_from(text.len().div_ceil(3)).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Every input token, those read from or written to a cache too.
    pub tokens_in: u64,
    pub tokens_out: u64,
}

impl Usage {
    pub(crate) fn add(&mut self, other: Usage) {
        self.tokens_in = self.tokens_in.saturating_add(other.tokens_in);
        self.tokens_out = self.tokens_out.saturating_add(other.tokens_out);
    }

    pub fn total(self) -> u64 {
        self.tokens_in.saturating_add(self.tokens_out)
    }
}

/// Why the model stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Done,
    /// The answer hit the length limit.
    CutOff,
    /// The model or a filter of the service declined.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub text: String,
    pub usage: Usage,
    pub stop: Stop,
}

/// What went wrong with a request, before anything is said about it. The
/// text may still hold keys; only `Redactor::message` makes it showable.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub kind: FailureKind,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureKind {
    /// No key, no region, a setting that cannot work. Every other question
    /// would fail the same way.
    Setup,
    /// The service does not let this key use this model. The same.
    NoAccess,
    /// Too many requests, also after the retries.
    Busy,
    Timeout,
    /// The service could not be reached.
    Unreachable,
    /// The service could not hold the answer to the format.
    BadFormat,
    Other,
}

impl FailureKind {
    pub fn stops_the_run(self) -> bool {
        matches!(self, Self::Setup | Self::NoAccess)
    }

    pub fn words(self) -> &'static str {
        match self {
            Self::Setup => "the connection is not set up",
            Self::NoAccess => "the service does not allow this key to use this model",
            Self::Busy => "the service is busy",
            Self::Timeout => "the service did not answer in time",
            Self::Unreachable => "the service could not be reached",
            Self::BadFormat => "the service could not keep the answer format",
            Self::Other => "the service reported an error",
        }
    }
}

impl Failure {
    pub fn new(kind: FailureKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/* Never print the text by accident. */
impl std::fmt::Debug for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Failure({:?})", self.kind)
    }
}
