/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Asks a model and gives back an answer that passed the check, or the reason
 * why there is none (PLAN 7.4 to 7.6). A question that fails never stops the
 * run; after a failure that every question would share (no key, no access)
 * the rest is not sent.
 */

use std::collections::HashMap;
use std::fmt;

use orange_core::plan::UnresolvedReason;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::runtime::Runtime;

use crate::answers::json_part;
use crate::cache::{Cache, Entry};
use crate::provider::{Access, Connection};
use crate::redact::Redactor;
use crate::request::{FailureKind, Request, Stop, Usage};
use crate::settings::Settings;

/// Tokens of one run. Checked before each request with the worst case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub limit: u64,
    pub used: u64,
}

impl Budget {
    fn fits(&self, request: &Request) -> bool {
        let worst = request
            .estimated_tokens()
            .saturating_add(u64::from(request.max_answer_tokens));
        self.used.saturating_add(worst) <= self.limit
    }
}

/// Counts for the plan and for the person who pays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub questions: u32,
    pub cache_hits: u32,
    pub unresolved: u32,
    /// Answered by the fallback model after a refusal.
    pub by_fallback: u32,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<T> {
    pub value: T,
    /// The model that gave it.
    pub model: String,
    pub cached: bool,
}

/// No answer. `detail` is safe to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    pub reason: UnresolvedReason,
    pub detail: String,
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for Unresolved {}

enum Tried<T> {
    Good(T),
    Refused,
    /// What was wrong, for the second try and for people.
    Broken(String),
    CutOff,
    Failed(FailureKind, String),
    NoBudget,
}

/// A connection with its cache and budget, for one run.
#[derive(Debug)]
pub struct Asker {
    settings: Settings,
    access: Access,
    redactor: Redactor,
    cache: Option<Cache>,
    runtime: Runtime,
    connections: HashMap<String, Connection>,
    pub budget: Budget,
    pub counts: Counts,
    /// Set by a failure every question would share.
    stopped: Option<Unresolved>,
}

impl Asker {
    pub fn new(settings: Settings, access: Access, cache: Option<Cache>) -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self {
            redactor: Redactor::new(access.secrets(&settings)),
            budget: Budget {
                limit: settings.token_budget,
                used: 0,
            },
            settings,
            access,
            cache,
            runtime,
            connections: HashMap::new(),
            counts: Counts::default(),
            stopped: None,
        })
    }

    /// Asks one question. `check` looks at what the type cannot say, for
    /// example that a line was in the question.
    pub fn ask<T>(
        &mut self,
        request: &Request,
        check: impl Fn(&T) -> Result<(), String>,
    ) -> Result<Answer<T>, Unresolved>
    where
        T: DeserializeOwned + Serialize,
    {
        self.counts.questions += 1;
        let model = self.settings.model.clone();
        let key = Cache::key(request, &model);
        if let Some(entry) = self.cache.as_ref().and_then(|c| c.get(&key))
            && let Ok(value) = serde_json::from_value::<T>(entry.answer)
            && check(&value).is_ok()
        {
            self.counts.cache_hits += 1;
            return Ok(Answer {
                value,
                model: entry.model,
                cached: true,
            });
        }
        let before = self.counts.usage;
        let result = self.ask_models(request, &model, &check);
        match result {
            Ok((value, model)) => {
                if let Some(cache) = &self.cache
                    && let Ok(answer) = serde_json::to_value(&value)
                {
                    let entry = Entry {
                        model: model.clone(),
                        tokens_in: self.counts.usage.tokens_in - before.tokens_in,
                        tokens_out: self.counts.usage.tokens_out - before.tokens_out,
                        answer,
                    };
                    /* Without the cache the next run only costs more. */
                    let _ = cache.put(&key, &entry);
                }
                Ok(Answer {
                    value,
                    model,
                    cached: false,
                })
            }
            Err(unresolved) => {
                self.counts.unresolved += 1;
                Err(unresolved)
            }
        }
    }

    /// The model, and after a refusal the fallback model, once.
    fn ask_models<T: DeserializeOwned>(
        &mut self,
        request: &Request,
        model: &str,
        check: &impl Fn(&T) -> Result<(), String>,
    ) -> Result<(T, String), Unresolved> {
        if let Some(stopped) = &self.stopped {
            return Err(stopped.clone());
        }
        let mut result = self.ask_twice(request, model, check);
        let mut asked = model.to_string();
        if matches!(result, Tried::Refused)
            && let Some(fallback) = self.settings.fallback_model.clone()
        {
            result = self.ask_twice(request, &fallback, check);
            asked = fallback;
        }
        let no = |reason, detail: String| Err(Unresolved { reason, detail });
        match result {
            Tried::Good(value) => {
                if asked != model {
                    self.counts.by_fallback += 1;
                }
                Ok((value, asked))
            }
            Tried::Refused => no(
                UnresolvedReason::Refusal,
                "the model declined to answer".to_string(),
            ),
            Tried::Broken(problem) => no(
                UnresolvedReason::InvalidOutput,
                self.redactor
                    .message(&format!("the answer was not usable, twice: {problem}")),
            ),
            Tried::CutOff => no(
                UnresolvedReason::InvalidOutput,
                "the answer was too long and was cut off".to_string(),
            ),
            Tried::NoBudget => no(
                UnresolvedReason::Budget,
                format!(
                    "the token budget is used up ({} of {})",
                    self.budget.used, self.budget.limit
                ),
            ),
            Tried::Failed(kind, text) => {
                let unresolved = Unresolved {
                    reason: UnresolvedReason::ProviderError,
                    detail: format!("{}: {}", kind.words(), self.redactor.message(&text)),
                };
                if kind.stops_the_run() && asked == model {
                    self.stopped = Some(unresolved.clone());
                }
                Err(unresolved)
            }
        }
    }

    /// One question to one model; a broken answer is asked for once more.
    fn ask_twice<T: DeserializeOwned>(
        &mut self,
        request: &Request,
        model: &str,
        check: &impl Fn(&T) -> Result<(), String>,
    ) -> Tried<T> {
        let first = self.ask_once(request, model, check);
        let problem = match &first {
            Tried::Broken(problem) => problem.clone(),
            Tried::Failed(FailureKind::BadFormat, _) => {
                "it did not match the answer format".to_string()
            }
            _ => return first,
        };
        let again = request.again(&problem, &self.redactor);
        self.ask_once(&again, model, check)
    }

    fn ask_once<T: DeserializeOwned>(
        &mut self,
        request: &Request,
        model: &str,
        check: &impl Fn(&T) -> Result<(), String>,
    ) -> Tried<T> {
        if !self.budget.fits(request) {
            return Tried::NoBudget;
        }
        if !self.connections.contains_key(model) {
            let opened =
                self.runtime
                    .block_on(Connection::open(&self.settings, model, &self.access));
            match opened {
                Ok(connection) => self.connections.insert(model.to_string(), connection),
                Err(failure) => return Tried::Failed(failure.kind, failure.text),
            };
        }
        let Some(connection) = self.connections.get(model) else {
            return Tried::Failed(FailureKind::Setup, String::new());
        };
        let response = match self.runtime.block_on(connection.complete(request)) {
            Ok(response) => response,
            Err(failure) => return Tried::Failed(failure.kind, failure.text),
        };
        self.counts.usage.add(response.usage);
        self.budget.used = self.budget.used.saturating_add(response.usage.total());
        match response.stop {
            Stop::Refused => return Tried::Refused,
            Stop::CutOff => return Tried::CutOff,
            Stop::Done => {}
        }
        match serde_json::from_str::<T>(json_part(&response.text)) {
            Ok(value) => match check(&value) {
                Ok(()) => Tried::Good(value),
                Err(problem) => Tried::Broken(problem),
            },
            Err(error) => Tried::Broken(error.to_string()),
        }
    }
}
