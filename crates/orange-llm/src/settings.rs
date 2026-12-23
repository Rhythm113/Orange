/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `model.toml`: which model is asked, its limits and its price (PLAN 7.6,
 * 7.8). The shipped file is the default; a copy next to the results wins.
 * It is never read from the scanned project, which could otherwise send
 * the code to an address of its choice. Unknown keys are refused, so a typo
 * is an error and not a silently ignored line.
 */

use serde::Deserialize;

/// The settings file Orange ships with.
pub const SHIPPED: &str = include_str!("../../../model.toml");
pub const FILE_NAME: &str = "model.toml";

/// Regional Bedrock addresses cost this much more than `global.`.
const REGIONAL_FACTOR: f64 = 1.1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Bedrock,
    Anthropic,
    Openai,
}

impl ProviderKind {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "bedrock" => Some(Self::Bedrock),
            "anthropic" => Some(Self::Anthropic),
            "openai" => Some(Self::Openai),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bedrock => "bedrock",
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    Low,
    Medium,
    High,
}

const DEFAULT_PAGES: usize = 200;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "use")]
    provider: ProviderKind,
    #[serde(default)]
    local_only: bool,
    token_budget: u64,
    max_page_tokens: u64,
    max_pages: Option<u32>,
    max_answer_tokens: u32,
    expected_answer_tokens: u64,
    effort: Effort,
    timeout_seconds: u64,
    bedrock: Service,
    anthropic: Service,
    openai: Service,
    prices: Prices,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Service {
    model: String,
    fallback_model: String,
    region: String,
    address: String,
    key_variable: String,
    /// The service can be told to answer in the given format only.
    strict_answers: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prices {
    /// The day the prices were read, because they change.
    pub taken: String,
    #[serde(default)]
    pub model: Vec<Price>,
}

/// US dollars per million tokens.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    pub name: String,
    pub input: f64,
    pub output: f64,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SettingsError {
    #[error("{FILE_NAME}: {0}")]
    Parse(String),
    #[error("{FILE_NAME}: {0}")]
    Invalid(String),
}

/// The settings of one run: the chosen service with its limits.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub provider: ProviderKind,
    pub model: String,
    pub fallback_model: Option<String>,
    pub region: Option<String>,
    pub address: Option<String>,
    pub key_variable: Option<String>,
    pub strict_answers: bool,
    /// No code may leave this machine.
    pub local_only: bool,
    pub token_budget: u64,
    pub max_page_tokens: u64,
    /// Page functions the model reads in one run.
    pub max_pages: usize,
    pub max_answer_tokens: u32,
    pub expected_answer_tokens: u64,
    pub effort: Effort,
    pub timeout_seconds: u64,
    pub prices: Prices,
}

fn given(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

impl Settings {
    /// Reads the text of a `model.toml`; `provider` and `model` from the
    /// command line win over it.
    pub fn parse(
        text: &str,
        provider: Option<ProviderKind>,
        model: Option<&str>,
    ) -> Result<Self, SettingsError> {
        let file: File = toml::from_str(text)
            .map_err(|e| SettingsError::Parse(e.to_string().trim().replace('\n', " ")))?;
        let provider = provider.unwrap_or(file.provider);
        let service = match provider {
            ProviderKind::Bedrock => &file.bedrock,
            ProviderKind::Anthropic => &file.anthropic,
            ProviderKind::Openai => &file.openai,
        };
        let chosen = model.and_then(given);
        let own_model = chosen.is_none();
        let Some(model) = chosen.or_else(|| given(&service.model)) else {
            return Err(SettingsError::Invalid(format!(
                "no model is set for {}; write one in the [{}] part or pass --model",
                provider.as_str(),
                provider.as_str()
            )));
        };
        let address = given(&service.address);
        if let Some(address) = &address {
            check_address(address)?;
        }
        let is_claude = claude_name(&model).is_some();
        let settings = Self {
            provider,
            /* The fallback belongs to the model in the file. */
            fallback_model: given(&service.fallback_model).filter(|f| own_model && *f != model),
            region: given(&service.region),
            key_variable: given(&service.key_variable),
            strict_answers: service.strict_answers.unwrap_or(match provider {
                ProviderKind::Bedrock => is_claude,
                ProviderKind::Anthropic => true,
                ProviderKind::Openai => address.as_deref().is_some_and(is_openai_itself),
            }),
            address,
            model,
            local_only: file.local_only,
            token_budget: file.token_budget,
            max_page_tokens: file.max_page_tokens,
            /* A copy from before Phase 6 does not have it. */
            max_pages: file.max_pages.map_or(DEFAULT_PAGES, |n| n as usize),
            max_answer_tokens: file.max_answer_tokens,
            expected_answer_tokens: file.expected_answer_tokens,
            effort: file.effort,
            timeout_seconds: file.timeout_seconds,
            prices: file.prices,
        };
        if settings.local_only && !settings.runs_here() {
            return Err(SettingsError::Invalid(format!(
                "local_only is set, but {} ({}) does not run on this machine",
                settings.model,
                provider.as_str()
            )));
        }
        for (name, value) in [
            ("token_budget", settings.token_budget),
            ("max_page_tokens", settings.max_page_tokens),
            ("max_answer_tokens", u64::from(settings.max_answer_tokens)),
            ("timeout_seconds", settings.timeout_seconds),
        ] {
            if value == 0 {
                return Err(SettingsError::Invalid(format!("{name} must not be 0")));
            }
        }
        Ok(settings)
    }

    /// The address is on this machine and the model does not say that it runs
    /// elsewhere. Ollama passes models with a `cloud` tag on to its servers.
    pub fn runs_here(&self) -> bool {
        self.provider == ProviderKind::Openai
            && self.address.as_deref().is_some_and(is_local)
            && !self.model.ends_with(":cloud")
            && !self.model.ends_with("-cloud")
    }

    /// The price of a model, with the extra for a regional address.
    pub fn price(&self, model: &str) -> Option<Price> {
        let name = claude_name(model).unwrap_or(model);
        let mut price = self.prices.model.iter().find(|p| p.name == name)?.clone();
        let regional = self.provider == ProviderKind::Bedrock
            && model.contains(".anthropic.")
            && !model.starts_with("global.");
        if regional {
            price.input *= REGIONAL_FACTOR;
            price.output *= REGIONAL_FACTOR;
        }
        Some(price)
    }
}

impl Price {
    /// Dollars for this many tokens.
    pub fn cost(&self, tokens_in: u64, tokens_out: u64) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let (i, o) = (tokens_in as f64, tokens_out as f64);
        (i * self.input + o * self.output) / 1_000_000.0
    }
}

/// `claude-...` out of a model id such as `global.anthropic.claude-...`.
pub fn claude_name(model: &str) -> Option<&str> {
    let name = model
        .rsplit_once("anthropic.")
        .map_or(model, |(_, name)| name);
    name.starts_with("claude-").then_some(name)
}

fn host_of(address: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = address.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then_some((scheme, host))
}

/// True for an address on this machine: nothing leaves it.
pub fn is_local(address: &str) -> bool {
    host_of(address).is_some_and(|(_, host)| matches!(host, "localhost" | "127.0.0.1" | "::1"))
}

pub(crate) fn is_openai_itself(address: &str) -> bool {
    host_of(address).is_some_and(|(_, host)| host == "api.openai.com")
}

/// Source code and keys travel encrypted, or stay on this machine.
fn check_address(address: &str) -> Result<(), SettingsError> {
    let bad = |why: &str| Err(SettingsError::Invalid(format!("address: {why}")));
    match host_of(address) {
        None => bad("write it like https://host/v1, without a name or password in it"),
        Some(("https", _)) => Ok(()),
        Some(("http", _)) if is_local(address) => Ok(()),
        Some(("http", _)) => {
            bad("http:// is only allowed for localhost, because the code would travel unencrypted")
        }
        Some(_) => bad("it must start with https://"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped(provider: Option<ProviderKind>, model: Option<&str>) -> Settings {
        Settings::parse(SHIPPED, provider, model).expect("the shipped file is valid")
    }

    #[test]
    fn the_shipped_file_uses_opus_on_bedrock() {
        let settings = shipped(None, None);
        assert_eq!(settings.provider, ProviderKind::Bedrock);
        assert_eq!(settings.model, "global.anthropic.claude-opus-5-6");
        assert!(settings.strict_answers);
        assert_eq!(settings.region, None);
    }

    #[test]
    fn a_model_that_is_not_claude_is_not_asked_for_strict_answers() {
        let settings = shipped(None, Some("meta.some-model-v1:0"));
        assert!(!settings.strict_answers);
        assert_eq!(settings.fallback_model, None);
        assert_eq!(settings.price(&settings.model), None);
    }

    #[test]
    fn a_regional_address_costs_ten_percent_more() {
        let settings = shipped(None, None);
        let global = settings.price("global.anthropic.claude-opus-5-6");
        let us = settings.price("us.anthropic.claude-opus-5-6");
        assert_eq!(global.map(|p| p.input), Some(4.0));
        assert!(us.is_some_and(|p| (p.input - 4.4).abs() < 1e-9 && (p.output - 22.0).abs() < 1e-9));
    }

    #[test]
    fn plain_http_is_only_for_this_machine() {
        for ok in [
            "https://api.example.com/v1",
            "http://localhost:11434/v1",
            "http://127.0.0.1:8080",
            "http://[::1]:8080/v1",
        ] {
            assert!(check_address(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com/v1",
            "http://localhost.example.com/v1",
            "http://localhost@example.com/v1",
            "ftp://localhost",
            "localhost:11434",
        ] {
            assert!(check_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn local_only_refuses_everything_that_runs_elsewhere() {
        let file = SHIPPED
            .replace("local_only = false", "local_only = true")
            .replace("https://api.openai.com/v1", "http://localhost:11434/v1");
        let parse = |provider, model| Settings::parse(&file, provider, model);
        let openai = Some(ProviderKind::Openai);
        assert!(parse(openai, Some("some-model:9b")).is_ok());
        assert!(parse(openai, Some("some-model:cloud")).is_err());
        assert!(parse(openai, Some("some-model:120b-cloud")).is_err());
        assert!(parse(None, None).is_err(), "Bedrock");
        assert!(parse(Some(ProviderKind::Anthropic), None).is_err());
        let file = SHIPPED.replace("local_only = false", "local_only = true");
        assert!(Settings::parse(&file, openai, Some("m")).is_err(), "OpenAI");
    }

    #[test]
    fn a_typo_and_a_missing_model_are_errors() {
        let typo = SHIPPED.replace("token_budget", "token_bugdet");
        assert!(Settings::parse(&typo, None, None).is_err());
        let error = Settings::parse(SHIPPED, Some(ProviderKind::Openai), None);
        assert!(error.is_err_and(|e| e.to_string().contains("--model")));
    }
}
