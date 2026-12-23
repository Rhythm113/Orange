/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The types behind orange-plan.yaml, schema version 1.0 (PLAN 6.2). This
 * file is the contract with Part 2: the JSON Schema in
 * schemas/orange-plan.schema.json is generated from it and a test fails
 * when the two differ. Unknown fields are refused on reading, so a typo in
 * a hand-edited plan is an error and not a silently dropped field.
 *
 * Checks are typed (D4): Part 2 dispatches on `kind`. They say what to
 * test and what signal to expect, and carry no payloads.
 */

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::evidence::Loc;

/// The whole `orange-plan.yaml` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// `major.minor`. Part 2 refuses an unknown major.
    pub schema_version: String,
    pub generator: Generator,
    pub run: Run,
    pub roles: Vec<Role>,
    pub endpoints: Vec<Endpoint>,
}

impl Plan {
    /// Puts the lists that have no meaningful order into a fixed one, so
    /// two runs on the same input write the same bytes (PLAN 6.2).
    /// Evidence, checks, parameters and role lists keep the order the
    /// analysis gave them.
    pub fn normalize(&mut self) {
        self.roles.sort_by(|a, b| a.name.cmp(&b.name));
        self.endpoints.sort_by(|a, b| a.id.cmp(&b.id));
        for endpoint in &mut self.endpoints {
            endpoint.candidates.sort_by(|a, b| a.id.cmp(&b.id));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Generator {
    pub name: String,
    pub version: String,
    /// Version of the LLM prompts used. Null with `--no-llm`.
    pub prompt_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub mode: RunMode,
    /// The scan root. Every evidence path is relative to it.
    pub root: String,
    /// Git HEAD of the scanned project, or null.
    pub commit: Option<String>,
    pub packs: Vec<String>,
    /// Folder the URL paths start from, relative to `root`. `.` when it is
    /// the scan root. Absent for packs without a web root. Since 1.1 (D20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_root: Option<String>,
    pub files_scanned: u32,
    /// Files that did not parse fully or could not be read, and includes
    /// that could not be resolved.
    pub warnings: u32,
    /// Absent with `--no-llm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm: Option<LlmRun>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum RunMode {
    #[serde(rename = "llm")]
    Llm,
    #[serde(rename = "no-llm")]
    NoLlm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LlmRun {
    pub provider: String,
    pub model: String,
    pub questions: u32,
    pub cache_hits: u32,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub token_budget: u64,
    pub unresolved: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub name: String,
    pub source: RoleSource,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Loc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleSource {
    Builtin,
    Config,
    Heuristic,
    Llm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    /// `ep_` and 10 hex digits, see `ids::endpoint_id`.
    pub id: String,
    /// The same value as `operationId` in openapi.yaml.
    pub operation_id: String,
    pub method: HttpMethod,
    pub path: String,
    pub pack: String,
    pub handler: Handler,
    pub parameters: Vec<Parameter>,
    pub body: Option<Body>,
    pub auth: Auth,
    pub candidates: Vec<Candidate>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Trace,
}

impl HttpMethod {
    pub const ALL: [HttpMethod; 8] = [
        HttpMethod::Get,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
        HttpMethod::Head,
        HttpMethod::Options,
        HttpMethod::Trace,
    ];

    /// The name as it is written in the plan. A test keeps it equal to the
    /// serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Head => "HEAD",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Trace => "TRACE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Handler {
    pub file: String,
    pub line: u32,
    /// Function name, or `<file>` for a file's top-level code.
    pub function: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    pub name: String,
    #[serde(rename = "in")]
    pub location: ParamIn,
    /// A guess from the code: `integer` after a cast, otherwise `string`.
    #[serde(rename = "type")]
    pub ty: String,
    pub required: bool,
    /// The values the code accepts, when it lists them (a front
    /// controller's pages). Since 1.1 (D16, D20).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    pub evidence: Loc,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ParamIn {
    Query,
    Path,
    Header,
    Cookie,
    Form,
    Json,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub content_type: String,
    /// Names of the parameters carried in the body.
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub required: AuthRequired,
    /// Roles that pass every route and handler guard.
    pub roles: Vec<String>,
    pub decided_by: DecidedBy,
    pub guards: Vec<Guard>,
}

/// `true`, `false` or the word `unknown` (a guard was seen but could not
/// be classified).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum AuthRequired {
    Known(bool),
    Unknown(UnknownMarker),
}

impl AuthRequired {
    pub const UNKNOWN: AuthRequired = AuthRequired::Unknown(UnknownMarker::Unknown);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownMarker {
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecidedBy {
    Graph,
    Llm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub kind: GuardKind,
    pub at: Loc,
    /// How the guard is reached, in words: a call, a decorator, an include.
    pub via: String,
    /// False when the failing branch does not end the request.
    pub enforced: bool,
    /// The roles the guard lets through, as written in the code or the
    /// config. Empty for authn (any logged-in user) and unknown guards.
    /// Since 1.2 (D43).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// How much of the endpoint the guard covers. Since 1.2 (D43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<GuardScope>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    Authn,
    Role,
    Ownership,
    /// A request credential compared with a secret (D38). Since 1.2.
    ApiKey,
    Unknown,
}

/// PLAN 5.4 step 4. Only `route` and `handler_entry` guards count for the
/// endpoint's access; a `branch` guard covers part of the handler.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardScope {
    /// Middleware, decorator or route file: before the handler runs.
    Route,
    /// Inside the handler, before everything after it.
    HandlerEntry,
    /// Inside one branch of the handler only.
    Branch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// `cand_` and 10 hex digits, see `ids::candidate_id`.
    pub id: String,
    pub class: IssueClass,
    pub cwe: String,
    pub status: Status,
    /// Present only when `status` is `unresolved`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unresolved_reason: Option<UnresolvedReason>,
    pub confidence: Confidence,
    pub confidence_reasons: Vec<String>,
    pub origin: Origin,
    /// Absent for pure access-control items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    /// Absent when no sink is involved (rule BAC-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<Sink>,
    pub evidence: Vec<Evidence>,
    pub checks: Vec<Check>,
    /// One short sentence for a human. Part 2 never needs it.
    pub note: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum IssueClass {
    Idor,
    Xss,
    Rce,
    Sqli,
    PathTraversal,
    BrokenAccessControl,
    Deserialization,
    OpenRedirect,
}

impl IssueClass {
    pub const ALL: [IssueClass; 8] = [
        IssueClass::Idor,
        IssueClass::Xss,
        IssueClass::Rce,
        IssueClass::Sqli,
        IssueClass::PathTraversal,
        IssueClass::BrokenAccessControl,
        IssueClass::Deserialization,
        IssueClass::OpenRedirect,
    ];

    /// The name as it is written in the plan. A test keeps it equal to the
    /// serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            IssueClass::Idor => "idor",
            IssueClass::Xss => "xss",
            IssueClass::Rce => "rce",
            IssueClass::Sqli => "sqli",
            IssueClass::PathTraversal => "path_traversal",
            IssueClass::BrokenAccessControl => "broken_access_control",
            IssueClass::Deserialization => "deserialization",
            IssueClass::OpenRedirect => "open_redirect",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Candidate,
    /// An LLM answer was needed and none was obtained.
    Unresolved,
    /// Judged safe by the LLM. Kept so a wrong answer cannot hide a finding.
    Dismissed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedReason {
    NoLlm,
    Budget,
    InvalidOutput,
    Refusal,
    ProviderError,
    /// A model read the page and did not settle the question. Since 1.4.
    NotSettled,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Where a finding comes from. `rule` is always the graph rule that raised
/// it; the kind is `llm` when an LLM answer changed its status or
/// confidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Origin {
    Graph {
        rule: String,
    },
    Llm {
        rule: String,
        provider: String,
        model: String,
        prompt_version: String,
        /// The question type that was asked.
        question: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// `*` when the name is unknown and any name works (D50). Since 1.3.
    pub param: String,
    #[serde(rename = "in")]
    pub location: ParamIn,
    pub at: Loc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Sink {
    pub kind: SinkKind,
    pub callee: String,
    pub at: Loc,
    /// Where the value lands, for example `sql_numeric` or `html_attr`.
    /// The set of names is fixed in Phase 3 with the sink catalogue.
    pub context: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Sql,
    Command,
    CodeEval,
    FileRead,
    FileWrite,
    FileInclude,
    HtmlOutput,
    Deserialize,
    Redirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub at: Loc,
    pub role: EvidenceRole,
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRole {
    Source,
    Propagation,
    Sanitizer,
    Guard,
    Sink,
}

/// One thing Part 2 should test, and the signal that confirms the issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// Send test input in one parameter.
    InjectParam {
        param: String,
        #[serde(rename = "in")]
        location: ParamIn,
        family: InjectFamily,
        context: String,
        as_role: String,
        expect: InjectExpect,
    },
    /// Ask for an object that belongs to someone else.
    SwapObjectId {
        param: String,
        #[serde(rename = "in")]
        location: ParamIn,
        as_role: String,
        object_owner: ObjectOwner,
        expect: AccessExpect,
    },
    /// Repeat the request as another role.
    ReplayAsRole {
        as_role: String,
        expect: AccessExpect,
    },
    /// Read the body that comes with a redirect (guard without exit).
    InspectRedirectBody { as_role: String, expect: BodyExpect },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InjectFamily {
    Sqli,
    Xss,
    Rce,
    PathTraversal,
    OpenRedirect,
    Deserialization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InjectExpect {
    SqlErrorOrBooleanDiff,
    ReflectedUnencoded,
    CommandEffect,
    FileDisclosed,
    ExternalRedirect,
    ObjectInstantiated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessExpect {
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObjectOwner {
    OtherUserSameRole,
    HigherRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BodyExpect {
    EmptyBody,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serde_name<T: Serialize>(value: &T) -> String {
        match serde_json::to_value(value) {
            Ok(serde_json::Value::String(name)) => name,
            other => panic!("expected a string, got {other:?}"),
        }
    }

    #[test]
    fn as_str_matches_serde_names() {
        for method in HttpMethod::ALL {
            assert_eq!(method.as_str(), serde_name(&method));
        }
        for class in IssueClass::ALL {
            assert_eq!(class.as_str(), serde_name(&class));
        }
    }

    #[test]
    fn auth_required_reads_and_writes_three_values() {
        let cases = [
            ("true", AuthRequired::Known(true)),
            ("false", AuthRequired::Known(false)),
            ("\"unknown\"", AuthRequired::UNKNOWN),
        ];
        for (text, value) in cases {
            let read: AuthRequired = serde_json::from_str(text).expect("valid value");
            assert_eq!(read, value);
            assert_eq!(serde_json::to_string(&value).expect("writes"), text);
        }
        assert!(serde_json::from_str::<AuthRequired>("\"maybe\"").is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = r#"{"name":"orange","version":"0.1.0","prompt_version":null,"extra":1}"#;
        assert!(serde_json::from_str::<Generator>(text).is_err());
        let check = r#"{"kind":"replay_as_role","as_role":"user","expect":"deny","param":"id"}"#;
        assert!(serde_json::from_str::<Check>(check).is_err());
    }
}
