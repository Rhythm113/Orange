/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The part of OpenAPI 3.1 that Orange writes, and the builder that turns
 * the plan's endpoints into it (PLAN 6.1). Own small types instead of an
 * OpenAPI crate: Orange only writes, and only these fields.
 *
 * Orange does not invent what it cannot see in the code. Types, bodies and
 * the security scheme are guesses and are marked `x-orange-inferred`;
 * responses are `default` only; `servers` is written only when the caller
 * supplies a base URL.
 */

use std::collections::BTreeMap;

use serde::Serialize;

use crate::plan::{
    AuthRequired, Endpoint, GuardKind, GuardScope, ParamIn, Parameter as PlanParameter, Plan,
};

pub const OPENAPI_VERSION: &str = "3.1.0";

/// Name of the scheme for login and role guards: a session cookie whose
/// real name Orange does not know.
pub const SESSION_SCHEME: &str = "session";

const JSON_SCHEMA_TYPES: [&str; 6] = ["string", "integer", "number", "boolean", "array", "object"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenApi {
    pub openapi: String,
    pub info: Info,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<Server>,
    /// path -> lower-case method -> operation
    pub paths: BTreeMap<String, BTreeMap<String, Operation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub components: Option<Components>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Info {
    pub title: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Server {
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operation {
    #[serde(rename = "operationId")]
    pub operation_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<Parameter>,
    #[serde(rename = "requestBody", skip_serializing_if = "Option::is_none")]
    pub request_body: Option<RequestBody>,
    pub responses: BTreeMap<String, Response>,
    /// Empty list: no auth. Absent: not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<Vec<BTreeMap<String, Vec<String>>>>,
    #[serde(rename = "x-orange-endpoint-id")]
    pub endpoint_id: String,
    #[serde(rename = "x-orange-roles", skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Written only when a guard was seen but could not be classified.
    #[serde(rename = "x-orange-auth", skip_serializing_if = "Option::is_none")]
    pub auth_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Parameter {
    pub name: String,
    #[serde(rename = "in")]
    pub location: String,
    pub required: bool,
    pub schema: TypeSchema,
    #[serde(rename = "x-orange-inferred")]
    pub inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TypeSchema {
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// The values the code accepts (D16).
    #[serde(rename = "enum", skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestBody {
    pub content: BTreeMap<String, MediaType>,
    #[serde(rename = "x-orange-inferred")]
    pub inferred: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MediaType {
    pub schema: ObjectSchema,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectSchema {
    #[serde(rename = "type")]
    pub ty: String,
    pub properties: BTreeMap<String, TypeSchema>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Response {
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Components {
    #[serde(rename = "securitySchemes")]
    pub security_schemes: BTreeMap<String, SecurityScheme>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecurityScheme {
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(rename = "in")]
    pub location: String,
    pub name: String,
    #[serde(rename = "x-orange-inferred")]
    pub inferred: bool,
}

/// Why a plan could not be turned into an OpenAPI document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenApiError {
    #[error("two endpoints share {method} {path}")]
    DuplicateOperation { method: String, path: String },
    #[error("two endpoints share the operation id `{0}`")]
    DuplicateOperationId(String),
    #[error("endpoint path `{0}` does not start with /")]
    BadPath(String),
}

impl OpenApi {
    /// Builds the document for every endpoint of the plan. `base_url`
    /// becomes `servers` when given; Orange never guesses it.
    pub fn from_plan(
        title: &str,
        plan: &Plan,
        base_url: Option<&str>,
    ) -> Result<Self, OpenApiError> {
        let mut paths: BTreeMap<String, BTreeMap<String, Operation>> = BTreeMap::new();
        let mut operation_ids = std::collections::BTreeSet::new();
        let mut schemes: BTreeMap<String, SecurityScheme> = BTreeMap::new();

        for endpoint in &plan.endpoints {
            if !endpoint.path.starts_with('/') {
                return Err(OpenApiError::BadPath(endpoint.path.clone()));
            }
            if !operation_ids.insert(endpoint.operation_id.clone()) {
                return Err(OpenApiError::DuplicateOperationId(
                    endpoint.operation_id.clone(),
                ));
            }
            let (operation, used) = operation_for(endpoint);
            schemes.extend(used);

            let method = endpoint.method.as_str().to_ascii_lowercase();
            let slot = paths.entry(endpoint.path.clone()).or_default();
            if slot.insert(method, operation).is_some() {
                return Err(OpenApiError::DuplicateOperation {
                    method: endpoint.method.as_str().to_string(),
                    path: endpoint.path.clone(),
                });
            }
        }

        let components = (!schemes.is_empty()).then_some(Components {
            security_schemes: schemes,
        });

        Ok(Self {
            openapi: OPENAPI_VERSION.to_string(),
            info: Info {
                title: title.to_string(),
                version: "unknown".to_string(),
            },
            servers: base_url
                .map(|url| {
                    vec![Server {
                        url: url.to_string(),
                    }]
                })
                .unwrap_or_default(),
            paths,
            components,
        })
    }
}

/// The security requirement of an endpoint that needs auth, and the
/// schemes it uses: the session cookie for login and role guards, one
/// apiKey scheme per credential (D38). All are needed together.
fn security_for(endpoint: &Endpoint) -> BTreeMap<String, SecurityScheme> {
    let mut schemes = BTreeMap::new();
    let counted = endpoint.auth.guards.iter().filter(|g| {
        g.enforced
            && matches!(
                g.scope,
                None | Some(GuardScope::Route | GuardScope::HandlerEntry)
            )
    });
    for guard in counted {
        match guard.kind {
            GuardKind::ApiKey => {
                for role in &guard.roles {
                    let name = role.strip_prefix("api_key:").unwrap_or(role);
                    let location = endpoint
                        .parameters
                        .iter()
                        .find(|p| p.name == name)
                        .map(|p| match p.location {
                            ParamIn::Query => "query",
                            ParamIn::Cookie => "cookie",
                            _ => "header",
                        })
                        .unwrap_or("header");
                    let key: String = format!("api_key_{name}")
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    schemes.insert(
                        key,
                        SecurityScheme {
                            ty: "apiKey".to_string(),
                            location: location.to_string(),
                            name: name.to_string(),
                            inferred: true,
                        },
                    );
                }
            }
            _ => {
                schemes.insert(SESSION_SCHEME.to_string(), session_scheme());
            }
        }
    }
    if schemes.is_empty() {
        schemes.insert(SESSION_SCHEME.to_string(), session_scheme());
    }
    schemes
}

fn session_scheme() -> SecurityScheme {
    SecurityScheme {
        ty: "apiKey".to_string(),
        location: "cookie".to_string(),
        name: SESSION_SCHEME.to_string(),
        inferred: true,
    }
}

fn operation_for(endpoint: &Endpoint) -> (Operation, BTreeMap<String, SecurityScheme>) {
    let mut parameters = Vec::new();
    let mut body_fields: Vec<&PlanParameter> = Vec::new();
    for param in &endpoint.parameters {
        match param.location {
            ParamIn::Query | ParamIn::Path | ParamIn::Header | ParamIn::Cookie => {
                parameters.push(Parameter {
                    name: param.name.clone(),
                    location: location_name(param.location).to_string(),
                    /* OpenAPI requires path parameters to be required. */
                    required: param.required || param.location == ParamIn::Path,
                    schema: type_schema(&param.ty, &param.values),
                    inferred: true,
                });
            }
            ParamIn::Form | ParamIn::Json | ParamIn::File => body_fields.push(param),
        }
    }

    let mut used = BTreeMap::new();
    let (security, auth_note) = match endpoint.auth.required {
        AuthRequired::Known(true) => {
            used = security_for(endpoint);
            let requirement: BTreeMap<String, Vec<String>> =
                used.keys().map(|k| (k.clone(), Vec::new())).collect();
            (Some(vec![requirement]), None)
        }
        AuthRequired::Known(false) => (Some(Vec::new()), None),
        AuthRequired::Unknown(_) => (None, Some("unknown".to_string())),
    };

    let operation = Operation {
        operation_id: endpoint.operation_id.clone(),
        parameters,
        request_body: request_body_for(endpoint, &body_fields),
        responses: BTreeMap::from([(
            "default".to_string(),
            Response {
                description: "Not known to Orange Part 1".to_string(),
            },
        )]),
        security,
        endpoint_id: endpoint.id.clone(),
        roles: endpoint.auth.roles.clone(),
        auth_note,
    };
    (operation, used)
}

fn request_body_for(endpoint: &Endpoint, fields: &[&PlanParameter]) -> Option<RequestBody> {
    if fields.is_empty() {
        return None;
    }
    let content_type = match &endpoint.body {
        Some(body) => body.content_type.clone(),
        None if fields.iter().any(|f| f.location == ParamIn::File) => {
            "multipart/form-data".to_string()
        }
        None if fields.iter().any(|f| f.location == ParamIn::Json) => {
            "application/json".to_string()
        }
        None => "application/x-www-form-urlencoded".to_string(),
    };

    let mut properties = BTreeMap::new();
    let mut required = Vec::new();
    for field in fields {
        let schema = if field.location == ParamIn::File {
            TypeSchema {
                ty: "string".to_string(),
                format: Some("binary".to_string()),
                values: Vec::new(),
            }
        } else {
            type_schema(&field.ty, &field.values)
        };
        properties.insert(field.name.clone(), schema);
        if field.required {
            required.push(field.name.clone());
        }
    }
    required.sort();
    required.dedup();

    Some(RequestBody {
        content: BTreeMap::from([(
            content_type,
            MediaType {
                schema: ObjectSchema {
                    ty: "object".to_string(),
                    properties,
                    required,
                },
            },
        )]),
        inferred: true,
    })
}

fn location_name(location: ParamIn) -> &'static str {
    match location {
        ParamIn::Query => "query",
        ParamIn::Path => "path",
        ParamIn::Header => "header",
        ParamIn::Cookie => "cookie",
        ParamIn::Form => "form",
        ParamIn::Json => "json",
        ParamIn::File => "file",
    }
}

/* A type name that JSON Schema does not know would make the document
 * invalid, so anything else falls back to string. */
fn type_schema(ty: &str, values: &[String]) -> TypeSchema {
    let ty = if JSON_SCHEMA_TYPES.contains(&ty) {
        ty
    } else {
        "string"
    };
    /* Enum values are strings from the code; on a non-string type they
     * would make the document contradict itself. */
    let values = if ty == "string" {
        values.to_vec()
    } else {
        Vec::new()
    };
    TypeSchema {
        ty: ty.to_string(),
        format: None,
        values,
    }
}
