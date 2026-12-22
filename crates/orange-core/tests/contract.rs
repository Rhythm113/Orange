/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Contract tests for the plan and the OpenAPI output (PLAN 6, 9.3).
 * They keep three things from drifting apart: the Rust types, the JSON
 * Schema file that Part 2 reads, and the worked example in docs/PLAN.md.
 * The example is read from PLAN.md itself, so the document cannot show a
 * plan that this code would refuse.
 */

use std::fs;
use std::path::PathBuf;

use orange_core::emit;
use orange_core::ids;
use orange_core::openapi::OpenApi;
use orange_core::plan::{
    Auth, AuthRequired, Body, DecidedBy, Endpoint, Generator, Handler, HttpMethod, IssueClass,
    LlmRun, Origin, ParamIn, Parameter, Plan, Role, RoleSource, Run, RunMode, Status,
};
use serde::Deserialize;

const PLAN_SCHEMA_FILE: &str = "schemas/orange-plan.schema.json";
const OPENAPI_SCHEMA_FILE: &str = "schemas/openapi-3.1-schema-2022-10-07.json";
const EXAMPLE_MARKER: &str = "The plan entry (the ids are the real ones";

fn repo_file(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn read_repo_file(relative: &str) -> String {
    let path = repo_file(relative);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn schema_errors(schema_text: &str, instance: &serde_json::Value) -> Vec<String> {
    let schema: serde_json::Value =
        serde_json::from_str(schema_text).expect("the schema file is JSON");
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    validator
        .iter_errors(instance)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect()
}

/* The first ```yaml block after the marker line in PLAN.md section 6.3. */
fn example_from_plan_doc() -> String {
    let doc = read_repo_file("docs/PLAN.md").replace("\r\n", "\n");
    let after = doc
        .split_once(EXAMPLE_MARKER)
        .expect("PLAN.md 6.3 still has the worked example")
        .1;
    let block = after
        .split_once("```yaml\n")
        .expect("a yaml block follows the marker")
        .1;
    block
        .split_once("\n```")
        .expect("the yaml block is closed")
        .0
        .to_string()
}

#[derive(Debug, Deserialize)]
struct ExampleFragment {
    endpoints: Vec<Endpoint>,
}

fn example_plan() -> Plan {
    let fragment: ExampleFragment =
        emit::from_yaml(&example_from_plan_doc()).expect("the example parses");
    Plan {
        schema_version: orange_core::SCHEMA_VERSION.to_string(),
        generator: Generator {
            name: orange_core::GENERATOR_NAME.to_string(),
            version: "0.1.0".to_string(),
            prompt_version: Some("p1".to_string()),
        },
        run: Run {
            mode: RunMode::Llm,
            root: ".".to_string(),
            commit: Some("3f2a9c1".to_string()),
            packs: vec!["php-plain".to_string()],
            web_root: Some(".".to_string()),
            files_scanned: 14,
            warnings: 0,
            llm: Some(LlmRun {
                provider: "anthropic".to_string(),
                model: "claude-opus-5-5".to_string(),
                questions: 1,
                cache_hits: 0,
                tokens_in: 2140,
                tokens_out: 460,
                token_budget: 300_000,
                unresolved: 0,
            }),
        },
        roles: vec![
            Role {
                name: "anonymous".to_string(),
                source: RoleSource::Builtin,
                implies: Vec::new(),
                evidence: Vec::new(),
            },
            Role {
                name: "user".to_string(),
                source: RoleSource::Heuristic,
                implies: Vec::new(),
                evidence: vec!["inc/auth.php:8".parse().expect("valid location")],
            },
            Role {
                name: "admin".to_string(),
                source: RoleSource::Config,
                implies: vec!["user".to_string()],
                evidence: Vec::new(),
            },
        ],
        endpoints: fragment.endpoints,
    }
}

#[test]
fn plan_example_roundtrip() {
    let plan = example_plan();

    /* What the document shows is what the types hold. */
    assert_eq!(plan.endpoints.len(), 1);
    let endpoint = &plan.endpoints[0];
    assert_eq!(endpoint.method, HttpMethod::Get);
    assert_eq!(endpoint.auth.required, AuthRequired::Known(true));
    assert_eq!(endpoint.candidates.len(), 2);
    assert_eq!(endpoint.candidates[0].class, IssueClass::Sqli);
    assert!(matches!(
        endpoint.candidates[0].origin,
        Origin::Graph { .. }
    ));
    assert_eq!(endpoint.candidates[1].class, IssueClass::Idor);
    assert_eq!(endpoint.candidates[1].status, Status::Candidate);
    match &endpoint.candidates[1].origin {
        Origin::Llm {
            model, question, ..
        } => {
            assert_eq!(model, "claude-opus-5-5");
            assert_eq!(question, "ownership_check");
        }
        other => panic!("the IDOR example should have origin llm, got {other:?}"),
    }

    /* The ids in the document are the ones the id functions give. */
    assert_eq!(
        endpoint.id,
        ids::endpoint_id(endpoint.method, &endpoint.path)
    );
    for candidate in &endpoint.candidates {
        let param = candidate.source.as_ref().map(|s| s.param.as_str());
        let callee = candidate.sink.as_ref().map(|s| s.callee.as_str());
        let expected = ids::candidate_id(
            &endpoint.id,
            candidate.class,
            param,
            Some("get_invoice"),
            callee,
        );
        assert_eq!(
            candidate.id,
            expected,
            "id of the {} example",
            candidate.class.as_str()
        );
    }

    /* Written and read back, nothing is lost or changed. */
    let text = emit::to_yaml(&plan).expect("the plan serialises");
    let back: Plan = emit::from_yaml(&text).expect("the written plan parses");
    assert_eq!(back, plan);
    assert_eq!(emit::to_yaml(&back).expect("serialises again"), text);
    assert!(!text.contains('\r'), "output must be LF only");

    /* And it is valid against the schema Part 2 will use. */
    let value: serde_json::Value = emit::from_yaml(&text).expect("YAML reads as a JSON value");
    let errors = schema_errors(&read_repo_file(PLAN_SCHEMA_FILE), &value);
    assert!(errors.is_empty(), "schema errors: {errors:#?}");
}

#[test]
fn plan_schema_rejects_a_wrong_plan() {
    let plan = example_plan();
    let schema = read_repo_file(PLAN_SCHEMA_FILE);
    let good = serde_json::to_value(&plan).expect("serialises");
    assert!(schema_errors(&schema, &good).is_empty());

    let mut unknown_field = good.clone();
    unknown_field["endpoints"][0]["surprise"] = serde_json::json!(1);
    assert!(
        !schema_errors(&schema, &unknown_field).is_empty(),
        "an unknown field must fail"
    );

    let mut bad_class = good.clone();
    bad_class["endpoints"][0]["candidates"][0]["class"] = serde_json::json!("csrf");
    assert!(
        !schema_errors(&schema, &bad_class).is_empty(),
        "an unknown class must fail"
    );

    let mut bad_loc = good.clone();
    bad_loc["endpoints"][0]["candidates"][0]["sink"]["at"] =
        serde_json::json!("C:\\www\\db.php:20");
    assert!(
        !schema_errors(&schema, &bad_loc).is_empty(),
        "an absolute Windows path must fail"
    );

    let mut bad_check = good;
    bad_check["endpoints"][0]["candidates"][0]["checks"][0]["kind"] =
        serde_json::json!("fuzz_everything");
    assert!(
        !schema_errors(&schema, &bad_check).is_empty(),
        "an unknown check kind must fail"
    );
}

#[test]
fn schema_file_current() {
    let on_disk = read_repo_file(PLAN_SCHEMA_FILE);
    assert!(
        on_disk == emit::plan_json_schema_text(),
        "{PLAN_SCHEMA_FILE} is out of date; run: cargo run -p orange-cli -- schema --out {PLAN_SCHEMA_FILE}"
    );
}

#[test]
fn openapi_valid_example() {
    let mut plan = example_plan();

    /* A second endpoint that exercises a request body, a path parameter,
     * no auth, and the unknown-auth marker. */
    let upload = Endpoint {
        id: ids::endpoint_id(HttpMethod::Post, "/files/{name}"),
        operation_id: "post_files_name".to_string(),
        method: HttpMethod::Post,
        path: "/files/{name}".to_string(),
        pack: "php-plain".to_string(),
        handler: Handler {
            file: "files.php".to_string(),
            line: 1,
            function: "<file>".to_string(),
        },
        parameters: vec![
            Parameter {
                name: "name".to_string(),
                location: ParamIn::Path,
                ty: "string".to_string(),
                required: false,
                values: vec!["report".to_string(), "notes".to_string()],
                evidence: "files.php:3".parse().expect("valid location"),
            },
            Parameter {
                name: "doc".to_string(),
                location: ParamIn::File,
                ty: "string".to_string(),
                required: true,
                values: Vec::new(),
                evidence: "files.php:4".parse().expect("valid location"),
            },
            Parameter {
                name: "pages".to_string(),
                location: ParamIn::Form,
                ty: "int".to_string(),
                required: false,
                values: vec!["1".to_string()],
                evidence: "files.php:5".parse().expect("valid location"),
            },
        ],
        body: Some(Body {
            content_type: "multipart/form-data".to_string(),
            fields: vec!["doc".to_string(), "pages".to_string()],
        }),
        auth: Auth {
            required: AuthRequired::UNKNOWN,
            roles: Vec::new(),
            decided_by: DecidedBy::Graph,
            guards: Vec::new(),
        },
        candidates: Vec::new(),
    };
    plan.endpoints.push(upload);
    plan.normalize();

    let api =
        OpenApi::from_plan("Example", &plan, Some("https://staging.example.test")).expect("builds");
    let text = emit::to_yaml(&api).expect("serialises");
    let value: serde_json::Value = emit::from_yaml(&text).expect("YAML reads as a JSON value");

    let errors = schema_errors(&read_repo_file(OPENAPI_SCHEMA_FILE), &value);
    assert!(
        errors.is_empty(),
        "OpenAPI 3.1 schema errors: {errors:#?}\n{text}"
    );

    assert_eq!(value["openapi"], "3.1.0");
    let get = &value["paths"]["/invoice.php"]["get"];
    assert_eq!(get["operationId"], "get_invoice_php");
    assert_eq!(
        get["x-orange-endpoint-id"],
        plan.endpoints
            .iter()
            .find(|e| e.path == "/invoice.php")
            .expect("present")
            .id
            .as_str()
    );
    assert_eq!(get["security"][0]["session"], serde_json::json!([]));
    assert_eq!(get["x-orange-roles"], serde_json::json!(["user", "admin"]));
    assert_eq!(get["parameters"][0]["in"], "query");

    let post = &value["paths"]["/files/{name}"]["post"];
    assert_eq!(
        post["parameters"][0]["required"], true,
        "path parameters are always required"
    );
    assert_eq!(
        post["parameters"][0]["schema"]["enum"],
        serde_json::json!(["report", "notes"]),
        "values become an enum (D16)"
    );
    assert_eq!(post["x-orange-auth"], "unknown");
    assert!(
        post.get("security").is_none(),
        "unknown auth writes no security key"
    );
    let body = &post["requestBody"]["content"]["multipart/form-data"]["schema"];
    assert_eq!(body["properties"]["doc"]["format"], "binary");
    assert_eq!(
        body["properties"]["pages"]["type"], "string",
        "an unknown type name falls back to string"
    );
    assert_eq!(body["required"], serde_json::json!(["doc"]));

    /* The validator must be able to fail, or the checks above prove
     * nothing. */
    let schema = read_repo_file(OPENAPI_SCHEMA_FILE);
    let mut no_info = value.clone();
    no_info
        .as_object_mut()
        .expect("the document is a map")
        .remove("info");
    assert!(
        !schema_errors(&schema, &no_info).is_empty(),
        "a document without info must fail"
    );
    let mut optional_path_param = value.clone();
    optional_path_param["paths"]["/files/{name}"]["post"]["parameters"][0]["required"] =
        serde_json::json!(false);
    assert!(
        !schema_errors(&schema, &optional_path_param).is_empty(),
        "an optional path parameter must fail"
    );
    let mut bad_path = value;
    bad_path["paths"]["files"] = serde_json::json!({});
    assert!(
        !schema_errors(&schema, &bad_path).is_empty(),
        "a path without a leading slash must fail"
    );
}

#[test]
fn openapi_refuses_duplicates() {
    let mut plan = example_plan();
    let copy = plan.endpoints[0].clone();
    plan.endpoints.push(copy);
    assert!(OpenApi::from_plan("Example", &plan, None).is_err());
}
