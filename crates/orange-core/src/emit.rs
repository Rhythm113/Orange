/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Writes the two output files and the plan's JSON Schema (PLAN 6). The
 * YAML crate is serde-saphyr (D9). Output is LF only, ends with one
 * newline and carries no timestamp, so the same input always gives the
 * same bytes.
 */

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::openapi::OpenApi;
use crate::plan::Plan;

pub const PLAN_FILE: &str = "orange-plan.yaml";
pub const OPENAPI_FILE: &str = "openapi.yaml";

#[derive(Debug, thiserror::Error)]
pub enum EmitError {
    #[error("cannot write YAML: {0}")]
    Yaml(String),
    #[error("cannot read YAML: {0}")]
    Parse(String),
    #[error("cannot write {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// Serialises a value as YAML text, LF only, with one trailing newline.
pub fn to_yaml<T: Serialize>(value: &T) -> Result<String, EmitError> {
    let text = serde_saphyr::to_string(value).map_err(|e| EmitError::Yaml(e.to_string()))?;
    let mut text = text.replace("\r\n", "\n");
    while text.ends_with("\n\n") {
        text.pop();
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(text)
}

/// Reads YAML text into a value.
pub fn from_yaml<T: DeserializeOwned>(text: &str) -> Result<T, EmitError> {
    serde_saphyr::from_str(text).map_err(|e| EmitError::Parse(e.to_string()))
}

/// Writes `openapi.yaml` and `orange-plan.yaml` into `dir`, creating it.
pub fn write_outputs(dir: &Path, plan: &Plan, api: &OpenApi) -> Result<(), EmitError> {
    let plan_text = to_yaml(plan)?;
    let api_text = to_yaml(api)?;
    fs::create_dir_all(dir).map_err(|source| EmitError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for (name, text) in [(PLAN_FILE, plan_text), (OPENAPI_FILE, api_text)] {
        let path = dir.join(name);
        fs::write(&path, text).map_err(|source| EmitError::Io { path, source })?;
    }
    Ok(())
}

/// The JSON Schema of the plan, generated from the types in `plan`.
pub fn plan_json_schema() -> serde_json::Value {
    schemars::schema_for!(Plan).to_value()
}

/// The schema as the text kept in `schemas/orange-plan.schema.json`.
pub fn plan_json_schema_text() -> String {
    /* Whether serde_json keeps or sorts keys depends on what other crates
     * switch on, so the order is fixed here. */
    let mut schema = plan_json_schema();
    schema.sort_all_objects();
    let mut text = serde_json::to_string_pretty(&schema)
        .unwrap_or_else(|_| unreachable!("a JSON value always serialises"));
    text.push('\n');
    text
}
