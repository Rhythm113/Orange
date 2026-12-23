/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * orange-core holds the types every other crate speaks: the test plan
 * (the contract with Part 2), the OpenAPI subset Orange emits, evidence
 * locations, stable ids and the YAML writer (PLAN 4.1, 6). It does no
 * network I/O and knows nothing about tree-sitter.
 */

pub mod config;
pub mod emit;
pub mod evidence;
pub mod ids;
pub mod ir;
pub mod openapi;
pub mod outline;
pub mod plan;

/// Version of the `orange-plan.yaml` schema this build writes (PLAN 6.2).
/// Part 2 refuses a major version it does not know. 1.1 added
/// `parameters[].values` and `run.web_root` (D20); 1.2 added guard
/// `roles`, `scope` and the `api_key` kind (D43); 1.3 gave a source
/// parameter `*` its meaning, any name (D50); 1.4 added the reason
/// `not_settled` (D100).
pub const SCHEMA_VERSION: &str = "1.4";

/// Name written into `generator.name`.
pub const GENERATOR_NAME: &str = "orange";
