/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The answers Orange asks for, as types and as the JSON Schema that is sent
 * (PLAN 7.4). The types refuse unknown and missing fields, so reading an
 * answer into one is the check, whatever the service promises.
 */

use orange_core::plan::IssueClass;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The answer about one page (job "analyse", PLAN 7.0).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageAnswer {
    pub findings: Vec<ModelFinding>,
}

/// A finding as the model reports it. Nothing in it is believed before the
/// quoted line was compared with the file.
///
/// Models write the fields in this order. It is also the alphabet, so it holds
/// when a JSON library sorts them. The verdict must stay behind the reasoning: asked
/// first, a small model says "yes" and then explains why it is safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelFinding {
    pub class: IssueClass,
    pub code: String,
    pub file: String,
    pub line: u32,
    /// How the value gets there.
    pub reason: String,
    /// What makes it safe on the way, empty when nothing does.
    pub safe_by: String,
    pub value: String,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Yes,
    Maybe,
    No,
}

/// The answer to the second look at one claim. The order matters as above.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondLook {
    pub happens: String,
    pub made_safe_by: String,
    pub real: Real,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Real {
    Yes,
    No,
    Unsure,
}

pub fn second_look_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["happens", "made_safe_by", "real"],
        "properties": {
            "happens": { "type": "string" },
            "made_safe_by": { "type": "string" },
            "real": { "type": "string", "enum": ["yes", "no", "unsure"] }
        }
    })
}

/// The schema of `PageAnswer`. A test keeps both the same.
pub fn page_schema() -> Value {
    let classes: Vec<&str> = IssueClass::ALL.iter().map(|c| c.as_str()).collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["findings"],
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["class", "code", "file", "line", "reason", "safe_by", "value", "verdict"],
                    "properties": {
                        "class": { "type": "string", "enum": classes },
                        "code": { "type": "string" },
                        "file": { "type": "string" },
                        "line": { "type": "integer" },
                        "reason": { "type": "string" },
                        "safe_by": { "type": "string" },
                        "value": { "type": "string" },
                        "verdict": { "type": "string", "enum": ["yes", "maybe", "no"] }
                    }
                }
            }
        }
    })
}

/// The JSON object in an answer. Services without native formats like to put
/// it in a code fence or a sentence.
pub(crate) fn json_part(text: &str) -> &str {
    match (text.find('{'), text.rfind('}')) {
        (Some(from), Some(to)) if from < to => &text[from..=to],
        _ => text.trim(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schema_names_every_field_of_the_type() {
        let finding = ModelFinding {
            class: IssueClass::Sqli,
            file: "a.php".into(),
            line: 1,
            code: "x".into(),
            reason: "y".into(),
            safe_by: String::new(),
            value: String::new(),
            verdict: Verdict::Maybe,
        };
        let value = serde_json::to_value(&finding).expect("serializes");
        let schema = page_schema();
        let item = &schema["properties"]["findings"]["items"];
        let of_type: Vec<&String> = value.as_object().expect("object").keys().collect();
        let of_schema: Vec<&String> = item["properties"]
            .as_object()
            .expect("object")
            .keys()
            .collect();
        assert_eq!(of_type, of_schema);
        let place = |name: &str| of_schema.iter().position(|k| *k == name);
        assert!(place("reason") < place("verdict") && place("safe_by") < place("verdict"));
        assert_eq!(
            item["required"].as_array().map(Vec::len),
            Some(of_type.len())
        );
    }

    #[test]
    fn json_is_found_in_a_fence() {
        assert_eq!(json_part("Here:\n```json\n{\"a\": {}}\n```"), "{\"a\": {}}");
        assert_eq!(json_part(" nothing "), "nothing");
    }
}
