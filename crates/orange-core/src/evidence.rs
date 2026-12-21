/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Evidence locations. Every finding points at `file:line`, with the file
 * relative to the scan root and written with forward slashes, so a plan
 * made on Windows reads the same on the Linux server that runs Part 2
 * (PLAN 4.1, 6.2). A location that does not have this shape is refused
 * when it is built or read, not passed on.
 */

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// A `file:line` location. The line is counted from 1.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Loc {
    file: String,
    line: u32,
}

/// Why a location was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LocError {
    #[error("location `{0}` is not of the form file:line")]
    Shape(String),
    #[error("location `{0}` needs a whole line number from 1 up")]
    Line(String),
    #[error("location `{0}` needs a relative path written with forward slashes")]
    Path(String),
}

impl Loc {
    pub fn new(file: impl Into<String>, line: u32) -> Result<Self, LocError> {
        let file = file.into();
        if line == 0 {
            return Err(LocError::Line(format!("{file}:{line}")));
        }
        if !is_relative_forward_path(&file) {
            return Err(LocError::Path(format!("{file}:{line}")));
        }
        Ok(Self { file, line })
    }

    pub fn file(&self) -> &str {
        &self.file
    }

    pub fn line(&self) -> u32 {
        self.line
    }
}

/* A colon is refused in the path so a drive letter can never appear. */
fn is_relative_forward_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains(':')
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}

impl fmt::Display for Loc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

impl FromStr for Loc {
    type Err = LocError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (file, line) = text
            .rsplit_once(':')
            .ok_or_else(|| LocError::Shape(text.to_string()))?;
        let all_digits = !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit());
        if !all_digits {
            return Err(LocError::Line(text.to_string()));
        }
        let line: u32 = line.parse().map_err(|_| LocError::Line(text.to_string()))?;
        Self::new(file, line)
    }
}

impl TryFrom<String> for Loc {
    type Error = LocError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Loc> for String {
    fn from(loc: Loc) -> Self {
        loc.to_string()
    }
}

/* Written by hand so the schema says "string with this pattern" and not
 * the two private fields. */
impl JsonSchema for Loc {
    fn schema_name() -> Cow<'static, str> {
        "Loc".into()
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "description": "file:line, file relative to the scan root with forward slashes, line from 1",
            "pattern": "^[^\\\\:]+:[1-9][0-9]*$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loc_parses_and_prints() {
        let loc: Loc = "inc/db.php:20".parse().expect("valid location");
        assert_eq!(loc.file(), "inc/db.php");
        assert_eq!(loc.line(), 20);
        assert_eq!(loc.to_string(), "inc/db.php:20");
    }

    #[test]
    fn loc_refuses_bad_shapes() {
        for bad in [
            "",
            "invoice.php",
            "invoice.php:",
            "invoice.php:0",
            "invoice.php:-1",
            "invoice.php:+1",
            "invoice.php:1a",
            ":3",
            "/etc/passwd:1",
            "inc\\db.php:20",
            "C:/www/a.php:1",
            "../a.php:1",
            "inc//db.php:2",
            "a.php:99999999999",
        ] {
            assert!(bad.parse::<Loc>().is_err(), "`{bad}` should be refused");
        }
    }
}
