/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange.toml`, the optional project config in the scan root (D2, D46).
 * It names roles and how they imply each other, and functions that are
 * guards whatever their body says. Config wins over heuristics. Unknown
 * keys are refused, so a typo is an error and not a silently ignored line.
 *
 *   [[roles]]
 *   name = "manager"
 *   implies = ["staff"]
 *
 *   [[guards]]
 *   function = "must_be_staff"
 *   kind = "role"            # authn | role
 *   roles = ["staff"]
 */

use serde::Deserialize;

/// The file name looked for in the scan root.
pub const CONFIG_FILE: &str = "orange.toml";

/// Larger config files are refused; a real one is a few lines.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub roles: Vec<RoleConfig>,
    #[serde(default)]
    pub guards: Vec<GuardConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    pub name: String,
    #[serde(default)]
    pub implies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// Function name, compared without regard to case like PHP does.
    pub function: String,
    pub kind: GuardConfigKind,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardConfigKind {
    Authn,
    Role,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("{CONFIG_FILE}: the file is {0} bytes, over the limit of {MAX_CONFIG_BYTES}")]
    TooLarge(usize),
    #[error("{CONFIG_FILE}: {0}")]
    Parse(String),
    #[error("{CONFIG_FILE}: {0}")]
    Invalid(String),
}

impl Config {
    /// Parses and checks the text of an `orange.toml`.
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge(text.len()));
        }
        let config: Config =
            toml::from_str(text).map_err(|e| ConfigError::Parse(one_line(&e.to_string())))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ConfigError> {
        let mut names = std::collections::BTreeSet::new();
        for role in &self.roles {
            check_role_name(&role.name)?;
            if !names.insert(role.name.as_str()) {
                return Err(ConfigError::Invalid(format!(
                    "role '{}' is listed twice",
                    role.name
                )));
            }
            for implied in &role.implies {
                check_role_name(implied)?;
            }
        }
        for guard in &self.guards {
            if guard.function.is_empty()
                || !guard
                    .function
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(ConfigError::Invalid(format!(
                    "guard function '{}' is not a function name",
                    guard.function
                )));
            }
            match guard.kind {
                GuardConfigKind::Role if guard.roles.is_empty() => {
                    return Err(ConfigError::Invalid(format!(
                        "guard '{}' has kind role but lists no roles",
                        guard.function
                    )));
                }
                GuardConfigKind::Authn if !guard.roles.is_empty() => {
                    return Err(ConfigError::Invalid(format!(
                        "guard '{}' has kind authn; roles belong to kind role",
                        guard.function
                    )));
                }
                _ => {}
            }
            for role in &guard.roles {
                check_role_name(role)?;
            }
        }
        Ok(())
    }

    /// The config guard for a function, if any (case-insensitive).
    pub fn guard_for(&self, function: &str) -> Option<&GuardConfig> {
        self.guards
            .iter()
            .find(|g| g.function.eq_ignore_ascii_case(function))
    }
}

/* The built-in roles and api_key roles are Orange's own names. */
fn check_role_name(name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !valid {
        return Err(ConfigError::Invalid(format!(
            "role name '{name}' must be 1 to 64 letters, digits, '_' or '-'"
        )));
    }
    if name == "anonymous" {
        return Err(ConfigError::Invalid(
            "'anonymous' is built in and cannot be configured".to_string(),
        ));
    }
    Ok(())
}

/* toml's messages span several lines with a source excerpt; keep the
 * first line, which carries the line and column. */
fn one_line(message: &str) -> String {
    message
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(2)
        .collect::<Vec<_>>()
        .join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_roles_and_guards() {
        let config = Config::parse(
            "[[roles]]\nname = \"manager\"\nimplies = [\"staff\"]\n\n[[guards]]\nfunction = \"Must_Be_Staff\"\nkind = \"role\"\nroles = [\"staff\"]\n",
        )
        .expect("valid config");
        assert_eq!(config.roles[0].implies, ["staff"]);
        assert_eq!(
            config.guard_for("must_be_staff").map(|g| g.kind),
            Some(GuardConfigKind::Role)
        );
        assert_eq!(
            Config::parse("").expect("empty is valid"),
            Config::default()
        );
    }

    #[test]
    fn config_errors_name_the_problem() {
        let unknown =
            Config::parse("[[roles]]\nname = \"a\"\nimplise = [\"b\"]\n").expect_err("typo");
        assert!(unknown.to_string().contains("line 3"), "{unknown}");
        let broken = Config::parse("[[roles]\nname = 1\n").expect_err("broken");
        assert!(broken.to_string().contains("line 1"), "{broken}");
        assert!(Config::parse("[[guards]]\nfunction = \"f\"\nkind = \"role\"\n").is_err());
        assert!(Config::parse("[[guards]]\nfunction = \"f()\"\nkind = \"authn\"\n").is_err());
        assert!(Config::parse("[[roles]]\nname = \"anonymous\"\n").is_err());
        assert!(Config::parse("[[roles]]\nname = \"a b\"\n").is_err());
        assert!(Config::parse("[[roles]]\nname = \"a\"\n[[roles]]\nname = \"a\"\n").is_err());
    }
}
