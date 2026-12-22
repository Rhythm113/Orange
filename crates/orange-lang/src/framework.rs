/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Framework detection and profiles (D62, D63, D64). A profile is a small
 * TOML file in `frameworks/`: the pseudo structure of one framework. It
 * says how to recognise it, where its parts are, the order a request runs
 * in and what its own calls mean. The harness looks for every profile in
 * the project's file list, so nobody has to name the framework. A profile
 * that names a pack is read by that pack; one without is only recognised,
 * and the report says that it was not checked.
 *
 * The files are part of the program, not input: a test parses them all.
 */

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Deserialize;

const PROFILES: [&str; 6] = [
    include_str!("../frameworks/codeigniter3.toml"),
    include_str!("../frameworks/codeigniter4.toml"),
    include_str!("../frameworks/django.toml"),
    include_str!("../frameworks/laravel.toml"),
    include_str!("../frameworks/symfony.toml"),
    include_str!("../frameworks/wordpress.toml"),
];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub title: String,
    /// The pack that reads it; none when it is only recognised.
    #[serde(default)]
    pub pack: Option<String>,
    pub detect: Detect,
    #[serde(default)]
    pub structure: Structure,
    #[serde(default)]
    pub routing: Routing,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    #[serde(default)]
    pub rest: Rest,
    #[serde(default)]
    pub ends: Vec<Ends>,
    #[serde(default)]
    pub call: Vec<CallRule>,
}

/// Paths below the app folder. One that ends in `/` is a folder.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detect {
    #[serde(default)]
    pub all: Vec<String>,
    /// At least one of these, when the list is not empty. A copy of a
    /// project often lacks its settings files.
    #[serde(default)]
    pub any: Vec<String>,
    #[serde(default)]
    pub none: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Structure {
    pub claims: Vec<String>,
    pub front: String,
    pub skip: Vec<String>,
    pub controllers: String,
    pub views: String,
    pub config: String,
    /// Path constants and the folder each stands for.
    pub constants: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    pub file: String,
    pub variable: String,
    pub default_controller: String,
    pub reserved: Vec<String>,
    pub default_method: String,
    pub hidden_prefix: String,
    pub remap: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lifecycle {
    pub hook_file: String,
    pub hook_variable: String,
    pub hook_switch: String,
    pub hook_points: Vec<String>,
    pub autoload_file: String,
    pub autoload_variable: String,
    pub instance: Vec<String>,
    /// Functions that return a part of it by name.
    pub parts: Vec<String>,
    pub classes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rest {
    pub base: Vec<String>,
    pub file: String,
    pub key_switch: String,
    pub key_name: String,
    pub key_default: String,
    pub login_switch: String,
}

/// A function that ends the request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ends {
    pub function: String,
    pub denies: Denies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Denies {
    Never,
    /// When it names 401 or 403.
    Status,
    /// When it goes to a login page.
    LoginAddress,
}

/// What a framework call means.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRule {
    pub on: String,
    /// Function or property names, lower case; `*` is any.
    pub names: Vec<String>,
    pub is: Meaning,
    #[serde(default)]
    pub from: Option<InputFrom>,
    /// Only in classes that extend a REST base class.
    #[serde(default)]
    pub rest: bool,
    /// Which argument gives a loaded class its property name.
    #[serde(default)]
    pub alias: Option<usize>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Meaning {
    Input,
    RawBody,
    RequestMethod,
    /// An address part by number, from 1.
    Segment,
    ControllerName,
    ActionName,
    Session,
    SessionProperty,
    View,
    Load,
    Rules,
    Upload,
    DbWrite,
    DbQuery,
    DbRead,
    Output,
    /// Answers and ends the request.
    Respond,
    Guard,
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputFrom {
    Query,
    Form,
    Request,
    Cookie,
    Header,
    Server,
}

impl Profile {
    /// The meaning of a call or property on an object. An exact name wins
    /// over `*`.
    pub fn meaning(&self, on: &str, name: &str, rest_class: bool) -> Option<&CallRule> {
        let fits = |rule: &&CallRule| rule.on == on && (!rule.rest || rest_class);
        self.call
            .iter()
            .filter(fits)
            .find(|r| r.names.iter().any(|n| n == name))
            .or_else(|| {
                self.call
                    .iter()
                    .filter(fits)
                    .find(|r| r.names.iter().any(|n| n == "*"))
            })
    }
}

/// Every profile in this build, sorted by name.
pub fn profiles() -> &'static [Profile] {
    static LIST: OnceLock<Vec<Profile>> = OnceLock::new();
    LIST.get_or_init(|| {
        /* The unit test below fails when one does not parse. */
        PROFILES
            .iter()
            .filter_map(|text| toml::from_str(text).ok())
            .collect()
    })
}

/// A framework found in the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detected<'a> {
    pub profile: &'static Profile,
    /// The app folder, relative to the scan root; empty for the root.
    pub base: &'a str,
}

impl Detected<'_> {
    /// A path of the profile as a project path.
    pub fn path(&self, relative: &str) -> String {
        match (self.base.is_empty(), relative.is_empty()) {
            (true, _) => relative.to_string(),
            (false, true) => self.base.to_string(),
            (false, false) => format!("{}/{relative}", self.base),
        }
    }

    fn under(&self, path: &str, folder: &str) -> bool {
        let folder = self.path(folder);
        path.strip_prefix(folder.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// The path belongs to the framework, so other packs leave it alone.
    pub fn claims(&self, path: &str) -> bool {
        let s = &self.profile.structure;
        self.profile.pack.is_some()
            && (s.claims.iter().any(|c| self.under(path, c))
                || (!s.front.is_empty() && path == self.path(&s.front)))
    }

    /// The framework's pack reads this file.
    pub fn reads(&self, path: &str) -> bool {
        let s = &self.profile.structure;
        s.claims.iter().any(|c| self.under(path, c)) && !s.skip.iter().any(|c| self.under(path, c))
    }
}

/// Looks for every profile in the file list. `paths` is sorted.
pub fn detect(paths: &BTreeSet<String>) -> Vec<Detected<'_>> {
    let mut out: Vec<Detected<'_>> = Vec::new();
    for profile in profiles() {
        let rule = &profile.detect;
        let markers = match rule.all.first() {
            Some(first) => std::slice::from_ref(first),
            None => rule.any.as_slice(),
        };
        let bases: BTreeSet<&str> = paths
            .iter()
            .flat_map(|p| markers.iter().filter_map(|m| base_of(p, m)))
            .collect();
        for base in bases {
            let has = |wanted: &String| {
                let full = if base.is_empty() {
                    wanted.clone()
                } else {
                    format!("{base}/{wanted}")
                };
                if full.ends_with('/') {
                    paths
                        .range(full.clone()..)
                        .next()
                        .is_some_and(|p| p.starts_with(&full))
                } else {
                    paths.contains(&full)
                }
            };
            if rule.all.iter().all(has)
                && (rule.any.is_empty() || rule.any.iter().any(has))
                && !rule.none.iter().any(has)
            {
                out.push(Detected { profile, base });
            }
        }
    }
    out
}

/// The app folder a path points to when it is, or is in, `marker`.
fn base_of<'p>(path: &'p str, marker: &str) -> Option<&'p str> {
    let at = if marker.ends_with('/') {
        if path.starts_with(marker) {
            0
        } else {
            path.find(&format!("/{marker}"))? + 1
        }
    } else if path == marker {
        0
    } else {
        path.strip_suffix(marker)
            .filter(|b| b.ends_with('/'))?
            .len()
    };
    Some(path[..at].trim_end_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|p| p.to_string()).collect()
    }

    fn names(paths: &[&str]) -> Vec<(String, String)> {
        detect(&set(paths))
            .iter()
            .map(|d| (d.profile.name.clone(), d.base.to_string()))
            .collect()
    }

    #[test]
    fn every_profile_parses() {
        for text in PROFILES {
            let profile: Profile = toml::from_str(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
            let rule = &profile.detect;
            assert!(
                !(rule.all.is_empty() && rule.any.is_empty()),
                "{}",
                profile.name
            );
        }
        assert_eq!(profiles().len(), PROFILES.len());
    }

    #[test]
    fn frameworks_are_found_at_the_root_and_in_sub_folders() {
        let ci = [
            "application/config/routes.php",
            "application/controllers/Home.php",
        ];
        assert_eq!(names(&ci), [("codeigniter3".into(), String::new())]);
        assert_eq!(
            names(&[
                "site/application/config/routes.php",
                "site/application/controllers/Home.php",
                "shop/artisan",
            ]),
            [
                ("codeigniter3".to_string(), "site".to_string()),
                ("laravel".to_string(), "shop".to_string())
            ]
        );
        assert!(names(&["application/config/routes.php"]).is_empty());
        /* Settings files are often left out of a copy; one is enough. */
        assert_eq!(
            names(&[
                "application/config/hooks.php",
                "application/controllers/A.php"
            ])
            .len(),
            1
        );
        /* The same folder name in another framework is not enough. */
        assert!(names(&["application/controllers/IndexController.php"]).is_empty());
        assert_eq!(names(&["blog/wp-config.php"]).len(), 1);
        assert!(names(&["index.php", "myartisan"]).is_empty());
    }

    #[test]
    fn a_pack_claims_its_folders_and_nothing_else() {
        let paths = set(&[
            "s/application/config/routes.php",
            "s/application/controllers/Home.php",
        ]);
        let found = detect(&paths);
        let ci = found.first().expect("detected");
        assert!(ci.claims("s/application/views/a.php"));
        assert!(ci.claims("s/system/core/CodeIgniter.php"));
        assert!(ci.claims("s/index.php"));
        assert!(!ci.claims("s/tools/index.php"));
        assert!(!ci.claims("application/x.php"));
        assert!(ci.reads("s/application/views/a.php"));
        assert!(!ci.reads("s/system/core/CodeIgniter.php"));
        assert!(!ci.reads("s/application/third_party/x.php"));
    }

    #[test]
    fn an_exact_name_wins_over_any() {
        let ci = profiles()
            .iter()
            .find(|p| p.name == "codeigniter3")
            .expect("profile");
        let is = |on, name, rest| ci.meaning(on, name, rest).map(|r| r.is);
        assert_eq!(is("this.db", "insert", false), Some(Meaning::DbWrite));
        assert_eq!(is("this.db", "get", false), Some(Meaning::DbRead));
        assert_eq!(is("this", "post", false), None);
        assert_eq!(is("this", "post", true), Some(Meaning::Input));
        assert_eq!(is("this.other", "x", false), None);
    }
}
