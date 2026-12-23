/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * pages.yaml (PLAN 2.1): one entry per page. The model fills it, Orange
 * checks it, a person adds or corrects an entry. The entry holds what the
 * code cannot say by itself; parameters are read from the code each time.
 */

use std::collections::BTreeSet;
use std::fmt::Write as _;

use orange_core::outline::{CLOSURE, Outline, TOP_LEVEL};
use orange_core::plan::HttpMethod;
use serde::Deserialize;

use crate::code::Index;
use crate::guide::one_line;

pub const FILE_NAME: &str = "pages.yaml";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageList {
    pub pages: Vec<Page>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub method: HttpMethod,
    pub path: String,
    pub file: String,
    /// `Class::function`, `function`, `line 12` for a function without a
    /// name, or empty for the code outside functions.
    pub function: String,
    pub open_to: OpenTo,
    /// The function or class that decides it, as the model named it.
    pub check: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum OpenTo {
    Everybody,
    /// Anybody with a login.
    Login,
    Roles(Vec<String>),
    /// A program with this key.
    Key(String),
    #[default]
    Unknown,
}

impl OpenTo {
    fn to_text(&self) -> String {
        match self {
            OpenTo::Everybody => "everybody".to_string(),
            OpenTo::Login => "login".to_string(),
            OpenTo::Roles(roles) => format!("role {}", roles.join(", ")),
            OpenTo::Key(name) => format!("key {name}").trim_end().to_string(),
            OpenTo::Unknown => "not known".to_string(),
        }
    }

    fn parse(text: &str) -> Option<OpenTo> {
        let text = text.trim();
        let (word, rest) = text.split_once(' ').unwrap_or((text, ""));
        match (word, rest.trim()) {
            ("everybody", "") => Some(OpenTo::Everybody),
            ("login", "") => Some(OpenTo::Login),
            ("not", "known") => Some(OpenTo::Unknown),
            ("key", name) => Some(OpenTo::Key(name.to_string())),
            ("role" | "roles", names) => {
                let roles: BTreeSet<String> = names
                    .split(',')
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty())
                    .collect();
                (!roles.is_empty()).then(|| OpenTo::Roles(roles.into_iter().collect()))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    #[serde(default)]
    pages: Vec<RawPage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPage {
    page: String,
    file: String,
    #[serde(default)]
    function: String,
    #[serde(default)]
    open_to: String,
    #[serde(default)]
    check: String,
}

/// What of a page list can be used, and what was wrong with the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    /// Each page with the index of its function in the outline.
    pub pages: Vec<(Page, usize)>,
    pub problems: Vec<String>,
}

impl PageList {
    pub fn parse(file: &str) -> Result<PageList, String> {
        if file
            .lines()
            .all(|l| l.trim().is_empty() || l.starts_with('#'))
        {
            return Ok(PageList::default());
        }
        let raw: RawList = serde_saphyr::from_str(file).map_err(|e| e.to_string())?;
        let mut pages = Vec::new();
        for entry in raw.pages {
            let error = |problem: &str| format!("the page \"{}\": {problem}", entry.page);
            let (method, path) = entry
                .page
                .trim()
                .split_once(' ')
                .ok_or_else(|| error("write the method and the address, like GET /list"))?;
            let method = HttpMethod::ALL
                .into_iter()
                .find(|m| m.as_str().eq_ignore_ascii_case(method))
                .ok_or_else(|| error("the first word is not an HTTP method"))?;
            let path = path.trim();
            if !path.starts_with('/') {
                return Err(error("an address starts with /"));
            }
            let open_to = if entry.open_to.trim().is_empty() {
                OpenTo::Unknown
            } else {
                OpenTo::parse(&entry.open_to).ok_or_else(|| {
                    error("open_to is one of: everybody, login, role NAME, key NAME, not known")
                })?
            };
            pages.push(Page {
                method,
                path: path.to_string(),
                file: entry.file.replace('\\', "/"),
                function: entry.function,
                open_to,
                check: entry.check,
            });
        }
        Ok(PageList { pages })
    }

    /// `not_listed` are functions that look like pages and are none.
    pub fn to_file(&self, not_listed: &[String]) -> String {
        let mut out = String::from(
            "# The pages of this project. Orange wrote this file with the help of a model.\n\
             # Correct an entry or add one, save, and run Orange again: your file is used\n\
             # and never written over. Delete it to let the model start again.\n\
             #\n\
             # page:     HTTP method and address; {name} stands for a value in the address\n\
             # function: Class::function, or \"line 12\" for a function without a name\n\
             # open_to:  everybody | login | role NAME, NAME | key NAME | not known\n\
             # check:    the function or class that decides who gets in\n\n",
        );
        out.push_str(if self.pages.is_empty() {
            "pages: []\n"
        } else {
            "pages:\n"
        });
        /* A YAML text in double quotes is a JSON text. */
        let quoted = |text: &str| serde_json::Value::from(one_line(text)).to_string();
        for p in &self.pages {
            let _ = writeln!(
                out,
                "  - page: {}\n    file: {}\n    function: {}\n    open_to: {}\n    check: {}",
                quoted(&format!("{} {}", p.method.as_str(), p.path)),
                quoted(&p.file),
                quoted(&p.function),
                quoted(&p.open_to.to_text()),
                quoted(&p.check)
            );
        }
        if !not_listed.is_empty() {
            out.push_str("\n# Functions in the page folders that are in no entry above:\n");
            for name in not_listed {
                let _ = writeln!(out, "#   {}", one_line(name));
            }
        }
        out
    }

    /// Keeps the entries whose function exists; one method and address is
    /// one page.
    pub fn check(&self, outline: &Outline) -> Checked {
        let mut out = Checked::default();
        let mut seen = BTreeSet::new();
        let index = Index::new(outline);
        for page in &self.pages {
            let name = format!("{} {}", page.method.as_str(), page.path);
            let Some(function) = find(&index, &page.file, &page.function) else {
                out.problems.push(format!(
                    "{name}: there is no {} in {}",
                    if page.function.is_empty() {
                        "code"
                    } else {
                        &page.function
                    },
                    page.file
                ));
                continue;
            };
            if !seen.insert((page.method, page.path.to_lowercase())) {
                out.problems
                    .push(format!("{name}: a page above has the same address"));
                continue;
            }
            out.pages.push((page.clone(), function));
        }
        out
    }
}

/// How a page entry names a function.
pub(crate) fn name_of(outline: &Outline, function: usize) -> String {
    let f = &outline.functions[function];
    match f.name.as_str() {
        TOP_LEVEL => String::new(),
        CLOSURE => format!("line {}", f.line),
        _ => outline.label(function),
    }
}

/// The function an entry names. A class may have it from a parent, which
/// is in another file.
fn find(index: &Index<'_>, file: &str, name: &str) -> Option<usize> {
    let outline = index.outline;
    let in_file = |i: &usize| outline.functions[*i].file == file;
    let mut all = 0..outline.functions.len();
    if name.is_empty() {
        return index.top_of(file);
    }
    if let Some(line) = name.strip_prefix("line ") {
        let line: u32 = line.trim().parse().ok()?;
        return all.find(|i| {
            in_file(i)
                && outline.functions[*i].name == CLOSURE
                && outline.functions[*i].line == line
        });
    }
    match name.split_once("::") {
        Some((class, function)) => index
            .class(class)
            .filter(|&c| outline.classes[c].file == file)
            .and_then(|c| index.method(c, function)),
        None => all.find(|i| {
            let f = &outline.functions[*i];
            in_file(i) && f.class.is_none() && f.name.eq_ignore_ascii_case(name)
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orange_core::outline::{Class, Function};

    fn page(path: &str, function: &str) -> Page {
        Page {
            method: HttpMethod::Get,
            path: path.into(),
            file: "a/Users.php".into(),
            function: function.into(),
            open_to: OpenTo::Roles(vec!["admin".into(), "staff".into()]),
            check: "Gate::role".into(),
        }
    }

    fn outline() -> Outline {
        let class = |file: &str, name: &str, parent: Option<&str>| Class {
            file: file.into(),
            name: name.into(),
            parent: parent.map(str::to_string),
            ..Class::default()
        };
        let function = |file: &str, class, name: &str, line| Function {
            file: file.into(),
            class,
            name: name.into(),
            line,
            ..Function::default()
        };
        Outline {
            classes: vec![
                class("a/Base.php", "Base", None),
                class("a/Users.php", "Users", Some("Base")),
            ],
            functions: vec![
                function("a/Base.php", Some(0), "whoami", 3),
                function("a/Users.php", Some(1), "show", 4),
                function("a/Users.php", None, CLOSURE, 9),
                function("a/Users.php", None, TOP_LEVEL, 1),
            ],
        }
    }

    #[test]
    fn a_list_is_the_same_after_writing_and_reading() {
        let mut list = PageList {
            pages: vec![page("/users/{id}", "Users::show"), page("/x \"y\"", "")],
        };
        list.pages[1].open_to = OpenTo::Key("X-Key".into());
        let file = list.to_file(&["Users::old".into()]);
        assert_eq!(PageList::parse(&file), Ok(list));
        assert!(file.contains("#   Users::old"));
        let empty = PageList::default();
        assert_eq!(PageList::parse(&empty.to_file(&[])), Ok(empty));
    }

    #[test]
    fn a_wrong_entry_is_named() {
        let wrong = |text: &str| PageList::parse(text).expect_err("wrong");
        assert!(wrong("pages:\n  - {page: /a, file: a.php}\n").contains("like GET /list"));
        assert!(wrong("pages:\n  - {page: GET a, file: a.php}\n").contains("starts with /"));
        assert!(
            wrong("pages:\n  - {page: GET /a, file: a.php, open_to: friends}\n")
                .contains("open_to is one of")
        );
        assert!(wrong("pages:\n  - {page: GET /a, fiel: a.php}\n").contains("fiel"));
    }

    #[test]
    fn functions_that_do_not_exist_and_double_addresses_are_refused() {
        let list = PageList {
            pages: vec![
                page("/users/{id}", "Users::show"),
                page("/users/whoami", "Users::whoami"),
                page("/users/gone", "Users::gone"),
                page("/Users/{id}", "Users::whoami"),
                page("/c", "line 9"),
                page("/d", "line 10"),
                page("/e", ""),
            ],
        };
        let checked = list.check(&outline());
        let kept: Vec<(&str, usize)> = checked
            .pages
            .iter()
            .map(|(p, f)| (p.path.as_str(), *f))
            .collect();
        assert_eq!(
            kept,
            [
                ("/users/{id}", 1),
                ("/users/whoami", 0),
                ("/c", 2),
                ("/e", 3)
            ]
        );
        assert_eq!(checked.problems.len(), 3);
        assert!(checked.problems[0].contains("no Users::gone"));
        assert!(checked.problems[1].contains("same address"));
    }
}
