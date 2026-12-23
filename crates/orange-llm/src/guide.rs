/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * guide.md (PLAN 2.1, D88): how one project works, in plain words and in
 * lines a person can correct. The model writes it once; after that the
 * lines are the truth. The model says which rule holds, and Orange applies
 * the rule to every function, so an address is never made up.
 */

use std::fmt::Write as _;

pub const FILE_NAME: &str = "guide.md";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Guide {
    /// Name of the framework, or `none`.
    pub framework: String,
    /// How an address leads to a function, in words, for the model.
    pub about: String,
    /// Folders (or files) with the functions that answer addresses.
    pub pages: Vec<String>,
    /// Folders a visitor cannot open directly.
    pub closed: Vec<String>,
    /// Files with a table of addresses.
    pub routes: Vec<String>,
    /// Files that run before every page.
    pub always: Vec<String>,
    /// The address of a function without an entry in a table; none when
    /// such a function has no address.
    pub rule: Option<AddressRule>,
    /// This function name is not written in the address.
    pub left_out: Option<String>,
    /// Functions whose names start with one of these are no pages.
    pub hidden: Vec<String>,
    /// A function that gets every address of its class.
    pub catch_all: Option<String>,
    /// `list_get` answers GET at `list`.
    pub method_ending: bool,
    /// The page for the address `/`.
    pub start: Option<String>,
    pub inputs: Vec<Input>,
    /// What calls to the framework and to libraries do.
    pub calls: Vec<Known>,
    /// Functions and classes that check a login or a role.
    pub checks: Vec<String>,
}

/// A call that gives back a value of the visitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    /// As written in the code: `$request->get`.
    pub call: String,
    pub from: From,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum From {
    Query,
    Form,
    Path,
    Cookie,
    Header,
    File,
    /// Query or form.
    Any,
}

impl From {
    pub const ALL: [From; 7] = [
        From::Query,
        From::Form,
        From::Path,
        From::Cookie,
        From::Header,
        From::File,
        From::Any,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            From::Query => "query",
            From::Form => "form",
            From::Path => "path",
            From::Cookie => "cookie",
            From::Header => "header",
            From::File => "file",
            From::Any => "any",
        }
    }

    pub fn parse(text: &str) -> Option<From> {
        Self::ALL.into_iter().find(|f| f.as_str() == text)
    }
}

/// A call that leads out of the project, and what it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    /// Without arguments and without the calls in between:
    /// `$this->db->where`, `DB::table()->where`.
    pub call: String,
    pub does: Does,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Does {
    Query,
    Picks,
    Saves,
    Template,
    Prints,
    RedirectStops,
    Redirect,
    Stops,
    OpensFile,
    WritesFile,
    Runs,
    SafeHtml,
    SafeQuery,
    WhoIsLoggedIn,
}

impl Does {
    pub const ALL: [Does; 14] = [
        Does::Query,
        Does::Picks,
        Does::Saves,
        Does::Template,
        Does::Prints,
        Does::RedirectStops,
        Does::Redirect,
        Does::Stops,
        Does::OpensFile,
        Does::WritesFile,
        Does::Runs,
        Does::SafeHtml,
        Does::SafeQuery,
        Does::WhoIsLoggedIn,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Does::Query => "runs its text as a database query",
            Does::Picks => "picks database records by these values",
            Does::Saves => "saves or deletes database records",
            Does::Template => "shows a template file",
            Does::Prints => "writes this text to the page",
            Does::RedirectStops => "sends the visitor to this address and ends the request",
            Does::Redirect => "sends the visitor to this address and goes on",
            Does::Stops => "ends the request",
            Does::OpensFile => "opens a file with this name",
            Does::WritesFile => "writes or deletes a file with this name",
            Does::Runs => "runs this text as a command or as code",
            Does::SafeHtml => "makes text safe for HTML",
            Does::SafeQuery => "makes text safe for a database query",
            Does::WhoIsLoggedIn => "gives back what the session keeps",
        }
    }

    /// One word for the model's answers.
    pub fn word(self) -> &'static str {
        match self {
            Does::Query => "query",
            Does::Picks => "pick",
            Does::Saves => "save",
            Does::Template => "template",
            Does::Prints => "print",
            Does::RedirectStops => "redirect_and_end",
            Does::Redirect => "redirect",
            Does::Stops => "end",
            Does::OpensFile => "open_file",
            Does::WritesFile => "write_file",
            Does::Runs => "run",
            Does::SafeHtml => "safe_html",
            Does::SafeQuery => "safe_query",
            Does::WhoIsLoggedIn => "session",
        }
    }

    pub fn parse(text: &str) -> Option<Does> {
        Self::ALL.into_iter().find(|d| d.as_str() == text)
    }
}

/// How the class name is written in an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Letters {
    #[default]
    Small,
    AsWritten,
    FirstSmall,
    Dashes,
}

impl Letters {
    pub const ALL: [Letters; 4] = [
        Letters::Small,
        Letters::AsWritten,
        Letters::FirstSmall,
        Letters::Dashes,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Letters::Small => "all small",
            Letters::AsWritten => "as in the code",
            Letters::FirstSmall => "first letter small",
            Letters::Dashes => "small with dashes",
        }
    }

    fn apply(self, name: &str) -> String {
        match self {
            Letters::Small => name.to_lowercase(),
            Letters::AsWritten => name.to_string(),
            Letters::FirstSmall => {
                let mut chars = name.chars();
                match chars.next() {
                    Some(first) => first.to_lowercase().chain(chars).collect(),
                    None => String::new(),
                }
            }
            Letters::Dashes => {
                let mut out = String::new();
                for (i, c) in name.chars().enumerate() {
                    if c.is_uppercase() && i > 0 && !out.ends_with('-') {
                        out.push('-');
                    }
                    out.extend(if c == '_' { '-' } else { c }.to_lowercase());
                }
                out
            }
        }
    }
}

/// A pattern such as `/{folder}/{class}/{function}/{arguments}` and how
/// the names are written in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddressRule {
    pub pattern: String,
    pub letters: Letters,
    /// `Controller` when `UserController` is `user` in the address.
    pub class_ending: String,
    /// `action` when `actionShow` is `show` in the address.
    pub function_start: String,
}

impl AddressRule {
    /// `function` is empty when it is not written in the address.
    pub fn address(&self, folder: &str, class: &str, function: &str, args: &[&str]) -> String {
        let class = class.strip_suffix(&self.class_ending).unwrap_or(class);
        let function = match function.strip_prefix(&self.function_start) {
            Some(rest) if !self.function_start.is_empty() => self.letters.apply(rest),
            _ if self.letters == Letters::Dashes => self.letters.apply(function),
            _ => function.to_string(),
        };
        let args: Vec<String> = args.iter().map(|a| format!("{{{a}}}")).collect();
        let folder = match self.letters {
            Letters::AsWritten => folder.to_string(),
            _ => folder.to_lowercase(),
        };
        /* The arguments go in last: they hold braces themselves. */
        let filled = self
            .pattern
            .replace("{folder}", &folder)
            .replace("{class}", &self.letters.apply(class))
            .replace("{function}", &function)
            .replace("{arguments}", &args.join("/"));
        let parts: Vec<&str> = filled.split('/').filter(|p| !p.is_empty()).collect();
        format!("/{}", parts.join("/"))
    }
}

/// A line of guide.md that Orange cannot use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {problem}")]
pub struct GuideError {
    pub line: usize,
    pub problem: String,
}

const FRAMEWORK: &str = "framework";
const PAGES: &str = "folders with pages";
const CLOSED: &str = "folders a visitor cannot open directly";
const ROUTES: &str = "files with a table of addresses";
const ALWAYS: &str = "files that run before every page";
const START: &str = "page for the address /";
const PATTERN: &str = "address of a function without an entry in a table";
const LETTERS: &str = "letters of folder and class in the address";
const CLASS_ENDING: &str = "ending of the class name that is not in the address";
const FUNCTION_START: &str = "beginning of the function name that is not in the address";
const LEFT_OUT: &str = "function name that is not in the address";
const HIDDEN: &str = "function names that start like this are no pages";
const CATCH_ALL: &str = "function that gets every address of its class";
const METHOD_ENDING: &str = "function names end in the HTTP method";
const CHECKS: &str = "functions and classes that check a login or a role";
const INPUTS: &str = "Values of the visitor";
const CALLS: &str = "What calls do";
const ABOUT: &str = "In words";
const NONE: &str = "none";

impl Guide {
    /// The project has no framework: its files are the pages.
    pub fn no_framework(&self) -> bool {
        self.framework.eq_ignore_ascii_case(NONE)
    }

    pub fn to_file(&self) -> String {
        let list = |items: &[String]| match items {
            [] => NONE.to_string(),
            _ => items.join(", "),
        };
        let one = |item: &Option<String>| item.clone().unwrap_or_else(|| NONE.to_string());
        let rule = self.rule.clone().unwrap_or_default();
        let text = |t: &str| if t.is_empty() { NONE } else { t }.to_string();
        let lines = [
            (FRAMEWORK, text(&self.framework)),
            (PAGES, list(&self.pages)),
            (CLOSED, list(&self.closed)),
            (ROUTES, list(&self.routes)),
            (ALWAYS, list(&self.always)),
            (START, one(&self.start)),
            (PATTERN, text(&rule.pattern)),
            (LETTERS, rule.letters.as_str().to_string()),
            (CLASS_ENDING, text(&rule.class_ending)),
            (FUNCTION_START, text(&rule.function_start)),
            (LEFT_OUT, one(&self.left_out)),
            (HIDDEN, list(&self.hidden)),
            (CATCH_ALL, one(&self.catch_all)),
            (
                METHOD_ENDING,
                if self.method_ending { "yes" } else { "no" }.to_string(),
            ),
            (CHECKS, list(&self.checks)),
        ];
        let mut out = String::from(
            "# How this project works\n\n\
             Orange wrote this file with the help of a model. A model makes mistakes, so please read it.\n\
             Correct a line, save, and run Orange again: your file is used and never written over.\n\
             Delete the file to let the model start again.\n\n\
             Lines that start with \"-\" are read by Orange. Write \"none\" when there is nothing.\n\n\
             ## Settings\n\n",
        );
        for (key, value) in lines {
            let _ = writeln!(out, "- {key}: {}", one_line(&value));
        }
        let _ = write!(
            out,
            "\nLetters can be: {}.\nAn address is built from {{folder}}, {{class}}, {{function}} and {{arguments}}.\n\n\
             ## {INPUTS}\n\n\
             Calls that give back something the visitor sent, and where it comes from: {}.\n\n",
            Letters::ALL.map(Letters::as_str).join(", "),
            From::ALL.map(From::as_str).join(", ")
        );
        for input in &self.inputs {
            let _ = writeln!(out, "- {}: {}", one_line(&input.call), input.from.as_str());
        }
        let _ = write!(
            out,
            "\n## {CALLS}\n\n\
             Orange follows the values of the visitor to these calls. A call that is not listed does none of this.\n\
             What a call can do:\n\n"
        );
        for does in Does::ALL {
            let _ = writeln!(out, "* {}", does.as_str());
        }
        out.push('\n');
        for known in &self.calls {
            let _ = writeln!(out, "- {}: {}", one_line(&known.call), known.does.as_str());
        }
        let _ = write!(
            out,
            "\n## {ABOUT}\n\nThis text is given to the model with every question about a page.\n\n{}\n",
            self.about.replace("\n#", "\n #").trim()
        );
        out
    }

    pub fn parse(file: &str) -> Result<Guide, GuideError> {
        let mut guide = Guide::default();
        let mut rule = AddressRule::default();
        let mut section = String::new();
        let mut about: Vec<&str> = Vec::new();
        for (number, raw) in (1..).zip(file.lines()) {
            if let Some(title) = raw.strip_prefix("## ") {
                section = title.trim().to_string();
                continue;
            }
            if section == ABOUT {
                about.push(raw.trim_end());
                continue;
            }
            let Some(line) = raw.trim_start().strip_prefix("- ") else {
                continue;
            };
            let error = |problem: String| GuideError {
                line: number,
                problem,
            };
            /* The value follows the last ": " of an input call, which can
             * hold colons itself, and the first one of a setting. */
            if section == INPUTS {
                let (call, from) = line
                    .rsplit_once(':')
                    .ok_or_else(|| error("write the call, a colon and where it reads".into()))?;
                let from = From::parse(from.trim()).ok_or_else(|| {
                    error(format!(
                        "\"{}\" is not one of {}",
                        from.trim(),
                        From::ALL.map(From::as_str).join(", ")
                    ))
                })?;
                let call = call.trim().trim_matches('`');
                let call = call.split('(').next().unwrap_or(call).trim();
                guide.inputs.push(Input {
                    call: call.to_string(),
                    from,
                });
                continue;
            }
            if section == CALLS {
                let (call, does) = line
                    .rsplit_once(": ")
                    .ok_or_else(|| error("write the call, a colon and what it does".into()))?;
                let does = Does::parse(does.trim()).ok_or_else(|| {
                    error(format!(
                        "\"{}\" is not in the list of what a call can do",
                        does.trim()
                    ))
                })?;
                guide.calls.push(Known {
                    call: call.trim().trim_matches('`').to_string(),
                    does,
                });
                continue;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| error("write the setting, a colon and its value".into()))?;
            let value = value.trim().trim_matches('`');
            let list = || -> Vec<String> {
                value
                    .split(',')
                    .map(|v| v.trim().trim_matches('`').trim_end_matches('/').to_string())
                    .filter(|v| !v.is_empty() && v != NONE)
                    .collect()
            };
            let one = || (!value.is_empty() && value != NONE).then(|| value.to_string());
            match key.trim() {
                FRAMEWORK => guide.framework = value.to_string(),
                PAGES => guide.pages = list(),
                CLOSED => guide.closed = list(),
                ROUTES => guide.routes = list(),
                ALWAYS => guide.always = list(),
                START => guide.start = one(),
                PATTERN => rule.pattern = one().unwrap_or_default(),
                LETTERS => {
                    rule.letters = Letters::ALL
                        .into_iter()
                        .find(|l| l.as_str() == value)
                        .ok_or_else(|| {
                            error(format!(
                                "\"{value}\" is not one of: {}",
                                Letters::ALL.map(Letters::as_str).join(", ")
                            ))
                        })?;
                }
                CLASS_ENDING => rule.class_ending = one().unwrap_or_default(),
                FUNCTION_START => rule.function_start = one().unwrap_or_default(),
                LEFT_OUT => guide.left_out = one(),
                HIDDEN => guide.hidden = list(),
                CATCH_ALL => guide.catch_all = one(),
                METHOD_ENDING => {
                    guide.method_ending = match value {
                        "yes" => true,
                        "no" | NONE => false,
                        _ => return Err(error("write yes or no".into())),
                    }
                }
                CHECKS => guide.checks = list(),
                other => {
                    return Err(error(format!(
                        "Orange does not know the setting \"{other}\""
                    )));
                }
            }
        }
        guide.rule = (!rule.pattern.is_empty()).then_some(rule);
        guide.about = about
            .join("\n")
            .replace(
                "This text is given to the model with every question about a page.",
                "",
            )
            .trim()
            .to_string();
        Ok(guide)
    }

    /// The part of a page folder a file is in: `admin` for
    /// `app/pages/admin/Users.php` in `app/pages`. None outside.
    pub fn folder_in_pages<'f>(&self, file: &'f str) -> Option<&'f str> {
        let base = self
            .pages
            .iter()
            .filter(|p| under(file, p))
            .min_by_key(|p| p.len())?;
        if base == file {
            return Some("");
        }
        let rest = if base == "." {
            file
        } else {
            &file[base.len() + 1..]
        };
        Some(rest.rsplit_once('/').map_or("", |(dir, _)| dir))
    }

    /// A visitor cannot open this file, or it holds functions and no page
    /// of its own.
    pub fn is_closed(&self, file: &str) -> bool {
        self.closed
            .iter()
            .chain(&self.pages)
            .chain(&self.routes)
            .chain(&self.always)
            .any(|p| under(file, p))
    }
}

/// `file` is `folder`, or in it at any depth. `.` is the project folder
/// itself without what is below it.
pub fn under(file: &str, folder: &str) -> bool {
    if folder == "." {
        return !file.contains('/');
    }
    file.strip_prefix(folder)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Names from the project or the model must not start a new line.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guide() -> Guide {
        Guide {
            framework: "Some framework 3".into(),
            about: "The first part of an address is the class.\nSecond line: with a colon.".into(),
            pages: vec!["app/pages".into()],
            closed: vec!["app/views".into(), "app/core".into()],
            routes: vec!["app/routes.php".into()],
            always: Vec::new(),
            rule: Some(AddressRule {
                pattern: "/{folder}/{class}/{function}/{arguments}".into(),
                letters: Letters::Dashes,
                class_ending: "Controller".into(),
                function_start: "action".into(),
            }),
            left_out: Some("index".into()),
            hidden: vec!["_".into()],
            catch_all: Some("_any".into()),
            method_ending: true,
            start: Some("Home::index".into()),
            inputs: vec![
                Input {
                    call: "$this->input->get".into(),
                    from: From::Query,
                },
                Input {
                    call: "Request::post".into(),
                    from: From::Form,
                },
            ],
            checks: vec!["Gate::login".into()],
            calls: vec![
                Known {
                    call: "$this->db->where".into(),
                    does: Does::Picks,
                },
                Known {
                    call: "DB::table()->get".into(),
                    does: Does::Query,
                },
            ],
        }
    }

    #[test]
    fn a_guide_is_the_same_after_writing_and_reading() {
        assert_eq!(Guide::parse(&guide().to_file()), Ok(guide()));
        let empty = Guide {
            framework: "none".into(),
            ..Guide::default()
        };
        assert_eq!(Guide::parse(&empty.to_file()), Ok(empty.clone()));
        assert!(empty.no_framework());
    }

    #[test]
    fn a_line_changed_by_hand_is_read_or_named() {
        let file = guide().to_file();
        let changed = file.replace(
            "- Request::post: form",
            "- Request::post(NAME): any\n- `$r->all()`: query",
        );
        let read = Guide::parse(&changed).expect("reads");
        assert_eq!(read.inputs[1].call, "Request::post");
        assert_eq!(read.inputs[1].from, From::Any);
        assert_eq!(read.inputs[2].call, "$r->all");

        let wrong = file.replace(": small with dashes", ": big");
        let error = Guide::parse(&wrong).expect_err("no such letters");
        assert!(
            error.to_string().contains("\"big\" is not one of"),
            "{error}"
        );
        assert_eq!(
            wrong.lines().nth(error.line - 1).map(|l| l.contains("big")),
            Some(true)
        );
        assert!(Guide::parse("- colour: red\n").is_err());
    }

    #[test]
    fn addresses_follow_the_rule() {
        let rule = guide().rule.expect("rule");
        assert_eq!(
            rule.address("Admin", "UserGroupController", "actionShowAll", &["id"]),
            "/admin/user-group/show-all/{id}"
        );
        assert_eq!(rule.address("", "HomeController", "", &[]), "/home");
        let plain = AddressRule {
            pattern: "/{class}/{arguments}/{function}".into(),
            letters: Letters::FirstSmall,
            ..AddressRule::default()
        };
        assert_eq!(
            plain.address("x", "UserList", "showAll", &["a", "b"]),
            "/userList/{a}/{b}/showAll"
        );
    }

    #[test]
    fn folders() {
        let g = guide();
        assert_eq!(g.folder_in_pages("app/pages/A.php"), Some(""));
        assert_eq!(g.folder_in_pages("app/pages/x/y/A.php"), Some("x/y"));
        assert_eq!(g.folder_in_pages("app/pages2/A.php"), None);
        assert!(g.is_closed("app/views/a/b.php") && g.is_closed("app/routes.php"));
        assert!(!g.is_closed("app/index.php"));
        assert!(under("a.php", ".") && !under("b/a.php", "."));
    }
}
