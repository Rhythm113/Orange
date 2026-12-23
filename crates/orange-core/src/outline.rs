/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * What a language says about a project without knowing any framework
 * (PLAN 8.13): its classes and functions, what each one calls, which
 * request values it reads by the means of the language itself, and the
 * texts and class names in it. A language pack fills it; the model's
 * answers are checked against it.
 */

use std::collections::BTreeMap;

use crate::plan::ParamIn;

/// Name of a file's code outside functions.
pub const TOP_LEVEL: &str = "<file>";
/// Name of a function without a name.
pub const CLOSURE: &str = "{closure}";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outline {
    pub classes: Vec<Class>,
    pub functions: Vec<Function>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Class {
    pub file: String,
    pub name: String,
    /// Last part of the parent's name.
    pub parent: Option<String>,
    pub line: u32,
    /// Class names of its properties, where the code declares them.
    pub types: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Function {
    pub file: String,
    /// Index into `classes`.
    pub class: Option<usize>,
    /// `TOP_LEVEL` for code outside functions, `CLOSURE` without a name.
    pub name: String,
    pub line: u32,
    /// Last line; `u32::MAX` for top-level code.
    pub end: u32,
    /// Code outside the class can call it.
    pub public: bool,
    pub args: Vec<Arg>,
    pub calls: Vec<Call>,
    pub reads: Vec<Read>,
    /// Texts written in the code, for the files and classes they name.
    pub texts: Vec<String>,
    /// Classes named in the code, last part only.
    pub names: Vec<String>,
    /// It has a condition, or ends the program. Code without one treats
    /// every visitor the same, so by itself it turns nobody away.
    pub decides: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arg {
    pub name: String,
    pub integer: bool,
    pub optional: bool,
    /// Class name, when declared.
    pub class: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Call {
    /// As written, without the arguments: `$this->input->get`.
    pub written: String,
    /// The function's own name: `get`.
    pub name: String,
    pub line: u32,
    /// The first argument, when it is a text.
    pub text: Option<String>,
    /// `text` is no argument but the key taken from the result, as in
    /// `$request->values()['name']`.
    pub key: bool,
    /// Something is done with the result.
    pub used: bool,
    /// The result is turned into a number.
    pub integer: bool,
}

/// A request value read by the means of the language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub name: String,
    pub location: ParamIn,
    /// The value may also come from the query (`$_REQUEST`).
    pub any: bool,
    pub line: u32,
    pub integer: bool,
}

impl Outline {
    /// `Class::function`, `function`, or the name of top-level code.
    pub fn label(&self, function: usize) -> String {
        let f = &self.functions[function];
        match f.class.and_then(|c| self.classes.get(c)) {
            Some(class) => format!("{}::{}", class.name, f.name),
            None => f.name.clone(),
        }
    }

    /// The file is named after the class.
    pub fn in_own_file(&self, class: usize) -> bool {
        let class = &self.classes[class];
        let file = class.file.rsplit('/').next().unwrap_or("");
        let stem = file.split('.').next().unwrap_or("");
        stem.eq_ignore_ascii_case(&class.name)
    }

    /// Adds another outline; indexes are shifted.
    pub fn extend(&mut self, other: Outline) {
        let offset = self.classes.len();
        self.classes.extend(other.classes);
        self.functions
            .extend(other.functions.into_iter().map(|mut f| {
                f.class = f.class.map(|c| c + offset);
                f
            }));
    }
}
