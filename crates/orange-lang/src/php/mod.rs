/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The php-plain pack: PHP with no framework, where each .php file under
 * the web root is an endpoint unless D22 says otherwise (PLAN 4.2, D5).
 * It uses the grammar that reads HTML with embedded PHP, because plain PHP
 * pages are mostly that. `.inc` and `.phtml` files are parsed too, so
 * includes of them are followed (D26).
 */

mod catalogue;
mod facts;
mod mvc;
mod outline;
mod routes;

pub use routes::{FileRole, NotEndpoint};

use std::collections::BTreeSet;

use orange_core::ir::{Diagnostic, SourceFile};
use orange_core::outline::Outline;

use facts::{FileFacts, FwCx};

use crate::{LangError, LanguagePack, PackOutput, ParsedFile, Project, parse_with};

#[derive(Debug, Clone, Copy, Default)]
pub struct PhpPlain;

impl PhpPlain {
    /// Like `analyse`, and also says for every PHP file under the web
    /// root whether it is an endpoint and why not (for tests and, later,
    /// an explain option).
    pub fn analyse_with_roles(&self, project: &Project<'_>) -> (PackOutput, Vec<FileRole>) {
        let mut output = PackOutput::default();
        let mut all_facts = Vec::new();

        for file in project.files {
            match self.parse(&file.source) {
                Ok(parsed) => {
                    if let Some(line) = parsed.error_line {
                        output.diagnostics.push(Diagnostic::warning(
                            format!("{}:{line}", file.path),
                            "syntax error, the file was read in part",
                        ));
                    }
                    all_facts.push(facts::lower(&file.path, &file.source, &parsed.tree, None));
                    output.files.push(SourceFile {
                        path: file.path.clone(),
                        pack: self.name().to_string(),
                        error_line: parsed.error_line,
                    });
                }
                Err(error) => {
                    output.diagnostics.push(Diagnostic::warning(
                        file.path.clone(),
                        format!("skipped: {error}"),
                    ));
                }
            }
        }

        let built = routes::build(&all_facts, project);
        let roles = built.roles;
        output.explain = explain(&output.files, &roles, &built.routes, project.web_root);
        output.routes = built.routes;
        output.code_model = built.code_model;
        output.diagnostics.extend(built.diagnostics);
        output.diagnostics.sort();
        output.diagnostics.dedup();
        (output, roles)
    }
}

/// CodeIgniter 3, read through its profile (D62, D63).
#[derive(Debug, Clone, Copy, Default)]
pub struct PhpCodeIgniter;

impl LanguagePack for PhpCodeIgniter {
    fn name(&self) -> &'static str {
        "php-codeigniter3"
    }

    fn extensions(&self) -> &'static [&'static str] {
        PhpPlain.extensions()
    }

    fn is_framework(&self) -> bool {
        true
    }

    fn uses_web_root(&self) -> bool {
        true
    }

    fn parse(&self, source: &[u8]) -> Result<ParsedFile, LangError> {
        PhpPlain.parse(source)
    }

    fn analyse(&self, project: &Project<'_>) -> PackOutput {
        let mut output = PackOutput::default();
        let Some(app) = project.app else {
            return output;
        };
        let mut parsed = Vec::new();
        for file in project.files {
            match self.parse(&file.source) {
                Ok(result) => {
                    if let Some(line) = result.error_line {
                        output.diagnostics.push(Diagnostic::warning(
                            format!("{}:{line}", file.path),
                            "syntax error, the file was read in part",
                        ));
                    }
                    output.files.push(SourceFile {
                        path: file.path.clone(),
                        pack: self.name().to_string(),
                        error_line: result.error_line,
                    });
                    parsed.push((file, result.tree));
                }
                Err(error) => output.diagnostics.push(Diagnostic::warning(
                    file.path.clone(),
                    format!("skipped: {error}"),
                )),
            }
        }

        let fw = FwCx {
            app,
            address: address_of(app.base, project.web_root),
            rest_classes: rest_classes(&parsed, &app.profile.rest.base),
        };
        let mut facts: Vec<FileFacts> = parsed
            .iter()
            .map(|(file, tree)| facts::lower(&file.path, &file.source, tree, Some(&fw)))
            .collect();
        drop(parsed);
        let built = routes::build_app(&mut facts, project, &fw);
        output.explain = built.explain;
        output.routes = built.routes;
        output.code_model = built.code_model;
        output.diagnostics.extend(built.diagnostics);
        output.diagnostics.sort();
        output.diagnostics.dedup();
        output
    }
}

/// What an app folder adds to its addresses: `/shop` for an app in
/// `shop/`, nothing for one at the web root.
fn address_of(base: &str, web_root: &str) -> String {
    let below = if web_root.is_empty() {
        base
    } else {
        base.strip_prefix(web_root).unwrap_or(base)
    };
    match below.trim_matches('/') {
        "" => String::new(),
        dir => format!("/{dir}"),
    }
}

/// Classes that extend a REST base class, directly or not.
fn rest_classes(
    parsed: &[(&crate::ProjectFile, tree_sitter::Tree)],
    base: &[String],
) -> BTreeSet<String> {
    let heads: Vec<(String, String)> = parsed
        .iter()
        .flat_map(|(file, tree)| facts::class_heads(&file.source, tree))
        .collect();
    let mut out: BTreeSet<String> = base.iter().cloned().collect();
    loop {
        let before = out.len();
        for (class, parent) in &heads {
            if out.contains(parent) {
                out.insert(class.clone());
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// One verdict per parsed file, for `orange scan --explain`.
fn explain(
    files: &[SourceFile],
    roles: &[FileRole],
    routes: &[orange_core::ir::Route],
    web_root: &str,
) -> Vec<(String, String)> {
    files
        .iter()
        .map(|file| {
            let verdict = match roles.iter().find(|r| r.path == file.path) {
                Some(FileRole {
                    not_endpoint: Some(reason),
                    ..
                }) => format!("not an endpoint: {}", reason.as_str()),
                Some(_) => {
                    let methods: Vec<&str> = routes
                        .iter()
                        .filter(|r| r.handler.file == file.path)
                        .map(|r| r.method.as_str())
                        .collect();
                    format!("endpoint: {}", methods.join(", "))
                }
                None if !file.path.to_ascii_lowercase().ends_with(".php") => {
                    "not an endpoint: not a .php file (read for includes)".to_string()
                }
                None if !web_root.is_empty() && !file.path.starts_with(&format!("{web_root}/")) => {
                    "not an endpoint: outside the web root (read for includes)".to_string()
                }
                None => "not an endpoint".to_string(),
            };
            (file.path.clone(), verdict)
        })
        .collect()
}

impl LanguagePack for PhpPlain {
    fn name(&self) -> &'static str {
        "php-plain"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["php", "inc", "phtml"]
    }

    fn aux_file_names(&self) -> &'static [&'static str] {
        &[".htaccess"]
    }

    fn uses_web_root(&self) -> bool {
        true
    }

    fn parse(&self, source: &[u8]) -> Result<ParsedFile, LangError> {
        let language: tree_sitter::Language = tree_sitter_php::LANGUAGE_PHP.into();
        parse_with(&language, "php", source)
    }

    fn analyse(&self, project: &Project<'_>) -> PackOutput {
        self.analyse_with_roles(project).0
    }

    fn outline(&self, path: &str, source: &[u8]) -> Option<Outline> {
        let parsed = self.parse(source).ok()?;
        Some(outline::outline(path, source, parsed.tree.root_node()))
    }

    fn bodies(&self, source: &[u8]) -> Option<crate::taint::ir::Bodies> {
        let parsed = self.parse(source).ok()?;
        Some(facts::bodies(source, parsed.tree.root_node()))
    }

    fn catalogue(&self) -> Option<&'static dyn crate::taint::Catalogue> {
        Some(&catalogue::PhpCatalogue)
    }

    fn without_comments(&self, source: &[u8]) -> Option<Vec<u8>> {
        let parsed = self.parse(source).ok()?;
        Some(outline::without_comments(source, parsed.tree.root_node()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use orange_core::ir::Route;
    use orange_core::plan::{GuardKind, GuardScope, HttpMethod, ParamIn, SinkKind};

    use super::*;
    use crate::ProjectFile;

    const GOOD: &str =
        "<?php\nrequire 'inc/db.php';\n$id = $_GET['id'];\necho htmlspecialchars($id);\n";
    const BROKEN: &str = "<?php\n$id = $_GET['id'];\nfunction broken( {\n";

    #[test]
    fn php_parse_smoke() {
        let parsed = PhpPlain
            .parse(GOOD.as_bytes())
            .expect("the PHP grammar loads and parses");
        assert_eq!(parsed.error_line, None);
        let root = parsed.tree.root_node();
        assert_eq!(root.kind(), "program");
        let text = root.to_sexp();
        assert!(text.contains("subscript_expression"), "tree was: {text}");
        assert!(text.contains("echo_statement"), "tree was: {text}");
    }

    #[test]
    fn php_parse_error_is_reported_with_its_line() {
        let parsed = PhpPlain
            .parse(BROKEN.as_bytes())
            .expect("broken input still gives a tree");
        assert_eq!(parsed.error_line, Some(3));
    }

    #[test]
    fn php_parse_error_line_is_the_innermost_error() {
        /* tree-sitter wraps this file in an ERROR that starts at line 1;
         * PHP's own linter puts the first fault at line 15. Found on a
         * real project (PLAN 8.4). */
        const NESTED: &str = "<?php\n/**\n * Several PHP 8 member-syntax errors in one class.\n */\nclass Profile\n{\n    protected $sections = array('a', 'b');\n\n    public function __construct($config = array())\n    {\n        foreach ($this->sections as $section)\n        {\n            if ( ! isset($config[$section]))\n            {\n                $this->_compile_{$section} = TRUE;\n            }\n        }\n    }\n\n    public function run()\n    {\n        foreach ($this->sections as $section)\n        {\n            if ($this->_compile_{$section} !== FALSE)\n            {\n                $func = '_compile_'.$section;\n                $out = $this->{$func}();\n            }\n        }\n        return 1;\n    }\n\n    protected function show()\n    {\n        return $this->_compile_{'a'};\n    }\n}\n";
        let parsed = PhpPlain
            .parse(NESTED.as_bytes())
            .expect("broken input still gives a tree");
        let root = parsed.tree.root_node();
        assert!(
            root.is_error() && root.start_position().row == 0,
            "the whole tree is still one ERROR starting at line 1: {}",
            root.to_sexp()
        );
        assert_eq!(parsed.error_line, Some(15));
    }

    #[test]
    fn php_parse_refuses_oversized_input() {
        let big = vec![b' '; crate::MAX_SOURCE_BYTES + 1];
        assert_eq!(
            PhpPlain.parse(&big).map(|_| ()),
            Err(LangError::TooLarge(crate::MAX_SOURCE_BYTES + 1))
        );
    }

    /* A small project in memory: (path, source) pairs, web root "". */
    fn analyse(files: &[(&str, &str)]) -> (PackOutput, Vec<FileRole>) {
        analyse_with(files_in(files), &orange_core::config::Config::default())
    }

    fn files_in(files: &[(&str, &str)]) -> Vec<ProjectFile> {
        files
            .iter()
            .map(|(path, source)| ProjectFile {
                path: path.to_string(),
                source: source.as_bytes().to_vec(),
            })
            .collect()
    }

    fn analyse_with(
        files: Vec<ProjectFile>,
        config: &orange_core::config::Config,
    ) -> (PackOutput, Vec<FileRole>) {
        let all_paths: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();
        let project = Project {
            files: &files,
            aux: &[],
            all_paths: &all_paths,
            web_root: "",
            config,
            app: None,
        };
        PhpPlain.analyse_with_roles(&project)
    }

    fn route<'a>(output: &'a PackOutput, method: HttpMethod, path: &str) -> &'a Route {
        output
            .routes
            .iter()
            .find(|r| r.method == method && r.path == path)
            .unwrap_or_else(|| {
                panic!(
                    "no route {} {path}; routes: {:?}",
                    method.as_str(),
                    output.routes
                )
            })
    }

    fn names(route: &Route) -> Vec<(&str, ParamIn)> {
        route
            .params
            .iter()
            .map(|p| (p.name.as_str(), p.location))
            .collect()
    }

    #[test]
    fn array_map_dispatch_gives_values_and_hides_targets() {
        let (output, roles) = analyse(&[
            (
                "index.php",
                "<?php\n$page = $_GET['p'] ?? 'a';\n$routes = ['a' => 'pages/a.php', 'b' => 'pages/b.php'];\ninclude $routes[$page];\n",
            ),
            ("pages/a.php", "<?php echo $_GET['x'];\n"),
            ("pages/b.php", "<?php echo 'b';\n"),
        ]);
        let index = route(&output, HttpMethod::Get, "/index.php");
        let p = index
            .params
            .iter()
            .find(|p| p.name == "p")
            .expect("dispatch parameter");
        assert_eq!(p.values, ["a", "b"]);
        let x = index
            .params
            .iter()
            .find(|p| p.name == "x")
            .expect("target parameter");
        assert!(
            !x.required,
            "a parameter reached only through a dispatch branch is optional"
        );
        assert_eq!(output.routes.len(), 1, "routes: {:?}", output.routes);
        assert!(roles.iter().any(
            |r| r.path == "pages/a.php" && r.not_endpoint == Some(NotEndpoint::DispatchTarget)
        ));
    }

    #[test]
    fn allowlisted_dynamic_include_is_a_dispatch() {
        let (output, roles) = analyse(&[
            (
                "index.php",
                "<?php\n$page = $_GET['page'];\nif (!in_array($page, ['home', 'about'], true)) { exit; }\ninclude \"pages/$page.php\";\n",
            ),
            ("pages/home.php", "<?php echo 'home';\n"),
            ("pages/about.php", "<?php echo 'about';\n"),
        ]);
        let index = route(&output, HttpMethod::Get, "/index.php");
        assert_eq!(index.params[0].values, ["home", "about"]);
        assert!(output.diagnostics.is_empty(), "{:?}", output.diagnostics);
        assert_eq!(
            roles
                .iter()
                .filter(|r| r.not_endpoint == Some(NotEndpoint::DispatchTarget))
                .count(),
            2
        );
    }

    #[test]
    fn dynamic_include_from_input_is_a_warning() {
        let (output, _) = analyse(&[("index.php", "<?php\ninclude $_GET['page'] . '.php';\n")]);
        let warning = output
            .diagnostics
            .iter()
            .find(|d| d.at == "index.php:2")
            .expect("a warning on the include line");
        assert!(
            warning.message.contains("request parameter 'page'"),
            "{warning}"
        );
        assert_eq!(
            names(route(&output, HttpMethod::Get, "/index.php")),
            [("page", ParamIn::Query)]
        );
    }

    #[test]
    fn unresolved_include_is_a_warning_and_the_scan_goes_on() {
        let (output, _) =
            analyse(&[("a.php", "<?php\nrequire 'missing.php';\necho $_GET['x'];\n")]);
        assert!(
            output
                .diagnostics
                .iter()
                .any(|d| d.at == "a.php:2" && d.message.contains("missing.php"))
        );
        assert_eq!(
            names(route(&output, HttpMethod::Get, "/a.php")),
            [("x", ParamIn::Query)]
        );
    }

    #[test]
    fn negative_check_without_exit_is_not_a_guard() {
        let (output, _) = analyse(&[(
            "a.php",
            "<?php\nif ($_SERVER['REQUEST_METHOD'] != 'POST') { echo 'form'; } else { save($_POST['n']); }\n",
        )]);
        let methods: Vec<HttpMethod> = output.routes.iter().map(|r| r.method).collect();
        assert_eq!(
            methods,
            [HttpMethod::Get, HttpMethod::Post],
            "no guard: GET, plus POST for the $_POST read"
        );
    }

    #[test]
    fn method_alias_and_in_array_guard() {
        let (output, _) = analyse(&[(
            "a.php",
            "<?php\n$m = strtoupper($_SERVER['REQUEST_METHOD']);\nif (!in_array($m, ['PUT', 'PATCH'])) { die('no'); }\n$d = json_decode(file_get_contents('php://input'));\necho $d->name;\n",
        )]);
        let methods: Vec<HttpMethod> = output.routes.iter().map(|r| r.method).collect();
        assert_eq!(methods, [HttpMethod::Put, HttpMethod::Patch]);
        let put = route(&output, HttpMethod::Put, "/a.php");
        assert_eq!(names(put), [("name", ParamIn::Json)]);
        assert_eq!(
            put.body.as_ref().map(|b| b.content_type.as_str()),
            Some("application/json")
        );
    }

    #[test]
    fn guards_and_libraries_are_not_endpoints() {
        let (output, roles) = analyse(&[
            (
                "guard1.php",
                "<?php\ndefined('APP') or die('no');\necho $_GET['a'];\n",
            ),
            (
                "guard2.php",
                "<?php\nif (basename(__FILE__) == basename($_SERVER['PHP_SELF'])) { exit; }\necho 1;\n",
            ),
            (
                "lib.php",
                "<?php\nfunction f() { return 1; }\nconst X = 2;\n",
            ),
            (
                "page.php",
                "<?php\nrequire __DIR__ . '/lib.php';\necho f();\n",
            ),
        ]);
        let role = |p: &str| {
            roles
                .iter()
                .find(|r| r.path == p)
                .and_then(|r| r.not_endpoint)
        };
        assert_eq!(role("guard1.php"), Some(NotEndpoint::DirectAccessGuard));
        assert_eq!(role("guard2.php"), Some(NotEndpoint::DirectAccessGuard));
        assert_eq!(
            role("lib.php"),
            Some(NotEndpoint::Partial),
            "included and reads nothing itself"
        );
        assert_eq!(role("page.php"), None);
        assert_eq!(output.routes.len(), 1);
    }

    #[test]
    fn whole_array_reads_are_request_input() {
        /* Found on a real project (PLAN 8.4): an included page that echoes
         * every POST field was judged a partial because it reads $_POST
         * as a whole and names no key. */
        let (output, roles) = analyse(&[
            ("sample.php", "<?php\ninclude 'posted.php';\n"),
            (
                "posted.php",
                "<?php\nif (!empty($_POST)) {\n  foreach ($_POST as $key => $value) {\n    echo $value;\n  }\n}\n",
            ),
            (
                "lib.php",
                "<?php\nfunction all() { return array_keys($_GET); }\n",
            ),
            ("uses_lib.php", "<?php\nrequire 'lib.php';\n$k = all();\n"),
        ]);
        let role = |p: &str| {
            roles
                .iter()
                .find(|r| r.path == p)
                .and_then(|r| r.not_endpoint)
        };
        assert_eq!(
            role("posted.php"),
            None,
            "it reads request input itself, so it is an endpoint"
        );
        let methods: Vec<HttpMethod> = output
            .routes
            .iter()
            .filter(|r| r.path == "/posted.php")
            .map(|r| r.method)
            .collect();
        assert_eq!(
            methods,
            [HttpMethod::Get, HttpMethod::Post],
            "a whole $_POST read means POST"
        );
        let post = route(&output, HttpMethod::Post, "/posted.php");
        assert!(post.params.is_empty(), "no parameter name is known");
        assert_eq!(
            post.body
                .as_ref()
                .map(|b| (b.content_type.as_str(), b.fields.len())),
            Some(("application/x-www-form-urlencoded", 0))
        );
        assert_eq!(
            role("uses_lib.php"),
            None,
            "a whole $_GET read through a function is input, not a library file"
        );
        assert!(
            output.diagnostics.iter().any(|d| d.at == "posted.php:3"),
            "{:?}",
            output.diagnostics
        );
    }

    /// (kind, roles, enforced, scope) of a route's guards.
    fn guards_of(route: &Route) -> Vec<(GuardKind, Vec<String>, bool, GuardScope)> {
        route
            .guards
            .iter()
            .map(|g| (g.kind, g.roles.clone(), g.enforced, g.scope))
            .collect()
    }

    const G: &str = "<?php\nfunction check() { if (empty($_SESSION['uid'])) { exit; } }\nfunction remove_all() { unlink('e'); }\nfunction logged() { return isset($_SESSION['user']); }\n";

    #[test]
    fn guard_recognition() {
        /* AC2.2: D42, positive and negative. */
        let (output, _) = analyse(&[
            ("g.php", G),
            (
                "authn.php",
                "<?php\nif (empty($_SESSION['uid'])) { header('Location: /login.php'); exit; }\necho 1;\n",
            ),
            (
                "role.php",
                "<?php\nif ($_SESSION['role'] !== 'editor') { http_response_code(403); exit; }\necho 1;\n",
            ),
            (
                "flag.php",
                "<?php\nif (empty($_SESSION['is_admin'])) { exit; }\necho 1;\n",
            ),
            (
                "inarray.php",
                "<?php\nif (!in_array($_SESSION['role'], ['b', 'a'])) { die(); }\necho 1;\n",
            ),
            (
                "key.php",
                "<?php\nif ($_GET['token'] !== API_TOKEN) { http_response_code(401); exit; }\necho 1;\n",
            ),
            (
                "loose.php",
                "<?php\nif (!isset($_SESSION['uid'])) { header('Location: login.php'); }\necho 1;\n",
            ),
            (
                "unknown.php",
                "<?php\nif (!acl_check()) { http_response_code(403); exit; }\necho 1;\n",
            ),
            ("viafn.php", "<?php\nrequire 'g.php';\ncheck();\necho 1;\n"),
            (
                "guard_inc.php",
                "<?php\nif (empty($_SESSION['uid'])) { exit; }\n",
            ),
            ("viainc.php", "<?php\nrequire 'guard_inc.php';\necho 1;\n"),
            (
                "pred.php",
                "<?php\nrequire 'g.php';\nif (!logged()) { exit; }\necho 1;\n",
            ),
            (
                "notfound.php",
                "<?php\n$r = find($_GET['id']);\nif (!$r) { http_response_code(404); exit; }\necho $r;\n",
            ),
            (
                "method.php",
                "<?php\nif ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(403); exit; }\necho 1;\n",
            ),
            (
                "valid.php",
                "<?php\nif (!is_numeric($_GET['n'])) { http_response_code(400); exit; }\necho 1;\n",
            ),
            (
                "cart.php",
                "<?php\nif (empty($_SESSION['cart'])) { $cart = []; }\necho 1;\n",
            ),
        ]);
        let entry = GuardScope::HandlerEntry;
        let get = |path: &str| guards_of(route(&output, HttpMethod::Get, path));
        let s = |v: &[&str]| v.iter().map(|r| r.to_string()).collect::<Vec<_>>();
        assert_eq!(get("/authn.php"), [(GuardKind::Authn, s(&[]), true, entry)]);
        assert_eq!(
            get("/role.php"),
            [(GuardKind::Role, s(&["editor"]), true, entry)]
        );
        assert_eq!(
            get("/flag.php"),
            [(GuardKind::Role, s(&["admin"]), true, entry)]
        );
        assert_eq!(
            get("/inarray.php"),
            [(GuardKind::Role, s(&["a", "b"]), true, entry)]
        );
        assert_eq!(
            get("/key.php"),
            [(GuardKind::ApiKey, s(&["api_key:token"]), true, entry)]
        );
        assert_eq!(
            get("/loose.php"),
            [(GuardKind::Authn, s(&[]), false, entry)],
            "redirect without exit"
        );
        assert_eq!(
            get("/unknown.php"),
            [(GuardKind::Unknown, s(&[]), true, entry)]
        );
        assert_eq!(
            get("/viafn.php"),
            [(GuardKind::Authn, s(&[]), true, entry)],
            "through a function"
        );
        assert_eq!(
            get("/viainc.php"),
            [(GuardKind::Authn, s(&[]), true, entry)],
            "through an include"
        );
        assert_eq!(
            get("/pred.php"),
            [(GuardKind::Authn, s(&[]), true, entry)],
            "through a predicate function"
        );
        let via = &route(&output, HttpMethod::Get, "/viafn.php").guards[0];
        assert_eq!(via.at.to_string(), "g.php:2");
        assert_eq!(via.via, "check() called at viafn.php:3");
        for path in ["/notfound.php", "/method.php", "/valid.php", "/cart.php"] {
            let found: Vec<_> = output
                .routes
                .iter()
                .filter(|r| r.path == path)
                .flat_map(|r| r.guards.iter())
                .collect();
            assert!(found.is_empty(), "{path} has no guard: {found:?}");
        }
    }

    #[test]
    fn guard_dominance() {
        /* AC2.3: D41. A sink's guarded_by lists the guards that run before
         * it on every path. */
        let (output, _) = analyse(&[
            ("g.php", G),
            (
                "before.php",
                "<?php\nrequire 'g.php';\ncheck();\nunlink($_GET['f']);\n",
            ),
            (
                "after.php",
                "<?php\nrequire 'g.php';\nunlink($_GET['f']);\ncheck();\n",
            ),
            (
                "branch.php",
                "<?php\nrequire 'g.php';\nif ($_GET['a'] == 'x') { check(); unlink('a'); }\nunlink('b');\n",
            ),
            (
                "method.php",
                "<?php\nrequire 'g.php';\nif ($_SERVER['REQUEST_METHOD'] === 'POST') { check(); }\nunlink('c');\necho 1;\n",
            ),
            (
                "loop.php",
                "<?php\nrequire 'g.php';\nforeach ($_GET as $k => $v) { check(); }\nunlink('d');\n",
            ),
            (
                "callee.php",
                "<?php\nrequire 'g.php';\ncheck();\nremove_all();\necho 1;\n",
            ),
        ]);
        let sink_guarded = |method: HttpMethod, path: &str, line: u32| -> bool {
            let r = route(&output, method, path);
            let sink = r
                .sinks
                .iter()
                .find(|s| s.at.line() == line)
                .unwrap_or_else(|| panic!("no sink at line {line} of {path}: {:?}", r.sinks));
            !sink.guarded_by.is_empty()
        };
        assert!(
            sink_guarded(HttpMethod::Get, "/before.php", 4),
            "guard before protects"
        );
        assert!(
            !sink_guarded(HttpMethod::Get, "/after.php", 3),
            "guard after does not"
        );
        assert_eq!(
            route(&output, HttpMethod::Get, "/after.php").guards[0].scope,
            GuardScope::HandlerEntry
        );
        assert!(
            sink_guarded(HttpMethod::Get, "/branch.php", 3),
            "inside the branch, after the guard"
        );
        assert!(
            !sink_guarded(HttpMethod::Get, "/branch.php", 4),
            "after the branch"
        );
        assert_eq!(
            route(&output, HttpMethod::Get, "/branch.php").guards[0].scope,
            GuardScope::Branch
        );
        assert!(
            sink_guarded(HttpMethod::Post, "/method.php", 4),
            "a POST branch guard covers the rest for POST"
        );
        assert!(
            !sink_guarded(HttpMethod::Get, "/method.php", 4),
            "but not for GET"
        );
        assert!(
            route(&output, HttpMethod::Get, "/method.php")
                .guards
                .is_empty()
        );
        assert!(
            !sink_guarded(HttpMethod::Get, "/loop.php", 4),
            "a guard in a loop body does not cover what follows"
        );
        let callee = route(&output, HttpMethod::Get, "/callee.php");
        let remove = callee
            .sinks
            .iter()
            .find(|s| s.at.to_string() == "g.php:3")
            .expect("sink in remove_all()");
        assert_eq!(remove.function, "remove_all");
        assert!(
            !remove.guarded_by.is_empty(),
            "the guard covers what a later call does"
        );
        assert!(remove.state_changing);
    }

    /// The flows of a one-file project `a.php` for one method, as
    /// (sink, param, context, covered). The PHP snippets in these tests
    /// never pass a request value straight into eval(), system() or
    /// include: antivirus engines flag that shape as a web shell (one
    /// quarantined this file once). A variable in between gives the engine
    /// the same flow.
    fn flows(method: HttpMethod, source: &str) -> Vec<(SinkKind, String, String, bool)> {
        let (output, _) = analyse(&[("a.php", source)]);
        output
            .routes
            .iter()
            .filter(|r| r.method == method)
            .flat_map(|r| r.flows.iter())
            .filter(|f| f.injectable)
            .map(|f| (f.sink, f.param.clone(), f.context.clone(), f.covered))
            .collect()
    }

    fn one(
        sink: SinkKind,
        param: &str,
        context: &str,
        covered: bool,
    ) -> Vec<(SinkKind, String, String, bool)> {
        vec![(sink, param.to_string(), context.to_string(), covered)]
    }

    #[test]
    fn taint_rules_positive_and_negative() {
        /* AC3.4: one case per sink class (D54), positive and negative. */
        let g = HttpMethod::Get;
        let q = "<?php\n$db = 1;\n";
        assert_eq!(
            flows(
                g,
                &format!(
                    "{q}mysqli_query($db, \"SELECT * FROM t WHERE a = '\" . $_GET['a'] . \"'\");\n"
                )
            ),
            one(SinkKind::Sql, "a", "sql_string", false)
        );
        assert_eq!(
            flows(
                g,
                &format!("{q}mysqli_query($db, 'SELECT * FROM t WHERE a = ' . $_GET['a']);\n")
            ),
            one(SinkKind::Sql, "a", "sql_numeric", false)
        );
        assert_eq!(
            flows(
                g,
                &format!(
                    "{q}mysqli_query($db, 'SELECT * FROM t WHERE a = ' . (int) $_GET['a']);\n"
                )
            ),
            one(SinkKind::Sql, "a", "sql_numeric", true)
        );
        assert!(
            flows(g, &format!("{q}$s = mysqli_prepare($db, 'SELECT * FROM t WHERE a = ?');\nmysqli_stmt_bind_param($s, 's', $_GET['a']);\n")).is_empty(),
            "bound parameters are not a sql sink"
        );
        assert_eq!(
            flows(g, "<?php\necho $_GET['a'];\n"),
            one(SinkKind::HtmlOutput, "a", "html_body", false)
        );
        assert_eq!(
            flows(g, "<?php\necho htmlspecialchars($_GET['a']);\n"),
            one(SinkKind::HtmlOutput, "a", "html_body", true)
        );
        assert_eq!(
            flows(
                g,
                "<?php\n$d = $_GET['d'];\n$cmd = 'ls ' . $d;\nshell_exec($cmd);\n"
            ),
            one(SinkKind::Command, "d", "shell", false)
        );
        assert_eq!(
            flows(
                g,
                "<?php\n$d = escapeshellarg($_GET['d']);\n$cmd = 'ls ' . $d;\nshell_exec($cmd);\n"
            ),
            one(SinkKind::Command, "d", "shell", true)
        );
        assert_eq!(
            flows(
                g,
                "<?php\n$c = $_GET['c'];\n$code = 'return ' . $c . ';';\n$r = eval($code);\n"
            ),
            one(SinkKind::CodeEval, "c", "code", false)
        );
        assert_eq!(
            flows(g, "<?php\nreadfile('/srv/' . $_GET['f']);\n"),
            one(SinkKind::FileRead, "f", "path", false)
        );
        assert_eq!(
            flows(g, "<?php\nreadfile('/srv/' . basename($_GET['f']));\n"),
            one(SinkKind::FileRead, "f", "path", true)
        );
        assert_eq!(
            flows(
                g,
                "<?php\n$p = $_GET['p'];\n$file = 'pages/' . $p . '.txt';\ninclude $file;\n"
            ),
            one(SinkKind::FileInclude, "p", "path", false)
        );
        assert_eq!(
            flows(g, "<?php\n$o = unserialize($_COOKIE['c']);\n"),
            one(SinkKind::Deserialize, "c", "serialized", false)
        );
        assert_eq!(
            flows(
                g,
                "<?php\n$o = unserialize($_COOKIE['c'], ['allowed_classes' => false]);\n"
            ),
            one(SinkKind::Deserialize, "c", "serialized", true)
        );
        assert_eq!(
            flows(g, "<?php\nheader('Location: ' . $_GET['u']);\n"),
            one(SinkKind::Redirect, "u", "url", false)
        );
        assert_eq!(
            flows(g, "<?php\nheader('Location: /page?u=' . $_GET['u']);\n"),
            one(SinkKind::Redirect, "u", "url", true),
            "a fixed path is not an open redirect"
        );
        /* CTX: the encoding does not fit an href; it fits a value attribute. */
        let (output, _) = analyse(&[(
            "a.php",
            "<?php\necho '<a href=\"' . htmlspecialchars($_GET['u']) . '\">x</a>';\n",
        )]);
        let flow = &route(&output, g, "/a.php").flows[0];
        assert_eq!((flow.context.as_str(), flow.covered), ("url_attr", false));
        assert_eq!(flow.sanitizers, ["html_encode"]);
        assert_eq!(
            flows(
                g,
                "<?php ?>\n<input value=\"<?= htmlspecialchars($_GET['v']) ?>\">\n"
            ),
            one(SinkKind::HtmlOutput, "v", "html_attr", true)
        );
        assert_eq!(
            flows(
                g,
                "<?php ?>\n<script>var x = <?= htmlspecialchars($_GET['v']) ?>;</script>\n"
            ),
            one(SinkKind::HtmlOutput, "v", "js", false)
        );
    }

    #[test]
    fn taint_sanitizers() {
        /* AC3.4: each sanitizer of D53, in a context it covers and, where
         * there is one, in a context it does not. */
        let g = HttpMethod::Get;
        let covered = |src: &str| {
            let found = flows(g, src);
            !found.is_empty() && found.iter().all(|f| f.3)
        };
        assert!(
            flows(g, "<?php\necho intval($_GET['a']);\n").is_empty(),
            "intval gives a clean number"
        );
        assert!(covered("<?php\necho (int) $_GET['a'];\n"));
        assert!(covered("<?php\necho (float) $_GET['a'];\n"));
        assert!(covered(
            "<?php\n$a = filter_var($_GET['a'], FILTER_VALIDATE_INT);\necho $a;\n"
        ));
        assert!(covered(
            "<?php\n$a = filter_input(INPUT_GET, 'a', FILTER_VALIDATE_INT);\necho $a;\n"
        ));
        assert!(covered(
            "<?php\n$a = $_GET['a'];\nif (!is_numeric($a)) { exit; }\necho $a;\n"
        ));
        assert!(covered(
            "<?php\n$a = $_GET['a'];\nif (!ctype_digit($a)) { exit; }\necho $a;\n"
        ));
        assert!(covered(
            "<?php\n$a = $_GET['a'];\nif (!in_array($a, ['x', 'y'])) { exit; }\necho $a;\n"
        ));
        assert!(
            !covered("<?php\n$a = $_GET['a'];\nif (!is_numeric($a)) { echo 'bad'; }\necho $a;\n"),
            "a check that does not end the request proves nothing"
        );
        assert!(covered("<?php\necho htmlentities($_GET['a']);\n"));
        assert!(covered(
            "<?php\n$db = 1;\nmysqli_query($db, \"SELECT 1 FROM t WHERE a = '\" . mysqli_real_escape_string($db, $_GET['a']) . \"'\");\n"
        ));
        assert!(
            !covered(
                "<?php\n$db = 1;\nmysqli_query($db, 'SELECT 1 FROM t WHERE a = ' . mysqli_real_escape_string($db, $_GET['a']));\n"
            ),
            "escaping does not cover a number"
        );
        assert!(covered(
            "<?php\n$db = 1;\nmysqli_query($db, \"SELECT 1 FROM t WHERE a = '\" . addslashes($_GET['a']) . \"'\");\n"
        ));
        assert!(covered(
            "<?php\necho '<a href=\"/x?q=' . urlencode($_GET['q']) . '\">x</a>';\n"
        ));
        assert!(
            !covered("<?php\n$d = basename($_GET['d']);\nshell_exec('ls ' . $d);\n"),
            "basename is no shell quoting"
        );
    }

    #[test]
    fn taint_flow_sensitivity_and_summaries() {
        /* D52: reassignment, branches, ended branches, loops, functions,
         * includes, content type, method branches. */
        let g = HttpMethod::Get;
        assert!(flows(g, "<?php\n$a = $_GET['a'];\n$a = 'x';\necho $a;\n").is_empty());
        assert_eq!(
            flows(g, "<?php\nif (rand()) { $a = $_GET['a']; }\necho $a;\n").len(),
            1
        );
        assert!(
            flows(
                g,
                "<?php\nif (rand()) { $a = $_GET['a']; exit; }\necho $a ?? '';\n"
            )
            .is_empty()
        );
        assert_eq!(
            flows(
                g,
                "<?php\nforeach ([1] as $i) { $s .= $_GET['a']; }\necho $s;\n"
            )
            .len(),
            1
        );
        assert_eq!(
            flows(
                g,
                "<?php\nfunction f($x) { return trim($x); }\necho f($_GET['a']);\n"
            )
            .len(),
            1
        );
        assert!(
            flows(
                g,
                "<?php\nfunction e($x) { return htmlspecialchars($x); }\necho e($_GET['a']);\n"
            )
            .iter()
            .all(|f| f.3)
        );
        let (output, _) = analyse(&[(
            "a.php",
            "<?php\nfunction q($db, $v) { mysqli_query($db, \"SELECT 1 FROM t WHERE b = '\" . $v . \"'\"); }\nq(1, $_GET['b']);\n",
        )]);
        let flow = &route(&output, g, "/a.php").flows[0];
        assert_eq!((flow.function.as_str(), flow.at.line()), ("q", 2));
        assert!(flow.hops.iter().any(|(_, note)| note == "passed to q()"));
        assert!(
            flows(
                g,
                "<?php\nheader('Content-Type: application/json');\necho $_GET['a'];\n"
            )
            .is_empty(),
            "not HTML"
        );
        let (output, _) = analyse(&[
            ("a.php", "<?php\n$m = $_GET['m'];\nrequire 'b.php';\n"),
            ("b.php", "<?php\nreadfile('/srv/' . $m);\n"),
        ]);
        let flow = &route(&output, g, "/a.php").flows[0];
        assert_eq!(
            (flow.param.as_str(), flow.at.to_string().as_str()),
            ("m", "b.php:2"),
            "includes share the scope"
        );
        let post_only = "<?php\nif ($_SERVER['REQUEST_METHOD'] === 'POST') { echo $_POST['n']; }\n";
        assert!(
            flows(HttpMethod::Get, post_only).is_empty(),
            "a POST-only branch gives its flows to POST only"
        );
        assert_eq!(
            flows(HttpMethod::Post, post_only),
            one(SinkKind::HtmlOutput, "n", "html_body", false)
        );
    }

    #[test]
    fn taint_unresolved_any_name_and_lookups() {
        /* AC3.5 and D56. */
        let (output, _) = analyse(&[("a.php", "<?php\necho my_filter($_GET['a']);\n")]);
        let flow = &route(&output, HttpMethod::Get, "/a.php").flows[0];
        assert_eq!(
            flow.unresolved.as_deref(),
            Some("my_filter"),
            "an undefined function is unresolved"
        );
        let (output, _) = analyse(&[("a.php", "<?php\necho trim($_GET['a']);\n")]);
        assert_eq!(
            route(&output, HttpMethod::Get, "/a.php").flows[0].unresolved,
            None,
            "a PHP built-in is not"
        );
        assert_eq!(
            flows(
                HttpMethod::Get,
                "<?php\nforeach ($_GET as $k => $v) { echo $v; }\n"
            ),
            one(SinkKind::HtmlOutput, "*", "html_body", false)
        );
        let lookups = |src: &str| -> Vec<(String, bool)> {
            let (output, _) = analyse(&[("a.php", src)]);
            route(&output, HttpMethod::Get, "/a.php")
                .flows
                .iter()
                .filter(|f| f.lookup)
                .map(|f| (f.param.clone(), f.owner_filter))
                .collect()
        };
        assert_eq!(
            lookups("<?php\nmysqli_stmt_bind_param($s, 'i', $_GET['id']);\necho 1;\n"),
            [("id".to_string(), false)]
        );
        assert_eq!(
            lookups(
                "<?php\nmysqli_stmt_bind_param($s, 'ii', $_GET['id'], $_SESSION['uid']);\necho 1;\n"
            ),
            [("id".to_string(), true)],
            "a session value in the same call is an owner filter"
        );
    }

    #[test]
    fn functions_resolve_case_insensitively_and_prefer_included_files() {
        let (output, _) = analyse(&[
            ("a.php", "<?php\nrequire 'lib1.php';\necho Helper();\n"),
            (
                "lib1.php",
                "<?php\nfunction helper() { return $_COOKIE['c1']; }\n",
            ),
            (
                "lib2.php",
                "<?php\nfunction helper() { return $_COOKIE['c2']; }\n",
            ),
        ]);
        assert_eq!(
            names(route(&output, HttpMethod::Get, "/a.php")),
            [("c1", ParamIn::Cookie)]
        );
    }
}
