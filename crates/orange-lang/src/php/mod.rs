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

mod facts;
mod routes;

pub use routes::{FileRole, NotEndpoint};

use orange_core::ir::{Diagnostic, SourceFile};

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
                    all_facts.push(facts::lower(&file.path, &file.source, &parsed.tree));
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

        let (routes, roles, diagnostics) = routes::build(&all_facts, project);
        output.explain = explain(&output.files, &roles, &routes, project.web_root);
        output.routes = routes;
        output.diagnostics.extend(diagnostics);
        output.diagnostics.sort();
        output.diagnostics.dedup();
        (output, roles)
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
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use orange_core::ir::Route;
    use orange_core::plan::{HttpMethod, ParamIn};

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
        let files: Vec<ProjectFile> = files
            .iter()
            .map(|(path, source)| ProjectFile {
                path: path.to_string(),
                source: source.as_bytes().to_vec(),
            })
            .collect();
        let all_paths: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();
        let project = Project {
            files: &files,
            aux: &[],
            all_paths: &all_paths,
            web_root: "",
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
