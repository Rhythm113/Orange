/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The php-plain pack: PHP with no framework, where each .php file under
 * the web root is an endpoint (PLAN 4.2, D5). It uses the grammar that
 * reads HTML with embedded PHP, because plain PHP pages are mostly that.
 */

use crate::{LangError, LanguagePack, ParsedFile, parse_with};

#[derive(Debug, Clone, Copy, Default)]
pub struct PhpPlain;

impl LanguagePack for PhpPlain {
    fn name(&self) -> &'static str {
        "php-plain"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["php"]
    }

    fn parse(&self, source: &[u8]) -> Result<ParsedFile, LangError> {
        let language: tree_sitter::Language = tree_sitter_php::LANGUAGE_PHP.into();
        parse_with(&language, "php", source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn php_parse_refuses_oversized_input() {
        let big = vec![b' '; crate::MAX_SOURCE_BYTES + 1];
        assert_eq!(
            PhpPlain.parse(&big).map(|_| ()),
            Err(LangError::TooLarge(crate::MAX_SOURCE_BYTES + 1))
        );
    }
}
