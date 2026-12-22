/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Developer tool: print the tree-sitter tree of a PHP file, one node per
 * line with its field name and line number. Used to write and debug the
 * lowering (PLAN 5.1); not part of the orange binary.
 *
 * usage: cargo run -p orange-lang --example sexp -- FILE.php
 */

use orange_lang::LanguagePack;
use orange_lang::php::PhpPlain;

fn main() {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: sexp FILE.php");
        std::process::exit(1);
    };
    let source = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            std::process::exit(1);
        }
    };
    let parsed = match PhpPlain.parse(&source) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("cannot parse {path}: {error}");
            std::process::exit(1);
        }
    };
    let mut cursor = parsed.tree.walk();
    let mut depth = 0usize;
    loop {
        let node = cursor.node();
        if node.is_named() {
            let field = cursor
                .field_name()
                .map(|f| format!("{f}: "))
                .unwrap_or_default();
            let text = if node.child_count() == 0 {
                format!(" {:?}", node.utf8_text(&source).unwrap_or("?"))
            } else {
                String::new()
            };
            println!(
                "{:>4} {}{}{}{}",
                node.start_position().row + 1,
                "  ".repeat(depth),
                field,
                node.kind(),
                text
            );
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
            depth -= 1;
        }
    }
}
