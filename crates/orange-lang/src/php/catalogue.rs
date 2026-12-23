/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The PHP catalogue for the taint engine (D53, D54, D56): which functions
 * and methods are sinks, sanitizers, output, lookups, or plain built-ins.
 * A name that is none of these, not a PHP built-in and not defined in the
 * project is `Unknown`: a function Orange cannot see into, which makes a
 * finding through it unresolved (PLAN 5.7).
 *
 * `builtins.txt` is generated from PHP 8.4 with no extension loaded
 * (`php -n`, 912 names); the extension prefixes below cover the common
 * extensions that list does not have.
 */

use std::collections::HashSet;
use std::sync::OnceLock;

use orange_core::plan::SinkKind;

use crate::taint::engine::{CallKind, Catalogue, SinkArg};
use crate::taint::ir::Sanitizer;

const BUILTINS: &str = include_str!("builtins.txt");

/// Extension function prefixes not in the generated list.
const EXTENSION_PREFIXES: [&str; 22] = [
    "mysqli_",
    "mysql_",
    "pg_",
    "sqlite_",
    "odbc_",
    "mssql_",
    "oci_",
    "curl_",
    "mb_",
    "iconv",
    "image",
    "openssl_",
    "sodium_",
    "xml",
    "simplexml_",
    "dom_",
    "libxml_",
    "intl",
    "grapheme_",
    "gz",
    "zip_",
    "exif_",
];

fn builtins() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        BUILTINS
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    })
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PhpCatalogue;

impl Catalogue for PhpCatalogue {
    fn function(&self, name: &str) -> CallKind {
        use CallKind::*;
        match name {
            /* Sanitizers (D53). */
            "htmlspecialchars" | "htmlentities" | "strip_tags" => Sanitize(Sanitizer::Html, 0),
            "mysqli_real_escape_string" | "mysqli_escape_string" => {
                Sanitize(Sanitizer::SqlEscape, 1)
            }
            "addslashes" | "pg_escape_string" | "pg_escape_literal" | "sqlite_escape_string" => {
                Sanitize(Sanitizer::SqlEscape, 0)
            }
            "escapeshellarg" => Sanitize(Sanitizer::Shell, 0),
            "basename" => Sanitize(Sanitizer::Path, 0),
            "urlencode" | "rawurlencode" | "http_build_query" => Sanitize(Sanitizer::Url, 0),
            "<no_objects>" => Sanitize(Sanitizer::NoObjects, 0),
            "intval" | "floatval" | "boolval" | "abs" | "round" | "floor" | "ceil"
            | "number_format" | "count" | "sizeof" | "strlen" | "mb_strlen" | "md5" | "sha1"
            | "hash" | "crc32" | "password_hash" | "password_verify" | "bin2hex" | "time"
            | "date" | "mt_rand" | "rand" | "random_int" | "uniqid" | "microtime"
            | "is_numeric" | "isset" | "empty" | "in_array" | "array_key_exists"
            | "ctype_digit" | "preg_match" | "strcmp" | "hash_equals" | "mysqli_num_rows"
            | "mysqli_insert_id" => Clean,
            /* Sinks (D54). */
            "mysqli_query" | "mysqli_real_query" | "mysqli_multi_query" | "mysqli_prepare"
            | "odbc_exec" => Sink(SinkKind::Sql, SinkArg::Index(1)),
            "pg_query" | "pg_prepare" | "pg_send_query" => Sink(SinkKind::Sql, SinkArg::Last),
            "mysql_query" | "sqlite_query" | "sqlite_exec" | "mssql_query" => {
                Sink(SinkKind::Sql, SinkArg::Index(0))
            }
            "exec" | "system" | "passthru" | "shell_exec" | "popen" | "proc_open"
            | "pcntl_exec" => Sink(SinkKind::Command, SinkArg::Index(0)),
            "eval" | "assert" => Sink(SinkKind::CodeEval, SinkArg::Index(0)),
            "create_function" => Sink(SinkKind::CodeEval, SinkArg::Index(1)),
            "file_get_contents"
            | "readfile"
            | "file"
            | "fopen"
            | "show_source"
            | "highlight_file"
            | "parse_ini_file"
            | "simplexml_load_file" => Sink(SinkKind::FileRead, SinkArg::Index(0)),
            "file_put_contents" | "unlink" | "mkdir" | "rmdir" | "touch" | "chmod" => {
                Sink(SinkKind::FileWrite, SinkArg::Index(0))
            }
            "rename" | "copy" | "symlink" | "link" => Sink(SinkKind::FileWrite, SinkArg::From(0)),
            "move_uploaded_file" => Sink(SinkKind::FileWrite, SinkArg::Index(1)),
            "<include>" => Sink(SinkKind::FileInclude, SinkArg::Index(0)),
            "unserialize" => Sink(SinkKind::Deserialize, SinkArg::Index(0)),
            "header" => Header,
            "extract" => Spread,
            "printf" | "vprintf" | "var_dump" => Output(SinkArg::From(0)),
            "print_r" => Output(SinkArg::Index(0)),
            /* Lookups (D56). */
            "mysqli_stmt_bind_param" => Lookup(SinkArg::From(2)),
            other
                if builtins().contains(other)
                    || EXTENSION_PREFIXES.iter().any(|p| other.starts_with(p)) =>
            {
                Propagate
            }
            _ => Unknown,
        }
    }

    fn method(&self, name: &str) -> CallKind {
        match name {
            /* Some take the bound values as well. */
            "query" => CallKind::Query,
            "exec" | "prepare" | "multi_query" | "real_query" => {
                CallKind::Sink(SinkKind::Sql, SinkArg::Index(0))
            }
            "real_escape_string" | "escape_string" => CallKind::Sanitize(Sanitizer::SqlEscape, 0),
            "quote" => CallKind::Sanitize(Sanitizer::SqlQuote, 0),
            "execute" | "bind_param" | "bindparam" | "bindvalue" => {
                CallKind::Lookup(SinkArg::From(0))
            }
            /* Methods are not followed (D24): their results carry their
             * receiver and arguments. */
            _ => CallKind::Propagate,
        }
    }

    /// Of the database classes, exceptions, dates and closures of PHP.
    fn knows_method(&self, name: &str) -> bool {
        self.method(name) != CallKind::Propagate
            || matches!(
                name,
                "fetch"
                    | "fetchall"
                    | "fetchcolumn"
                    | "fetchobject"
                    | "fetch_assoc"
                    | "fetch_array"
                    | "fetch_all"
                    | "fetch_object"
                    | "fetch_row"
                    | "rowcount"
                    | "lastinsertid"
                    | "setattribute"
                    | "begintransaction"
                    | "commit"
                    | "rollback"
                    | "getmessage"
                    | "getcode"
                    | "gettrace"
                    | "gettraceasstring"
                    | "getprevious"
                    | "gettimestamp"
                    | "bindto"
            )
    }

    fn keeps_keys(&self, name: &str) -> bool {
        matches!(
            name,
            "array_merge"
                | "array_merge_recursive"
                | "array_replace"
                | "array_filter"
                | "array_map"
                | "array_reverse"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_kinds() {
        let c = PhpCatalogue;
        assert_eq!(
            c.function("htmlspecialchars"),
            CallKind::Sanitize(Sanitizer::Html, 0)
        );
        assert_eq!(
            c.function("mysqli_query"),
            CallKind::Sink(SinkKind::Sql, SinkArg::Index(1))
        );
        assert_eq!(
            c.function("trim"),
            CallKind::Propagate,
            "a PHP built-in from the generated list"
        );
        assert_eq!(
            c.function("mysqli_fetch_assoc"),
            CallKind::Propagate,
            "an extension prefix"
        );
        assert_eq!(c.function("acl_sanitize"), CallKind::Unknown);
        assert_eq!(
            c.method("prepare"),
            CallKind::Sink(SinkKind::Sql, SinkArg::Index(0))
        );
        assert_eq!(c.method("fetch"), CallKind::Propagate);
    }
}
