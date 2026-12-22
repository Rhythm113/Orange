/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Takes secrets out of code before it is hashed, stored or sent (PLAN
 * 7.9). It works on whole files, before lines are cut and numbered, and it
 * never adds or removes a line, so a line number stays true.
 *
 * A variable inside a text is kept: `password='$pw'` in a query is the
 * way a visitor's value travels, not a secret.
 *
 * This is best effort. The dry run shows what is left, so a person can look
 * before anything is sent.
 */

use std::fmt;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::secret::Secret;

/// Text that went through a `Redactor`. A request can only be built from it.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted(String);

impl Redacted {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Redacted({} bytes)", self.0.len())
    }
}

/// Values shorter than this are not searched for: they would match by
/// chance.
const MIN_VALUE: usize = 6;
/// A value this long, or with a digit in it, is replaced inside a longer
/// word too. A shorter plain word is replaced only when it stands alone.
const LONG_VALUE: usize = 12;

const SECRET_NAME: &str = r"(?:pass(?:word|wd|phrase|code)?|pwd|secret|token|api_?-?key|private_?-?key|access_?-?key|auth_?-?key|encryption_?-?key|dsn|salt|credentials?)";

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a fixed pattern compiles")
}

static KEY_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
    )
});

/// Known shapes of keys and tokens.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        r"|\bABSK[A-Za-z0-9+/=]{20,}",
        r"|\bbedrock-api-key-[A-Za-z0-9+/=_-]{8,}",
        r"|\b(?:sk|rk|pk)[-_](?:[A-Za-z0-9]+[-_])*[A-Za-z0-9_-]{16,}",
        r"|\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"|\bglpat-[A-Za-z0-9_-]{16,}",
        r"|\bxox[abeoprs]-[A-Za-z0-9-]{10,}",
        r"|\bAIza[0-9A-Za-z_-]{30,}",
        r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
        r"|\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{53}",
    ))
});

/// `scheme://name:password@host`
static URL_LOGIN: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/:@'"<>]*):([^\s/@'"<>]+)@"#));

/// A text next to a name that speaks of secrets: `$db_password = '...'`,
/// `'api_key' => "..."`, `define('DB_PASS', '...')`, `secret: '...'`.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r#"(?i)({SECRET_NAME}[a-z0-9_]*['"]?\]?\s*(?:=>|[!=]?={{1,2}}|:)\s*|\(\s*['"][a-z0-9_.-]*{SECRET_NAME}[a-z0-9_]*['"]\s*,\s*)(?:'((?:\\.|[^'\\\r\n])*)'|"((?:\\.|[^"\\\r\n])*)")"#
    ))
});

/// The same in a comment, where people leave out the quotes.
static IN_COMMENT: LazyLock<Regex> = LazyLock::new(|| {
    regex(&format!(
        r#"(?im)((?://|#|^\s*\*|/\*|--)[^\r\n]*?{SECRET_NAME}[a-z0-9_]*\s*(?:=>|=|:|\bis\b)\s*)([^\s'"<>$;,()]{{4,}})"#
    ))
});

/// Calls that sign in somewhere: every text in them is taken out.
static SIGN_IN: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?i)\b(?:mysqli?_p?connect|mysqli_real_connect|new\s+\\?mysqli|new\s+\\?pdo|pg_p?connect|sqlsrv_connect|oci_connect|ftp_login|ldap_bind|imap_open|ssh2_auth_password)\s*\([^;{}]*",
    )
});

static QUOTED: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"'((?:\\.|[^'\\\r\n])*)'|"((?:\\.|[^"\\\r\n])*)""#));

/// A long text of one piece, a candidate for a random value.
static LONG_TEXT: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(['"])([A-Za-z0-9+/=_-]{20,})(['"])"#));

/// Code between two texts, as in `"password='" . $pw . "'"`: the quote in
/// front of it ended a text and did not begin one.
static BETWEEN: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"^['"]?\s*[.,)\];+]\s*(?:\$|[A-Za-z_][A-Za-z0-9_]*\s*\(|['"]|$)"#));

static VARIABLE: LazyLock<Regex> = LazyLock::new(|| regex(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)"));

/// The account number in the names AWS puts into its messages.
static AWS_ACCOUNT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:)[0-9]{12}\S*"));

#[derive(Debug, Clone, Default)]
pub struct Redactor {
    values: Vec<Secret>,
}

impl Redactor {
    /// `values`: exact values to search for, such as those of the scanned
    /// project's `.env` files and the user's own keys.
    pub fn new(values: impl IntoIterator<Item = Secret>) -> Self {
        let mut values: Vec<Secret> = values
            .into_iter()
            .filter(|v| v.expose().len() >= MIN_VALUE)
            .collect();
        /* The longest first, so a value inside another leaves no rest. */
        values.sort_by(|a, b| (b.expose().len(), a.expose()).cmp(&(a.expose().len(), b.expose())));
        values.dedup();
        Self { values }
    }

    /// Text that is safe to send: every rule, the same number of lines.
    pub fn redact(&self, text: &str) -> Redacted {
        let text = self.values_out(text);
        let text = KEY_BLOCK.replace_all(&text, |c: &Captures<'_>| {
            let lines = c[0].matches('\n').count();
            format!("<REDACTED:private_key>{}", "\n".repeat(lines))
        });
        let text = tokens_out(&text);
        let text = SIGN_IN.replace_all(&text, |c: &Captures<'_>| {
            QUOTED
                .replace_all(&c[0], |q: &Captures<'_>| quoted(q, &text, "connection"))
                .into_owned()
        });
        let text = NAMED.replace_all(&text, |c: &Captures<'_>| {
            let (quote, body) = match (c.get(2), c.get(3)) {
                (Some(m), _) => ('\'', m.as_str()),
                (_, Some(m)) => ('"', m.as_str()),
                _ => return c[0].to_string(),
            };
            if keep(body, &text) {
                return c[0].to_string();
            }
            format!("{}{quote}<REDACTED:secret>{quote}", &c[1])
        });
        let text = IN_COMMENT.replace_all(&text, |c: &Captures<'_>| {
            format!("{}<REDACTED:secret>", &c[1])
        });
        let text = LONG_TEXT.replace_all(&text, |c: &Captures<'_>| {
            if c[1] == c[3] && looks_random(&c[2]) {
                format!("{0}<REDACTED:random>{0}", &c[1])
            } else {
                c[0].to_string()
            }
        });
        Redacted(text.into_owned())
    }

    /// A message of a provider, safe to show: no keys, no account number,
    /// one line, not too long.
    pub fn message(&self, text: &str) -> String {
        let text = self.values_out(text);
        let text = tokens_out(&text);
        let text = AWS_ACCOUNT.replace_all(&text, "$1<account>");
        let line: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.chars().count() > 300 {
            line.chars().take(300).collect::<String>() + "..."
        } else {
            line
        }
    }

    fn values_out(&self, text: &str) -> String {
        let mut text = text.to_string();
        for value in &self.values {
            let value = value.expose();
            if !text.contains(value) {
                continue;
            }
            let anywhere = value.len() >= LONG_VALUE || value.bytes().any(|b| b.is_ascii_digit());
            text = replace_value(&text, value, anywhere);
        }
        text
    }
}

fn tokens_out(text: &str) -> String {
    let text = TOKEN.replace_all(text, "<REDACTED:token>");
    URL_LOGIN
        .replace_all(&text, |c: &Captures<'_>| {
            if c[3].starts_with('$') || c[3].starts_with("{$") {
                c[0].to_string()
            } else {
                format!("{}<REDACTED:login>@", &c[1])
            }
        })
        .into_owned()
}

fn quoted(c: &Captures<'_>, whole: &str, kind: &str) -> String {
    let (quote, body) = match (c.get(1), c.get(2)) {
        (Some(m), _) => ('\'', m.as_str()),
        (_, Some(m)) => ('"', m.as_str()),
        _ => return c[0].to_string(),
    };
    if keep(body, whole) {
        c[0].to_string()
    } else {
        format!("{quote}<REDACTED:{kind}>{quote}")
    }
}

/// Empty, already replaced, code and no text, or it holds a variable the file uses elsewhere
/// too. A password that only looks like it has one ('pa$word') is no such
/// case, because `$word` is nowhere else.
fn keep(body: &str, whole: &str) -> bool {
    if body.is_empty() || body.starts_with("<REDACTED:") || BETWEEN.is_match(body) {
        return true;
    }
    VARIABLE.captures_iter(body).any(|c| {
        let name = &c[1];
        VARIABLE
            .captures_iter(whole)
            .filter(|w| &w[1] == name)
            .nth(1)
            .is_some()
    })
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn replace_value(text: &str, value: &str, anywhere: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut before: Option<char> = None;
    while let Some(at) = rest.find(value) {
        let (head, tail) = rest.split_at(at);
        let after = &tail[value.len()..];
        let left = head.chars().next_back().or(before);
        let alone = !left.is_some_and(is_word) && !after.chars().next().is_some_and(is_word);
        out.push_str(head);
        if anywhere || alone {
            out.push_str("<REDACTED:env>");
            /* A value over several lines leaves its line ends behind. */
            out.push_str(&"\n".repeat(value.matches('\n').count()));
        } else {
            out.push_str(value);
        }
        before = value.chars().next_back();
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Random-looking: long hex, or mixed letters and digits with high
/// entropy. Paths and names made of words stay.
fn looks_random(text: &str) -> bool {
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    if digits < 3 {
        return false;
    }
    if text.len() >= 24 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let lower = text.bytes().any(|b| b.is_ascii_lowercase());
    let upper = text.bytes().any(|b| b.is_ascii_uppercase());
    lower && upper && entropy(text) >= 3.8
}

/// Bits per character.
#[allow(clippy::cast_precision_loss)]
fn entropy(text: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    let n = text.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// The values of a `.env` file. Values that are plain switches or addresses
/// of this machine are no secrets and would only blur the code.
pub fn env_values(text: &str) -> Vec<Secret> {
    const PLAIN: [&str; 6] = [
        "localhost",
        "127.0.0.1",
        "production",
        "development",
        "testing",
        "staging",
    ];
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                return None;
            }
            let (_, value) = line.split_once('=')?;
            let value = value.trim();
            let value = match value.chars().next() {
                Some(q @ ('"' | '\'')) => value[1..].split(q).next().unwrap_or(""),
                _ => value.split(" #").next().unwrap_or("").trim(),
            };
            (value.len() >= MIN_VALUE && !PLAIN.contains(&value)).then(|| Secret::new(value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(text: &str) -> String {
        Redactor::default().redact(text).as_str().to_string()
    }

    /* Built from parts, so that no secret scanner stops at this file. */
    fn fake(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn a_text_named_like_a_secret_is_taken_out() {
        for (code, gone) in [
            ("$db_password = 'hunter22';", "hunter22"),
            ("$config['api_key'] = \"abc-def\";", "abc-def"),
            ("'password' => 'hunter22',", "hunter22"),
            ("define('DB_PASS', 'hunter22');", "hunter22"),
            ("const clientSecret = \"abc-def\";", "abc-def"),
            ("token: 'abc-def',", "abc-def"),
            ("if ($password == 'hunter22') {", "hunter22"),
            ("$password = 'pa$word';", "pa$word"),
            ("// login admin, password: hunter22", "hunter22"),
            ("# the password is hunter22", "hunter22"),
        ] {
            let out = clean(code);
            assert!(!out.contains(gone), "{code} -> {out}");
            assert!(out.contains("<REDACTED:secret>"), "{code} -> {out}");
        }
    }

    #[test]
    fn a_variable_in_a_query_stays() {
        for code in [
            "$pw = f(); $q = \"SELECT * FROM users WHERE password='$pw'\";",
            "$pw = f(); $q = \"SELECT * FROM users WHERE password='\" . $pw . \"'\";",
            "$t = f(); go(\"token=\", \"x{$t}\");",
            "$q = \"UPDATE u SET password='\" . md5(f()) . \"' WHERE id=\" . $id;",
            "$q = 'SELECT 1 FROM u WHERE token='.$once.' LIMIT 1';",
        ] {
            assert_eq!(clean(code), code);
        }
        let plain = "$password = $_POST['password']; echo htmlspecialchars($password);";
        assert_eq!(clean(plain), plain);
    }

    #[test]
    fn sign_in_calls_lose_their_texts() {
        let out = clean("$db = mysqli_connect('db.internal', \"root\", 'hunter22', $name);");
        assert_eq!(
            out,
            "$db = mysqli_connect('<REDACTED:connection>', \"<REDACTED:connection>\", '<REDACTED:connection>', $name);"
        );
    }

    #[test]
    fn known_token_shapes_are_taken_out() {
        for token in [
            fake(&["AKIA", "ABCDEFGHIJKLMNOP"]),
            fake(&["ABSK", "QmVkcm9ja0FQSUtleS1leGFtcGxl"]),
            fake(&["sk-", "ant-api03-", "abcdefghijklmnopqrstuvwx"]),
            fake(&["sk_", "live_", "abcdefghijklmnopqrstuvwx"]),
            fake(&["ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"]),
            fake(&["eyJhbGciOiJI", ".", "eyJzdWIiOiIx", ".", "c2lnbmF0dXJl"]),
        ] {
            let out = clean(&format!("call(1); x({token});"));
            assert_eq!(out, "call(1); x(<REDACTED:token>);");
        }
        let url = fake(&["mysql://root", ":", "hunter22", "@db.internal/shop"]);
        assert_eq!(clean(&url), "mysql://<REDACTED:login>@db.internal/shop");
    }

    #[test]
    fn a_key_block_keeps_its_lines() {
        let block = fake(&[
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nabc\ndef\n-----END RSA ",
            "PRIVATE KEY-----",
        ]);
        let out = clean(&format!("a\n{block}\nb"));
        assert_eq!(out, "a\n<REDACTED:private_key>\n\n\n\nb");
        let open = fake(&["-----BEGIN ", "PRIVATE KEY-----\nabc"]);
        assert!(!clean(&open).contains("abc"), "a block without an end");
    }

    #[test]
    fn random_texts_go_and_paths_stay() {
        let hex = "0123456789abcdef0123456789abcdef";
        assert_eq!(clean(&format!("f('{hex}')")), "f('<REDACTED:random>')");
        assert_eq!(
            clean("f(\"Zk39xQpL7vRt2WmN8bYc\")"),
            "f(\"<REDACTED:random>\")"
        );
        for path in [
            "f('admin/student/get_fee_list_2024')",
            "f('application/controllers/Admin')",
            "array('username', 'password', 'email')",
        ] {
            assert_eq!(clean(path), path);
        }
    }

    #[test]
    fn env_values_are_found_everywhere_but_not_inside_words() {
        let values = env_values(
            "# comment\nDB_DRIVER=mysqli\nDB_PASSWORD=\"s3cret-value\" # x\nAPP_ENV=production\nN=12\nA='with space'\n",
        );
        assert_eq!(values.len(), 3);
        let redactor = Redactor::new(values);
        let out = redactor.redact("mysqli_query($c, 'xs3cret-valuex'); $d = mysqli; // with space");
        assert_eq!(
            out.as_str(),
            "mysqli_query($c, 'x<REDACTED:env>x'); $d = <REDACTED:env>; // <REDACTED:env>"
        );
    }

    #[test]
    fn redacting_twice_changes_nothing_more() {
        let text = "$password = 'hunter22';\nmysqli_connect('a','b','c');\n// token: abcdef\n";
        let once = clean(text);
        assert_eq!(clean(&once), once);
        assert_eq!(once.matches('\n').count(), text.matches('\n').count());
    }

    #[test]
    fn provider_messages_lose_keys_and_account_numbers() {
        let redactor = Redactor::new([Secret::new("canary-key-1")]);
        let out = redactor.message(
            "bad key canary-key-1\nUser: arn:aws:iam::123456789012:user/somebody is not allowed",
        );
        assert_eq!(
            out,
            "bad key <REDACTED:env> User: arn:aws:iam::<account> is not allowed"
        );
        assert!(redactor.message(&"x".repeat(1000)).len() < 310);
    }
}
