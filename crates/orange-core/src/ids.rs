/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Stable ids (PLAN 6.2). Part 2 tracks endpoints and candidates across
 * scans by id, so an id is a hash of what the thing is, never of where it
 * sits: line numbers are left out because they move with every edit.
 */

use sha2::{Digest, Sha256};

use crate::plan::{HttpMethod, IssueClass};

/// Hex digits kept from the hash. 40 bits: a clash inside one project is
/// not expected below about a million ids.
const ID_HEX_DIGITS: usize = 10;

/* Unit separator: it cannot be typed into a name by accident, so "a" + "bc"
 * and "ab" + "c" hash differently. */
const SEP: &str = "\u{1f}";

/// `ep_` + 10 hex of sha256("METHOD path").
pub fn endpoint_id(method: HttpMethod, path: &str) -> String {
    let text = format!("{} {}", method.as_str(), path);
    format!("ep_{}", short_hash(&text))
}

/// `cand_` + 10 hex of sha256(endpoint id, class, parameter, sink function,
/// sink callee). The parts that do not apply are empty.
pub fn candidate_id(
    endpoint_id: &str,
    class: IssueClass,
    param: Option<&str>,
    sink_function: Option<&str>,
    sink_callee: Option<&str>,
) -> String {
    let parts = [
        endpoint_id,
        class.as_str(),
        param.unwrap_or(""),
        sink_function.unwrap_or(""),
        sink_callee.unwrap_or(""),
    ];
    format!("cand_{}", short_hash(&parts.join(SEP)))
}

fn short_hash(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(ID_HEX_DIGITS);
    for byte in digest.iter().take(ID_HEX_DIGITS / 2) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_id_is_pinned() {
        /* First 10 hex digits of sha256("GET /invoice.php"). A change here
         * breaks every plan Part 2 has stored. */
        assert_eq!(
            endpoint_id(HttpMethod::Get, "/invoice.php"),
            "ep_d19780e652"
        );
        assert_ne!(
            endpoint_id(HttpMethod::Get, "/invoice.php"),
            endpoint_id(HttpMethod::Post, "/invoice.php")
        );
    }

    #[test]
    fn candidate_id_depends_on_every_part() {
        let ep = "ep_0000000000";
        let base = candidate_id(
            ep,
            IssueClass::Sqli,
            Some("id"),
            Some("get_invoice"),
            Some("mysqli_query"),
        );
        assert!(base.starts_with("cand_") && base.len() == 5 + ID_HEX_DIGITS);
        let others = [
            candidate_id(
                "ep_0000000001",
                IssueClass::Sqli,
                Some("id"),
                Some("get_invoice"),
                Some("mysqli_query"),
            ),
            candidate_id(
                ep,
                IssueClass::Idor,
                Some("id"),
                Some("get_invoice"),
                Some("mysqli_query"),
            ),
            candidate_id(
                ep,
                IssueClass::Sqli,
                Some("uid"),
                Some("get_invoice"),
                Some("mysqli_query"),
            ),
            candidate_id(
                ep,
                IssueClass::Sqli,
                Some("id"),
                Some("get_order"),
                Some("mysqli_query"),
            ),
            candidate_id(
                ep,
                IssueClass::Sqli,
                Some("id"),
                Some("get_invoice"),
                Some("pg_query"),
            ),
            candidate_id(
                ep,
                IssueClass::Sqli,
                None,
                Some("idget_invoice"),
                Some("mysqli_query"),
            ),
        ];
        for other in others {
            assert_ne!(base, other);
        }
    }
}
