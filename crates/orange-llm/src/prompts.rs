/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The prompts are text files a person can change (PLAN 2.1, D69). Orange
 * ships with its own; a copy next to the results wins. The version of a
 * prompt is a hash of what is sent, so a changed prompt is never answered
 * from the cache of the old one.
 */

use sha2::{Digest, Sha256};

/// A prompt Orange ships with: file name and text.
pub const ANALYSE: (&str, &str) = ("analyse.md", include_str!("../../../prompts/analyse.md"));

/// The second look at one claim, with a part per kind of problem.
pub const CHECK: (&str, &str) = ("check.md", include_str!("../../../prompts/check.md"));
pub const LEARN: (&str, &str) = ("learn.md", include_str!("../../../prompts/learn.md"));
pub const PAGES: (&str, &str) = ("pages.md", include_str!("../../../prompts/pages.md"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub text: String,
    /// First 12 hex digits of the hash of `text`.
    pub version: String,
}

impl Prompt {
    /// From the text of a prompt file. The comment at the top is for people
    /// and is not sent.
    pub fn from_file(file: &str) -> Self {
        let file = file.replace("\r\n", "\n");
        let trimmed = file.trim_start_matches('\u{feff}').trim_start();
        let text = match trimmed.strip_prefix("<!--") {
            Some(rest) => rest.split_once("-->").map_or("", |(_, text)| text),
            None => trimmed,
        };
        Self::new(text)
    }

    fn new(text: &str) -> Self {
        let text = text.trim().to_string();
        let version = hex(&Sha256::digest(text.as_bytes()))[..12].to_string();
        Self { text, version }
    }

    /// A prompt file with several questions: the first part, which goes with
    /// each of them, and the text under one heading. A change under another
    /// heading does not matter.
    pub fn part(&self, name: &str) -> (Self, &str) {
        let mut parts = self.text.split("\n## ");
        let first = parts.next().unwrap_or("");
        let own = parts
            .find_map(|p| p.strip_prefix(name)?.strip_prefix('\n'))
            .unwrap_or("");
        (Self::new(first), own.trim())
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_comment_at_the_top_is_not_sent() {
        let prompt = Prompt::from_file(ANALYSE.1);
        assert!(prompt.text.starts_with("You review"), "{}", prompt.text);
        assert!(!prompt.text.contains("Author"));
    }

    #[test]
    fn a_part_is_the_first_part_and_its_own() {
        let prompt = Prompt::from_file("Rules.\n\n## one\n\nFirst.\n\n## two\n\nSecond.\n");
        let (first, own) = prompt.part("two");
        assert_eq!((first.text.as_str(), own), ("Rules.", "Second."));
        assert_eq!(prompt.part("three").1, "");
    }

    #[test]
    fn every_kind_of_problem_has_its_second_look() {
        let prompt = Prompt::from_file(CHECK.1);
        for class in orange_core::plan::IssueClass::ALL {
            assert!(!prompt.part(class.as_str()).1.is_empty(), "{class:?}");
        }
    }

    #[test]
    fn the_version_follows_the_text_and_not_the_comment_or_line_ends() {
        let a = Prompt::from_file("<!-- one -->\nDo this.\nThen that.\n");
        let b = Prompt::from_file("<!-- two -->\r\nDo this.\r\nThen that.\r\n");
        let c = Prompt::from_file("Do that.\n");
        assert_eq!(a, b);
        assert_ne!(a.version, c.version);
    }
}
