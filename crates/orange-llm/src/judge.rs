/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The job "analyse" (PLAN 7.2): the model reads the pages, those with the
 * highest risk first, and names problems with the line. A line that is not
 * in the code it was shown is not believed (D70). What was not read stays
 * on a list with the reason, so that it never looks safe.
 */

use std::collections::HashMap;

use orange_core::evidence::Loc;

use crate::answers::{ModelFinding, PageAnswer, Real, SecondLook, Verdict, second_look_schema};
use crate::ask::Asker;
use crate::pages::{PageQuestion, PageQuestions};
use crate::prompts::Prompt;
use crate::redact::Redactor;
use crate::request::Request;

/// Quotes shorter than this say nothing.
const MIN_QUOTE: usize = 6;

/// A finding whose line is in the code that was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub finding: ModelFinding,
    pub at: Loc,
}

#[derive(Debug, Clone, Default)]
pub struct Judged {
    /// The addresses of each page that was read, and what the model said.
    pub read: Vec<(Vec<String>, Vec<Found>)>,
    /// Page functions the model did not read, and why not.
    pub not_read: Vec<(String, String)>,
    /// Findings with a line that is not in the code shown.
    pub dropped: usize,
    /// Findings the model gave up when it looked again.
    pub taken_back: usize,
}

/// What the second look needs.
#[derive(Debug, Clone, Copy)]
pub struct Check<'a> {
    pub prompt: &'a Prompt,
    pub max_answer_tokens: u32,
    pub redactor: &'a Redactor,
}

/// Asks about the pages. `max_pages` page functions are read at most. Every
/// problem the model names is looked at once more, with a question of its
/// own: asked for a list, a model names too much.
pub fn judge(
    questions: PageQuestions,
    max_pages: usize,
    second: Check<'_>,
    asker: &mut Asker,
    say: &dyn Fn(&str),
) -> Judged {
    let mut out = Judged::default();
    let mut list = questions.questions;
    list.sort_by(|a, b| (b.risk, &a.name).cmp(&(a.risk, &b.name)));
    let all = list.len().min(max_pages);
    for (i, question) in list.into_iter().enumerate() {
        if i >= max_pages {
            let why = "it is not among the pages with the highest risk (max_pages)";
            out.not_read.push((question.name, why.to_string()));
            continue;
        }
        if i % 10 == 0 {
            say(&format!("reading page {} of {all}", i + 1));
        }
        match asker.ask::<PageAnswer>(&question.request, |_| Ok(())) {
            Ok(answer) => {
                let (found, dropped) = check(&question, answer.value);
                out.dropped += dropped;
                let named = found.len();
                let found: Vec<Found> = found
                    .into_iter()
                    .filter_map(|f| look_again(&question, f, second, asker))
                    .collect();
                out.taken_back += named - found.len();
                out.read.push((question.pages, found));
            }
            Err(problem) => out.not_read.push((question.name, problem.to_string())),
        }
    }
    let too_long = "it is too long for the model (max_page_tokens)";
    out.not_read.extend(
        questions
            .too_long
            .into_iter()
            .map(|n| (n, too_long.to_string())),
    );
    out
}

/// None when the model takes the claim back. Without an answer it stays, but
/// as unsure.
fn look_again(
    question: &PageQuestion,
    mut found: Found,
    second: Check<'_>,
    asker: &mut Asker,
) -> Option<Found> {
    let class = found.finding.class.as_str();
    let (prompt, about) = second.prompt.part(class);
    let one_line = |text: &str| -> String {
        let plain = text.chars().map(|c| if c.is_control() { ' ' } else { c });
        plain.collect::<String>().trim().to_string()
    };
    let value = match one_line(&found.finding.value) {
        value if value.is_empty() => String::new(),
        value => format!(", with the request value \"{value}\""),
    };
    let claim = format!(
        "CLAIM: {class} at {}{value}.\nThe line: {}\n\n{about}",
        found.at,
        one_line(&found.finding.code)
    );
    let request = Request::with_question_last(
        prompt,
        &question.facts,
        &claim,
        second_look_schema(),
        second.max_answer_tokens,
        second.redactor,
    );
    match asker.ask::<SecondLook>(&request, |_| Ok(())) {
        Ok(answer) if answer.value.real == Real::No => return None,
        Ok(answer) if answer.value.real == Real::Yes => {}
        _ => found.finding.verdict = Verdict::Maybe,
    }
    Some(found)
}

/// The numbered lines of a question, by file.
fn shown(question: &str) -> HashMap<&str, Vec<(u32, String)>> {
    let mut out: HashMap<&str, Vec<(u32, String)>> = HashMap::new();
    let mut file = "";
    for line in question.lines() {
        if let Some(title) = line.strip_prefix("--- ") {
            file = title.rsplit_once(" (").map_or(title, |(f, _)| f);
        } else if let Some((number, code)) = line.split_once('|')
            && let Ok(number) = number.trim().parse()
        {
            out.entry(file).or_default().push((number, plain(code)));
        }
    }
    out
}

fn plain(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The place of the quoted line. A wrong line number is put right by the
/// quote, never the other way round.
fn locate(shown: &HashMap<&str, Vec<(u32, String)>>, finding: &ModelFinding) -> Option<Loc> {
    let quote = plain(&finding.code);
    if quote.len() < MIN_QUOTE {
        return None;
    }
    /* Models also quote a part of a line, or a few lines as one. */
    let fits =
        |line: &str| line.contains(&quote) || line.len() >= MIN_QUOTE && quote.contains(line);
    let (file, line) = shown
        .iter()
        .flat_map(|(file, lines)| lines.iter().map(move |(n, l)| (*file, *n, l)))
        .filter(|(_, _, line)| fits(line))
        .map(|(file, n, _)| (file, n))
        .min_by_key(|(file, n)| (*file != finding.file, n.abs_diff(finding.line), *file, *n))?;
    Loc::new(file, line).ok()
}

/// The findings whose line was shown, and how many were not.
fn check(question: &PageQuestion, answer: PageAnswer) -> (Vec<Found>, usize) {
    let shown = shown(question.request.user.as_str());
    /* "no": the model looked at the line and found it safe. */
    let named = answer
        .findings
        .into_iter()
        .filter(|f| f.verdict != Verdict::No);
    let mut all = 0;
    let found: Vec<Found> = named
        .inspect(|_| all += 1)
        .filter_map(|finding| {
            let at = locate(&shown, &finding)?;
            Some(Found { finding, at })
        })
        .collect();
    let dropped = all - found.len();
    (found, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    use orange_core::plan::IssueClass;

    use crate::answers::Verdict;

    const QUESTION: &str = "PAGE:\n  GET /a\n\nCODE:\n--- src/a.php (A::one)\n   10| $x = q();\n   11|   echo $x  . 'a|b';\n   12| }\n\n--- src/b.php (B::two)\n    4| }\n    5|   echo $x . 'a|b';\n";

    fn place(file: &str, line: u32, code: &str) -> Option<String> {
        let shown = shown(QUESTION);
        locate(
            &shown,
            &ModelFinding {
                class: IssueClass::Xss,
                file: file.to_string(),
                line,
                code: code.to_string(),
                value: "x".to_string(),
                verdict: Verdict::Yes,
                reason: String::new(),
                safe_by: String::new(),
            },
        )
        .map(|at| at.to_string())
    }

    #[test]
    fn a_quote_is_found_and_corrects_the_line() {
        let is = |file: &str, line, code: &str| place(file, line, code).unwrap_or_default();
        assert_eq!(is("src/a.php", 11, "echo $x . 'a|b';"), "src/a.php:11");
        assert_eq!(is("src/a.php", 99, "echo $x . 'a|b';"), "src/a.php:11");
        assert_eq!(is("src/b.php", 11, "echo $x . 'a|b';"), "src/b.php:5");
        assert_eq!(is("invented.php", 5, "echo $x . 'a|b';"), "src/b.php:5");
    }

    #[test]
    fn what_is_not_in_the_code_is_not_believed() {
        assert_eq!(place("src/a.php", 11, "echo $y;"), None);
        assert_eq!(
            place("src/a.php", 12, "}"),
            None,
            "too short to say anything"
        );
        assert_eq!(place("src/a.php", 11, ""), None);
    }
}
