/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * `orange audit DIR --dry-run` (PLAN 7.6): builds every question a model
 * would get, writes each one as a file a person can read, and says what the
 * answers would cost. It opens no connection and needs no key.
 *
 * `orange check-model`: one tiny question without any project code, to see
 * whether the key, the region and the model work.
 */

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use orange_llm::ask::Asker;
use orange_llm::cache::Cache;
use orange_llm::pages::{PageQuestion, page_questions};
use orange_llm::prompts::{self, Prompt};
use orange_llm::provider::Access;
use orange_llm::redact::Redactor;
use orange_llm::request::Request;
use orange_llm::settings::{self, ProviderKind, Settings, SettingsError, is_local};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ModelArgs;
use crate::modelpages::{self, PagesError, Setup, Wish};
use crate::scan::{Options, Outcome};

/// The questions of --ask-model depend on the answers before them.
const LEARN_NOTE: &str = "\n\n  Pages Orange cannot find by itself: --ask-model lets the model find them. That asks about 8\n  questions on how the project works and then one for every few pages; each holds only the code\n  of those pages. 00000-learn.txt is the first one.";

/// Folder of the questions inside the results folder.
const FOLDER: &str = "dry-run";

#[derive(Debug, thiserror::Error)]
pub enum ModelError {
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error("cannot use {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}")]
    NoAnswer(String),
    /// A file of the person that cannot be read as it is.
    #[error("{0}")]
    NotUsable(String),
}

pub fn io(path: &Path) -> impl FnOnce(std::io::Error) -> ModelError + '_ {
    move |source| ModelError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Builds and writes the questions; returns the text for the screen.
pub fn run(options: &Options, outcome: &Outcome, wish: &Wish) -> Result<String, PagesError> {
    let out = &options.out;
    let setup = modelpages::setup(options, &outcome.env_files, &wish.args, settings::SHIPPED)?;
    let learn = if options.pages.is_none() {
        modelpages::first_question(options, wish, &setup)?
    } else {
        None
    };
    let Setup { settings, redactor } = setup;
    let prompt = modelpages::prompt(out, prompts::ANALYSE)?;
    /* As the questions are sent: without the comments of the code. */
    let read = |path: &str| modelpages::read(&options.root, path, true);
    let built = page_questions(
        &outcome.plan,
        &outcome.model,
        &crate::judging::before(options),
        &read,
        &prompt,
        &settings,
        &redactor,
    );
    let cache = Cache::new(out);
    let new: Vec<&PageQuestion> = built
        .questions
        .iter()
        .filter(|q| {
            cache
                .get(&Cache::key(&q.request, &settings.model))
                .is_none()
        })
        .collect();

    let folder = out.join(FOLDER);
    write_questions(&folder, learn.as_ref(), &built.questions).map_err(io(&folder))?;
    let mut text = summary(&settings, &built, &new, out);
    if learn.is_some() {
        text.push_str(LEARN_NOTE);
    }
    Ok(text)
}

/// One file per question. Files of an earlier dry run are replaced; anything
/// else in the folder stays.
fn write_questions(
    folder: &Path,
    learn: Option<&Request>,
    questions: &[PageQuestion],
) -> std::io::Result<()> {
    fs::create_dir_all(folder)?;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_ours) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    if let Some(request) = learn {
        fs::write(folder.join("00000-learn.txt"), question_text(request))?;
    }
    for (i, question) in questions.iter().enumerate() {
        let name = file_name(i + 1, &question.name);
        fs::write(folder.join(name), question_text(&question.request))?;
    }
    Ok(())
}

/// Exactly what is sent, in its two parts.
fn question_text(request: &Request) -> String {
    format!(
        "=== PROMPT (the same for every page) ===\n{}\n\n=== QUESTION ===\n{}",
        request.prompt.text,
        request.user.as_str()
    )
}

fn file_name(number: usize, name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let short: Vec<&str> = clean.split('-').filter(|p| !p.is_empty()).collect();
    let mut short = short.join("-");
    short.truncate(80);
    format!("{number:05}-{short}.txt")
}

fn is_ours(name: &str) -> bool {
    name.strip_suffix(".txt")
        .and_then(|n| n.split_once('-'))
        .is_some_and(|(number, _)| number.len() >= 5 && number.bytes().all(|b| b.is_ascii_digit()))
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn summary(
    settings: &Settings,
    built: &orange_llm::pages::PageQuestions,
    new: &[&PageQuestion],
    out: &Path,
) -> String {
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    let tokens_in: u64 = new.iter().map(|q| q.request.estimated_tokens()).sum();
    let tokens_out = count(new.len()) * settings.expected_answer_tokens;
    let local = settings.runs_here();

    let mut t = String::from("DRY RUN: nothing was sent, no connection was opened.\n\n");
    let _ = writeln!(
        t,
        "  model: {} ({})",
        settings.model,
        settings.provider.as_str()
    );
    let _ = writeln!(
        t,
        "  questions: {}, one per page function; {} of them already answered",
        built.questions.len(),
        built.questions.len() - new.len()
    );
    let shortened = built
        .questions
        .iter()
        .filter(|q| !q.left_out.is_empty())
        .count();
    if shortened > 0 {
        let _ = writeln!(
            t,
            "  pages shown without some of the functions they call: {shortened} (max_page_tokens)"
        );
    }
    if !built.too_long.is_empty() {
        let _ = writeln!(
            t,
            "  pages that are too long to ask about: {} (max_page_tokens)",
            built.too_long.len()
        );
        for name in built.too_long.iter().take(10) {
            let _ = writeln!(t, "    {name}");
        }
    }
    let _ = writeln!(
        t,
        "  tokens, estimated: {} to the model, {} back",
        thousands(tokens_in),
        thousands(tokens_out)
    );

    if local {
        t.push_str("  price: none, the model runs on this machine and the code stays here\n");
    } else {
        prices(&mut t, settings, tokens_in, tokens_out);
        if settings.address.as_deref().is_some_and(is_local) {
            t.push_str(
                "  NOTE: this model only looks local. Its name says it runs on the servers of its \
                 maker, so the code would leave this machine.\n",
            );
        }
    }

    let mut used = 0;
    let mut covered = 0usize;
    for q in new {
        let tokens = q.request.estimated_tokens();
        if used + tokens + u64::from(settings.max_answer_tokens) > settings.token_budget {
            break;
        }
        used += tokens + settings.expected_answer_tokens;
        covered += 1;
    }
    let _ = writeln!(
        t,
        "  budget: {} tokens, enough for about {covered} of {} questions (token_budget)",
        thousands(settings.token_budget),
        new.len()
    );
    let _ = write!(
        t,
        "\n  read what would be sent:   {}\n  change the instructions:   {}\n  change model and budget:   {}\n\n  \
         To send them: run again with --ask-model and without --dry-run.",
        out.join(FOLDER).display(),
        out.join("prompts").display(),
        out.join(settings::FILE_NAME).display()
    );
    t
}

fn prices(t: &mut String, settings: &Settings, tokens_in: u64, tokens_out: u64) {
    let chosen = settings.price(&settings.model);
    match &chosen {
        Some(price) => {
            let _ = writeln!(
                t,
                "  price, estimated: about {:.2} USD (list price of {})",
                price.cost(tokens_in, tokens_out),
                settings.prices.taken
            );
        }
        None => {
            let _ = writeln!(
                t,
                "  price: not known for this model; add it to the prices in {}",
                settings::FILE_NAME
            );
        }
    }
    if settings.provider != ProviderKind::Openai {
        for price in &settings.prices.model {
            if chosen.as_ref().is_none_or(|c| c.name != price.name) {
                let _ = writeln!(
                    t,
                    "    with {}: about {:.2} USD",
                    price.name,
                    price.cost(tokens_in, tokens_out)
                );
            }
        }
    }
    if let Some(price) = chosen
        && settings.provider == ProviderKind::Bedrock
        && !price.note.is_empty()
    {
        let _ = writeln!(t, "  NOTE: {}", price.note);
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    ok: bool,
}

/// One tiny question. It is never answered from the cache.
pub fn check_model(file: Option<PathBuf>, args: &ModelArgs) -> Result<String, ModelError> {
    let text = match &file {
        Some(path) => fs::read_to_string(path).map_err(io(path))?,
        None => settings::SHIPPED.to_string(),
    };
    let settings = Settings::parse(&text, args.provider, args.model.as_deref())?;
    let request = Request::new(
        Prompt::from_file("This is a test of the connection."),
        "Set \"ok\" to true.",
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["ok"],
            "properties": { "ok": { "type": "boolean" } }
        }),
        settings.max_answer_tokens.min(4000),
        &Redactor::default(),
    );
    let name = settings.model.clone();
    let price = settings.price(&name);
    let mut asker = Asker::new(settings, Access::Environment, None)
        .map_err(|e| ModelError::NoAnswer(e.to_string()))?;
    let answer = asker
        .ask::<Hello>(&request, |_| Ok(()))
        .map_err(|e| ModelError::NoAnswer(e.detail))?;
    let usage = asker.counts.usage;
    let mut done = format!(
        "it works: {} answered, {} tokens",
        answer.model,
        thousands(usage.total())
    );
    if let Some(price) = price {
        let _ = write!(
            done,
            ", about {:.4} USD",
            price.cost(usage.tokens_in, usage.tokens_out)
        );
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_safe_and_recognised() {
        let name = file_name(7, "../a b/<c>.php (code outside functions)");
        assert_eq!(name, "00007-a-b-c-php-code-outside-functions.txt");
        assert!(is_ours(&name));
        assert!(!is_ours("notes.txt") && !is_ours("2026-notes.txt"));
        assert!(file_name(1, &"x".repeat(500)).len() < 100);
    }

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(thousands(12), "12");
    }
}
