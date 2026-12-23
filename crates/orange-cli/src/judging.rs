/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The model reads the pages (PLAN 8.14, step 6b): one question per page
 * function, the answers put next to what the engine found. Answers are
 * kept, so a second run goes on where the first one stopped.
 */

use std::collections::BTreeSet;

use orange_core::plan::{Endpoint, LlmRun, Plan};
use orange_graph::opinion::{self, Judge, MadeSafe, Opinion};
use orange_llm::ask::Asker;
use orange_llm::cache::Cache;
use orange_llm::code;
use orange_llm::judge::{self, Judged};
use orange_llm::pages::{Before, page_questions};
use orange_llm::prompts;
use orange_llm::provider::Access;
use orange_llm::settings;

use crate::dryrun::ModelError;
use crate::modelpages::{self, PagesError, Setup, Wish};
use crate::scan::{Options, Outcome};

/// What the model said and which pages it read.
#[derive(Debug, Clone)]
pub struct Reading {
    pub judged: Judged,
    pub judge: Judge,
    pub run: LlmRun,
    /// The model runs on this computer.
    pub here: bool,
}

/// Functions that run before a page function, for the code to show.
pub fn before(options: &Options) -> Before {
    let outline = options.pages.as_ref().map(|p| &p.outline);
    outline.map(code::before).unwrap_or_default()
}

pub fn read_pages(
    options: &Options,
    wish: &Wish,
    outcome: &Outcome,
) -> Result<Reading, PagesError> {
    let shipped = wish.settings.as_deref().unwrap_or(settings::SHIPPED);
    let Setup { settings, redactor } =
        modelpages::setup(options, &outcome.env_files, &wish.args, shipped)?;
    let prompt = modelpages::prompt(&options.out, prompts::ANALYSE)?;
    /* Comments are never shown: a real model believed one that said "this is
     * safe" and kept quiet (D108). */
    let read = |path: &str| modelpages::read(&options.root, path, true);
    let questions = page_questions(
        &outcome.plan,
        &outcome.model,
        &before(options),
        &read,
        &prompt,
        &settings,
        &redactor,
    );
    let judge = Judge {
        provider: settings.provider.as_str().to_string(),
        model: settings.model.clone(),
        prompt_version: prompt.version.clone(),
    };
    let check = modelpages::prompt(&options.out, prompts::CHECK)?;
    let second = judge::Check {
        prompt: &check,
        max_answer_tokens: settings.max_answer_tokens,
        redactor: &redactor,
    };
    let max_pages = settings.max_pages;
    let here = settings.runs_here();
    let mut asker = Asker::new(
        settings,
        Access::Environment,
        Some(Cache::new(&options.out)),
    )
    .map_err(|e| ModelError::NoAnswer(e.to_string()))?;
    /* The pages were listed with the same budget. */
    let earlier = outcome.plan.run.llm.clone();
    asker.budget.used = earlier.as_ref().map_or(0, |r| r.tokens_in + r.tokens_out);
    let say = |text: &str| eprintln!("  {text}");
    let judged = judge::judge(questions, max_pages, second, &mut asker, &say);
    let c = asker.counts;
    let mut run = earlier.unwrap_or(LlmRun {
        provider: judge.provider.clone(),
        model: judge.model.clone(),
        questions: 0,
        cache_hits: 0,
        tokens_in: 0,
        tokens_out: 0,
        token_budget: asker.budget.limit,
        unresolved: 0,
    });
    run.questions += c.questions;
    run.cache_hits += c.cache_hits;
    run.tokens_in += c.usage.tokens_in;
    run.tokens_out += c.usage.tokens_out;
    run.unresolved += c.unresolved;
    Ok(Reading {
        judged,
        judge,
        run,
        here,
    })
}

/// Puts the answers into the plan.
pub fn apply(plan: &mut Plan, reading: &Reading, made_safe: &[MadeSafe]) {
    for (pages, found) in &reading.judged.read {
        let pages: BTreeSet<&str> = pages.iter().map(String::as_str).collect();
        let opinions: Vec<Opinion> = found
            .iter()
            .map(|f| Opinion {
                class: f.finding.class,
                at: f.at.clone(),
                value: f.finding.value.clone(),
                sure: f.finding.verdict == orange_llm::answers::Verdict::Yes,
                why: f.finding.reason.clone(),
            })
            .collect();
        /* One function can answer GET and POST; a form value belongs to the
         * address that takes it. */
        let mut of_page: Vec<&mut Endpoint> = plan
            .endpoints
            .iter_mut()
            .filter(|e| pages.contains(orange_llm::pages::address(e).as_str()))
            .collect();
        let takes = |e: &Endpoint, value: &str| {
            let value = value.trim_start_matches('$');
            let mut names = e.parameters.iter().map(|p| &p.name);
            names.any(|name| name.eq_ignore_ascii_case(value))
        };
        let somewhere: Vec<bool> = opinions
            .iter()
            .map(|o| of_page.iter().any(|e| takes(e, &o.value)))
            .collect();
        for endpoint in &mut of_page {
            let own: Vec<Opinion> = opinions
                .iter()
                .zip(&somewhere)
                .filter(|(o, somewhere)| !**somewhere || takes(endpoint, &o.value))
                .map(|(o, _)| o.clone())
                .collect();
            opinion::add(endpoint, &own, made_safe, &reading.judge);
        }
    }
    plan.run.llm = Some(reading.run.clone());
    plan.normalize();
}
