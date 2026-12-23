/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * guide.md and pages.yaml in the results folder (PLAN 2.1, Phase 5). With
 * --ask-model a model fills them; without it, files that are there are used
 * and nothing is asked. A file a person changed always wins:
 *
 *   guide.md changed     the model lists the pages with the person's guide
 *   pages.yaml changed   it is used as it is and nothing is asked
 */

use std::fs;
use std::path::Path;

use orange_core::outline::Outline;
use orange_core::plan::LlmRun;
use orange_llm::ask::Asker;
use orange_llm::cache::Cache;
use orange_llm::code::Project;
use orange_llm::discover::{self, discover};
use orange_llm::guide::{self, Guide};
use orange_llm::learn::{self, Job};
use orange_llm::pagelist::{self, OpenTo, PageList};
use orange_llm::prompts::{self, Prompt};
use orange_llm::provider::Access;
use orange_llm::redact::{Redactor, env_values};
use orange_llm::request::Request;
use orange_llm::settings::{self, Settings};

use crate::ModelArgs;
use crate::dryrun::{ModelError, io};
use crate::scan::{self, Options, ScanError, Sources};
use crate::userfiles::{self, keep};

/// The pages of the project as the two files say, with the code they were
/// checked against.
#[derive(Debug, Clone)]
pub struct ModelPages {
    pub guide: Guide,
    pub pages: PageList,
    pub outline: Outline,
    /// The framework packs were left out.
    pub model_only: bool,
    pub not_listed: usize,
    /// Set when a model was asked in this run.
    pub asked: Option<Asked>,
    /// What a person should know.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Asked {
    pub run: LlmRun,
    pub prompts: String,
}

impl ModelPages {
    /// The pack for files that are opened directly leaves this file alone.
    pub fn takes(&self, file: &str) -> bool {
        !self.guide.no_framework() && self.guide.is_closed(file)
    }

    pub fn not_known(&self) -> usize {
        let unknown = |p: &&pagelist::Page| p.open_to == OpenTo::Unknown;
        self.pages.pages.iter().filter(unknown).count()
    }
}

/// What the person asked for on the command line.
#[derive(Debug, Clone, Default)]
pub struct Wish {
    pub ask: bool,
    pub model_only: bool,
    pub args: ModelArgs,
    /// Used in place of the model.toml Orange ships with.
    pub settings: Option<String>,
    /// Scoring: comments may name the answer (D82).
    pub hide_comments: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PagesError {
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Model(#[from] ModelError),
}

/// Model, limits and the secrets that must not leave the machine.
pub struct Setup {
    pub settings: Settings,
    pub redactor: Redactor,
}

pub fn setup(
    options: &Options,
    env_files: &[String],
    args: &ModelArgs,
    shipped: &str,
) -> Result<Setup, ModelError> {
    let out = &options.out;
    let file = keep(out, settings::FILE_NAME, shipped).map_err(io(out))?;
    let settings = Settings::parse(&file.text, args.provider, args.model.as_deref())?;
    let mut secrets = Access::Environment.secrets(&settings);
    for path in env_files {
        let text = read(&options.root, path, false);
        secrets.extend(text.iter().flat_map(|text| env_values(text)));
    }
    Ok(Setup {
        redactor: Redactor::new(secrets),
        settings,
    })
}

pub fn prompt(out: &Path, shipped: (&str, &str)) -> Result<Prompt, ModelError> {
    let name = format!("prompts/{}", shipped.0);
    let file = keep(out, &name, shipped.1).map_err(io(&out.join(&name)))?;
    Ok(Prompt::from_file(&file.text))
}

pub fn read(root: &Path, path: &str, hide_comments: bool) -> Option<String> {
    let mut bytes = fs::read(root.join(path)).ok()?;
    if hide_comments {
        bytes = scan::without_comments(path, bytes);
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The pages from the two files, after asking the model when that was
/// wished. None when there are no such files.
pub fn prepare(options: &Options, wish: &Wish) -> Result<Option<ModelPages>, PagesError> {
    let out = &options.out;
    let file = |name: &str| userfiles::present(out, name).map_err(io(&out.join(name)));
    let old_guide = file(guide::FILE_NAME)?;
    let old_pages = file(pagelist::FILE_NAME)?;
    if !wish.ask && old_pages.is_none() {
        return Ok(None);
    }
    let sources = scan::sources(options, wish.model_only)?;
    let wrong = |name: &str, problem: String| {
        ModelError::NotUsable(format!("{}: {problem}", out.join(name).display()))
    };
    let read_guide =
        |text: &str| Guide::parse(text).map_err(|e| wrong(guide::FILE_NAME, e.to_string()));
    let by_hand = old_pages.as_ref().is_some_and(|p| p.changed);
    if let Some(pages) = old_pages.filter(|_| by_hand || !wish.ask) {
        let mut notes = Vec::new();
        if by_hand && wish.ask {
            notes.push(
                "pages.yaml was changed by hand, so it is used as it is and no model listed the pages. Delete it to let the model list the pages again.".to_string(),
            );
        }
        if !by_hand && old_guide.as_ref().is_some_and(|g| g.changed) {
            notes.push(
                "guide.md was changed by hand after the pages were listed. Run again with --ask-model to list them with the new guide.".to_string(),
            );
        }
        let guide = old_guide.map(|g| read_guide(&g.text)).transpose()?;
        let guide = guide.unwrap_or_default();
        let pages = PageList::parse(&pages.text).map_err(|e| wrong(pagelist::FILE_NAME, e))?;
        let not_listed = discover::not_in_list(&sources.outline, &guide, &pages).len();
        return Ok(Some(ModelPages {
            guide,
            pages,
            outline: sources.outline,
            model_only: wish.model_only,
            not_listed,
            asked: None,
            notes,
        }));
    }
    let own = match &old_guide {
        Some(g) if g.changed => Some(read_guide(&g.text)?),
        _ => None,
    };
    ask(options, wish, sources, own).map(Some)
}

/// `own` is a guide a person changed; the model does not learn again then.
fn ask(
    options: &Options,
    wish: &Wish,
    sources: Sources,
    own: Option<Guide>,
) -> Result<ModelPages, PagesError> {
    let out = &options.out;
    let shipped = wish.settings.as_deref().unwrap_or(settings::SHIPPED);
    let setup = setup(options, &sources.env_files, &wish.args, shipped)?;
    let (to_learn, to_list) = (prompt(out, prompts::LEARN)?, prompt(out, prompts::PAGES)?);
    let prompts = format!("learn {}, pages {}", to_learn.version, to_list.version);
    let mut asker = Asker::new(
        setup.settings.clone(),
        Access::Environment,
        Some(Cache::new(out)),
    )
    .map_err(|e| ModelError::NoAnswer(e.to_string()))?;
    let read = |path: &str| read(&options.root, path, wish.hide_comments);
    let project = Project {
        paths: &sources.paths,
        outline: &sources.outline,
        read: &read,
        catalogue: scan::catalogue(),
    };
    let say = |text: &str| eprintln!("  {text}");
    let mut job = Job {
        asker: &mut asker,
        prompt: to_learn,
        settings: &setup.settings,
        redactor: &setup.redactor,
        say: &say,
        notes: Vec::new(),
    };
    let guide = match own {
        Some(guide) => guide,
        None => {
            let guide = learn::learn(&project, &mut job)
                .map_err(|e| ModelError::NoAnswer(e.to_string()))?;
            let name = guide::FILE_NAME;
            keep(out, name, &guide.to_file()).map_err(io(&out.join(name)))?;
            guide
        }
    };
    job.prompt = to_list;
    let found = discover(&project, &guide, &mut job);
    let notes = job.notes;
    let name = pagelist::FILE_NAME;
    keep(out, name, &found.list.to_file(&found.not_listed)).map_err(io(&out.join(name)))?;
    let counts = asker.counts;
    let run = LlmRun {
        provider: setup.settings.provider.as_str().to_string(),
        model: setup.settings.model.clone(),
        questions: counts.questions,
        cache_hits: counts.cache_hits,
        tokens_in: counts.usage.tokens_in,
        tokens_out: counts.usage.tokens_out,
        token_budget: asker.budget.limit,
        unresolved: counts.unresolved,
    };
    Ok(ModelPages {
        guide,
        pages: found.list,
        not_listed: found.not_listed.len(),
        outline: sources.outline,
        model_only: wish.model_only,
        asked: Some(Asked { run, prompts }),
        notes,
    })
}

/// The first question of the learning step, for a dry run. None when the
/// framework packs read all the code there is in classes.
pub fn first_question(
    options: &Options,
    wish: &Wish,
    setup: &Setup,
) -> Result<Option<Request>, PagesError> {
    let sources = scan::sources(options, wish.model_only)?;
    if sources.outline.classes.is_empty() {
        return Ok(None);
    }
    let mut asker = Asker::new(setup.settings.clone(), Access::Environment, None)
        .map_err(|e| ModelError::NoAnswer(e.to_string()))?;
    let read = |path: &str| read(&options.root, path, wish.hide_comments);
    let project = Project {
        paths: &sources.paths,
        outline: &sources.outline,
        read: &read,
        catalogue: scan::catalogue(),
    };
    let job = Job {
        asker: &mut asker,
        prompt: prompt(&options.out, prompts::LEARN)?,
        settings: &setup.settings,
        redactor: &setup.redactor,
        say: &|_| (),
        notes: Vec::new(),
    };
    Ok(Some(learn::first_question(&project, &job)))
}
