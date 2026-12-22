/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Answers that passed the check are kept, so an unchanged page is not paid
 * for twice (PLAN 7.5). A file is named after the hash of the redacted
 * question, the prompt, the answer format and the model. It holds the
 * answer and its token usage; no code of the question and no key.
 */

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::prompts::hex;
use crate::request::Request;

pub const CACHE_DIR: &str = ".orange-cache";

#[derive(Debug, Clone)]
pub struct Cache {
    dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The model that answered; the fallback after a refusal.
    pub model: String,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub answer: Value,
}

impl Cache {
    /// The cache in the results folder.
    pub fn new(out: &Path) -> Self {
        Self {
            dir: out.join(CACHE_DIR),
        }
    }

    pub fn key(request: &Request, model: &str) -> String {
        let mut hash = Sha256::new();
        let schema = request.schema.to_string();
        for part in [
            "orange-cache-1",
            model,
            &request.prompt.text,
            &schema,
            request.user.as_str(),
        ] {
            /* The length in front keeps two parts from running together. */
            hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            hash.update(part.as_bytes());
        }
        hex(&hash.finalize())
    }

    fn file(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    /// A file that is missing or damaged is a question to ask again.
    pub fn get(&self, key: &str) -> Option<Entry> {
        serde_json::from_slice(&fs::read(self.file(key)).ok()?).ok()
    }

    /// Written under another name first, so a run that is stopped leaves no
    /// half file.
    pub fn put(&self, key: &str, entry: &Entry) -> std::io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let part = self.dir.join(format!("{key}.part"));
        fs::write(&part, serde_json::to_vec_pretty(entry)?)?;
        fs::rename(&part, self.file(key))
    }
}
