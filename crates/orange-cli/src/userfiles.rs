/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Files in the results folder that a person may change (PLAN 2.1): prompts
 * and model.toml. Orange writes its own version there; once a person has
 * changed one, Orange uses that and never writes over it. A file nobody
 * changed is replaced when a newer Orange ships a better one.
 *
 * To tell the two apart, the hash of what Orange wrote is kept next to them.
 */

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Hashes of the files as Orange wrote them.
const WRITTEN: &str = ".orange-files.json";
/// A larger file is no prompt and no settings.
const MAX_BYTES: u64 = 256 * 1024;
/// pages.yaml of a large project has thousands of entries.
const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserFile {
    pub text: String,
    /// A person changed it.
    pub changed: bool,
}

/// An editor may change the line ends; that is no change of the text.
fn hash(text: &str) -> String {
    Sha256::digest(text.replace("\r\n", "\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A file that is there, and whether a person changed it.
pub fn present(out: &Path, name: &str) -> io::Result<Option<UserFile>> {
    let path = out.join(name);
    match fs::metadata(&path) {
        Ok(meta) if meta.len() > MAX_LIST_BYTES => Err(io::Error::other("the file is too large")),
        Ok(_) => {
            let text = fs::read_to_string(&path)?;
            let changed = written(out).get(name) != Some(&hash(&text));
            Ok(Some(UserFile { text, changed }))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn written(out: &Path) -> BTreeMap<String, String> {
    fs::read(out.join(WRITTEN))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// The file to use: the person's, or Orange's own, which is then written.
/// `name` is a path inside `out` with forward slashes.
pub fn keep(out: &Path, name: &str, shipped: &str) -> io::Result<UserFile> {
    let limit = if shipped.len() as u64 > MAX_BYTES / 2 {
        MAX_LIST_BYTES
    } else {
        MAX_BYTES
    };
    let path = out.join(name);
    let list = out.join(WRITTEN);
    let mut written = written(out);
    match fs::metadata(&path) {
        Ok(meta) if meta.len() > limit => {
            return Err(io::Error::other("the file is too large"));
        }
        Ok(_) => {
            let text = fs::read_to_string(&path)?;
            let now = hash(&text);
            if now != hash(shipped) && written.get(name) != Some(&now) {
                return Ok(UserFile {
                    text,
                    changed: true,
                });
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::write(&path, shipped)?;
    written.insert(name.to_string(), hash(shipped));
    fs::write(&list, serde_json::to_vec_pretty(&written)?)?;
    Ok(UserFile {
        text: shipped.to_string(),
        changed: false,
    })
}
