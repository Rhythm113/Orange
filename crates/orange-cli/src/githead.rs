/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * Reads the commit of the scanned project for `run.commit` (PLAN 6.2), so
 * Part 2 can tell which version of the code a plan's line numbers belong
 * to. It reads the files under .git directly: no git binary is run and no
 * git library is linked. Only the scan root's own .git is used; a parent
 * repository does not count. Anything unexpected gives None.
 */

use std::fs;
use std::path::Path;

const SHORT_LEN: usize = 7;

/// The short commit id of the repository whose root is `root`, if any.
pub fn short_head(root: &Path) -> Option<String> {
    let git = root.join(".git");
    let head = fs::read_to_string(git.join("HEAD")).ok()?;
    let head = head.trim();
    let full = match head.strip_prefix("ref: ") {
        None => head.to_string(),
        Some(reference) => {
            let reference = reference.trim();
            /* A ref name comes from a file in the scanned project; it must
             * not be able to point outside .git. */
            if reference
                .split('/')
                .any(|part| part.is_empty() || part == "..")
                || reference.contains('\\')
            {
                return None;
            }
            match fs::read_to_string(git.join(reference)) {
                Ok(text) => text.trim().to_string(),
                Err(_) => packed_ref(&git, reference)?,
            }
        }
    };
    is_object_id(&full).then(|| full[..SHORT_LEN].to_string())
}

fn packed_ref(git: &Path, reference: &str) -> Option<String> {
    let packed = fs::read_to_string(git.join("packed-refs")).ok()?;
    packed.lines().find_map(|line| {
        let (id, name) = line.split_once(' ')?;
        (name.trim() == reference).then(|| id.to_string())
    })
}

/* SHA-1 (40) or SHA-256 (64) object names, lower-case hex. */
fn is_object_id(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}
