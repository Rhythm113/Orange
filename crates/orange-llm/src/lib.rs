/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The LLM layer (PLAN 4.4, 7). It is the only crate allowed to read API
 * keys or open a network connection, which is why it exists from Phase 0:
 * the boundary is in place before there is anything behind it. The
 * provider trait, adapters, redaction, cache and budget arrive in Phase 5.
 */

/// Version of the prompts. It is part of every cache key and is written
/// into the plan next to each LLM answer (PLAN 7.3, 7.5).
pub const PROMPT_VERSION: &str = "p1";

/// False until Phase 5. The scan runs as `--no-llm` while this is false.
pub const fn is_built() -> bool {
    false
}
