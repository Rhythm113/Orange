/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The model layer (PLAN 4.4, 7). It is the only crate that reads API keys
 * or opens a network connection. The rest of Orange hands it questions and
 * gets back checked answers; it never sees a key or a socket.
 *
 *   settings   model.toml: which model, limits, prices
 *   prompts    the prompt files
 *   redact     takes secrets out of code
 *   pages      one question per page
 *   answers    the answer formats
 *   ask        asks: cache, budget, check, second try, fallback
 *   provider   Bedrock, Anthropic, OpenAI-style services
 */

pub mod answers;
pub mod ask;
pub mod cache;
pub mod pages;
pub mod prompts;
pub mod provider;
pub mod redact;
pub mod request;
pub mod secret;
pub mod settings;
