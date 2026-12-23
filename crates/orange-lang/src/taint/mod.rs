/*
 * Orange - static analyser (Part 1): source code to a YAML test plan
 * Author: Rhythm113
 *
 * The taint engine (PLAN 5.5, D52 to D56), shared by the language packs.
 * A pack lowers its code to the IR of `ir.rs`, says which calls are
 * sinks, sanitizers or lookups through a `Catalogue`, and resolves calls
 * and includes through a `Program`. The engine runs one route's code from
 * its entry, flow-sensitively, with one summary per function, and returns
 * the flows from request values to sinks.
 */

pub mod engine;
pub mod flows;
pub mod ir;

pub use engine::{CallKind, Caller, Catalogue, Engine, FlowHit, Program, SinkArg};
