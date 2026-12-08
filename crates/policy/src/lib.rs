//! RustyNail policy: model, validation, compiler and reference evaluator.
//! Shared by the node agent and, later, the console's packet simulator.

pub mod compile;
pub mod model;

pub use compile::{Compiled, FlatRule, PacketMeta, Prefix, addr16, compile, flatten, reference_eval};
pub use model::{Action, Policy};

#[cfg(test)]
mod tests;
