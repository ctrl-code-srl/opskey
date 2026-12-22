//! Analisi di sicurezza deterministica (vedi `docs/SECURITY-ANALYSIS-DESIGN.md`): crate puro,
//! senza rete né accesso al vault.

pub mod vercmp;
pub mod rules;
pub mod engine;
pub mod pack;
pub mod cve;
#[doc(hidden)]
pub mod fuzzing;
