//! Analisi di sicurezza deterministica (vedi `docs/SECURITY-ANALYSIS-DESIGN.md`): crate puro,
//! senza rete né accesso al vault.

pub mod vercmp;
pub mod rules;
pub mod engine;
pub mod verify;
pub mod pack;
pub mod cve;
pub mod register;
pub mod lifecycle;
pub mod component;
#[doc(hidden)]
pub mod fuzzing;
