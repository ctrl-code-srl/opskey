//! Sync del vault (`docs/CLOUD-DESIGN.md`, sezione 2). Per ora solo il motore
//! di fusione (`merge`), puro: riceve le versioni e restituisce le azioni.
//! Manifest, stato locale e `Remote` arrivano con il passo P6.

pub mod merge;
