//! Stato locale del sync (`docs/SYNC-PROTOCOL.md`, 9.2): per collezione
//! l'ultimo `seq` e digest verificati e la base `id → (rev, h, eliminata)`.
//!
//! Non contiene segreti; sta fuori dalla cartella del vault, in un file firmato
//! dal portachiavi (`Vault::write_sync_state`, formato in `FORMAT.md`): chi
//! può scrivere sul disco non può abbassare un `seq` per far passare un
//! rollback del server, né togliere rev della base.

use std::collections::BTreeMap;
use std::path::Path;

use opskey_vault::Vault;
use serde::{Deserialize, Serialize};

use crate::SyncError;
use crate::merge::{Hash, Version};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollectionState {
    pub seq: u64,
    pub digest: Hash,
    pub records: BTreeMap<String, Version>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncState {
    pub collections: BTreeMap<String, CollectionState>,
}

/// Corpo firmato, versione 1: `h` e `digest` in esadecimale minuscolo,
/// ogni record come `[rev, h, eliminata]`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateJson {
    collections: BTreeMap<String, CollJson>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CollJson {
    seq: u64,
    digest: String,
    records: BTreeMap<String, (u64, String, bool)>,
}

fn hex(h: &Hash) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Hash> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl SyncState {
    pub fn to_bytes(&self) -> Vec<u8> {
        let collections = self
            .collections
            .iter()
            .map(|(c, s)| {
                let records = s.records.iter().map(|(id, v)| (id.clone(), (v.rev, hex(&v.h), v.deleted))).collect();
                (c.clone(), CollJson { seq: s.seq, digest: hex(&s.digest), records })
            })
            .collect();
        serde_json::to_vec(&StateJson { collections }).unwrap_or_default()
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, SyncError> {
        let bad = || SyncError::Refused("stato del sync non valido".into());
        let j: StateJson = serde_json::from_slice(raw).map_err(|_| bad())?;
        let mut out = SyncState::default();
        for (c, s) in j.collections {
            let mut records = BTreeMap::new();
            for (id, (rev, h, deleted)) in s.records {
                records.insert(id, Version { rev, h: unhex(&h).ok_or_else(bad)?, deleted });
            }
            out.collections.insert(c, CollectionState { seq: s.seq, digest: unhex(&s.digest).ok_or_else(bad)?, records });
        }
        Ok(out)
    }

    /// Legge lo stato (vuoto se il file non c'è). Un file alterato o di un
    /// altro portachiavi è un errore: ripartire da zero perderebbe l'anti-rollback.
    pub fn load(vault: &Vault, path: &Path) -> Result<Self, SyncError> {
        match vault.read_sync_state(path)? {
            Some(raw) => Self::from_bytes(&raw),
            None => Ok(Self::default()),
        }
    }

    pub fn store(&self, vault: &Vault, path: &Path) -> Result<(), SyncError> {
        Ok(vault.write_sync_state(path, &self.to_bytes())?)
    }

    /// Dichiara al vault le `rev` della base (`note_base_rev`): va fatto
    /// all'apertura, prima di ogni `save`, altrimenti una modifica fatta dopo
    /// il ripristino di una copia vecchia avrebbe `rev` minore della base e il
    /// motore di fusione la tratterebbe come copia vecchia, perdendola.
    pub fn declare(&self, vault: &mut Vault) {
        for s in self.collections.values() {
            for (id, v) in &s.records {
                vault.note_base_rev(id, v.rev);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects() {
        let mut s = SyncState::default();
        let mut c = CollectionState { seq: 7, digest: [3; 32], ..Default::default() };
        c.records.insert("a".into(), Version { rev: 2, h: [9; 32], deleted: true });
        s.collections.insert("c".into(), c);
        assert_eq!(SyncState::from_bytes(&s.to_bytes()).unwrap(), s);
        for raw in [&b""[..], b"{}", br#"{"collections":{"c":{"seq":1,"digest":"zz","records":{}}}}"#, br#"{"collections":{},"x":1}"#] {
            assert!(SyncState::from_bytes(raw).is_err());
        }
        // è (multi-byte): niente panic sulle fette
        let odd = format!(r#"{{"collections":{{"c":{{"seq":1,"digest":"{}","records":{{}}}}}}}}"#, "è".repeat(32));
        assert!(SyncState::from_bytes(odd.as_bytes()).is_err());
    }
}
