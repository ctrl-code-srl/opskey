//! Stato locale del sync (`docs/SYNC-PROTOCOL.md`, 9.2): per collezione
//! l'ultimo `seq` e digest verificati e la base `id → (rev, h, eliminata)`.
//!
//! Non contiene segreti; sta fuori dalla cartella del vault, in un file firmato
//! dal portachiavi e legato all'id casuale del dispositivo
//! (`Vault::write_sync_state`, formato in `FORMAT.md`), conservato accanto.
//!
//! Cosa ferma la firma: uno stato inventato o modificato (un `seq` abbassato,
//! una `rev` della base tolta) e lo stato di un altro dispositivo o di un altro
//! portachiavi. Cosa **non** ferma: la copia più vecchia dello stato dello
//! stesso dispositivo (ad esempio da un backup), che ha una firma valida e
//! riporta indietro l'anti-rollback a quel momento; e la cancellazione di
//! entrambi i file, che fa ripartire come un dispositivo nuovo. Se manca solo
//! lo stato, l'id del dispositivo dice che c'era: si riparte con un avviso.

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
    /// Per collezione il `seq` e il digest più alti verificati, anche in un
    /// giro che poi si è fermato prima di fondere: l'anti-rollback del giro
    /// dopo parte da qui, non dalla base.
    pub seen: BTreeMap<String, (u64, Hash)>,
}

/// Stato caricato da `SyncState::load`.
#[derive(Debug)]
pub struct Loaded {
    pub state: SyncState,
    /// Id casuale del dispositivo, firmato insieme allo stato.
    pub device: String,
    /// Lo stato mancava ma il dispositivo aveva già sincronizzato: si riparte
    /// da zero, senza riferimento anti-rollback. Va mostrato all'utente.
    pub warning: Option<String>,
}

/// File dell'id del dispositivo, accanto allo stato.
pub fn device_path(path: &Path) -> std::path::PathBuf {
    path.with_extension("device")
}

/// Corpo firmato, versione 1: `h` e `digest` in esadecimale minuscolo,
/// ogni record come `[rev, h, eliminata]`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateJson {
    collections: BTreeMap<String, CollJson>,
    seen: BTreeMap<String, (u64, String)>,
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
        let seen = self.seen.iter().map(|(c, (seq, d))| (c.clone(), (*seq, hex(d)))).collect();
        serde_json::to_vec(&StateJson { collections, seen }).unwrap_or_default()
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
        for (c, (seq, d)) in j.seen {
            out.seen.insert(c, (seq, unhex(&d).ok_or_else(bad)?));
        }
        Ok(out)
    }

    /// Legge lo stato e l'id del dispositivo. Primo sync (nessuno dei due
    /// file): id nuovo, stato vuoto. Solo l'id: stato vuoto con un avviso.
    /// Solo lo stato, un id non valido, un file alterato o di un altro
    /// dispositivo o portachiavi: errore, ripartire da zero in silenzio
    /// perderebbe l'anti-rollback. Per ripartire davvero si cancellano entrambi.
    pub fn load(vault: &Vault, path: &Path) -> Result<Loaded, SyncError> {
        let dev_path = device_path(path);
        let device = match std::fs::read_to_string(&dev_path) {
            Ok(s) => Some(s.trim().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(SyncError::Vault(e.into())),
        };
        let Some(device) = device else {
            if path.exists() {
                return Err(SyncError::Refused("lo stato del sync non ha l'id del dispositivo: è di un altro dispositivo o l'id è stato cancellato".into()));
            }
            let device = opskey_vault::new_id();
            if let Some(parent) = dev_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| SyncError::Vault(e.into()))?;
            }
            std::fs::write(&dev_path, &device).map_err(|e| SyncError::Vault(e.into()))?;
            return Ok(Loaded { state: Self::default(), device, warning: None });
        };
        match vault.read_sync_state(path, &device)? {
            Some(raw) => Ok(Loaded { state: Self::from_bytes(&raw)?, device, warning: None }),
            None => Ok(Loaded {
                state: Self::default(),
                device,
                warning: Some(
                    "Lo stato del sync di questo dispositivo è sparito: si riparte come un dispositivo nuovo e questa volta un server che riproponesse dati vecchi non verrebbe riconosciuto. Controlla data e ora dell'ultimo stato firmato.".into(),
                ),
            }),
        }
    }

    pub fn store(&self, vault: &Vault, path: &Path, device: &str) -> Result<(), SyncError> {
        Ok(vault.write_sync_state(path, device, &self.to_bytes())?)
    }

    /// `seq` e digest più alti verificati per `c` (stato visto o base).
    pub fn highest(&self, c: &str) -> Option<(u64, Hash)> {
        let base = self.collections.get(c).map(|b| (b.seq, b.digest));
        match (self.seen.get(c).copied(), base) {
            (Some(s), Some(b)) => Some(if s.0 >= b.0 { s } else { b }),
            (s, b) => s.or(b),
        }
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
        s.seen.insert("c".into(), (8, [4; 32]));
        assert_eq!(SyncState::from_bytes(&s.to_bytes()).unwrap(), s);
        for raw in [&b""[..], b"{}", br#"{"collections":{"c":{"seq":1,"digest":"zz","records":{}}},"seen":{}}"#, br#"{"collections":{},"seen":{},"x":1}"#] {
            assert!(SyncState::from_bytes(raw).is_err());
        }
        // è (multi-byte): niente panic sulle fette
        let odd = format!(r#"{{"collections":{{"c":{{"seq":1,"digest":"{}","records":{{}}}}}},"seen":{{}}}}"#, "è".repeat(32));
        assert!(SyncState::from_bytes(odd.as_bytes()).is_err());
    }
}
