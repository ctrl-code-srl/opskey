//! Interfaccia verso il server (`docs/CLOUD-DESIGN.md`, sezione 3) e un server
//! in memoria che la implementa, con una variante malevola per i test della
//! sezione 2.6.
//!
//! Le collezioni viaggiano come il file `collections/<id>.json` (id,
//! concessioni, `meta`): la codifica JSON dei campi dell'API non è ancora
//! definita (`SYNC-PROTOCOL.md`, sezione 13), il contenuto sì.

use std::collections::BTreeMap;

use opskey_vault::{Manifest, manifest_signature_ok, records_digest};
use serde::Deserialize;

/// Voci per push (`SYNC-PROTOCOL.md`, sezione 10).
pub const PUSH_MAX_ENTRIES: usize = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteError {
    /// 409: il `seq` del server non è quello atteso (o la collezione esiste già).
    Conflict,
    /// Il server ha rifiutato la richiesta (firma, `rev`, limiti).
    Rejected(String),
    /// Rete o servizio non disponibili.
    Unavailable(String),
}

/// Risposta di `GET /collections/{c}/changes`.
#[derive(Debug, Clone)]
pub struct Changes {
    pub manifest: Manifest,
    /// `collections/<id>.json` della collezione.
    pub collection: Vec<u8>,
    /// Buste e lapidi con `seq` maggiore di `since`, byte per byte.
    pub entries: Vec<Vec<u8>>,
}

pub trait Remote {
    /// `GET /collections`: gli id delle collezioni dell'account.
    fn collections(&mut self) -> Result<Vec<String>, RemoteError>;
    /// `PUT /collections/{c}` con il manifest della collezione vuota (`seq` 0).
    fn create(&mut self, collection: &str, raw: &[u8], manifest: &Manifest) -> Result<(), RemoteError>;
    fn changes(&mut self, collection: &str, since: u64) -> Result<Changes, RemoteError>;
    /// `POST /collections/{c}/push`, atomica e condizionata a `base_seq`.
    fn push(&mut self, collection: &str, base_seq: u64, entries: &[Vec<u8>], manifest: &Manifest) -> Result<(), RemoteError>;
    fn put_blob(&mut self, collection: &str, id: &str, raw: &[u8]) -> Result<(), RemoteError>;
    fn get_blob(&mut self, collection: &str, id: &str) -> Result<Vec<u8>, RemoteError>;
}

/// Quanto il server legge in chiaro di una busta.
#[derive(Deserialize)]
struct Head {
    id: String,
    collection: String,
    rev: u64,
    ct: String,
}

#[derive(Deserialize)]
struct CollectionHead {
    id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// `seq` della push che l'ha scritta.
    pub seq: u64,
    pub rev: u64,
    pub raw: Vec<u8>,
}

/// Una collezione sul server: lo stato corrente e quelli passati (per gli
/// attacchi di rollback e di versione vecchia).
#[derive(Debug, Clone)]
pub struct ServerCollection {
    pub raw: Vec<u8>,
    pub manifest: Manifest,
    pub records: BTreeMap<String, Stored>,
    /// `history[s]`: manifest e record al `seq` `s`.
    pub history: Vec<(Manifest, BTreeMap<String, Stored>)>,
}

/// Server onesto in memoria: `seq` per collezione, push condizionata con 409,
/// pull incrementale. Controlla quello che può controllare senza chiavi:
/// firma del manifest con la chiave registrata, `rev` crescenti, limiti.
#[derive(Debug, Clone)]
pub struct MemoryServer {
    /// Chiave Ed25519 registrata per l'account (`PUT /account/keys`).
    pub owner: [u8; 32],
    pub collections: BTreeMap<String, ServerCollection>,
    pub blobs: BTreeMap<(String, String), Vec<u8>>,
}

fn rejected(why: &str) -> RemoteError {
    RemoteError::Rejected(why.into())
}

impl MemoryServer {
    pub fn new(owner: [u8; 32]) -> Self {
        MemoryServer { owner, collections: BTreeMap::new(), blobs: BTreeMap::new() }
    }

    fn check_manifest(&self, collection: &str, raw: &[u8], m: &Manifest) -> Result<(), RemoteError> {
        match m.signer == self.owner && manifest_signature_ok(collection, raw, m) {
            true => Ok(()),
            false => Err(rejected("bad_signature")),
        }
    }
}

impl Remote for MemoryServer {
    fn collections(&mut self) -> Result<Vec<String>, RemoteError> {
        Ok(self.collections.keys().cloned().collect())
    }

    fn create(&mut self, collection: &str, raw: &[u8], manifest: &Manifest) -> Result<(), RemoteError> {
        if self.collections.contains_key(collection) {
            return Err(RemoteError::Conflict);
        }
        let head: CollectionHead = serde_json::from_slice(raw).map_err(|_| rejected("collezione non valida"))?;
        let (empty, _) = records_digest(std::iter::empty());
        if head.id != collection || manifest.seq != 0 || manifest.count != 0 || manifest.digest != empty {
            return Err(rejected("collezione non valida"));
        }
        self.check_manifest(collection, raw, manifest)?;
        let c = ServerCollection { raw: raw.to_vec(), manifest: manifest.clone(), records: BTreeMap::new(), history: vec![(manifest.clone(), BTreeMap::new())] };
        self.collections.insert(collection.into(), c);
        Ok(())
    }

    fn changes(&mut self, collection: &str, since: u64) -> Result<Changes, RemoteError> {
        let c = self.collections.get(collection).ok_or_else(|| rejected("collezione sconosciuta"))?;
        let entries = c.records.values().filter(|s| s.seq > since).map(|s| s.raw.clone()).collect();
        Ok(Changes { manifest: c.manifest.clone(), collection: c.raw.clone(), entries })
    }

    fn push(&mut self, collection: &str, base_seq: u64, entries: &[Vec<u8>], manifest: &Manifest) -> Result<(), RemoteError> {
        let raw = self.collections.get(collection).ok_or_else(|| rejected("collezione sconosciuta"))?.raw.clone();
        let c = &self.collections[collection];
        if c.manifest.seq != base_seq {
            return Err(RemoteError::Conflict);
        }
        if manifest.seq != base_seq + 1 || entries.is_empty() || entries.len() > PUSH_MAX_ENTRIES {
            return Err(rejected("push non valida"));
        }
        self.check_manifest(collection, &raw, manifest)?;
        let mut heads = BTreeMap::new();
        for e in entries {
            let h: Head = serde_json::from_slice(e).map_err(|_| rejected("busta non valida"))?;
            if h.collection != collection || h.ct.is_empty() || c.records.get(&h.id).is_some_and(|s| s.rev >= h.rev) {
                return Err(rejected("revisione non maggiore o collezione errata"));
            }
            if heads.insert(h.id.clone(), (h.rev, e.clone())).is_some() {
                return Err(rejected("id ripetuto"));
            }
        }
        let c = self.collections.get_mut(collection).ok_or_else(|| rejected("collezione sconosciuta"))?;
        for (id, (rev, raw)) in heads {
            c.records.insert(id, Stored { seq: manifest.seq, rev, raw });
        }
        c.manifest = manifest.clone();
        c.history.push((manifest.clone(), c.records.clone()));
        Ok(())
    }

    fn put_blob(&mut self, collection: &str, id: &str, raw: &[u8]) -> Result<(), RemoteError> {
        self.blobs.insert((collection.into(), id.into()), raw.to_vec());
        Ok(())
    }

    fn get_blob(&mut self, collection: &str, id: &str) -> Result<Vec<u8>, RemoteError> {
        self.blobs.get(&(collection.into(), id.into())).cloned().ok_or_else(|| rejected("blob sconosciuto"))
    }
}

/// Attacchi della sezione 2.6 che passano dalle risposte del server.
#[derive(Debug, Clone)]
pub enum Attack {
    /// Stato completo e coerente di un `seq` precedente (rollback).
    Rollback { collection: String, seq: u64 },
    /// Record correnti con il manifest di un `seq` precedente.
    OldManifest { collection: String, seq: u64 },
    /// Un record tolto dalla risposta (pull completo).
    Omit { collection: String, id: String },
    /// Un record sostituito con la sua versione a un `seq` precedente: versione
    /// vecchia, o voce eliminata resuscitata.
    OldVersion { collection: String, id: String, seq: u64 },
    /// Un record in più nella risposta (inventato, di un'altra collezione o
    /// di un altro account).
    Inject { collection: String, raw: Vec<u8> },
    /// Un byte cambiato nel record (testo cifrato, `rev`, data o id).
    Tamper { collection: String, id: String, find: Vec<u8>, replace: Vec<u8> },
    /// Il file della collezione sostituito (un'altra collezione, o una
    /// concessione firmata da un'altra chiave).
    SwapCollection { collection: String, raw: Vec<u8> },
    /// Una collezione in più nell'elenco, servita con il file dato.
    ExtraCollection { collection: String, raw: Vec<u8>, manifest: Manifest },
    /// Il blob di una voce sostituito.
    SwapBlob { collection: String, id: String, raw: Vec<u8> },
    /// La collezione sparisce (cancellazione).
    Drop { collection: String },
    /// Il servizio non risponde.
    Down,
}

/// Server malevolo: il server onesto più un attacco sulle risposte.
pub struct Malicious<'a> {
    pub inner: &'a mut MemoryServer,
    pub attack: Attack,
}

fn replace_once(raw: &[u8], find: &[u8], replace: &[u8]) -> Vec<u8> {
    match raw.windows(find.len().max(1)).position(|w| w == find) {
        Some(i) => [&raw[..i], replace, &raw[i + find.len()..]].concat(),
        None => raw.to_vec(),
    }
}

impl Remote for Malicious<'_> {
    fn collections(&mut self) -> Result<Vec<String>, RemoteError> {
        let mut out = self.inner.collections()?;
        match &self.attack {
            Attack::Down => return Err(RemoteError::Unavailable("server giù".into())),
            Attack::Drop { collection } => out.retain(|c| c != collection),
            Attack::ExtraCollection { collection, .. } => out.push(collection.clone()),
            _ => {}
        }
        Ok(out)
    }

    fn create(&mut self, collection: &str, raw: &[u8], manifest: &Manifest) -> Result<(), RemoteError> {
        self.inner.create(collection, raw, manifest)
    }

    fn changes(&mut self, collection: &str, since: u64) -> Result<Changes, RemoteError> {
        let all = |recs: &BTreeMap<String, Stored>| recs.values().map(|s| s.raw.clone()).collect::<Vec<_>>();
        if let Attack::ExtraCollection { collection: c, raw, manifest } = &self.attack {
            if c == collection {
                return Ok(Changes { manifest: manifest.clone(), collection: raw.clone(), entries: vec![] });
            }
        }
        let mut ch = self.inner.changes(collection, since)?;
        let sc = &self.inner.collections[collection];
        let at = |seq: &u64| sc.history.get(*seq as usize).cloned();
        match &self.attack {
            Attack::Rollback { collection: c, seq } if c == collection => {
                let (m, recs) = at(seq).ok_or_else(|| rejected("seq"))?;
                ch.manifest = m;
                ch.entries = all(&recs);
            }
            Attack::OldManifest { collection: c, seq } if c == collection => ch.manifest = at(seq).ok_or_else(|| rejected("seq"))?.0,
            Attack::Omit { collection: c, id } if c == collection => {
                let mut recs = sc.records.clone();
                recs.remove(id);
                ch.entries = all(&recs);
            }
            Attack::OldVersion { collection: c, id, seq } if c == collection => {
                let mut recs = sc.records.clone();
                match at(seq).and_then(|(_, old)| old.get(id).cloned()) {
                    Some(old) => recs.insert(id.clone(), old),
                    None => recs.remove(id),
                };
                ch.entries = all(&recs);
            }
            Attack::Inject { collection: c, raw } if c == collection => ch.entries.push(raw.clone()),
            Attack::Tamper { collection: c, id, find, replace } if c == collection => {
                let mut recs = sc.records.clone();
                if let Some(s) = recs.get_mut(id) {
                    s.raw = replace_once(&s.raw, find, replace);
                }
                ch.entries = all(&recs);
            }
            Attack::SwapCollection { collection: c, raw } if c == collection => ch.collection = raw.clone(),
            _ => {}
        }
        Ok(ch)
    }

    fn push(&mut self, collection: &str, base_seq: u64, entries: &[Vec<u8>], manifest: &Manifest) -> Result<(), RemoteError> {
        self.inner.push(collection, base_seq, entries, manifest)
    }

    fn put_blob(&mut self, collection: &str, id: &str, raw: &[u8]) -> Result<(), RemoteError> {
        self.inner.put_blob(collection, id, raw)
    }

    fn get_blob(&mut self, collection: &str, id: &str) -> Result<Vec<u8>, RemoteError> {
        match &self.attack {
            Attack::SwapBlob { collection: c, id: i, raw } if c == collection && i == id => Ok(raw.clone()),
            _ => self.inner.get_blob(collection, id),
        }
    }
}
