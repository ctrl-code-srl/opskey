//! Sync del vault (`docs/CLOUD-DESIGN.md`, sezione 2; `docs/SYNC-PROTOCOL.md`,
//! sezioni 7 e 9): motore di fusione puro (`merge`), stato locale (`state`),
//! interfaccia verso il server e server in memoria (`remote`), e il giro di
//! sync che li mette insieme ([`Syncer::round`]).
//!
//! Un giro: elenco delle collezioni; per ognuna pull e verifica completa
//! (buste, manifest firmato, anti-rollback) **prima di scrivere**; fusione per
//! id; esecuzione delle azioni (blob prima delle voci); regole sull'albero;
//! `save`; push condizionate (prima le voci vive, poi le lapidi); stato
//! salvato. Un controllo fallito nella verifica ferma il giro con un errore
//! prima di scrivere voci (al più una collezione nuova, verificata). Un errore
//! dopo, mentre si applicano le versioni remote, lascia su disco le versioni
//! già applicate (autenticate) e il vault con `hold_moves` attivo: finché un
//! giro non finisce, `save` non sposta voci fra collezioni in base a un albero
//! incompleto. Con un 409 il giro finisce con `retry`: se ne fa un altro.

pub mod folder;
pub mod merge;
pub mod remote;
pub mod state;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use opskey_vault::{RecordKind, RemoteRecord, Vault, records_digest};

use merge::{Action, Kind, Slot, Version, plan};
use remote::{PUSH_MAX_ENTRIES, Remote, RemoteError};
use state::{CollectionState, SyncState};

#[derive(Debug)]
pub enum SyncError {
    Vault(opskey_vault::Error),
    Remote(RemoteError),
    /// Un controllo sui dati del server non è passato.
    Refused(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Vault(e) => write!(f, "{e}"),
            SyncError::Remote(RemoteError::Conflict) => write!(f, "il server è cambiato nel frattempo"),
            SyncError::Remote(RemoteError::Rejected(m)) => write!(f, "il server ha rifiutato la richiesta: {m}"),
            SyncError::Remote(RemoteError::Unavailable(m)) => write!(f, "server non raggiungibile: {m}"),
            SyncError::Refused(m) => write!(f, "sincronizzazione rifiutata: {m}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<opskey_vault::Error> for SyncError {
    fn from(e: opskey_vault::Error) -> Self {
        SyncError::Vault(e)
    }
}

impl From<RemoteError> for SyncError {
    fn from(e: RemoteError) -> Self {
        SyncError::Remote(e)
    }
}

fn refused(why: String) -> SyncError {
    SyncError::Refused(why)
}

/// Esito di un giro.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Voci non inviate perché gli altri dispositivi le rifiuterebbero (oltre
    /// 256 KiB di `ct`): restano solo in locale, l'app lo segnala (2.7).
    pub too_large: Vec<String>,
    /// Registri dei riscontri ricevuti fuori dalla collezione del loro server: non
    /// applicati, il giro prosegue; l'app lo segnala.
    pub misplaced: Vec<String>,
    /// Lapidi di spostamenti trattenute perché la voce nella collezione nuova
    /// non è sul server (per esempio troppo grande): la voce resta dov'era per
    /// gli altri dispositivi finché non parte anche lei.
    pub held: Vec<String>,
    /// Versioni remote scritte in locale (`Apply` e `Adopt`).
    pub applied: usize,
    /// Record inviati.
    pub pushed: usize,
    /// Voci locali conservate come "(copia in conflitto, data)".
    pub conflict_copies: usize,
    /// Modifiche locali a nodi o impostazioni sostituite dalla versione remota.
    pub overwritten: usize,
    /// Nodi e voci riattaccati perché il genitore non c'è più o per un ciclo.
    pub reattached: usize,
    /// Il server è cambiato durante il giro (409): serve un altro giro.
    pub retry: bool,
}

/// Una collezione come la vede il server, verificata.
struct View {
    seq: u64,
    digest: [u8; 32],
    records: BTreeMap<String, Version>,
    /// Buste ricevute in questo giro, già verificate.
    raws: BTreeMap<String, (RemoteRecord, Vec<u8>)>,
}

pub struct Syncer {
    path: PathBuf,
    device: String,
    state: SyncState,
    warning: Option<String>,
}

impl Syncer {
    /// Carica lo stato locale del sync da `path` (fuori dalla cartella del
    /// vault) e dichiara al vault le `rev` della base. Va chiamata subito dopo
    /// l'apertura del vault, prima di ogni `save`.
    pub fn open(vault: &mut Vault, path: &Path) -> Result<Self, SyncError> {
        let loaded = SyncState::load(vault, path)?;
        loaded.state.declare(vault);
        Ok(Syncer { path: path.to_path_buf(), device: loaded.device, state: loaded.state, warning: loaded.warning })
    }

    /// Avviso da mostrare all'utente dopo `open` (stato del sync sparito).
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    fn store(&self, vault: &Vault) -> Result<(), SyncError> {
        self.state.store(vault, &self.path, &self.device)
    }

    pub fn state(&self) -> &SyncState {
        &self.state
    }

    /// Un giro di sync completo. Il vault deve essere salvato (le modifiche
    /// in memoria si scrivono qui con `save`).
    pub fn round(&mut self, vault: &mut Vault, remote: &mut dyn Remote) -> Result<Report, SyncError> {
        let mut report = Report::default();
        vault.save()?;
        // da qui l'albero può essere incompleto (collezioni nuove, voci a metà)
        vault.hold_moves(true);
        let on_server: BTreeSet<String> = remote.collections()?.into_iter().collect();
        if let Some(gone) = self.state.collections.keys().find(|c| !on_server.contains(*c)) {
            // ricrearla azzererebbe il `seq` e l'anti-rollback: decide l'utente
            return Err(refused(format!("la collezione {gone} non è più sul server")));
        }

        // 1. pull e verifica, senza scrivere voci
        let mut views = BTreeMap::new();
        for c in &on_server {
            views.insert(c.clone(), self.pull(vault, remote, c, false)?);
        }
        for c in vault.collection_ids() {
            if !views.contains_key(&c) {
                let (digest, count) = records_digest(std::iter::empty());
                let m = vault.sign_manifest(&c, 0, digest, count, opskey_vault::now())?;
                match remote.create(&c, &vault.read_collection_raw(&c)?, &m) {
                    Ok(()) => {}
                    Err(RemoteError::Conflict) => return Ok(Report { retry: true, ..report }),
                    Err(e) => return Err(e.into()),
                }
                views.insert(c, View { seq: 0, digest, records: BTreeMap::new(), raws: BTreeMap::new() });
            }
        }
        // il più alto stato verificato si ricorda subito: un giro che si ferma
        // più avanti non deve permettere un rollback al giro dopo
        for (c, v) in &views {
            if self.state.highest(c).is_none_or(|(seq, _)| v.seq > seq) {
                self.state.seen.insert(c.clone(), (v.seq, v.digest));
            }
        }
        self.store(vault)?;
        // ogni scrittura locale da qui in poi supera ciò che il server ha
        for v in views.values() {
            for (id, r) in &v.records {
                vault.note_base_rev(id, r.rev);
            }
        }

        // 2. fusione per id
        let mut local: BTreeMap<String, BTreeMap<String, Version>> = BTreeMap::new();
        for c in views.keys() {
            local.insert(c.clone(), vault.sync_records(c)?.into_iter().map(|r| (r.id, Version { rev: r.rev, h: r.h, deleted: r.deleted })).collect());
        }
        let empty = BTreeMap::new();
        let base_of = |c: &str| self.state.collections.get(c).map_or(&empty, |s| &s.records);
        let mut ids = BTreeSet::new();
        for c in views.keys() {
            ids.extend(views[c].records.keys().cloned());
            ids.extend(local[c].keys().cloned());
            ids.extend(base_of(c).keys().cloned());
        }
        let mut plans = vec![];
        for id in ids {
            let mut slots = BTreeMap::new();
            for c in views.keys() {
                let s = Slot { base: base_of(c).get(&id).copied(), local: local[c].get(&id).copied(), remote: views[c].records.get(&id).copied() };
                if s != Slot::default() {
                    slots.insert(c.clone(), s);
                }
            }
            let actions = plan(kind_of(vault, &views, &id), &slots);
            if !actions.is_empty() {
                plans.push((id, actions));
            }
        }

        // 3. prima delle voci: buste mancanti (non cambiate dall'ultimo giro) e
        // tutti i blob. Un blob rifiutato ferma il giro prima di toccare le voci;
        // quelli già scritti restano come blob senza voce (FORMAT.md)
        let mut blobs = vec![];
        for (id, actions) in &plans {
            for a in actions {
                let (Action::Apply { collection: c, .. } | Action::Adopt { collection: c, .. }) = a else { continue };
                if !views[c].raws.contains_key(id) {
                    let full = self.pull(vault, remote, c, true)?;
                    let v = views.get_mut(c).ok_or_else(|| refused(format!("collezione {c}")))?;
                    if full.seq != v.seq || full.digest != v.digest {
                        return Err(refused(format!("il server ha cambiato la collezione {c} durante il giro")));
                    }
                    v.raws = full.raws;
                }
                let (rr, _) = views[c].raws.get(id).ok_or_else(|| refused(format!("il server non ha la busta {id}")))?;
                if rr.has_file {
                    blobs.push((c.clone(), id.clone(), remote.get_blob(c, id)?));
                }
            }
        }

        for (c, id, blob) in &blobs {
            vault.apply_remote_blob(c, id, blob)?;
        }

        // 4. copie in conflitto, scritte su disco prima di applicare il remoto
        // che le sostituisce (`insert_copy` scrive solo la copia)
        for (id, actions) in &plans {
            // stesso contenuto da due dispositivi (la stessa riparazione
            // dell'albero, la stessa modifica): `h` diversi ma niente da salvare
            let same = match remote_version(actions) {
                Some(c) => vault.same_content(c, &views[c].raws[id].1)?,
                None => false,
            };
            if same {
                continue;
            }
            if actions.iter().any(|a| matches!(a, Action::Overwritten { .. })) {
                report.overwritten += 1;
            }
            if actions.iter().any(|a| matches!(a, Action::ConflictCopy { .. })) {
                let mut item = vault.item(id)?.clone();
                let file = match item.file {
                    Some(_) => Some(vault.read_file(id)?),
                    None => None,
                };
                item.title = format!("{} (copia in conflitto, {})", item.title, date(opskey_vault::now()));
                vault.insert_copy(item, file.as_deref().map(|b| b.as_slice()))?;
                report.conflict_copies += 1;
            }
        }

        // 5. versioni remote
        for (id, actions) in &plans {
            for a in actions {
                match a {
                    Action::ConflictCopy { .. } => {}
                    Action::Overwritten { .. } => {}
                    Action::Apply { collection: c, expected, moved_from } | Action::Adopt { collection: c, expected, moved_from } => {
                        let raw = &views[c].raws[id].1;
                        if views[c].raws[id].0.kind == RecordKind::Register && vault.is_misplaced_register(c, raw)? {
                            // tutte le azioni di questo id: le successive presuppongono questa
                            report.misplaced.push(id.clone());
                            break;
                        }
                        match a {
                            Action::Apply { .. } => vault.apply_remote(c, raw, expected.as_ref(), moved_from.as_ref())?,
                            _ => vault.adopt_remote(c, raw, expected.as_ref(), moved_from.as_ref())?,
                        }
                        report.applied += 1;
                    }
                    Action::Rewrite { remote_rev, .. } => vault.note_remote_rev(id, *remote_rev),
                    Action::Push { .. } => {}
                }
            }
        }

        // 6. albero (genitori eliminati, cicli) e salvataggio
        report.reattached = tree::fix(vault);
        vault.hold_moves(false);
        vault.save()?;
        self.state.collections = views.iter().map(|(c, v)| (c.clone(), CollectionState { seq: v.seq, digest: v.digest, records: v.records.clone() })).collect();
        self.store(vault)?;

        // 7. push: prima le voci vive in ogni collezione, poi le lapidi (2.5)
        for tombs in [false, true] {
            for (c, cs) in self.state.collections.clone() {
                let todo: Vec<_> = vault
                    .sync_records(&c)?
                    .into_iter()
                    .filter(|r| r.deleted == tombs && cs.records.get(&r.id).is_none_or(|s| r.rev > s.rev))
                    .collect();
                // una voce oltre il limite non passa la verifica degli altri dispositivi: resta locale (2.7)
                let mut todo_ok = vec![];
                for r in todo {
                    // lapide di uno spostamento: parte solo se la voce è già viva sul server
                    // nella collezione nuova, altrimenti gli altri dispositivi la perderebbero
                    if let Some(live) = vault.collection_of(&r.id).filter(|l| tombs && *l != c) {
                        let on_server = self.state.collections.get(live).and_then(|s| s.records.get(&r.id));
                        if on_server.is_none_or(|v| v.deleted) {
                            report.held.push(r.id);
                            continue;
                        }
                    }
                    match vault.check_remote(&c, &vault.read_record_raw(&c, &r.id)?).is_err() {
                        true => report.too_large.push(r.id),
                        false => todo_ok.push(r),
                    }
                }
                let todo = todo_ok;
                for chunk in todo.chunks(PUSH_MAX_ENTRIES) {
                    let mut raws = vec![];
                    let mut next = self.state.collections[&c].clone();
                    for r in chunk {
                        let raw = vault.read_record_raw(&c, &r.id)?;
                        if vault.check_remote(&c, &raw)?.has_file {
                            remote.put_blob(&c, &r.id, &vault.read_blob_raw(&c, &r.id)?)?;
                        }
                        raws.push(raw);
                        next.records.insert(r.id.clone(), Version { rev: r.rev, h: r.h, deleted: r.deleted });
                    }
                    let (digest, count) = records_digest(next.records.iter().map(|(id, v)| (id.as_str(), &v.h)));
                    let m = vault.sign_manifest(&c, next.seq + 1, digest, count, opskey_vault::now())?;
                    match remote.push(&c, next.seq, &raws, &m) {
                        Ok(()) => {}
                        Err(RemoteError::Conflict) => return Ok(Report { retry: true, ..report }),
                        Err(e) => return Err(e.into()),
                    }
                    (next.seq, next.digest) = (m.seq, digest);
                    self.state.collections.insert(c.clone(), next);
                    self.state.seen.insert(c.clone(), (m.seq, digest));
                    self.store(vault)?;
                    report.pushed += raws.len();
                }
            }
        }
        Ok(report)
    }

    /// Pull di una collezione e verifica completa (sezione 7 e 9.1), senza
    /// scrivere voci: buste valide per questa collezione, stato ricalcolato
    /// uguale al manifest firmato, `seq` non minore dell'ultimo visto e, a
    /// parità, stesso digest. `full`: da zero invece che dall'ultimo `seq`.
    fn pull(&self, vault: &mut Vault, remote: &mut dyn Remote, c: &str, full: bool) -> Result<View, SyncError> {
        let base = self.state.collections.get(c);
        let since = base.filter(|_| !full).map_or(0, |b| b.seq);
        let ch = remote.changes(c, since)?;
        let head: serde_json::Value = serde_json::from_slice(&ch.collection).map_err(|_| refused(format!("collezione {c} non valida")))?;
        if head.get("id").and_then(|v| v.as_str()) != Some(c) {
            return Err(refused(format!("il server ha servito un'altra collezione al posto di {c}")));
        }
        if let Some(b) = self.state.highest(c).map(|(seq, digest)| CollectionState { seq, digest, records: BTreeMap::new() }) {
            if ch.manifest.seq < b.seq {
                return Err(refused(format!("la collezione {c} è tornata indietro (seq {} dopo {})", ch.manifest.seq, b.seq)));
            }
            // regola 5 prima del ricalcolo, così il messaggio dice cosa è successo
            if ch.manifest.seq == b.seq && ch.manifest.digest != b.digest {
                return Err(refused(format!("la collezione {c} ha due stati diversi con lo stesso seq (fork)")));
            }
        }
        // concessione firmata da noi; una collezione nuova si scrive qui, ed è valida a prescindere dal manifest
        vault.apply_remote_collection(&ch.collection)?;
        let mut records = match base {
            Some(b) if !full => b.records.clone(),
            _ => BTreeMap::new(),
        };
        let mut raws = BTreeMap::new();
        for raw in ch.entries {
            let rr = vault.check_remote(c, &raw)?;
            let id = rr.record.id.clone();
            records.insert(id.clone(), Version { rev: rr.record.rev, h: rr.record.h, deleted: rr.record.deleted });
            if raws.insert(id.clone(), (rr, raw)).is_some() {
                return Err(refused(format!("il server ha mandato due volte {id}")));
            }
        }
        let (digest, count) = records_digest(records.iter().map(|(id, v)| (id.as_str(), &v.h)));
        vault.verify_manifest(c, &ch.collection, &ch.manifest, &digest, count)?;
        Ok(View { seq: ch.manifest.seq, digest, records, raws })
    }
}

/// Il tipo dell'id: dalla voce locale decifrata, altrimenti dalla busta remota.
fn kind_of(vault: &Vault, views: &BTreeMap<String, View>, id: &str) -> Kind {
    if id == "settings" {
        return Kind::Settings;
    }
    if vault.data.nodes.iter().any(|n| n.id == id) {
        return Kind::Node;
    }
    if vault.data.items.iter().any(|i| i.id == id) {
        return Kind::Item;
    }
    if vault.data.registers.iter().any(|r| r.id == id) {
        return Kind::Register;
    }
    let remote = views.values().filter_map(|v| v.raws.get(id)).map(|(r, _)| r.kind).find(|k| *k != RecordKind::Deleted);
    match remote {
        Some(RecordKind::Node) => Kind::Node,
        Some(RecordKind::Settings) => Kind::Settings,
        Some(RecordKind::Register) => Kind::Register,
        _ => Kind::Item,
    }
}

/// `AAAA-MM-GG` (UTC) dai secondi Unix, per il titolo delle copie in conflitto.
/// Collezione della versione remota che un piano applica (`Apply`/`Adopt` di una voce viva).
fn remote_version(actions: &[Action]) -> Option<&String> {
    actions.iter().find_map(|a| match a {
        Action::Apply { collection, .. } | Action::Adopt { collection, .. } => Some(collection),
        _ => None,
    })
}

fn date(secs: u64) -> String {
    // algoritmo "days from civil" di H. Hinnant, al contrario
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests;
