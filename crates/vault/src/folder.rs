//! Cartella del vault sincronizzata da Dropbox, Syncthing o OneDrive
//! (`docs/CLOUD-DESIGN.md`, 2.8): copie in conflitto, versioni scritte da altri
//! mentre il vault è aperto e rilettura da disco. Niente qui cancella byte:
//! ciò che si toglie di mezzo finisce in `conflicts-resolved/` o resta in
//! `entries/` come copia in conflitto da fondere. La fusione la decide
//! `opskey-sync`.

use sha2::{Digest, Sha256};

use super::*;
use crate::remote::verify_remote;

const RESOLVED: &str = "conflicts-resolved";

/// Una copia in conflitto verificata: busta autentica di questo vault in un
/// file con un nome diverso dall'id che contiene.
pub struct FolderConflict {
    pub path: PathBuf,
    pub id: String,
    pub collection: String,
    pub rev: u64,
    /// SHA-256 del testo cifrato, come in `SyncRecord`.
    pub h: [u8; 32],
    /// Sta in `tombstones/`: è un'eliminazione.
    pub deleted: bool,
    pub raw: Vec<u8>,
}

fn short_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..8].iter().map(|b| format!("{b:02x}")).collect()
}

impl Vault {
    /// Rilegge tutto da disco con le chiavi già aperte. Le modifiche in memoria
    /// non salvate si perdono: prima chiama `save`.
    pub fn reload(&mut self) -> Result<()> {
        let keyring = Keyring::from_secret_bytes(&self.keyring.secret_bytes())?;
        let mut fresh = Vault::load(&self.dir, keyring)?;
        fresh.hold_moves = self.hold_moves;
        let skipped = std::mem::take(&mut self.skipped_files);
        *self = fresh;
        self.skipped_files = skipped;
        // voci server scritte da un'app v3 nel frattempo: scansione e report nel registro
        crate::migrate::lift_scans(self)
    }

    /// C'è una voce (o le impostazioni) che non si è potuta leggere?
    pub fn has_unreadable(&self) -> bool {
        !self.unreadable.is_empty()
    }

    /// `id` ha un file illeggibile in `entries/`: non va toccato.
    pub fn is_unreadable(&self, id: &str) -> bool {
        self.unreadable.contains(id)
    }

    /// Le copie in conflitto verificate in `entries/` e `tombstones/`, in ordine
    /// di percorso, e un avviso per ognuna di quelle rifiutate (lasciate com'è).
    pub fn folder_conflicts(&self) -> Result<(Vec<FolderConflict>, Vec<String>)> {
        let mut dirs = vec![(self.dir.join("entries"), None)];
        for c in self.collections.keys() {
            dirs.push((self.dir.join("tombstones").join(c), Some(c)));
        }
        let (mut found, mut refused) = (vec![], vec![]);
        for (dir, tombs_of) in dirs {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            for e in entries {
                // un file che non si legge si segnala e non ferma gli altri
                let path = match e {
                    Ok(e) => e.path(),
                    Err(e) => {
                        refused.push(format!("Un file della cartella non si legge: {e}."));
                        continue;
                    }
                };
                if path.extension().and_then(|x| x.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
                // il nome è una voce o impostazione del vault, non una copia
                if tombs_of.is_none() && (self.written.contains_key(stem) || self.unreadable.contains(stem)) {
                    continue;
                }
                let raw = match fs::read(&path) {
                    Ok(r) => r,
                    Err(e) => {
                        refused.push(format!("File non letto, lasciato com'è: {} ({e}).", rel(&path)));
                        continue;
                    }
                };
                let Ok(env) = serde_json::from_slice::<Envelope>(&raw) else { continue };
                // il nome di una copia: l'id, un separatore, il resto
                let copy = stem.strip_prefix(env.id.as_str()).and_then(|r| r.chars().next()).is_some_and(|c| !c.is_ascii_alphanumeric());
                if !copy {
                    continue;
                }
                match verify_remote(&self.collections, &self.personal(), tombs_of.unwrap_or(&env.collection), &raw) {
                    Ok(v) if matches!(v.body, Body::Deleted) == tombs_of.is_some() => found.push(FolderConflict {
                        path,
                        id: v.env.id,
                        collection: v.env.collection,
                        rev: v.env.rev,
                        h: v.h,
                        deleted: tombs_of.is_some(),
                        raw,
                    }),
                    _ => refused.push(format!("Copia in conflitto non verificata, lasciata com'è: {}.", rel(&path))),
                }
            }
        }
        found.sort_by(|a, b| a.path.cmp(&b.path));
        refused.sort();
        Ok((found, refused))
    }

    /// La voce contenuta in una copia in conflitto; `None` per nodi e impostazioni.
    pub fn conflict_item(&self, c: &FolderConflict) -> Result<Option<Item>> {
        Ok(match verify_remote(&self.collections, &self.personal(), &c.collection, &c.raw)?.body {
            Body::Item(i) => Some(*i),
            _ => None,
        })
    }

    /// Come `insert_copy`, ma con un id dettato dal contenuto `seed` e senza
    /// cambiare `updated_at`: ripetere la fusione (crash, spostamento del file
    /// fallito, due dispositivi insieme) non moltiplica le copie. `false` se la
    /// copia c'è già o è stata eliminata.
    pub fn insert_conflict_copy(&mut self, mut item: Item, file: Option<&[u8]>, seed: &[u8; 32]) -> Result<bool> {
        item.id = uuid::Builder::from_random_bytes(seed[..16].try_into().map_err(|_| Error::Corrupt)?).into_uuid().to_string();
        if self.written.contains_key(&item.id) || self.tombs.get(&item.id).is_some_and(|t| !t.is_empty()) || self.unreadable.contains(&item.id) {
            return Ok(false);
        }
        self.write_copy(item, file)?;
        Ok(true)
    }

    /// Sposta una copia in conflitto ormai incorporata in `conflicts-resolved/`.
    pub fn archive_conflict(&self, c: &FolderConflict) -> Result<()> {
        let name = c.path.file_name().and_then(|n| n.to_str()).ok_or(Error::Corrupt)?;
        let dir = self.dir.join(RESOLVED).join(if c.deleted { "tombstones" } else { "entries" });
        fs::create_dir_all(&dir)?;
        // mai sopra un file già archiviato (`rename` lo sostituirebbe)
        let mut to = dir.join(name);
        let mut n = 1;
        while to.exists() {
            to = dir.join(format!("{n}-{name}"));
            n += 1;
        }
        fs::rename(&c.path, to)?;
        Ok(())
    }

    /// Conserva in `conflicts-resolved/` la versione di `id` che sta per essere
    /// sostituita da una copia in conflitto.
    pub fn keep_overwritten(&self, id: &str) -> Result<()> {
        let raw = fs::read(self.dir.join("entries").join(format!("{id}.json")))?;
        let dir = self.dir.join(RESOLVED).join("entries");
        fs::create_dir_all(&dir)?;
        write_atomic(&dir.join(format!("{id}.prima-{}.json", short_hash(&raw))), &raw)
    }

    /// Prima di sovrascrivere o togliere `entries/<id>.json`: se sul disco c'è
    /// una versione che non è quella letta o scritta da noi (arrivata dal
    /// servizio di sync a vault aperto) la mette da parte come copia in
    /// conflitto. `next`: il contenuto che si sta per scrivere.
    /// `true` se l'ha messa da parte.
    pub(crate) fn keep_external(&self, id: &str, next: Option<&[u8]>) -> Result<bool> {
        let dir = self.dir.join("entries");
        let raw = match fs::read(dir.join(format!("{id}.json"))) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let known = self.written.get(id).is_some_and(|w| w.file == file_hash(&raw))
            || next.is_some_and(|n| open_envelope(&self.collections, id, &raw).is_ok_and(|(_, plain, _)| n == plain.as_slice()));
        if !known {
            write_atomic(&dir.join(format!("{id}.sync-conflict-opskey-{}.json", short_hash(&raw))), &raw)?;
        }
        Ok(!known)
    }
}
