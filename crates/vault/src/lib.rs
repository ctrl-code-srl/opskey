//! Vault locale cifrato.
//!
//! Su disco (cartella del vault):
//! - `vault.json`: header in chiaro con i parametri Argon2id e la chiave dati (DEK)
//!   cifrata con la chiave derivata dalla password (KEK). Cambiare password
//!   ricifra solo la DEK.
//! - `data.enc`: albero, voci e impostazioni (JSON) cifrati con la DEK.
//! - `blobs/<id>.enc`: contenuto dei file, cifrato con la DEK e legato all'id.
//!
//! Ogni scrittura passa da un file temporaneo e un rename: un crash non lascia
//! un file a metà.

mod crypto;
pub mod model;
pub mod security;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

pub use crypto::Key;
use crypto::KdfParams;
pub use model::*;
pub use security::security_rules;

const AAD_DEK: &[u8] = b"termadv/dek/v1";
const AAD_DATA: &[u8] = b"termadv/data/v1";
const HEADER_VERSION: u32 = 1;
const MIN_PASSWORD_LEN: usize = 10;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("password errata")]
    WrongPassword,
    #[error("dati del vault non decifrabili (file alterato o corrotto)")]
    Decrypt,
    #[error("file del vault corrotto")]
    Corrupt,
    #[error("il vault esiste già")]
    AlreadyExists,
    #[error("vault non trovato")]
    NotFound,
    #[error("la password deve avere almeno {MIN_PASSWORD_LEN} caratteri")]
    WeakPassword,
    #[error("{0}")]
    Invalid(String),
    #[error("crittografia: {0}")]
    Crypto(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("formato: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| Error::Corrupt)
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[derive(Serialize, Deserialize)]
struct Header {
    version: u32,
    kdf: KdfParams,
    wrapped_dek: String,
}

/// Scrive su un file temporaneo, lo porta su disco (`sync_all`) e poi lo
/// rinomina: dopo un blackout resta il file vecchio o quello nuovo, mai uno troncato.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

/// Rende persistente la rinomina. Su Windows una cartella non si apre con
/// `File::open` e NTFS registra la rinomina nel journal: niente da fare.
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

pub fn exists(dir: &Path) -> bool {
    dir.join("vault.json").is_file()
}

/// Vault sbloccato: la DEK vive solo qui e si azzera al drop (blocco).
pub struct Vault {
    dir: PathBuf,
    dek: Key,
    pub data: VaultData,
}

impl Vault {
    pub fn create(dir: &Path, password: &str) -> Result<Self> {
        if exists(dir) {
            return Err(Error::AlreadyExists);
        }
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::WeakPassword);
        }
        fs::create_dir_all(dir.join("blobs"))?;
        let dek = crypto::random_key();
        let v = Vault { dir: dir.to_path_buf(), dek, data: VaultData::default() };
        v.save()?;
        // header per ultimo: è lui che fa "esistere" il vault (vedi `exists`)
        write_header(dir, password, &v.dek)?;
        Ok(v)
    }

    pub fn unlock(dir: &Path, password: &str) -> Result<Self> {
        if !exists(dir) {
            return Err(Error::NotFound);
        }
        let header: Header = serde_json::from_slice(&fs::read(dir.join("vault.json"))?)?;
        if header.version != HEADER_VERSION {
            return Err(Error::Invalid(format!("versione del vault non supportata: {}", header.version)));
        }
        let kek = crypto::derive_key(password, &header.kdf)?;
        let raw = crypto::open(&kek, AAD_DEK, &unb64(&header.wrapped_dek)?).map_err(|e| match e {
            Error::Decrypt => Error::WrongPassword,
            e => e,
        })?;
        let dek: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Corrupt)?;
        let dek = Key::new(dek);
        let plain = crypto::open(&dek, AAD_DATA, &fs::read(dir.join("data.enc"))?)?;
        let mut data: VaultData = serde_json::from_slice(&plain)?;
        // voci precedenti a `secret_changed_at`: la data migliore che si ha è l'ultima modifica
        // (sottostima l'età); resta in memoria e si scrive al primo salvataggio
        for it in data.items.iter_mut().filter(|i| i.secret_changed_at == 0 && !i.secret_material().is_empty()) {
            it.secret_changed_at = it.updated_at;
        }
        Ok(Vault { dir: dir.to_path_buf(), dek, data })
    }

    /// Verifica la password attuale e ricifra la DEK con la nuova.
    pub fn change_password(&self, old: &str, new: &str) -> Result<()> {
        Vault::unlock(&self.dir, old)?;
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::WeakPassword);
        }
        write_header(&self.dir, new, &self.dek)
    }

    pub fn save(&self) -> Result<()> {
        let json = zeroize::Zeroizing::new(serde_json::to_vec(&self.data)?);
        write_atomic(&self.dir.join("data.enc"), &crypto::seal(&self.dek, AAD_DATA, &json)?)
    }

    // --- albero ---

    pub fn save_node(&mut self, mut node: Node) -> Result<Node> {
        if node.name.trim().is_empty() {
            return Err(Error::Invalid("il nome è obbligatorio".into()));
        }
        if let Some(parent) = &node.parent_id {
            if !self.node(parent)?.kind.is_container() {
                return Err(Error::Invalid("un progetto non può contenere altri elementi".into()));
            }
            // spostamento: il nuovo genitore non può stare sotto il nodo stesso
            let mut cur = Some(parent.clone());
            while let Some(id) = cur {
                if id == node.id {
                    return Err(Error::Invalid("un elemento non può stare dentro sé stesso".into()));
                }
                cur = self.node(&id)?.parent_id.clone();
            }
        }
        if !node.kind.is_container() && self.data.nodes.iter().any(|n| n.parent_id.as_deref() == Some(node.id.as_str())) {
            return Err(Error::Invalid("un elemento con figli non può diventare progetto".into()));
        }
        if node.id.is_empty() {
            node.id = new_id();
            node.folders.clear(); // le cartelle si gestiscono solo con folder_*
            self.data.nodes.push(node.clone());
        } else {
            let slot = self.data.nodes.iter_mut().find(|n| n.id == node.id).ok_or(Error::NotFound)?;
            node.folders = slot.folders.clone(); // idem: una copia vecchia dell'interfaccia non le perde
            *slot = node.clone();
        }
        self.save()?;
        Ok(node)
    }

    /// Solo nodi vuoti: niente cancellazioni a cascata di credenziali.
    pub fn delete_node(&mut self, id: &str) -> Result<()> {
        let id = Some(id.to_string());
        if self.data.nodes.iter().any(|n| n.parent_id == id) || self.data.items.iter().any(|i| i.node_id == id) {
            return Err(Error::Invalid("il nodo non è vuoto: sposta o elimina prima il contenuto".into()));
        }
        self.data.nodes.retain(|n| Some(&n.id) != id.as_ref());
        self.save()
    }

    fn node(&self, id: &str) -> Result<&Node> {
        self.data.nodes.iter().find(|n| n.id == id).ok_or(Error::Invalid("nodo inesistente".into()))
    }

    fn node_mut(&mut self, id: &str) -> Result<&mut Node> {
        self.data.nodes.iter_mut().find(|n| n.id == id).ok_or(Error::Invalid("nodo inesistente".into()))
    }

    // --- cartelle (per nodo) ---

    pub fn folder_create(&mut self, node_id: &str, name: &str) -> Result<()> {
        let name = folder_name(name)?;
        let node = self.node_mut(node_id)?;
        if node.folders.contains(&name) {
            return Err(Error::Invalid("la cartella esiste già".into()));
        }
        node.folders.push(name);
        self.save()
    }

    /// Rinomina la cartella e sposta le sue voci. Se `new` esiste già le due
    /// cartelle si fondono: nessuna voce va persa.
    pub fn folder_rename(&mut self, node_id: &str, old: &str, new: &str) -> Result<()> {
        let new = folder_name(new)?;
        let node = self.node_mut(node_id)?;
        node.folders.retain(|f| f != old);
        if !node.folders.contains(&new) {
            node.folders.push(new.clone());
        }
        self.move_folder_items(node_id, old, &new);
        self.save()
    }

    /// Toglie la cartella; le sue voci restano nel nodo, senza cartella.
    pub fn folder_delete(&mut self, node_id: &str, name: &str) -> Result<()> {
        self.node_mut(node_id)?.folders.retain(|f| f != name);
        self.move_folder_items(node_id, name, "");
        self.save()
    }

    fn move_folder_items(&mut self, node_id: &str, from: &str, to: &str) {
        for it in self.data.items.iter_mut().filter(|i| i.node_id.as_deref() == Some(node_id) && i.folder == from) {
            it.folder = to.to_string();
        }
    }

    // --- voci ---

    pub fn item(&self, id: &str) -> Result<&Item> {
        self.data.items.iter().find(|i| i.id == id).ok_or(Error::NotFound)
    }

    pub fn save_item(&mut self, mut item: Item) -> Result<Item> {
        if item.title.trim().is_empty() {
            return Err(Error::Invalid("il titolo è obbligatorio".into()));
        }
        if let Some(n) = &item.node_id {
            self.node(n)?;
        }
        item.tags = normalize_tags(&item.tags);
        item.folder = item.folder.trim().to_string();
        if let (Some(n), false) = (&item.node_id, item.folder.is_empty()) {
            let node = self.node_mut(n)?;
            if !node.folders.contains(&item.folder) {
                node.folders.push(item.folder.clone()); // la cartella scritta a mano diventa esplicita
            }
        }
        item.updated_at = now();
        let has_secret = !item.secret_material().is_empty();
        if item.id.is_empty() {
            item.id = new_id();
            item.file = None; // i file entrano solo da import_file
            item.secret_changed_at = if has_secret { item.updated_at } else { 0 };
            if let Some(s) = item.server.as_mut() {
                s.host_key.clear(); // l'impronta la registra solo il primo collegamento (TOFU)
                s.os = None;
                s.scan = None;
                s.security = None;
            }
            self.data.items.push(item.clone());
        } else {
            let slot = self.data.items.iter_mut().find(|i| i.id == item.id).ok_or(Error::NotFound)?;
            item.file = slot.file.clone(); // metadati del blob non modificabili dall'interfaccia
            // età dei segreti e OS rilevato li decide il vault, non il form
            item.secret_changed_at = match (has_secret, item.secret_material() == slot.secret_material()) {
                (false, _) => 0,
                (true, true) if slot.secret_changed_at != 0 => slot.secret_changed_at,
                _ => item.updated_at,
            };
            if let Some(s) = item.server.as_mut() {
                // un modulo aperto prima del primo collegamento non deve azzerare l'impronta TOFU
                s.host_key = slot.server.as_ref().map(|s| s.host_key.clone()).unwrap_or_default();
                s.os = slot.server.as_ref().and_then(|s| s.os.clone());
                s.scan = slot.server.as_ref().and_then(|s| s.scan.clone());
                s.security = slot.server.as_ref().and_then(|s| s.security.clone());
            }
            *slot = item.clone();
        }
        self.save()?;
        Ok(item)
    }

    /// Registra una nuova scansione (sostituisce la precedente e la sua mappa AI).
    pub fn set_server_scan(&mut self, item_id: &str, inventory: ServerInventory) -> Result<()> {
        let server = self.server_mut(item_id)?;
        server.scan = Some(ServerScan { scanned_at: now(), inventory, graph: None, notes: String::new() });
        self.save()
    }

    /// Salva la mappa AI sulla scansione esistente.
    pub fn set_server_scan_graph(&mut self, item_id: &str, graph: serde_json::Value, notes: String) -> Result<()> {
        let scan = self.server_mut(item_id)?.scan.as_mut().ok_or(Error::NotFound)?;
        scan.graph = Some(graph);
        scan.notes = notes;
        self.save()
    }

    /// Salva l'analisi di sicurezza (sostituisce la precedente); `analyzed_at` lo decide il vault.
    pub fn set_server_security(&mut self, item_id: &str, mut report: SecurityReport) -> Result<()> {
        let server = self.server_mut(item_id)?;
        report.analyzed_at = now();
        server.security = Some(report);
        self.save()
    }

    fn server_mut(&mut self, item_id: &str) -> Result<&mut Server> {
        self.data.items.iter_mut().find(|i| i.id == item_id).and_then(|i| i.server.as_mut()).ok_or(Error::NotFound)
    }

    /// Dimentica l'impronta host: il prossimo collegamento la registra di nuovo (TOFU).
    pub fn forget_host_key(&mut self, item_id: &str) -> Result<()> {
        self.server_mut(item_id)?.host_key.clear();
        self.save()
    }

    /// Registra l'OS rilevato al collegamento (come l'impronta host: fuori da `save_item`).
    pub fn set_server_os(&mut self, item_id: &str, mut os: ServerOs) -> Result<()> {
        let server = self.data.items.iter_mut().find(|i| i.id == item_id).and_then(|i| i.server.as_mut()).ok_or(Error::NotFound)?;
        os.checked_at = now();
        server.os = Some(os);
        self.save()
    }

    /// Copia completa (segreti e file inclusi) con nuovo id e titolo "(copia)".
    pub fn duplicate_item(&mut self, id: &str) -> Result<Item> {
        let mut copy = self.item(id)?.clone();
        copy.id = new_id();
        copy.title = format!("{} (copia)", copy.title);
        copy.updated_at = now();
        if copy.file.is_some() {
            // il blob è legato all'id tramite AAD: va ricifrato col nuovo id
            let bytes = self.read_file(id)?;
            write_atomic(&self.blob_path(&copy.id), &crypto::seal(&self.dek, copy.id.as_bytes(), &bytes)?)?;
        }
        self.data.items.push(copy.clone());
        self.save()?;
        Ok(copy)
    }

    pub fn delete_item(&mut self, id: &str) -> Result<()> {
        let before = self.data.items.len();
        self.data.items.retain(|i| i.id != id);
        if before == self.data.items.len() {
            return Err(Error::NotFound);
        }
        for s in self.data.items.iter_mut().filter_map(|i| i.server.as_mut()) {
            if s.key_item_id.as_deref() == Some(id) {
                s.key_item_id = None;
            }
        }
        self.save()?;
        let blob = self.blob_path(id);
        if blob.exists() {
            fs::remove_file(blob)?;
        }
        Ok(())
    }

    // --- file ---

    fn blob_path(&self, id: &str) -> PathBuf {
        self.dir.join("blobs").join(format!("{id}.enc"))
    }

    pub fn import_file(&mut self, node_id: Option<String>, name: String, bytes: &[u8]) -> Result<Item> {
        let mut item = Item {
            id: new_id(),
            node_id,
            kind: ItemKind::File,
            title: name.clone(),
            description: String::new(),
            tags: vec![],
            folder: String::new(),
            url: String::new(),
            fields: vec![],
            key: None,
            server: None,
            content: String::new(),
            file: Some(FileMeta { name, size: bytes.len() as u64 }),
            updated_at: now(),
            secret_changed_at: 0,
        };
        if let Some(n) = &item.node_id {
            self.node(n)?;
        }
        write_atomic(&self.blob_path(&item.id), &crypto::seal(&self.dek, item.id.as_bytes(), bytes)?)?;
        self.data.items.push(item.clone());
        self.save()?;
        item.content.clear();
        Ok(item)
    }

    pub fn read_file(&self, id: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.item(id)?.file.as_ref().ok_or(Error::Invalid("la voce non è un file".into()))?;
        crypto::open(&self.dek, id.as_bytes(), &fs::read(self.blob_path(id))?)
    }
}

fn write_header(dir: &Path, password: &str, dek: &Key) -> Result<()> {
    let kdf = KdfParams::new_random();
    let kek = crypto::derive_key(password, &kdf)?;
    let header = Header { version: HEADER_VERSION, wrapped_dek: b64(&crypto::seal(&kek, AAD_DEK, dek.as_ref())?), kdf };
    write_atomic(&dir.join("vault.json"), &serde_json::to_vec_pretty(&header)?)
}

fn folder_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::Invalid("il nome della cartella è obbligatorio".into()));
    }
    Ok(name.to_string())
}

pub fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = tags.iter().map(|t| t.trim().to_lowercase()).filter(|t| !t.is_empty()).collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests;
