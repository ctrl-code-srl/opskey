//! Vault locale cifrato, formato v4 (descritto in `FORMAT.md`).
//!
//! Su disco (cartella del vault):
//! - `vault.json`: header in chiaro: versione, parametri Argon2id, chiavi pubbliche
//!   dell'utente e le sue chiavi private cifrate con la chiave derivata dalla
//!   password. Cambiare password riscrive solo questo file.
//! - `collections/<id>.json`: chiave di ogni collezione (unità di condivisione)
//!   avvolta per l'utente con HPKE e firmata.
//! - `entries/<id>.json`: ogni nodo, voce, registro dei riscontri e le
//!   impostazioni, cifrati uno per uno con la chiave della loro collezione.
//! - `blobs/<collezione>/<id>.enc`: contenuto dei file.
//! - `tombstones/<collezione>/<id>.json`: lapidi di voci eliminate o spostate
//!   in un'altra collezione (servono al sync).
//!
//! Un vault v1 (un solo `data.enc`), v2 (senza lapidi) o v3 (scansioni dentro
//! la voce del server) si migra al primo sblocco: vedi `migrate.rs`.
//! Ogni scrittura passa da un file temporaneo e un rename: un crash non lascia
//! un file a metà.

mod crypto;
mod migrate;
pub mod model;
#[doc(hidden)]
pub mod fuzzing;
mod folder;
mod manifest;
mod remote;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crypto::KdfParams;
pub use crypto::{Key, Keyring, PublicKeys, WrappedKey, random_key};
pub use manifest::{Manifest, collection_meta_hash, manifest_message, manifest_signature_ok, records_digest};
pub use remote::{MAX_REMOTE_CT, MAX_REMOTE_ENVELOPE, RecordKind, RemoteRecord, SyncRecord};
pub use folder::FolderConflict;
pub use model::*;

// prefisso storico `termadv/` (nome precedente del prodotto): cambiarlo renderebbe illeggibili i vault esistenti (vale anche per entry/collection/blob)
const AAD_KEYRING: &[u8] = b"termadv/keyring/v2";
const HEADER_VERSION: u32 = 4;
const MIN_PASSWORD_LEN: usize = 10;
/// Id (e nome del file) delle impostazioni.
pub const SETTINGS_ID: &str = "settings";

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

/// Header v2, v3 e v4 (`vault.json`): cambia solo `version`.
#[derive(Serialize, Deserialize)]
struct Header {
    version: u32,
    kdf: KdfParams,
    keyring: SealedKeyring,
}

/// Chiavi pubbliche in chiaro, private sigillate con la chiave della password.
#[derive(Serialize, Deserialize)]
struct SealedKeyring {
    x25519: String,
    ed25519: String,
    sealed: String,
}

/// Solo il campo comune a tutte le versioni dell'header.
#[derive(Deserialize)]
struct HeaderVersion {
    version: u32,
}

/// `collections/<id>.json`: concessioni della chiave e metadati cifrati.
#[derive(Serialize, Deserialize)]
struct CollectionFile {
    id: String,
    grants: Vec<WrappedKey>,
    /// `CollectionMeta` cifrato con la chiave della collezione.
    meta: String,
}

#[derive(Serialize, Deserialize)]
struct CollectionMeta {
    /// Nodo radice del sottoalbero; `None` per la collezione personale.
    root: Option<String>,
}

struct Collection {
    key: Key,
    root: Option<String>,
}

/// `entries/<id>.json`: id, collezione, revisione e ora di scrittura in chiaro
/// (servono al sync) e legati al contenuto cifrato tramite AAD.
#[derive(Serialize, Deserialize)]
struct Envelope {
    id: String,
    collection: String,
    rev: u64,
    modified: u64,
    ct: String,
}

impl Envelope {
    fn aad(&self) -> Vec<u8> {
        format!("termadv/entry/v2\0{}\0{}\0{}\0{}", self.id, self.collection, self.rev, self.modified).into_bytes()
    }
}

/// Contenuto cifrato di una voce.
#[derive(Deserialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
enum Body {
    Node(Node),
    Item(Box<Item>),
    Settings(SettingsBody),
    #[serde(rename = "security_register")]
    Register(Box<SecurityRegister>),
    /// Lapide: solo in `tombstones/`.
    Deleted,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SettingsBody {
    settings: Settings,
    ai_keys: AiKeys,
}

/// Come `Body`, in prestito: serializza senza copiare i segreti.
#[derive(Serialize)]
#[serde(tag = "t", content = "v", rename_all = "snake_case")]
enum BodyRef<'a> {
    Node(&'a Node),
    Item(&'a Item),
    Settings { settings: &'a Settings, ai_keys: &'a AiKeys },
    #[serde(rename = "security_register")]
    Register(&'a SecurityRegister),
    Deleted,
}

/// Ultimo stato scritto di una voce: `save` riscrive solo ciò che è cambiato.
struct Written {
    collection: String,
    rev: u64,
    plain: Zeroizing<Vec<u8>>,
    /// SHA-256 del file di `entries/` letto o scritto per ultimo: dice se da
    /// allora è cambiato. `plain` non basta, a volte si svuota per riscrivere.
    file: [u8; 32],
}

fn file_hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn keyring_aad(x25519: &[u8], ed25519: &[u8]) -> Vec<u8> {
    [AAD_KEYRING, x25519, ed25519].concat()
}

fn collection_aad(id: &str) -> Vec<u8> {
    format!("termadv/collection/v2\0{id}").into_bytes()
}

fn blob_aad(id: &str, collection: &str) -> Vec<u8> {
    format!("termadv/blob/v2\0{id}\0{collection}").into_bytes()
}

/// `id` è un id valido (lettere, cifre, `-`, `_`): diventa un nome di file.
pub fn is_id(id: &str) -> bool {
    check_id(id).is_ok()
}

/// Gli id diventano nomi di file: solo caratteri sicuri.
fn check_id(id: &str) -> Result<()> {
    match !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        true => Ok(()),
        false => Err(Error::Corrupt),
    }
}

/// `(id, contenuto)` dei file `<id>.<ext>` di una cartella (assente = vuota).
/// Un file il cui nome non è un id (es. "<id> (copia in conflitto).json" di
/// Dropbox o "<id>.sync-conflict-….json" di Syncthing) si ignora e si segnala.
fn read_records(dir: &Path, ext: &str, warnings: &mut Vec<String>) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for e in entries {
        let path = e?.path();
        if path.extension().and_then(|x| x.to_str()) != Some(ext) {
            continue; // `.tmp` di una scrittura interrotta
        }
        match path.file_stem().and_then(|s| s.to_str()).filter(|id| check_id(id).is_ok()) {
            Some(id) => out.push((id.to_string(), fs::read(&path)?)),
            None => warnings.push(format!("File estraneo ignorato: {} {CONFLICT_NOTE}.", rel(&path))),
        }
    }
    Ok(out)
}

/// Percorso da mostrare negli avvisi: cartella e nome del file.
fn rel(path: &Path) -> String {
    let name = |p: Option<&Path>| p.and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    format!("{}/{}", name(path.parent()), name(Some(path)))
}

/// Perché una busta non si è letta. Negli avvisi va solo questo, mai il
/// messaggio di serde: potrebbe citare valori decifrati.
#[derive(Debug)]
enum Unreadable {
    /// JSON della busta o del contenuto decifrato non valido.
    Format,
    /// L'id nella busta (qui) non coincide col nome del file.
    IdMismatch(String),
    UnknownCollection,
    /// Autenticazione fallita: file alterato, spostato o con metadati cambiati.
    Decrypt,
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Unreadable::Format => "formato non valido",
            Unreadable::IdMismatch(_) => "l'id nel file non coincide col nome",
            Unreadable::UnknownCollection => "collezione sconosciuta",
            Unreadable::Decrypt => "decifratura non riuscita",
        })
    }
}

/// Legge una busta: nome del file e id coincidono, collezione nota, AAD valida.
fn open_envelope(collections: &HashMap<String, Collection>, id: &str, raw: &[u8]) -> std::result::Result<(Envelope, Zeroizing<Vec<u8>>, Body), Unreadable> {
    let env: Envelope = serde_json::from_slice(raw).map_err(|_| Unreadable::Format)?;
    if env.id != id {
        return Err(Unreadable::IdMismatch(env.id));
    }
    let key = &collections.get(&env.collection).ok_or(Unreadable::UnknownCollection)?.key;
    let ct = unb64(&env.ct).map_err(|_| Unreadable::Format)?;
    let plain = crypto::open(key, &env.aad(), &ct).map_err(|_| Unreadable::Decrypt)?;
    let body = serde_json::from_slice::<Body>(&plain).map_err(|_| Unreadable::Format)?;
    Ok((env, plain, body))
}

/// Copia in conflitto di OneDrive e simili: nome `<id><suffisso>` con dentro
/// la busta di `<id>`. Il nome passa `check_id` ma non è un id del vault.
fn is_conflict_copy(name: &str, reason: &Unreadable) -> bool {
    matches!(reason, Unreadable::IdMismatch(inner) if name.len() > inner.len() && name.starts_with(inner.as_str()) && check_id(inner).is_ok())
}

const CONFLICT_NOTE: &str = "(forse una copia in conflitto creata da un servizio di sincronizzazione)";

/// Revisione oltre la quale una busta si rifiuta (e una `rev` non autenticata
/// si ignora): 2^53 resta esatto anche come numero JSON in JavaScript.
const MAX_REV: u64 = 1 << 53;

/// Di quanto una `rev` non autenticata (lapide illeggibile, `note_remote_rev`)
/// può alzare la prossima revisione oltre la massima autenticata nota per
/// quell'id: basta per le modifiche fatte altrove, e un valore inventato non
/// esaurisce lo spazio fino a `MAX_REV`.
const UNAUTH_REV_MARGIN: u64 = 1 << 20;

/// `tombstones/<collezione>/<id>.json` → id → collezione → `rev`. Come per le
/// voci, una lapide illeggibile o fuori posto si salta e si segnala; la sua
/// `rev`, se si legge dal JSON in chiaro, va in `floor` (id → `rev` minima della
/// prossima scrittura): la lapide c'è anche se non si decifra.
fn read_tombstones(
    dir: &Path,
    collections: &HashMap<String, Collection>,
    warnings: &mut Vec<String>,
    floor: &mut HashMap<String, u64>,
) -> Result<HashMap<String, HashMap<String, u64>>> {
    let mut out: HashMap<String, HashMap<String, u64>> = HashMap::new();
    let root = dir.join("tombstones");
    let subdirs = match fs::read_dir(&root) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for e in subdirs {
        let e = e?;
        let cid = e.file_name().to_string_lossy().into_owned();
        let is_dir = e.file_type()?.is_dir();
        // come in entries/: file nascosti (.DS_Store) e non .json (desktop.ini) si ignorano in silenzio
        if cid.starts_with('.') || (!is_dir && Path::new(&cid).extension().and_then(|x| x.to_str()) != Some("json")) {
            continue;
        }
        if !is_dir || !collections.contains_key(&cid) {
            warnings.push(format!("Elemento estraneo ignorato: tombstones/{cid}."));
            continue;
        }
        for (id, raw) in read_records(&e.path(), "json", warnings)? {
            match open_envelope(collections, &id, &raw) {
                Ok((env, _, Body::Deleted)) if env.collection == cid => {
                    out.entry(id.clone()).or_default().insert(cid.clone(), env.rev);
                }
                Ok(_) => warnings.push(format!("Lapide illeggibile ignorata: tombstones/{cid}/{id}.json (contenuto inatteso).")),
                Err(r) if is_conflict_copy(&id, &r) => warnings.push(format!("File estraneo ignorato: tombstones/{cid}/{id}.json {CONFLICT_NOTE}.")),
                Err(r) => warnings.push(format!("Lapide illeggibile ignorata: tombstones/{cid}/{id}.json ({r}).")),
            }
            if !out.get(&id).is_some_and(|t| t.contains_key(&cid)) {
                // `rev` non autenticata: alza solo la prossima revisione, entro MAX_REV
                if let Some(rev) = serde_json::from_slice::<Envelope>(&raw).ok().map(|e| e.rev).filter(|&r| r <= MAX_REV) {
                    let f = floor.entry(id).or_default();
                    *f = (*f).max(rev);
                }
            }
        }
    }
    Ok(out)
}

fn cannot_move() -> Error {
    Error::Invalid("nel vault ci sono voci illeggibili: finché non vengono ripristinate non si può spostare nulla in un'altra collezione".into())
}

fn settings_unreadable() -> Error {
    Error::Invalid("le impostazioni salvate nel vault sono illeggibili: impostazioni e chiavi API non si possono salvare finché il file non viene ripristinato".into())
}

/// Errore per un header di versione sconosciuta (anche più recente di questa app).
fn unsupported(version: u32) -> Error {
    Error::Invalid(format!(
        "versione del vault non supportata: {version}. Se il vault è stato aperto con una versione più recente di OpsKey, aggiorna l'app."
    ))
}

fn remove_dir_if_exists(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Vault sbloccato: portachiavi e chiavi delle collezioni vivono solo qui e si
/// azzerano al drop (blocco).
pub struct Vault {
    dir: PathBuf,
    keyring: Keyring,
    collections: HashMap<String, Collection>,
    written: HashMap<String, Written>,
    /// Voci file migrate dal v1 senza contenuto (blob v1 mancante o illeggibile).
    skipped_files: Vec<String>,
    /// Revisione delle lapidi: id → collezione → `rev`.
    tombs: HashMap<String, HashMap<String, u64>>,
    /// Id i cui file in `entries/` non si sono letti: `save` non li tocca mai.
    unreadable: HashSet<String>,
    /// `rev` minima della prossima scrittura di un id, oltre a voci e lapidi
    /// lette: lapidi illeggibili e revisioni remote note (`note_remote_rev`).
    rev_floor: HashMap<String, u64>,
    /// Avvisi dell'apertura (file estranei o illeggibili), per l'utente.
    warnings: Vec<String>,
    /// `save` non sposta voci già scritte fra collezioni (`hold_moves`).
    hold_moves: bool,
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
        // senza header ciò che resta di un create interrotto è indecifrabile
        // (il portachiavi stava nell'header mai scritto): si riparte da zero
        for sub in ["entries", "collections", "blobs", "tombstones"] {
            remove_dir_if_exists(&dir.join(sub))?;
        }
        let v = Vault::init(dir, VaultData::default())?;
        // header per ultimo: è lui che fa "esistere" il vault (vedi `exists`)
        write_header(dir, password, &v.keyring)?;
        Ok(v)
    }

    /// Tutto tranne l'header: cartelle, portachiavi nuovo, collezione personale, voci.
    fn init(dir: &Path, data: VaultData) -> Result<Self> {
        for sub in ["entries", "collections", "blobs", "tombstones"] {
            fs::create_dir_all(dir.join(sub))?;
        }
        let mut v = Vault {
            dir: dir.to_path_buf(),
            keyring: Keyring::generate(),
            collections: HashMap::new(),
            written: HashMap::new(),
            skipped_files: vec![],
            tombs: HashMap::new(),
            unreadable: HashSet::new(),
            rev_floor: HashMap::new(),
            warnings: vec![],
            hold_moves: false,
            data,
        };
        v.add_collection(None)?;
        v.save()?;
        Ok(v)
    }

    pub fn unlock(dir: &Path, password: &str) -> Result<Self> {
        if !exists(dir) {
            return Err(Error::NotFound);
        }
        let header: HeaderVersion = serde_json::from_slice(&fs::read(dir.join("vault.json"))?)?;
        let mut v = match header.version {
            1 => migrate::from_v1(dir, password)?,
            2 | 3 => migrate::from_v2_or_v3(dir, password, header.version)?,
            HEADER_VERSION => {
                let v = Vault::open(dir, password)?;
                // riordino: se fallisce il vault v2 è comunque integro, si riprova al prossimo sblocco
                let _ = migrate::archive_v1_leftovers(dir);
                v
            }
            n => return Err(unsupported(n)),
        };
        // v3 → v4: scansioni e report dalla voce server al registro. Dopo l'header, così
        // un client v3 non apre un vault a metà; un'interruzione si riprende da qui.
        migrate::lift_scans(&mut v)?;
        // voci precedenti a `secret_changed_at`: la data migliore che si ha è l'ultima modifica
        // (sottostima l'età); resta in memoria e si scrive al primo salvataggio
        for it in v.data.items.iter_mut().filter(|i| i.secret_changed_at == 0 && !i.secret_material().is_empty()) {
            it.secret_changed_at = it.updated_at;
        }
        Ok(v)
    }

    /// Apre un vault v2 o v3 (stessa struttura; il v2 non ha lapidi): portachiavi,
    /// collezioni, voci, lapidi. Una collezione alterata fa fallire l'apertura;
    /// una voce o una lapide illeggibile si salta e si segnala in `warnings`.
    pub(crate) fn open(dir: &Path, password: &str) -> Result<Self> {
        Self::load(dir, open_keyring(dir, password)?)
    }

    fn load(dir: &Path, keyring: Keyring) -> Result<Self> {
        let mut warnings = Vec::new();
        let mut collections = HashMap::new();
        for (id, raw) in read_records(&dir.join("collections"), "json", &mut warnings)? {
            let c = load_collection(&keyring, &id, &raw)?;
            collections.insert(id, c);
        }
        if collections.values().filter(|c| c.root.is_none()).count() != 1 {
            return Err(Error::Corrupt);
        }
        let mut data = VaultData::default();
        let mut written = HashMap::new();
        let mut unreadable = HashSet::new();
        for (id, raw) in read_records(&dir.join("entries"), "json", &mut warnings)? {
            let res = open_envelope(&collections, &id, &raw).and_then(|(env, plain, body)| {
                match body {
                    Body::Node(n) if n.id == id && !SecurityRegister::is_register_id(&id) => data.nodes.push(n),
                    Body::Item(i) if i.id == id && !SecurityRegister::is_register_id(&id) => data.items.push(*i),
                    Body::Settings(s) if id == SETTINGS_ID => (data.settings, data.ai_keys) = (s.settings, s.ai_keys),
                    Body::Register(r) if r.id == id && id == SecurityRegister::id_for(&r.server_id) => data.registers.push(*r),
                    _ => return Err(Unreadable::Format),
                }
                written.insert(id.clone(), Written { collection: env.collection, rev: env.rev, plain, file: file_hash(&raw) });
                Ok(())
            });
            match res {
                Ok(()) => {}
                // `<id>-PC.json` di OneDrive: un file estraneo, non una voce del vault
                Err(r) if is_conflict_copy(&id, &r) => warnings.push(format!("File estraneo ignorato: entries/{id}.json {CONFLICT_NOTE}.")),
                Err(_) if id == SETTINGS_ID => {
                    warnings.push(format!(
                        "Impostazioni illeggibili: entries/{SETTINGS_ID}.json non si è decifrato. Valgono le impostazioni predefinite e non si possono salvare impostazioni né chiavi API finché il file non viene ripristinato (non viene modificato né cancellato)."
                    ));
                    unreadable.insert(id);
                }
                // la voce sparisce dalla vista ma il file resta: niente si perde
                Err(r) => {
                    warnings.push(format!("Voce illeggibile lasciata com'è: entries/{id}.json ({r}). Il file non viene modificato né cancellato."));
                    unreadable.insert(id);
                }
            }
        }
        let mut rev_floor = HashMap::new();
        let mut tombs = read_tombstones(dir, &collections, &mut warnings, &mut rev_floor)?;
        // lapide con `rev` minore della voce viva nella stessa collezione: la voce
        // è stata riscritta e ci si è interrotti prima di togliere la lapide.
        // È superata: si toglie (al meglio, anche su supporto in sola lettura).
        for (id, w) in &written {
            if let Some(t) = tombs.get_mut(id) {
                if t.get(&w.collection).is_some_and(|&r| r < w.rev) {
                    t.remove(&w.collection);
                    let _ = remove_if_exists(&dir.join("tombstones").join(&w.collection).join(format!("{id}.json")));
                }
            }
        }
        // lapide con `rev` maggiore nella stessa collezione di una voce viva:
        // eliminazione o spostamento interrotti a metà. La voce resta (niente si
        // cancella da solo) e il prossimo `save` la riscrive con `rev` più alta.
        for (id, w) in written.iter_mut() {
            if tombs.get(id).and_then(|t| t.get(&w.collection)).is_some_and(|&t| t >= w.rev) {
                w.plain = Zeroizing::new(vec![]);
            }
        }
        // un registro sta nella collezione del suo server, o in quella da cui il server si è
        // spostato (lapide; spostamento interrotto, `save` lo riallinea). Altrove è un
        // registro estraneo (scritto da chi ha un'altra collezione): si salta e non si tocca.
        data.registers.retain(|r| {
            let Some(rc) = written.get(&r.id).map(|w| w.collection.clone()) else { return false };
            let Some(sc) = written.get(&r.server_id).map(|w| w.collection.as_str()) else { return true };
            let moved_from = tombs.get(&r.server_id).is_some_and(|t| t.contains_key(&rc));
            if sc == rc || moved_from {
                return true;
            }
            warnings.push(format!("Registro dei riscontri ignorato: entries/{}.json non sta nella collezione del suo server. Il file non viene modificato né cancellato.", r.id));
            unreadable.insert(r.id.clone());
            false
        });
        // come una voce illeggibile: `save` non lo conosce, quindi non lo riscrive né lo toglie
        written.retain(|id, _| !unreadable.contains(id) || id == SETTINGS_ID);
        let lost: Vec<String> =
            data.items.iter().filter(|i| i.node_id.as_ref().is_some_and(|n| !data.nodes.iter().any(|x| &x.id == n))).map(|i| format!("«{}»", i.title)).collect();
        if !lost.is_empty() {
            warnings.push(format!(
                "Voci senza posizione, il loro elemento della struttura è stato eliminato o non è leggibile: {}. Restano nella collezione in cui erano: per rimetterle a posto aprile e scegli una posizione.",
                lost.join(", ")
            ));
        }
        // l'ordine di read_dir dipende dal filesystem: si fissa per id
        data.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        data.items.sort_by(|a, b| a.id.cmp(&b.id));
        data.registers.sort_by(|a, b| a.id.cmp(&b.id));
        warnings.sort();
        Ok(Vault { dir: dir.to_path_buf(), keyring, collections, written, skipped_files: vec![], tombs, unreadable, rev_floor, warnings, hold_moves: false, data })
    }

    /// Verifica la password attuale e risigilla il portachiavi con la nuova:
    /// collezioni e voci non dipendono dalla password e restano come sono.
    /// Cancella anche `v1-backup/`: si apre con la vecchia password, che chi la
    /// cambia può considerare trapelata.
    pub fn change_password(&self, old: &str, new: &str) -> Result<()> {
        open_keyring(&self.dir, old)?;
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::WeakPassword);
        }
        // prima del nuovo header: se fallisce la password non cambia e si può riprovare
        self.delete_v1_backup()?;
        write_header(&self.dir, new, &self.keyring)
    }

    /// Cancella la copia del vault v1 lasciata dalla migrazione (vedi `FORMAT.md`).
    /// Non fa nulla se non c'è.
    pub fn delete_v1_backup(&self) -> Result<()> {
        migrate::delete_v1_backup(&self.dir)
    }

    /// Scrive le voci nuove o cambiate (anche di collezione) e toglie quelle
    /// eliminate. I chiamanti modificano `data` e poi chiamano `save`.
    pub fn save(&mut self) -> Result<()> {
        let personal = self.personal();
        let of_node = self.node_collections();
        let on_disk: HashMap<String, String> = self.written.iter().map(|(id, w)| (id.clone(), w.collection.clone())).collect();
        // `id` è la voce: se il suo nodo non c'è più resta nella collezione in cui è scritta.
        // Solo togliere il nodo (`None`) la porta nella personale.
        let cid = |n: Option<&String>, id: &str| match n {
            Some(n) => of_node.get(n).or_else(|| on_disk.get(id)).cloned().unwrap_or_else(|| personal.clone()),
            None => personal.clone(),
        };
        let ser = |b: &BodyRef| -> Result<Zeroizing<Vec<u8>>> { Ok(Zeroizing::new(serde_json::to_vec(b)?)) };
        // registro orfano: il suo server è stato eliminato (anche da un altro dispositivo mentre
        // qui si modificava il registro). Eliminato vuol dire lapide e nessuna voce in nessuna
        // collezione, né leggibile né illeggibile: la lapide di uno spostamento non basta.
        let (items, tombs, written, unreadable) = (&self.data.items, &self.tombs, &self.written, &self.unreadable);
        self.data.registers.retain(|r| {
            let s = &r.server_id;
            items.iter().any(|i| &i.id == s) || written.contains_key(s) || unreadable.contains(s) || !tombs.contains_key(s)
        });
        let mut want = Vec::with_capacity(self.data.nodes.len() + self.data.registers.len() + self.data.items.len() + 1);
        for n in &self.data.nodes {
            want.push((n.id.clone(), cid(Some(&n.id), &n.id), ser(&BodyRef::Node(n))?, false));
        }
        // registri prima delle voci (la migrazione v3 → v4 scrive il registro prima di togliere
        // la scansione dalla voce del server), tranne quelli che cambiano collezione: dopo il
        // server, così un'interruzione lascia il registro dove il server ha la lapide
        let mut moving = Vec::new();
        for r in &self.data.registers {
            let collection = match self.data.items.iter().find(|i| i.id == r.server_id) {
                Some(s) => cid(s.node_id.as_ref(), &s.id),
                // server non (ancora) letto: il registro resta dov'è
                None => self.written.get(&r.id).map(|w| w.collection.clone()).unwrap_or_else(|| personal.clone()),
            };
            let entry = (r.id.clone(), collection, ser(&BodyRef::Register(r))?, false);
            match self.written.get(&r.id).is_some_and(|w| w.collection != entry.1) {
                true => moving.push(entry),
                false => want.push(entry),
            }
        }
        for i in &self.data.items {
            want.push((i.id.clone(), cid(i.node_id.as_ref(), &i.id), ser(&BodyRef::Item(i))?, i.file.is_some()));
        }
        want.extend(moving);
        let settings = BodyRef::Settings { settings: &self.data.settings, ai_keys: &self.data.ai_keys };
        want.push((SETTINGS_ID.to_string(), personal.clone(), ser(&settings)?, false));

        let live: HashSet<String> = want.iter().map(|w| w.0.clone()).collect();
        for (id, collection, plain, has_file) in want {
            // il file illeggibile non si sovrascrive mai (anche `settings`: le
            // modifiche alle impostazioni restano in memoria, l'avviso lo dice)
            if self.unreadable.contains(&id) {
                if id == SETTINGS_ID && plain != ser(&BodyRef::Settings { settings: &Settings::default(), ai_keys: &AiKeys::default() })? {
                    return Err(settings_unreadable());
                }
                continue;
            }
            let prev = self.written.get(&id);
            // con voci illeggibili l'albero può essere incompleto (un nodo mancante
            // stacca i figli dalla loro radice): nessuno spostamento fra collezioni
            let collection = match prev {
                Some(p) if !self.unreadable.is_empty() || self.hold_moves => p.collection.clone(),
                _ => collection,
            };
            if prev.is_some_and(|p| p.collection == collection && p.plain == plain) {
                continue;
            }
            let rev = self.next_rev(&id);
            // un blob assente (file non migrato dal v1) non si sposta: la voce sì
            let moved_blob = prev
                .filter(|p| has_file && p.collection != collection && self.blob_file(&p.collection, &id).exists())
                .map(|p| p.collection.clone());
            // blob nella nuova collezione, poi la voce, poi via il vecchio:
            // a ogni interruzione la voce trova il suo blob
            if let Some(old) = &moved_blob {
                let bytes = self.open_blob(old, &id)?;
                self.write_blob(&collection, &id, &bytes)?;
            }
            // spostamento: lapide nella vecchia collezione prima della voce nella
            // nuova. Se ci si interrompe qui la voce resta nella vecchia con `rev`
            // minore della lapide, e `open` la fa riscrivere (vedi `open`).
            if let Some(old) = prev.filter(|p| p.collection != collection).map(|p| p.collection.clone()) {
                self.write_tombstone(&id, &old, rev)?;
            }
            self.keep_external(&id, Some(&plain))?;
            let file = self.write_entry(&id, &collection, rev, &plain)?;
            // la voce viva in questa collezione sostituisce una lapide precedente
            // (stessa chiave `(collezione, id)` per il sync, `rev` maggiore)
            if self.tombs.get_mut(&id).and_then(|t| t.remove(&collection)).is_some() {
                remove_if_exists(&self.tombstone_file(&collection, &id))?;
            }
            if let Some(old) = &moved_blob {
                remove_if_exists(&self.blob_file(old, &id))?;
            }
            self.written.insert(id, Written { collection, rev, plain, file });
        }
        let gone: Vec<String> = self.written.keys().filter(|id| !live.contains(*id)).cloned().collect();
        for id in gone {
            // prima la lapide: un'interruzione lascia la voce viva, mai un'eliminazione muta
            let collection = self.written[&id].collection.clone();
            self.write_tombstone(&id, &collection, self.next_rev(&id))?;
            let changed_outside = self.keep_external(&id, None)?;
            remove_if_exists(&self.dir.join("entries").join(format!("{id}.json")))?;
            self.written.remove(&id);
            // la versione arrivata da fuori vince sull'eliminazione: le serve il blob
            if !changed_outside {
                remove_if_exists(&self.blob_file(&collection, &id))?;
            }
        }
        Ok(())
    }

    /// `rev` della prossima scrittura di `id`: oltre l'ultima voce, ogni lapide
    /// (anche illeggibile) e ogni revisione remota nota. Le ultime due non sono
    /// autenticate: contano al più `UNAUTH_REV_MARGIN` oltre le altre.
    fn next_rev(&self, id: &str) -> u64 {
        let tomb = self.tombs.get(id).and_then(|t| t.values().max().copied()).unwrap_or(0);
        let known = self.written.get(id).map_or(0, |w| w.rev).max(tomb);
        let floor = self.rev_floor.get(id).copied().unwrap_or(0).min(known.saturating_add(UNAUTH_REV_MARGIN));
        known.max(floor).saturating_add(1)
    }

    fn seal_envelope(&self, id: &str, collection: &str, rev: u64, plain: &[u8]) -> Result<Vec<u8>> {
        if rev > MAX_REV {
            return Err(Error::Invalid(format!("revisione fuori limite per {id}: la voce non si può più salvare")));
        }
        let key = &self.collections.get(collection).ok_or(Error::NotFound)?.key;
        let mut env = Envelope { id: id.into(), collection: collection.into(), rev, modified: now(), ct: String::new() };
        env.ct = b64(&crypto::seal(key, &env.aad(), plain)?);
        Ok(serde_json::to_vec(&env)?)
    }

    /// Restituisce l'hash del file scritto, per `Written`.
    fn write_entry(&self, id: &str, collection: &str, rev: u64, plain: &[u8]) -> Result<[u8; 32]> {
        let bytes = self.seal_envelope(id, collection, rev, plain)?;
        write_atomic(&self.dir.join("entries").join(format!("{id}.json")), &bytes)?;
        Ok(file_hash(&bytes))
    }

    fn tombstone_file(&self, collection: &str, id: &str) -> PathBuf {
        self.dir.join("tombstones").join(collection).join(format!("{id}.json"))
    }

    /// Lapide: busta come quelle di `entries/`, contenuto cifrato `{"t":"deleted"}`.
    fn write_tombstone(&mut self, id: &str, collection: &str, rev: u64) -> Result<()> {
        let path = self.tombstone_file(collection, id);
        fs::create_dir_all(path.parent().ok_or(Error::Corrupt)?)?;
        write_atomic(&path, &self.seal_envelope(id, collection, rev, &serde_json::to_vec(&BodyRef::Deleted)?)?)?;
        self.tombs.entry(id.to_string()).or_default().insert(collection.to_string(), rev);
        Ok(())
    }

    // --- collezioni ---

    fn personal(&self) -> String {
        // `open` e `init` garantiscono che esista ed è unica
        self.collections.iter().find(|(_, c)| c.root.is_none()).map(|(id, _)| id.clone()).unwrap_or_default()
    }

    /// Collezione di ogni nodo: quella della radice più vicina risalendo l'albero. Se la
    /// risalita si ferma a un genitore che non c'è più, quella in cui è scritto l'ultimo nodo
    /// trovato: un nodo mancante non sposta il suo sottoalbero.
    fn node_collections(&self) -> HashMap<String, String> {
        let roots: HashMap<&str, &str> =
            self.collections.iter().filter_map(|(id, c)| c.root.as_deref().map(|r| (r, id.as_str()))).collect();
        let parents: HashMap<&str, Option<&str>> = self.data.nodes.iter().map(|n| (n.id.as_str(), n.parent_id.as_deref())).collect();
        let personal = self.personal();
        let mut out = HashMap::new();
        for n in &self.data.nodes {
            let mut cur = Some(n.id.as_str());
            let mut found = None;
            // limite ai passi: protegge da cicli in dati modificati a mano
            for _ in 0..=parents.len() {
                let Some(id) = cur else { break };
                if let Some(c) = roots.get(id) {
                    found = Some(c.to_string());
                    break;
                }
                let parent = parents[id];
                if parent.filter(|p| !parents.contains_key(p) && !roots.contains_key(p)).is_some() {
                    found = self.written.get(id).map(|w| w.collection.clone());
                    break;
                }
                cur = parent;
            }
            out.insert(n.id.clone(), found.unwrap_or_else(|| personal.clone()));
        }
        out
    }

    fn collection_for(&self, node_id: Option<&str>) -> String {
        node_id.and_then(|n| self.node_collections().remove(n)).unwrap_or_else(|| self.personal())
    }

    /// Id delle voci file migrate dal v1 senza contenuto perché il blob v1 mancava
    /// o non si decifrava (resta in `v1-backup/`). Vuoto se non c'è stata migrazione.
    pub fn migration_skipped_files(&self) -> &[String] {
        &self.skipped_files
    }

    /// Avvisi dell'apertura, in italiano e pronti per l'utente: file estranei in
    /// `entries/` (es. copie in conflitto di un servizio di sincronizzazione),
    /// voci o lapidi illeggibili lasciate com'erano. Vuoto se è tutto in ordine.
    pub fn open_warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Errore se le impostazioni su disco sono illeggibili: chi modifica
    /// `data.settings` o `data.ai_keys` lo chiama prima, così la modifica non
    /// resta solo in memoria (e `save` non fallisce poi per sempre).
    pub fn check_settings_writable(&self) -> Result<()> {
        match self.unreadable.contains(SETTINGS_ID) {
            true => Err(settings_unreadable()),
            false => Ok(()),
        }
    }

    /// Con voci illeggibili `save` non sposta nulla fra collezioni (l'albero può
    /// essere incompleto): uno spostamento chiesto ora si rifiuta invece di
    /// restare a metà. Le collezioni si leggono da ciò che è su disco, non
    /// dall'albero in memoria che può mancare di qualche nodo.
    fn check_move(&self, id: &str, to: Option<&str>) -> Result<()> {
        if self.unreadable.is_empty() {
            return Ok(());
        }
        let on_disk = |id: &str| self.written.get(id).map(|w| w.collection.clone());
        let target = match to {
            Some(parent) => on_disk(parent),
            None => Some(self.personal()),
        };
        match on_disk(id).is_some() && on_disk(id) == target {
            true => Ok(()),
            false => Err(cannot_move()),
        }
    }

    /// Collezione in cui è scritta una voce (nodo, voce o `settings`).
    pub fn collection_of(&self, id: &str) -> Option<&str> {
        self.written.get(id).map(|w| w.collection.as_str())
    }

    fn add_collection(&mut self, root: Option<String>) -> Result<String> {
        let id = new_id();
        let key = crypto::random_key();
        let me = self.keyring.public();
        let meta = serde_json::to_vec(&CollectionMeta { root: root.clone() })?;
        let file = CollectionFile {
            id: id.clone(),
            grants: vec![self.keyring.wrap_collection_key_for(&id, &key, &me.x25519)?],
            meta: b64(&crypto::seal(&key, &collection_aad(&id), &meta)?),
        };
        write_atomic(&self.dir.join("collections").join(format!("{id}.json")), &serde_json::to_vec_pretty(&file)?)?;
        self.collections.insert(id.clone(), Collection { key, root });
        Ok(id)
    }

    /// Fa del nodo la radice di una nuova collezione con chiave propria e vi
    /// sposta il sottoalbero (nodi, voci, file), ricifrandolo. Restituisce l'id.
    pub fn create_collection(&mut self, node_id: &str) -> Result<String> {
        self.node(node_id)?;
        if self.collections.values().any(|c| c.root.as_deref() == Some(node_id)) {
            return Err(Error::Invalid("il nodo è già la radice di una collezione".into()));
        }
        if !self.unreadable.is_empty() {
            return Err(cannot_move());
        }
        let id = self.add_collection(Some(node_id.to_string()))?;
        self.save()?;
        Ok(id)
    }

    pub fn public_keys(&self) -> PublicKeys {
        self.keyring.public()
    }

    /// Avvolge la chiave di una collezione per la chiave pubblica X25519 di un
    /// altro utente, firmata con la chiave Ed25519 di questo.
    pub fn wrap_collection_key_for(&self, collection_id: &str, recipient_x25519: &[u8; 32]) -> Result<WrappedKey> {
        let c = self.collections.get(collection_id).ok_or(Error::NotFound)?;
        self.keyring.wrap_collection_key_for(collection_id, &c.key, recipient_x25519)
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
                // un antenato mancante ferma la risalita: di lì in su non può esserci `node`
                cur = self.node(&id).ok().and_then(|n| n.parent_id.clone());
            }
        }
        if !node.kind.is_container() && self.data.nodes.iter().any(|n| n.parent_id.as_deref() == Some(node.id.as_str())) {
            return Err(Error::Invalid("un elemento con figli non può diventare progetto".into()));
        }
        // la radice di una collezione resta nella sua anche se cambia genitore
        if !self.collections.values().any(|c| c.root.as_deref() == Some(node.id.as_str())) {
            if let Some(old) = self.data.nodes.iter().find(|n| n.id == node.id) {
                if old.parent_id != node.parent_id {
                    self.check_move(&node.id, node.parent_id.as_deref())?;
                }
            }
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
        self.check_no_hidden_items(id.as_deref().unwrap_or_default())?;
        self.data.nodes.retain(|n| Some(&n.id) != id.as_ref());
        self.save()
    }

    /// Un nodo che sembra vuoto può contenere voci che questa versione non legge: con voci
    /// illeggibili nella sua collezione (o in una che non si riesce a sapere) non si elimina.
    /// Impostazioni e registri non stanno in un nodo e non contano.
    fn check_no_hidden_items(&self, node_id: &str) -> Result<()> {
        let collection = self.collection_of(node_id);
        for id in self.unreadable.iter().filter(|id| *id != SETTINGS_ID && !SecurityRegister::is_register_id(id)) {
            let theirs = match fs::read(self.dir.join("entries").join(format!("{id}.json"))) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                raw => raw.ok().and_then(|raw| serde_json::from_slice::<Envelope>(&raw).ok()).map(|e| e.collection),
            };
            if theirs.is_none() || theirs.as_deref() == collection {
                return Err(Error::Invalid(format!(
                    "l'elemento non si può eliminare: la stessa collezione contiene una voce illeggibile (entries/{id}.json) che potrebbe trovarsi al suo interno. Se l'ha creata una versione più recente di OpsKey, aggiorna l'app; se il file è rovinato, ripristinalo da un backup o spostalo fuori dalla cartella del vault"
                )));
            }
        }
        Ok(())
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
        // una voce rimasta senza nodo si può modificare anche senza spostarla
        if let Some(n) = item.node_id.as_ref().filter(|_| !self.data.items.iter().any(|i| i.id == item.id && i.node_id == item.node_id)) {
            self.node(n)?;
        }
        if let Some(old) = self.data.items.iter().find(|i| i.id == item.id) {
            if old.node_id != item.node_id {
                self.check_move(&item.id, item.node_id.as_deref())?;
            }
        }
        item.tags = normalize_tags(&item.tags);
        item.folder = item.folder.trim().to_string();
        if let (Some(n), false) = (&item.node_id, item.folder.is_empty()) {
            // la cartella scritta a mano diventa esplicita
            if let Some(node) = self.data.nodes.iter_mut().find(|x| &x.id == n).filter(|x| !x.folders.contains(&item.folder)) {
                node.folders.push(item.folder.clone());
            }
        }
        // prima dell'età dei segreti: una chiave 2FA non reinviata è quella salvata
        let stored = self.data.items.iter().find(|i| i.id == item.id);
        if item.totp.is_some() != (item.kind == ItemKind::Totp) || stored.is_some_and(|s| (s.kind == ItemKind::Totp) != (item.kind == ItemKind::Totp)) {
            return Err(Error::Invalid("i dati del codice 2FA non corrispondono al tipo della voce".into()));
        }
        if let Some(t) = item.totp.as_mut().filter(|t| t.secret.is_empty()) {
            t.secret = stored.and_then(|s| s.totp.as_ref()).map(|s| s.secret.clone()).unwrap_or_default();
            if t.secret.is_empty() {
                return Err(Error::Invalid("manca la chiave del codice 2FA".into()));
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
                // scansione e report stanno nel registro: la copia arrivata dall'interfaccia non
                // conta, resta quella salvata (di norma nessuna; una scritta da un'app v3 o con il
                // registro illeggibile è l'unica copia e la migra lo sblocco successivo)
                s.scan = slot.server.as_ref().and_then(|s| s.scan.clone());
                s.security = slot.server.as_ref().and_then(|s| s.security.clone());
            }
            // shortcut: un testo vuoto non sovrascrive mai quello salvato (lo snapshot non lo porta),
            // quindi un documento non si svuota del tutto dal form; da rivedere con un flag esplicito.
            if item.content.is_empty() {
                item.content = slot.content.clone();
            }
            *slot = item.clone();
        }
        self.save()?;
        Ok(item)
    }

    /// Id delle voci il cui testo contiene tutte le parole della query (senza maiuscole);
    /// le parole `#tag` non valgono sul testo. Il contenuto non lascia il backend.
    pub fn search_content(&self, query: &str) -> Vec<String> {
        let q = query.to_lowercase();
        let terms: Vec<&str> = q.split_whitespace().collect();
        if terms.is_empty() || terms.iter().any(|t| t.starts_with('#') && t.len() > 1) {
            return vec![];
        }
        let hit = |i: &&Item| {
            let c = zeroize::Zeroizing::new(i.content.to_lowercase());
            terms.iter().all(|t| c.contains(t))
        };
        self.data.items.iter().filter(hit).map(|i| i.id.clone()).collect()
    }

    /// Registra una nuova scansione nel registro del server (sostituisce la precedente e la sua mappa AI).
    pub fn set_server_scan(&mut self, item_id: &str, inventory: ServerInventory) -> Result<()> {
        self.register_mut(item_id)?.scan = Some(ServerScan { scanned_at: now(), inventory, graph: None, notes: String::new() });
        self.save()
    }

    /// Salva la mappa AI sulla scansione esistente.
    pub fn set_server_scan_graph(&mut self, item_id: &str, graph: serde_json::Value, notes: String) -> Result<()> {
        let scan = self.register_mut(item_id)?.scan.as_mut().ok_or(Error::NotFound)?;
        scan.graph = Some(graph);
        scan.notes = notes;
        self.save()
    }

    /// Salva l'analisi di sicurezza (sostituisce la precedente); `analyzed_at` lo decide il vault.
    pub fn set_server_security(&mut self, item_id: &str, mut report: SecurityReport) -> Result<()> {
        report.analyzed_at = now();
        self.register_mut(item_id)?.security = Some(report);
        self.save()
    }

    /// Copia di `item` con scansione e report del suo registro dentro la voce server: la
    /// forma che l'interfaccia legge (come nel v3). Solo per l'interfaccia, mai da salvare.
    pub fn with_register(&self, mut item: Item) -> Item {
        let reg = self.register(&item.id);
        if let Some(s) = item.server.as_mut() {
            s.scan = newer_scan(reg.and_then(|r| r.scan.clone()), s.scan.take());
            s.security = newer_report(reg.and_then(|r| r.security.clone()), s.security.take());
        }
        item
    }

    /// Registro dei riscontri del server `server_id`, se esiste.
    pub fn register(&self, server_id: &str) -> Option<&SecurityRegister> {
        let id = SecurityRegister::id_for(server_id);
        self.data.registers.iter().find(|r| r.id == id)
    }

    /// Registro del server, creato vuoto se manca. Errore se `server_id` non è un server
    /// o se il file del registro c'è ma non si è letto (non si sovrascrive).
    fn register_mut(&mut self, server_id: &str) -> Result<&mut SecurityRegister> {
        self.server_mut(server_id)?;
        let id = SecurityRegister::id_for(server_id);
        if self.unreadable.contains(&id) {
            return Err(Error::Invalid("il registro dei riscontri di questo server è illeggibile: non viene sovrascritto".into()));
        }
        let pos = match self.data.registers.iter().position(|r| r.id == id) {
            Some(p) => p,
            None => {
                self.data.registers.push(SecurityRegister { id: id.clone(), server_id: server_id.to_string(), ..Default::default() });
                self.data.registers.sort_by(|a, b| a.id.cmp(&b.id));
                self.data.registers.iter().position(|r| r.id == id).ok_or(Error::NotFound)?
            }
        };
        Ok(&mut self.data.registers[pos])
    }

    /// Sostituisce il registro del server con `f(registro)` e salva: è così che la
    /// riconciliazione e gli eventi dell'utente lo aggiornano.
    pub fn update_register<T>(&mut self, server_id: &str, f: impl FnOnce(&mut SecurityRegister) -> Result<T>) -> Result<T> {
        let existed = self.register(server_id).is_some();
        let reg = self.register_mut(server_id)?;
        let mut copy = reg.clone();
        let out = match f(&mut copy) {
            Ok(out) => out,
            Err(e) => {
                // non resta un registro vuoto creato solo per questa azione
                if !existed {
                    let id = SecurityRegister::id_for(server_id);
                    self.data.registers.retain(|r| r.id != id);
                }
                return Err(e);
            }
        };
        // id e server non li decide il chiamante
        (copy.id, copy.server_id) = (reg.id.clone(), reg.server_id.clone());
        *reg = copy;
        self.save()?;
        Ok(out)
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
        copy.title = format!("{} (copia)", copy.title);
        let file = match copy.file {
            Some(_) => Some(self.read_file(id)?),
            None => None,
        };
        let copy = self.insert_copy(copy, file.as_deref().map(|b| b.as_slice()))?;
        self.save()?;
        Ok(copy)
    }

    /// Aggiunge `item` come voce nuova (id nuovo) con il contenuto del file, se
    /// ne ha uno, nella collezione del suo nodo, e la scrive subito su disco
    /// (prima il file, poi la voce) senza un `save` completo. Serve al sync per
    /// le copie in conflitto: devono essere su disco prima che la versione
    /// remota sostituisca quella locale, e un `save` in quel momento
    /// sposterebbe voci verso una collezione appena ricevuta.
    pub fn insert_copy(&mut self, mut item: Item, file: Option<&[u8]>) -> Result<Item> {
        item.id = new_id();
        item.updated_at = now();
        self.write_copy(item, file)
    }

    fn write_copy(&mut self, item: Item, file: Option<&[u8]>) -> Result<Item> {
        let collection = self.collection_for(item.node_id.as_deref());
        match (&item.file, file) {
            // il blob è legato all'id tramite AAD: va ricifrato col nuovo id
            (Some(_), Some(bytes)) => self.write_blob(&collection, &item.id, bytes)?,
            (None, None) => {}
            _ => return Err(Error::Invalid("file e contenuto della copia non coincidono".into())),
        }
        let plain = Zeroizing::new(serde_json::to_vec(&BodyRef::Item(&item))?);
        let rev = self.next_rev(&item.id);
        let file = self.write_entry(&item.id, &collection, rev, &plain)?;
        self.written.insert(item.id.clone(), Written { collection, rev, plain, file });
        self.data.items.push(item.clone());
        self.data.items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(item)
    }

    pub fn delete_item(&mut self, id: &str) -> Result<()> {
        let before = self.data.items.len();
        self.data.items.retain(|i| i.id != id);
        if before == self.data.items.len() {
            return Err(Error::NotFound);
        }
        // il registro segue il server (un registro illeggibile resta: `save` non lo tocca)
        let reg = SecurityRegister::id_for(id);
        self.data.registers.retain(|r| r.id != reg);
        for s in self.data.items.iter_mut().filter_map(|i| i.server.as_mut()) {
            if s.key_item_id.as_deref() == Some(id) {
                s.key_item_id = None;
            }
        }
        for t in self.data.items.iter_mut().filter_map(|i| i.totp.as_mut()) {
            if t.credential_id.as_deref() == Some(id) {
                t.credential_id = None;
            }
        }
        self.save() // toglie anche voce e blob da disco
    }

    // --- file ---

    fn blob_file(&self, collection: &str, id: &str) -> PathBuf {
        self.dir.join("blobs").join(collection).join(format!("{id}.enc"))
    }

    /// Blob di una voce già salvata.
    #[cfg(test)]
    fn blob_path(&self, id: &str) -> PathBuf {
        self.blob_file(self.collection_of(id).unwrap_or_default(), id)
    }

    fn write_blob(&self, collection: &str, id: &str, bytes: &[u8]) -> Result<()> {
        let key = &self.collections.get(collection).ok_or(Error::NotFound)?.key;
        let path = self.blob_file(collection, id);
        fs::create_dir_all(path.parent().unwrap_or(&self.dir))?;
        write_atomic(&path, &crypto::seal(key, &blob_aad(id, collection), bytes)?)
    }

    fn open_blob(&self, collection: &str, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let key = &self.collections.get(collection).ok_or(Error::Corrupt)?.key;
        crypto::open(key, &blob_aad(id, collection), &fs::read(self.blob_file(collection, id))?)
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
            content: Secret::default(),
            file: Some(FileMeta { name, size: bytes.len() as u64 }),
            updated_at: now(),
            secret_changed_at: 0,
            kube: None,
            totp: None,
        };
        if let Some(n) = &item.node_id {
            self.node(n)?;
        }
        self.write_blob(&self.collection_for(item.node_id.as_deref()), &item.id, bytes)?;
        self.data.items.push(item.clone());
        self.save()?;
        item.content.clear();
        Ok(item)
    }

    pub fn read_file(&self, id: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.item(id)?.file.as_ref().ok_or(Error::Invalid("la voce non è un file".into()))?;
        self.open_blob(self.collection_of(id).ok_or(Error::NotFound)?, id)
    }
}

/// `collections/<id>.json`: la concessione per questo portachiavi, firmata da
/// esso, e i metadati. Qualsiasi difetto è un errore (la collezione serve tutta).
fn load_collection(keyring: &Keyring, id: &str, raw: &[u8]) -> Result<Collection> {
    let file: CollectionFile = serde_json::from_slice(raw)?;
    if file.id != id {
        return Err(Error::Corrupt);
    }
    let me = keyring.public();
    let grant = file.grants.iter().find(|g| unb64(&g.recipient).is_ok_and(|r| r == me.x25519)).ok_or(Error::Corrupt)?;
    let key = keyring.unwrap_collection_key(id, grant, &me.ed25519)?;
    let meta: CollectionMeta = serde_json::from_slice(&crypto::open(&key, &collection_aad(id), &unb64(&file.meta)?)?)?;
    Ok(Collection { key, root: meta.root })
}

/// Header v2 con sale Argon2id nuovo: portachiavi sigillato con la chiave della password.
fn write_header(dir: &Path, password: &str, keyring: &Keyring) -> Result<()> {
    let kdf = KdfParams::new_random();
    let kek = crypto::derive_key(password, &kdf)?;
    let p = keyring.public();
    let sealed = crypto::seal(&kek, &keyring_aad(&p.x25519, &p.ed25519), &keyring.secret_bytes())?;
    let keyring = SealedKeyring { x25519: b64(&p.x25519), ed25519: b64(&p.ed25519), sealed: b64(&sealed) };
    write_atomic(&dir.join("vault.json"), &serde_json::to_vec_pretty(&Header { version: HEADER_VERSION, kdf, keyring })?)
}

/// Deriva la chiave dalla password e apre il portachiavi dell'header v2.
fn open_keyring(dir: &Path, password: &str) -> Result<Keyring> {
    let h: Header = serde_json::from_slice(&fs::read(dir.join("vault.json"))?)?;
    // v2 e v3 hanno lo stesso header: li si apre per migrarli (vedi `migrate::from_v2_or_v3`)
    if !(2..=HEADER_VERSION).contains(&h.version) {
        return Err(unsupported(h.version));
    }
    let kek = crypto::derive_key(password, &h.kdf)?;
    let (x, ed) = (unb64(&h.keyring.x25519)?, unb64(&h.keyring.ed25519)?);
    let raw = crypto::open(&kek, &keyring_aad(&x, &ed), &unb64(&h.keyring.sealed)?).map_err(|e| match e {
        Error::Decrypt => Error::WrongPassword,
        e => e,
    })?;
    let keyring = Keyring::from_secret_bytes(&raw)?;
    let p = keyring.public();
    if p.x25519[..] != x[..] || p.ed25519[..] != ed[..] {
        return Err(Error::Corrupt);
    }
    Ok(keyring)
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
#[cfg(test)]
mod vectors;
