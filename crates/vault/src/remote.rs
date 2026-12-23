//! Accesso a basso livello per il sync (`docs/CLOUD-DESIGN.md`, sezione 2):
//! elenco delle buste e delle lapidi di una collezione con `(rev, h)`, byte
//! grezzi di buste, lapidi, blob e collezioni, applicazione di oggetti remoti
//! dopo averli verificati, portachiavi sigillato con una chiave casuale.
//!
//! Qui non si decide nulla sui conflitti (è il motore di fusione del crate
//! `sync`): ogni scrittura è condizionata alla versione locale che il
//! chiamante dichiara di aver visto, e nel dubbio si rifiuta con un errore
//! senza toccare il disco.

use sha2::{Digest, Sha256};

use super::*;

/// Etichetta del portachiavi sigillato con una chiave casuale (chiave di
/// recupero o di trasferimento). Prefisso `opskey/` come ogni etichetta nuova
/// (`docs/SYNC-PROTOCOL.md`, "Codifiche"): non ci sono dati con la vecchia.
const AAD_KEYRING_SEALED: &[u8] = b"opskey/keyring-sealed/v1\0";

/// AAD del portachiavi sigillato: etichetta e chiavi pubbliche, così un
/// sigillo si apre solo come il portachiavi che il chiamante si aspetta.
fn sealed_keyring_aad(p: &PublicKeys) -> Vec<u8> {
    [AAD_KEYRING_SEALED, &p.x25519, &p.ed25519].concat()
}

/// Una busta o una lapide di una collezione, come la vede il sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub id: String,
    pub rev: u64,
    /// SHA-256 di `ct` decodificato da base64 (i byte `nonce || testo cifrato`).
    pub h: [u8; 32],
    /// Lapide (`tombstones/`) invece di voce viva (`entries/`).
    pub deleted: bool,
}

/// Cosa contiene una busta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    Node,
    Item,
    Settings,
    /// Registro dei riscontri di un server (`security_register`).
    Register,
    /// Lapide.
    Deleted,
}

/// Busta remota verificata, senza il contenuto: quanto serve al sync per
/// decidere (versione, tipo, se ha un blob, genitore per l'albero).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRecord {
    pub record: SyncRecord,
    pub kind: RecordKind,
    /// Voce con un file: il suo blob va applicato prima.
    pub has_file: bool,
    /// `parent_id` di un nodo o `node_id` di una voce.
    pub parent: Option<String>,
}

/// Busta remota verificata.
pub(crate) struct Verified {
    pub(crate) env: Envelope,
    pub(crate) plain: Zeroizing<Vec<u8>>,
    pub(crate) body: Body,
    pub(crate) h: [u8; 32],
}

fn hash_ct(env: &Envelope) -> Result<[u8; 32]> {
    Ok(Sha256::digest(unb64(&env.ct)?).into())
}

fn refused(why: &str) -> Error {
    Error::Invalid(format!("sincronizzazione rifiutata: {why}"))
}

/// Verifica una busta (voce o lapide) ricevuta per `collection`: id valido,
/// collezione attesa e nota, `rev` entro i limiti, AAD e contenuto coerenti
/// (l'id nel contenuto è quello della busta, le impostazioni solo con il loro
/// id e nella collezione personale, nessuna lapide delle impostazioni).
/// Limiti di una busta remota (`docs/SYNC-PROTOCOL.md`, sezione 10): `ct`
/// decodificato al più 256 KiB; la busta intera al più `MAX_REMOTE_ENVELOPE`
/// byte (`ct` in base64 più i campi e un po' di spazio), così uno
/// spazio di riempimento non gonfia disco e server.
pub const MAX_REMOTE_CT: usize = 256 * 1024;
pub const MAX_REMOTE_ENVELOPE: usize = 360 * 1024;

/// La busta come la vuole il sync: i cinque campi e nient'altro. Si scrive su
/// disco con i byte ricevuti, quindi un campo sconosciuto ci resterebbe.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct StrictEnvelope {
    id: String,
    collection: String,
    rev: u64,
    modified: u64,
    ct: String,
}

pub(crate) fn verify_remote(collections: &HashMap<String, Collection>, personal: &str, collection: &str, raw: &[u8]) -> Result<Verified> {
    if raw.len() > MAX_REMOTE_ENVELOPE {
        return Err(refused("busta troppo grande"));
    }
    serde_json::from_slice::<StrictEnvelope>(raw).map_err(|_| refused("busta non valida o con campi sconosciuti"))?;
    let env: Envelope = serde_json::from_slice(raw).map_err(|_| refused("busta non valida"))?;
    // base64 con padding: 4 caratteri ogni 3 byte
    if env.ct.len() > MAX_REMOTE_CT.div_ceil(3) * 4 {
        return Err(refused("contenuto della busta troppo grande"));
    }
    check_id(&env.id).map_err(|_| refused("id non valido"))?;
    if env.collection != collection {
        return Err(refused("la busta appartiene a un'altra collezione"));
    }
    if env.rev > MAX_REV {
        return Err(refused("revisione fuori limite"));
    }
    let (env, plain, body) = open_envelope(collections, &env.id, raw).map_err(|r| match r {
        Unreadable::Decrypt => Error::Decrypt,
        r => refused(&r.to_string()),
    })?;
    let ok = match &body {
        Body::Node(n) => n.id == env.id && env.id != SETTINGS_ID && !SecurityRegister::is_register_id(&env.id),
        Body::Item(i) => i.id == env.id && env.id != SETTINGS_ID && !SecurityRegister::is_register_id(&env.id),
        Body::Settings(_) => env.id == SETTINGS_ID && env.collection == personal,
        Body::Register(r) => r.id == env.id && r.id == SecurityRegister::id_for(&r.server_id),
        Body::Deleted => env.id != SETTINGS_ID,
    };
    if !ok {
        return Err(refused("contenuto incoerente con la busta"));
    }
    let h = hash_ct(&env)?;
    Ok(Verified { env, plain, body, h })
}

/// Apre il portachiavi sigillato da `Vault::seal_keyring` per le chiavi
/// pubbliche `public`; il portachiavi aperto deve avere proprio quelle.
pub(crate) fn open_sealed_keyring(sealed: &[u8], key: &Key, public: &PublicKeys) -> Result<Keyring> {
    let keyring = Keyring::from_secret_bytes(&crypto::open(key, &sealed_keyring_aad(public), sealed)?)?;
    match keyring.public() == *public {
        true => Ok(keyring),
        false => Err(Error::Corrupt),
    }
}

impl Vault {
    /// Crea su un nuovo dispositivo un vault con il portachiavi di un altro
    /// (sigillato con `seal_keyring`), una password principale propria e le
    /// collezioni scaricate (`collections/<id>.json` grezzi, tutte verificate,
    /// esattamente una personale). `public` sono le chiavi pubbliche attese
    /// (quelle dell'account): un sigillo di un altro portachiavi si rifiuta.
    /// Voci e lapidi arrivano poi con `apply_remote`.
    pub fn create_with_keyring(dir: &Path, password: &str, sealed: &[u8], key: &Key, public: &PublicKeys, collections: &[Vec<u8>]) -> Result<Self> {
        if exists(dir) {
            return Err(Error::AlreadyExists);
        }
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(Error::WeakPassword);
        }
        let keyring = open_sealed_keyring(sealed, key, public).map_err(|e| match e {
            Error::Decrypt | Error::Corrupt => Error::Invalid("portachiavi sigillato non valido, di un altro account o chiave errata".into()),
            e => e,
        })?;
        let mut loaded = HashMap::new();
        let mut files = Vec::new();
        for raw in collections {
            let file: CollectionFile = serde_json::from_slice(raw)?;
            check_id(&file.id)?;
            let c = load_collection(&keyring, &file.id, raw)?;
            if loaded.insert(file.id.clone(), c).is_some() {
                return Err(refused("collezione ripetuta"));
            }
            files.push((file.id, raw));
        }
        if loaded.values().filter(|c| c.root.is_none()).count() != 1 {
            return Err(refused("serve esattamente una collezione personale"));
        }
        // come `create`: i resti di una creazione interrotta non hanno header
        for sub in ["entries", "collections", "blobs", "tombstones"] {
            remove_dir_if_exists(&dir.join(sub))?;
            fs::create_dir_all(dir.join(sub))?;
        }
        for (id, raw) in &files {
            write_atomic(&dir.join("collections").join(format!("{id}.json")), raw)?;
        }
        // header per ultimo: è lui che fa "esistere" il vault
        write_header(dir, password, &keyring)?;
        Ok(Vault {
            dir: dir.to_path_buf(),
            keyring,
            collections: loaded,
            written: HashMap::new(),
            skipped_files: vec![],
            tombs: HashMap::new(),
            unreadable: HashSet::new(),
            rev_floor: HashMap::new(),
            warnings: vec![],
            hold_moves: false,
            data: VaultData::default(),
        })
    }

    /// Portachiavi (64 byte segreti) sigillato con una chiave casuale di 256
    /// bit: `nonce || testo cifrato` XChaCha20-Poly1305, AAD
    /// `opskey/keyring-sealed/v1\0 || pubblica X25519 || pubblica Ed25519`.
    pub fn seal_keyring(&self, key: &Key) -> Result<Vec<u8>> {
        crypto::seal(key, &sealed_keyring_aad(&self.keyring.public()), &self.keyring.secret_bytes())
    }

    /// Id delle collezioni, in ordine.
    pub fn collection_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.collections.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// `collections/<id>.json` come sta su disco, dopo averlo verificato.
    pub fn read_collection_raw(&self, id: &str) -> Result<Vec<u8>> {
        check_id(id)?;
        let raw = fs::read(self.dir.join("collections").join(format!("{id}.json")))?;
        load_collection(&self.keyring, id, &raw)?;
        Ok(raw)
    }

    /// Aggiunge una collezione remota (concessa a questo portachiavi e firmata
    /// da esso). Una già presente si accetta solo se identica per chiave e
    /// radice; una seconda collezione personale si rifiuta.
    pub fn apply_remote_collection(&mut self, raw: &[u8]) -> Result<()> {
        let file: CollectionFile = serde_json::from_slice(raw)?;
        check_id(&file.id)?;
        let c = load_collection(&self.keyring, &file.id, raw)?;
        if let Some(old) = self.collections.get(&file.id) {
            return match old.key == c.key && old.root == c.root {
                true => Ok(()),
                false => Err(refused("la collezione esiste già con un'altra chiave o radice")),
            };
        }
        if c.root.is_none() {
            return Err(refused("esiste già una collezione personale"));
        }
        write_atomic(&self.dir.join("collections").join(format!("{}.json", file.id)), raw)?;
        self.collections.insert(file.id, c);
        Ok(())
    }

    /// Buste e lapidi di `collection` su disco, in ordine di id, ognuna
    /// verificata. Errore se la collezione ha qualcosa che non si legge (una
    /// voce illeggibile che vi appartiene o di collezione ignota, una lapide
    /// illeggibile) o una scrittura interrotta: il sync di quella collezione
    /// aspetta il ripristino o il prossimo `save`.
    pub fn sync_records(&self, collection: &str) -> Result<Vec<SyncRecord>> {
        if !self.collections.contains_key(collection) {
            return Err(Error::NotFound);
        }
        for id in &self.unreadable {
            let env = fs::read(self.dir.join("entries").join(format!("{id}.json"))).ok().and_then(|r| serde_json::from_slice::<Envelope>(&r).ok());
            if env.is_none_or(|e| e.collection == collection) {
                return Err(refused(&format!("la voce {id} è illeggibile")));
            }
        }
        for (id, raw) in read_records(&self.dir.join("tombstones").join(collection), "json", &mut vec![])? {
            let known = self.tombs.get(&id).is_some_and(|t| t.contains_key(collection));
            // una copia in conflitto (id nel file diverso dal nome) è un file estraneo
            let foreign = serde_json::from_slice::<Envelope>(&raw).is_ok_and(|e| e.id != id);
            if !known && !foreign {
                return Err(refused(&format!("la lapide {id} è illeggibile")));
            }
        }
        let mut ids: Vec<&String> = self.written.iter().filter(|(_, w)| w.collection == collection).map(|(id, _)| id).collect();
        ids.extend(self.tombs.iter().filter(|(_, t)| t.contains_key(collection)).map(|(id, _)| id));
        ids.sort();
        ids.dedup();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.extend(self.local_record(collection, id)?.map(|(r, _)| r));
        }
        Ok(out)
    }

    /// Byte della busta (o della lapide) di `(collection, id)` come sta su disco.
    pub fn read_record_raw(&self, collection: &str, id: &str) -> Result<Vec<u8>> {
        check_id(id)?;
        self.local_record(collection, id)?.map(|(_, raw)| raw).ok_or(Error::NotFound)
    }

    /// Blob di `(collection, id)` come sta su disco, dopo averlo verificato.
    pub fn read_blob_raw(&self, collection: &str, id: &str) -> Result<Vec<u8>> {
        check_id(id)?;
        let key = &self.collections.get(collection).ok_or(Error::NotFound)?.key;
        let raw = fs::read(self.blob_file(collection, id))?;
        crypto::open(key, &blob_aad(id, collection), &raw)?;
        Ok(raw)
    }

    /// Scrive un blob remoto dopo averlo verificato (AAD: id e collezione). Un
    /// blob locale si scrive una volta sola (`FORMAT.md`): se c'è già deve
    /// avere lo stesso contenuto, altrimenti (o se non si legge) si rifiuta.
    /// Va applicato prima della voce che lo usa.
    pub fn apply_remote_blob(&mut self, collection: &str, id: &str, raw: &[u8]) -> Result<()> {
        check_id(id)?;
        let key = &self.collections.get(collection).ok_or_else(|| refused("collezione sconosciuta"))?.key;
        let plain = crypto::open(key, &blob_aad(id, collection), raw)?;
        let path = self.blob_file(collection, id);
        if path.exists() {
            return match self.open_blob(collection, id) {
                Ok(local) if local == plain => Ok(()),
                Ok(_) => Err(refused(&format!("il file {id} esiste già con un altro contenuto"))),
                Err(_) => Err(refused(&format!("il file {id} locale è illeggibile"))),
            };
        }
        fs::create_dir_all(path.parent().unwrap_or(&self.dir))?;
        write_atomic(&path, raw)
    }

    /// Un registro del server `server_id` in `collection` sta fuori posto: il server vive in
    /// un'altra collezione e non ha la lapide in questa. L'ha scritto chi non ha accesso al
    /// server, e non si accetta.
    fn misplaced(&self, server_id: &str, collection: &str) -> bool {
        let server_at = self.written.get(server_id).map(|w| w.collection.as_str());
        let moved_from = self.tombs.get(server_id).is_some_and(|t| t.contains_key(collection));
        server_at.is_some_and(|c| c != collection) && !moved_from
    }

    /// La busta ricevuta per `collection` è un registro fuori posto (vedi `apply_remote`)?
    /// Il sync lo salta con un avviso invece di fermare il giro.
    pub fn is_misplaced_register(&self, collection: &str, raw: &[u8]) -> Result<bool> {
        let v = verify_remote(&self.collections, &self.personal(), collection, raw)?;
        Ok(matches!(&v.body, Body::Register(r) if self.misplaced(&r.server_id, collection)))
    }

    /// Verifica una busta o una lapide ricevuta per `collection` come
    /// `apply_remote`, senza scrivere nulla.
    pub fn check_remote(&self, collection: &str, raw: &[u8]) -> Result<RemoteRecord> {
        let v = verify_remote(&self.collections, &self.personal(), collection, raw)?;
        let (kind, has_file, parent) = match &v.body {
            Body::Node(n) => (RecordKind::Node, false, n.parent_id.clone()),
            Body::Item(i) => (RecordKind::Item, i.file.is_some(), i.node_id.clone()),
            Body::Settings(_) => (RecordKind::Settings, false, None),
            Body::Register(_) => (RecordKind::Register, false, None),
            Body::Deleted => (RecordKind::Deleted, false, None),
        };
        let record = SyncRecord { id: v.env.id, rev: v.env.rev, h: v.h, deleted: kind == RecordKind::Deleted };
        Ok(RemoteRecord { record, kind, has_file, parent })
    }

    /// Radice della collezione `id` (`None` per la personale o se non c'è).
    pub fn collection_root(&self, id: &str) -> Option<&str> {
        self.collections.get(id).and_then(|c| c.root.as_deref())
    }

    /// La busta remota di `collection` (verificata) ha lo stesso contenuto della
    /// voce, del nodo o delle impostazioni `id` in memoria? Contenuto, non
    /// `(rev, h)`: due dispositivi che fanno la stessa modifica (ad esempio la
    /// stessa riparazione dell'albero) producono `h` diversi.
    pub fn same_content(&self, collection: &str, raw: &[u8]) -> Result<bool> {
        let v = verify_remote(&self.collections, &self.personal(), collection, raw)?;
        let ser = |b: &BodyRef| serde_json::to_vec(b).map(Zeroizing::new);
        let id = &v.env.id;
        let local = match &v.body {
            Body::Node(_) => self.data.nodes.iter().find(|n| &n.id == id).map(|n| ser(&BodyRef::Node(n))),
            Body::Item(_) => self.data.items.iter().find(|i| &i.id == id).map(|i| ser(&BodyRef::Item(i))),
            Body::Settings(_) => Some(ser(&BodyRef::Settings { settings: &self.data.settings, ai_keys: &self.data.ai_keys })),
            Body::Register(_) => self.data.registers.iter().find(|r| &r.id == id).map(|r| ser(&BodyRef::Register(r))),
            Body::Deleted => None,
        };
        let remote = match &v.body {
            Body::Node(n) => ser(&BodyRef::Node(n)),
            Body::Item(i) => ser(&BodyRef::Item(i)),
            Body::Settings(s) => ser(&BodyRef::Settings { settings: &s.settings, ai_keys: &s.ai_keys }),
            Body::Register(r) => ser(&BodyRef::Register(r)),
            Body::Deleted => return Ok(false),
        };
        Ok(match local {
            Some(l) => l? == remote?,
            None => false,
        })
    }

    /// Finché è attivo, `save` non sposta fra collezioni le voci già scritte
    /// (le nuove vanno dove le mette l'albero). Il sync lo attiva prima di
    /// applicare versioni remote e lo spegne dopo aver sistemato l'albero: se
    /// il giro si ferma a metà (una voce arrivata prima del suo nodo, una
    /// collezione nuova senza le sue voci) un `save` non sposta nulla in base a
    /// un albero incompleto. Vale per la sessione.
    pub fn hold_moves(&mut self, on: bool) {
        self.hold_moves = on;
    }

    /// Applica una busta o una lapide remota di `collection` dopo averla
    /// verificata (`verify_remote`). `expected` è l'`h` della versione locale
    /// di `(collection, id)` che il chiamante ha visto in `sync_records`
    /// (`None`: nessuna): se su disco c'è altro si rifiuta, così nulla si
    /// sovrascrive senza che il motore di fusione l'abbia considerato.
    ///
    /// Si rifiuta anche: una `rev` minore di quella locale; una voce o lapide
    /// locale illeggibile; una scrittura interrotta; modifiche non salvate a
    /// quella voce; una voce remota viva il cui id è vivo in un'altra
    /// collezione con `rev` non minore; un file il cui blob non è ancora
    /// arrivato. Con `rev` maggiore è uno spostamento fatto altrove: la voce
    /// passa di collezione (la lapide nella vecchia arriva a parte) e il suo
    /// blob lascia la vecchia, ma solo se `moved_from` è l'`h` della voce viva
    /// nella vecchia collezione che il chiamante ha visto e su disco c'è
    /// ancora quella: altrimenti c'è una modifica locale non inviata, e il
    /// motore di fusione deve farne una copia in conflitto. Senza spostamento
    /// `moved_from` deve essere `None`.
    /// La stessa versione già presente non fa nulla. Le collezioni restano
    /// quelle delle buste: l'albero si ricontrolla dopo la fusione.
    /// La busta si scrive su disco con i byte ricevuti, dopo la verifica.
    pub fn apply_remote(&mut self, collection: &str, raw: &[u8], expected: Option<&[u8; 32]>, moved_from: Option<&[u8; 32]>) -> Result<()> {
        self.apply_verified(collection, raw, expected, moved_from, false)
    }

    /// Come `apply_remote`, per una versione remota che vince ma ha `rev` non
    /// maggiore di quella locale (o di quella nella vecchia collezione, se è
    /// uno spostamento): il contenuto remoto si riscrive in locale con una
    /// `rev` nuova, maggiore di entrambe, e va inviato al server. Stessi
    /// controlli (`expected`, `moved_from`, blob, modifiche non salvate).
    pub fn adopt_remote(&mut self, collection: &str, raw: &[u8], expected: Option<&[u8; 32]>, moved_from: Option<&[u8; 32]>) -> Result<()> {
        self.apply_verified(collection, raw, expected, moved_from, true)
    }

    fn apply_verified(&mut self, collection: &str, raw: &[u8], expected: Option<&[u8; 32]>, moved_from: Option<&[u8; 32]>, adopt: bool) -> Result<()> {
        let v = verify_remote(&self.collections, &self.personal(), collection, raw)?;
        let id = v.env.id.clone();
        if matches!(&v.body, Body::Register(r) if self.misplaced(&r.server_id, collection)) {
            return Err(refused(&format!("il registro {id} non sta nella collezione del suo server")));
        }
        let local = self.local_record(collection, &id)?.map(|(r, _)| r);
        // solo propri dispositivi firmano buste valide, e la `rev` cresce di 1 a
        // scrittura: questo limite non si raggiunge, ma non si gira all'infinito
        if adopt && v.env.rev >= MAX_REV {
            return Err(refused(&format!("la voce {id} ha la revisione massima: non si può adottare")));
        }
        if let Some(l) = &local {
            if !adopt && v.env.rev < l.rev {
                return Err(refused(&format!("revisione remota più vecchia di quella locale per {id}")));
            }
            if l.h == v.h {
                return Ok(());
            }
        }
        if local.as_ref().map(|l| &l.h) != expected {
            return Err(refused(&format!("la voce {id} è cambiata in locale: va riconsiderata")));
        }
        let live_here = self.written.get(&id).is_some_and(|w| w.collection == collection);
        let deleted = matches!(v.body, Body::Deleted);
        // spostamento fatto altrove (2.5): la voce nuova arriva prima della lapide
        // nella vecchia collezione, e su disco c'è un solo `entries/<id>.json`.
        // Vince la `rev` maggiore; il blob deve essere già nella collezione nuova.
        let old = self.written.get(&id).filter(|w| !deleted && w.collection != collection).map(|w| (w.collection.clone(), w.rev));
        let moved_from = match (old, moved_from) {
            (Some((_, rev)), _) if !adopt && v.env.rev <= rev => {
                return Err(refused(&format!("la voce {id} è viva in un'altra collezione con una revisione non minore")));
            }
            (Some((old, _)), Some(seen)) => {
                // verifica anche che il file non sia cambiato dall'apertura
                match self.local_record(&old, &id)? {
                    Some((l, _)) if !l.deleted && &l.h == seen => Some(old),
                    _ => return Err(refused(&format!("la voce {id} è cambiata in locale nella vecchia collezione: va riconsiderata"))),
                }
            }
            (Some(_), None) => return Err(refused(&format!("la voce {id} è viva in un'altra collezione: spostamento senza la versione vista"))),
            (None, Some(_)) => return Err(refused(&format!("la voce {id} non è viva in un'altra collezione"))),
            (None, None) => None,
        };
        if matches!(&v.body, Body::Item(i) if i.file.is_some()) && !self.blob_file(collection, &id).exists() {
            return Err(refused(&format!("il file della voce {id} non è ancora arrivato: va applicato prima della voce")));
        }
        if live_here || !deleted {
            self.check_saved(&id)?;
        }
        // adottata: stesso contenuto, `rev` oltre la locale, la vecchia collezione e la remota
        let (rev, bytes) = match adopt {
            true => {
                let rev = self.next_rev(&id).max(v.env.rev.saturating_add(1));
                (rev, self.seal_envelope(&id, collection, rev, &v.plain)?)
            }
            false => (v.env.rev, raw.to_vec()),
        };
        let entry = self.dir.join("entries").join(format!("{id}.json"));
        let tomb = self.tombstone_file(collection, &id);
        if deleted {
            // al contrario di `save`: prima via la voce, poi la lapide, poi il
            // blob. L'eliminazione è autenticata e decisa dal motore di fusione:
            // un'interruzione non deve lasciare una voce viva con `rev` minore
            // della lapide, che all'apertura si terrebbe e il `save` dopo
            // resusciterebbe. Interrotta prima della lapide, la voce manca e
            // non c'è lapide: il sync rivede la lapide remota e la riapplica.
            if live_here {
                remove_if_exists(&entry)?;
                self.written.remove(&id);
                self.data.nodes.retain(|n| n.id != id);
                self.data.items.retain(|i| i.id != id);
                self.data.registers.retain(|r| r.id != id);
            }
            fs::create_dir_all(tomb.parent().ok_or(Error::Corrupt)?)?;
            write_atomic(&tomb, &bytes)?;
            self.tombs.entry(id.clone()).or_default().insert(collection.to_string(), rev);
            if live_here {
                remove_if_exists(&self.blob_file(collection, &id))?;
            }
            return Ok(());
        }
        write_atomic(&entry, &bytes)?;
        if self.tombs.get_mut(&id).and_then(|t| t.remove(collection)).is_some() {
            remove_if_exists(&tomb)?;
        }
        if let Some(old) = &moved_from {
            remove_if_exists(&self.blob_file(old, &id))?;
        }
        match v.body {
            Body::Node(n) => {
                self.data.nodes.retain(|x| x.id != id);
                self.data.nodes.push(n);
                self.data.nodes.sort_by(|a, b| a.id.cmp(&b.id));
            }
            Body::Item(i) => {
                self.data.items.retain(|x| x.id != id);
                self.data.items.push(*i);
                self.data.items.sort_by(|a, b| a.id.cmp(&b.id));
            }
            Body::Settings(s) => (self.data.settings, self.data.ai_keys) = (s.settings, s.ai_keys),
            Body::Register(r) => {
                self.data.registers.retain(|x| x.id != id);
                self.data.registers.push(*r);
                self.data.registers.sort_by(|a, b| a.id.cmp(&b.id));
            }
            Body::Deleted => unreachable!("gestita sopra"),
        }
        self.written.insert(id, Written { collection: collection.to_string(), rev, plain: v.plain, file: file_hash(&bytes) });
        Ok(())
    }

    /// Il motore di fusione ha visto la `rev` remota di `id` e vuole che la
    /// versione locale vinca: la prossima scrittura la supera, e se la voce
    /// locale non la supera già il prossimo `save` la riscrive. Vale per la
    /// sessione: lo stato del sync conserva le `rev` remote fra un'apertura e l'altra.
    /// Non è autenticata: conta al più `UNAUTH_REV_MARGIN` oltre la `rev` locale.
    pub fn note_remote_rev(&mut self, id: &str, rev: u64) {
        let rev = rev.min(MAX_REV);
        let f = self.rev_floor.entry(id.to_string()).or_default();
        *f = (*f).max(rev);
        if let Some(w) = self.written.get_mut(id).filter(|w| w.rev <= rev) {
            w.plain = Zeroizing::new(vec![]);
        }
    }

    /// Dichiara la `rev` di `id` nella base del sync (l'ultima versione
    /// sincronizzata, dallo stato locale del sync): la prossima scrittura la
    /// supera anche se il disco è stato riportato indietro, così una modifica
    /// fatta dopo un ripristino non sembra una copia vecchia. Al contrario di
    /// `note_remote_rev` non fa riscrivere la voce. Va chiamata all'apertura,
    /// prima di ogni `save`. Stesso limite di `note_remote_rev`.
    pub fn note_base_rev(&mut self, id: &str, rev: u64) {
        let f = self.rev_floor.entry(id.to_string()).or_default();
        *f = (*f).max(rev.min(MAX_REV));
    }

    /// Versione su disco di `(collection, id)`, verificata, con i suoi byte.
    /// Errore se non si può sapere con certezza cosa c'è (voce o lapide
    /// illeggibile, file che non corrisponde a quanto letto all'apertura,
    /// voce e lapide insieme per una scrittura interrotta).
    fn local_record(&self, collection: &str, id: &str) -> Result<Option<(SyncRecord, Vec<u8>)>> {
        if !self.collections.contains_key(collection) {
            return Err(refused("collezione sconosciuta"));
        }
        if self.unreadable.contains(id) {
            return Err(refused(&format!("la voce {id} locale è illeggibile")));
        }
        let entry = self.dir.join("entries").join(format!("{id}.json"));
        let tomb_path = self.tombstone_file(collection, id);
        let live = self.written.get(id);
        let tomb = self.tombs.get(id).and_then(|t| t.get(collection)).copied();
        if live.is_none() && entry.exists() {
            return Err(refused(&format!("entries/{id}.json non corrisponde al vault aperto")));
        }
        if tomb.is_none() && tomb_path.exists() {
            return Err(refused(&format!("la lapide {id} locale è illeggibile")));
        }
        let (path, rev, deleted) = match (live.filter(|w| w.collection == collection), tomb) {
            (Some(_), Some(_)) => return Err(refused(&format!("scrittura interrotta per {id}: salva il vault e riprova"))),
            (Some(w), None) => (entry, w.rev, false),
            (None, Some(rev)) => (tomb_path, rev, true),
            (None, None) => return Ok(None),
        };
        let raw = fs::read(&path)?;
        let (env, _, body) = open_envelope(&self.collections, id, &raw).map_err(|r| refused(&format!("{} ({r})", rel(&path))))?;
        if env.collection != collection || env.rev != rev || matches!(body, Body::Deleted) != deleted {
            return Err(refused(&format!("{} è cambiato dall'apertura del vault", rel(&path))));
        }
        let h = hash_ct(&env)?;
        Ok(Some((SyncRecord { id: id.to_string(), rev, h, deleted }, raw)))
    }

    /// Errore se `id` ha modifiche in memoria non ancora salvate: applicare una
    /// versione remota le perderebbe.
    fn check_saved(&self, id: &str) -> Result<()> {
        let ser = |b: &BodyRef| -> Result<Zeroizing<Vec<u8>>> { Ok(Zeroizing::new(serde_json::to_vec(b)?)) };
        let current = if id == SETTINGS_ID {
            Some(ser(&BodyRef::Settings { settings: &self.data.settings, ai_keys: &self.data.ai_keys })?)
        } else if let Some(n) = self.data.nodes.iter().find(|n| n.id == id) {
            Some(ser(&BodyRef::Node(n))?)
        } else if let Some(i) = self.data.items.iter().find(|i| i.id == id) {
            Some(ser(&BodyRef::Item(i))?)
        } else if let Some(r) = self.data.registers.iter().find(|r| r.id == id) {
            Some(ser(&BodyRef::Register(r))?)
        } else {
            None
        };
        let saved = match self.written.get(id) {
            Some(w) => Some(w.plain.clone()),
            // impostazioni mai scritte (nuovo dispositivo): valgono quelle predefinite
            None if id == SETTINGS_ID => Some(ser(&BodyRef::Settings { settings: &Settings::default(), ai_keys: &AiKeys::default() })?),
            None => None,
        };
        match current == saved {
            true => Ok(()),
            false => Err(refused(&format!("la voce {id} ha modifiche non salvate"))),
        }
    }
}
