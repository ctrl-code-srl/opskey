//! Migrazioni dai formati precedenti al v3.
//!
//! **v2 → v3** (`from_v2`): il v3 aggiunge solo `tombstones/`, che nasce con
//! la prima lapide. Si riscrive l'header con `version: 3`; voci, collezioni e
//! blob non si toccano. Ripetibile: un'interruzione lascia un v2 valido e allo
//! sblocco successivo si rifà. In una cartella non scrivibile il v2 si apre
//! senza migrarlo.
//!
//! **v1 → v3** (`from_v1`): dal formato v1 (un solo `data.enc` cifrato con la
//! DEK) si passa direttamente al formato corrente (nel testo sotto "v2" indica
//! le parti per voce, comuni a v2 e v3). Il vault nuovo si costruisce in `v2-staging/`, si riapre e si confronta coi
//! dati v1; solo dopo le sue parti si spostano accanto a quelle v1 (nomi
//! diversi) e la rinomina atomica dell'header v2 su `vault.json` fa da punto di
//! non ritorno. Prima di quel punto l'header è v1 e i dati v1 sono intatti:
//! un'interruzione si recupera rifacendo la migrazione. Dopo, il vault è v2 e
//! quel che resta del v1 si archivia in `v1-backup/`.

use super::*;

// prefisso storico `termadv/` (nome precedente del prodotto): cambiarlo renderebbe illeggibili i vault esistenti
const AAD_DEK: &[u8] = b"termadv/dek/v1";
const AAD_DATA: &[u8] = b"termadv/data/v1";
const STAGING: &str = "v2-staging";
const BACKUP: &str = "v1-backup";
const LOCK: &str = "migrate.lock";
/// Una migrazione dura secondi: un lock più vecchio è di un processo morto.
const STALE_LOCK: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Lock esclusivo sulla migrazione: due istanze dell'app che sbloccano insieme
/// non devono costruire e spostare le stesse cartelle. Si toglie al drop.
struct MigrationLock(PathBuf);

impl MigrationLock {
    fn acquire(dir: &Path) -> Result<Self> {
        let path = dir.join(LOCK);
        for _ in 0..2 {
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(MigrationLock(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let age = fs::metadata(&path)?.modified()?.elapsed().unwrap_or_default();
                    if age < STALE_LOCK {
                        break;
                    }
                    remove_if_exists(&path)?; // lasciato da un crash
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Invalid("aggiornamento del vault in corso in un'altra finestra: riprova tra poco".into()))
    }
}

impl Drop for MigrationLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Deserialize)]
pub(crate) struct HeaderV1 {
    pub(crate) kdf: KdfParams,
    pub(crate) wrapped_dek: String,
}

/// Dati e DEK di un vault v1 (la DEK serve per i blob).
fn open_v1(dir: &Path, password: &str) -> Result<(VaultData, Key)> {
    let header: HeaderV1 = serde_json::from_slice(&fs::read(dir.join("vault.json"))?)?;
    let kek = crypto::derive_key(password, &header.kdf)?;
    let raw = crypto::open(&kek, AAD_DEK, &unb64(&header.wrapped_dek)?).map_err(|e| match e {
        Error::Decrypt => Error::WrongPassword,
        e => e,
    })?;
    let dek: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Corrupt)?;
    let dek = Key::new(dek);
    let plain = crypto::open(&dek, AAD_DATA, &fs::read(dir.join("data.enc"))?)?;
    Ok((serde_json::from_slice(&plain)?, dek))
}

fn v1_blob(dir: &Path, dek: &Key, id: &str) -> Result<Zeroizing<Vec<u8>>> {
    crypto::open(dek, id.as_bytes(), &fs::read(dir.join("blobs").join(format!("{id}.enc")))?)
}

pub(crate) fn from_v1(dir: &Path, password: &str) -> Result<Vault> {
    let _lock = MigrationLock::acquire(dir)?;
    // un'altra istanza può aver concluso la migrazione prima che avessimo il lock
    if serde_json::from_slice::<HeaderVersion>(&fs::read(dir.join("vault.json"))?)?.version != 1 {
        return Vault::open(dir, password);
    }
    // password errata o v1 illeggibile: si esce prima di toccare qualsiasi file
    let (mut data, dek) = open_v1(dir, password)?;
    // stesso ordine che darà `Vault::open`, per il confronto
    data.nodes.sort_by(|a, b| a.id.cmp(&b.id));
    data.items.sort_by(|a, b| a.id.cmp(&b.id));
    let files: Vec<String> = data.items.iter().filter(|i| i.file.is_some()).map(|i| i.id.clone()).collect();
    let staging = dir.join(STAGING);

    // l'header è ancora v1: ogni parte v2 presente è il resto di un tentativo interrotto
    remove_v2_leftovers(dir)?;
    failpoint(1)?;

    // 1. vault v2 completo nella cartella di appoggio
    let v = Vault::init(&staging, data.clone())?;
    // un blob v1 perso o rovinato non deve bloccare per sempre la migrazione:
    // la voce passa senza contenuto e l'originale resta in v1-backup/
    let mut skipped = Vec::new();
    for id in &files {
        match v1_blob(dir, &dek, id) {
            Ok(bytes) => v.write_blob(v.collection_of(id).ok_or(Error::Corrupt)?, id, &bytes)?,
            Err(_) => skipped.push(id.clone()),
        }
    }
    write_header(&staging, password, &v.keyring)?;
    drop(v);
    failpoint(2)?;

    // 2. verifica: si riapre con la password e contiene esattamente i dati v1
    let check = Vault::open(&staging, password)?;
    let mismatch = || Error::Invalid("migrazione al nuovo formato non verificata: il vault v1 resta in uso".into());
    // confronto sui byte JSON (ordine dei campi deterministico) in buffer azzerati al drop
    let json = |d: &VaultData| -> Result<Zeroizing<Vec<u8>>> { Ok(Zeroizing::new(serde_json::to_vec(d)?)) };
    if json(&check.data)? != json(&data)? {
        return Err(mismatch());
    }
    for id in files.iter().filter(|id| !skipped.contains(id)) {
        if *check.read_file(id)? != *v1_blob(dir, &dek, id)? {
            return Err(mismatch());
        }
    }
    drop(check);
    failpoint(3)?;

    // 3. parti v2 accanto a quelle v1: nomi diversi, nessuna sovrascrittura
    fs::rename(staging.join("entries"), dir.join("entries"))?;
    failpoint(4)?;
    fs::rename(staging.join("collections"), dir.join("collections"))?;
    fs::create_dir_all(dir.join("blobs"))?;
    for e in fs::read_dir(staging.join("blobs"))? {
        let e = e?;
        fs::rename(e.path(), dir.join("blobs").join(e.file_name()))?;
    }
    fs::create_dir_all(dir.join(BACKUP))?;
    write_atomic(&dir.join(BACKUP).join("vault.json"), &fs::read(dir.join("vault.json"))?)?;
    // le rinomine delle cartelle dei blob stanno in blobs/: su disco prima dell'header v2
    sync_dir(&dir.join("blobs"))?;
    sync_dir(dir)?;
    failpoint(5)?;

    // 4. punto di non ritorno: l'header v2 prende il posto di quello v1
    fs::rename(staging.join("vault.json"), dir.join("vault.json"))?;
    sync_dir(dir)?;
    failpoint(6)?;

    let mut v = Vault::open(dir, password)?;
    v.skipped_files = skipped;
    let _ = archive_v1_leftovers(dir); // al meglio: vedi `Vault::unlock`
    Ok(v)
}

pub(crate) fn from_v2(dir: &Path, password: &str) -> Result<Vault> {
    // password errata: si esce prima di toccare qualsiasi file
    open_keyring(dir, password)?;
    match upgrade_v2_header(dir) {
        Ok(()) => {}
        // cartella non scrivibile (supporto in sola lettura): si apre il v2 com'è,
        // il formato è lo stesso; la migrazione si rifà al prossimo sblocco
        Err(Error::Io(_)) => {
            let mut v = Vault::open(dir, password)?;
            v.warnings.push("Vault aperto senza aggiornarlo al formato v3: la cartella non è scrivibile. Si aggiornerà al prossimo sblocco.".into());
            return Ok(v);
        }
        Err(e) => return Err(e),
    }
    let v = Vault::open(dir, password)?;
    // v2 nato da una migrazione v1 interrotta dopo il punto di non ritorno
    let _ = archive_v1_leftovers(dir);
    Ok(v)
}

/// Riscrive l'header v2 con `version: 3`. `tombstones/` non serve per aprire:
/// nasce con la prima lapide.
fn upgrade_v2_header(dir: &Path) -> Result<()> {
    let _lock = MigrationLock::acquire(dir)?;
    // un'altra istanza può aver concluso la migrazione prima che avessimo il lock
    let mut header: Header = serde_json::from_slice(&fs::read(dir.join("vault.json"))?)?;
    if header.version == 2 {
        failpoint(11)?;
        failpoint(13)?;
        // punto di non ritorno: stesso header, solo la versione cambia
        header.version = HEADER_VERSION;
        write_atomic(&dir.join("vault.json"), &serde_json::to_vec_pretty(&header)?)?;
        failpoint(12)?;
    }
    Ok(())
}

/// Solo con header v1: toglie cartella di appoggio e parti v2 di un tentativo interrotto.
fn remove_v2_leftovers(dir: &Path) -> Result<()> {
    for sub in [STAGING, "entries", "collections", "tombstones"] {
        remove_dir_if_exists(&dir.join(sub))?;
    }
    // i blob v2 stanno in sottocartelle per collezione, quelli v1 sono file
    if let Ok(entries) = fs::read_dir(dir.join("blobs")) {
        for e in entries {
            let e = e?;
            if e.file_type()?.is_dir() {
                fs::remove_dir_all(e.path())?;
            }
        }
    }
    Ok(())
}

/// Con header v2 o v3: sposta in `v1-backup/` i dati v1 rimasti (migrazione appena
/// conclusa o interrotta dopo il punto di non ritorno). Non fa nulla se non ce ne sono.
pub(crate) fn archive_v1_leftovers(dir: &Path) -> Result<()> {
    let backup = dir.join(BACKUP);
    if dir.join("data.enc").is_file() {
        fs::create_dir_all(&backup)?;
        fs::rename(dir.join("data.enc"), backup.join("data.enc"))?;
    }
    if let Ok(entries) = fs::read_dir(dir.join("blobs")) {
        for e in entries {
            let e = e?;
            if e.file_type()?.is_file() {
                fs::create_dir_all(backup.join("blobs"))?;
                fs::rename(e.path(), backup.join("blobs").join(e.file_name()))?;
            }
        }
    }
    remove_dir_if_exists(&dir.join(STAGING))
}

/// Cancella `v1-backup/`: ogni file sovrascritto con zeri, portato su disco e
/// rimosso, poi le cartelle. Su SSD e file system copy-on-write la
/// sovrascrittura non garantisce che i blocchi vecchi spariscano.
pub(crate) fn delete_v1_backup(dir: &Path) -> Result<()> {
    wipe_dir(&dir.join(BACKUP))
}

fn wipe_dir(path: &Path) -> Result<()> {
    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for e in entries {
        let e = e?;
        let (p, kind) = (e.path(), e.file_type()?);
        if kind.is_dir() {
            wipe_dir(&p)?;
            continue;
        }
        if kind.is_file() {
            // solo file veri: un collegamento si rimuove senza toccare la destinazione
            use std::io::Read;
            let mut f = fs::OpenOptions::new().write(true).open(&p)?;
            std::io::copy(&mut std::io::repeat(0).take(e.metadata()?.len()), &mut f)?;
            f.sync_all()?;
        }
        fs::remove_file(&p)?;
    }
    fs::remove_dir(path)?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Passo a cui `from_v1` (1-6) o `from_v2` (11-12; 13 = errore di I/O) si interrompe nei test (0 = mai).
    pub(crate) static FAIL_AT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

fn failpoint(step: u8) -> Result<()> {
    #[cfg(test)]
    if FAIL_AT.with(|f| f.get()) == step {
        if step == 13 {
            // scrittura impossibile, come su un supporto in sola lettura
            return Err(Error::Io(std::io::ErrorKind::PermissionDenied.into()));
        }
        return Err(Error::Invalid(format!("interruzione simulata al passo {step}")));
    }
    let _ = step;
    Ok(())
}
