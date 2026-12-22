//! Manifest firmato di una collezione (`docs/SYNC-PROTOCOL.md`, sezione 7) e
//! stato locale del sync firmato (`FORMAT.md`, "Stato locale del sync").
//!
//! La chiave Ed25519 non esce dal vault: qui si firmano solo messaggi con le
//! etichette `opskey/manifest/v1` e `opskey/sync-state/v1`, costruiti dal vault.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::verify_signature;

const MANIFEST_LABEL: &[u8] = b"opskey/manifest/v1\0";
const SYNC_STATE_LABEL: &[u8] = b"opskey/sync-state/v1\0";
const SYNC_STATE_VERSION: u32 = 1;

/// Stato firmato di una collezione dopo una push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ManifestJson", into = "ManifestJson")]
pub struct Manifest {
    pub seq: u64,
    pub count: u64,
    pub signed_at: u64,
    pub digest: [u8; 32],
    pub signer: [u8; 32],
    pub sig: [u8; 64],
}

#[derive(Serialize, Deserialize)]
struct ManifestJson {
    seq: u64,
    count: u64,
    signed_at: u64,
    digest: String,
    signer: String,
    sig: String,
}

fn fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    unb64(s)?.try_into().map_err(|_| Error::Corrupt)
}

impl TryFrom<ManifestJson> for Manifest {
    type Error = Error;
    fn try_from(m: ManifestJson) -> Result<Self> {
        Ok(Manifest { seq: m.seq, count: m.count, signed_at: m.signed_at, digest: fixed(&m.digest)?, signer: fixed(&m.signer)?, sig: fixed(&m.sig)? })
    }
}

impl From<Manifest> for ManifestJson {
    fn from(m: Manifest) -> Self {
        ManifestJson { seq: m.seq, count: m.count, signed_at: m.signed_at, digest: b64(&m.digest), signer: b64(&m.signer), sig: b64(&m.sig) }
    }
}

/// Digest e numero dei record di una collezione: `SHA-256(id || 0x00 || h)`
/// per ogni record, in ordine di byte dell'id. Un id ripetuto conta una volta
/// (vale l'ultimo `h`): una collezione ha al più un record per id.
pub fn records_digest<'a>(records: impl IntoIterator<Item = (&'a str, &'a [u8; 32])>) -> ([u8; 32], u64) {
    let sorted: BTreeMap<&[u8], &[u8; 32]> = records.into_iter().map(|(id, h)| (id.as_bytes(), h)).collect();
    let mut d = Sha256::new();
    for (id, h) in &sorted {
        d.update(id);
        d.update([0]);
        d.update(h);
    }
    (d.finalize().into(), sorted.len() as u64)
}

/// Messaggio firmato del manifest (sezione 7).
pub fn manifest_message(collection: &str, seq: u64, count: u64, signed_at: u64, digest: &[u8; 32], meta_hash: &[u8; 32]) -> Vec<u8> {
    [
        MANIFEST_LABEL,
        collection.as_bytes(),
        b"\0",
        &seq.to_be_bytes(),
        &count.to_be_bytes(),
        &signed_at.to_be_bytes(),
        digest,
        meta_hash,
    ]
    .concat()
}

/// SHA-256 di `meta` decodificato da base64 in `collections/<id>.json`.
pub fn collection_meta_hash(collection_raw: &[u8]) -> Result<[u8; 32]> {
    let file: CollectionFile = serde_json::from_slice(collection_raw)?;
    Ok(Sha256::digest(unb64(&file.meta)?).into())
}

/// Solo la firma (regola 3), con la chiave `m.signer`: è il controllo che fa
/// anche il server prima di accettare una push.
pub fn manifest_signature_ok(collection: &str, collection_raw: &[u8], m: &Manifest) -> bool {
    collection_meta_hash(collection_raw)
        .is_ok_and(|meta| verify_signature(&m.signer, &manifest_message(collection, m.seq, m.count, m.signed_at, &m.digest, &meta), &m.sig))
}

fn sync_state_message(device: &str, body: &[u8]) -> Vec<u8> {
    [SYNC_STATE_LABEL, device.as_bytes(), b"\0", body].concat()
}

fn refused(why: &str) -> Error {
    Error::Invalid(format!("sincronizzazione rifiutata: {why}"))
}

#[derive(Serialize, Deserialize)]
pub(crate) struct SyncStateFile {
    version: u32,
    body: String,
    sig: String,
}

impl Vault {
    /// Firma il manifest di `collection` per lo stato `(digest, count)` al
    /// numero `seq`, con il `meta` della collezione su disco.
    pub fn sign_manifest(&self, collection: &str, seq: u64, digest: [u8; 32], count: u64, signed_at: u64) -> Result<Manifest> {
        let meta = collection_meta_hash(&self.read_collection_raw(collection)?)?;
        let sig = self.keyring.sign(&manifest_message(collection, seq, count, signed_at, &digest, &meta));
        Ok(Manifest { seq, count, signed_at, digest, signer: self.keyring.public().ed25519, sig })
    }

    /// Regole 1-3 della sezione 7: firmatario fidato (nella versione 1 solo la
    /// propria chiave), `digest` e `count` uguali a quelli ricalcolati dal
    /// chiamante, firma valida sul messaggio con l'id della collezione
    /// richiesta e il `meta` ricevuto. `seq` (regole 4 e 5) è del chiamante.
    pub fn verify_manifest(&self, collection: &str, collection_raw: &[u8], m: &Manifest, digest: &[u8; 32], count: u64) -> Result<()> {
        if m.signer != self.keyring.public().ed25519 {
            return Err(refused("manifest firmato da una chiave sconosciuta"));
        }
        if m.count != count || &m.digest != digest {
            return Err(refused(&format!("i record della collezione {collection} non coincidono con il manifest firmato")));
        }
        match manifest_signature_ok(collection, collection_raw, m) {
            true => Ok(()),
            false => Err(refused(&format!("firma del manifest non valida per la collezione {collection}"))),
        }
    }

    /// Scrive lo stato locale del sync (`body`, scelto dal chiamante) firmato
    /// con la chiave Ed25519 del portachiavi: `{version, body, sig}`. La firma
    /// copre anche `device`, l'id casuale del dispositivo che il chiamante
    /// conserva a parte: lo stato di un altro dispositivo non si accetta.
    pub fn write_sync_state(&self, path: &Path, device: &str, body: &[u8]) -> Result<()> {
        check_id(device)?;
        let sig = self.keyring.sign(&sync_state_message(device, body));
        let file = SyncStateFile { version: SYNC_STATE_VERSION, body: b64(body), sig: b64(&sig) };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_atomic(path, &serde_json::to_vec(&file)?)
    }

    /// Legge lo stato scritto da `write_sync_state`; `None` se il file non c'è.
    /// Errore se la versione è sconosciuta o la firma non è di questo
    /// portachiavi e di questo `device`. Una copia più vecchia dello stato
    /// dello stesso dispositivo ha una firma valida e si accetta: la firma non
    /// la distingue (vedi `FORMAT.md`).
    pub fn read_sync_state(&self, path: &Path, device: &str) -> Result<Option<Vec<u8>>> {
        check_id(device)?;
        let raw = match fs::read(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let file: SyncStateFile = serde_json::from_slice(&raw)?;
        if file.version != SYNC_STATE_VERSION {
            return Err(Error::Invalid(format!("stato del sync in una versione sconosciuta ({})", file.version)));
        }
        let body = unb64(&file.body)?;
        let sig: [u8; 64] = fixed(&file.sig)?;
        match verify_signature(&self.keyring.public().ed25519, &sync_state_message(device, &body), &sig) {
            true => Ok(Some(body)),
            false => Err(Error::Invalid("stato del sync alterato o di un altro portachiavi".into())),
        }
    }
}
