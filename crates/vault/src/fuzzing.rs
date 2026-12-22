//! Punti d'ingresso per il fuzzing (`crates/vault/fuzz/`) e per i test di
//! robustezza: ognuno dà in pasto byte arbitrari a una superficie che il vault
//! legge dal disco. Nessuno deve andare in panic né allocare senza limiti: gli
//! errori si scartano. Non fanno parte dell'API (`doc(hidden)`).
//!
//! Non derivano mai chiavi con Argon2id: i parametri dell'header sono solo
//! parsati e validati, altrimenti un `m_kib` enorme userebbe GB di RAM.

use super::*;
use crate::migrate::HeaderV1;

fn test_keyring() -> Keyring {
    Keyring::from_secret_bytes(&[7u8; 64]).expect("64 byte")
}

/// `vault.json` v3/v2 (stessa struttura) e v1: versione, parametri KDF, campi base64, sigillo.
pub fn header(data: &[u8]) {
    let _ = serde_json::from_slice::<HeaderVersion>(data);
    if let Ok(h) = serde_json::from_slice::<Header>(data) {
        let _ = (unb64(&h.keyring.x25519), unb64(&h.keyring.ed25519), unb64(&h.keyring.sealed));
        kdf_params(&h.kdf);
    }
    if let Ok(h) = serde_json::from_slice::<HeaderV1>(data) {
        let _ = unb64(&h.wrapped_dek);
        kdf_params(&h.kdf);
    }
}

fn kdf_params(k: &KdfParams) {
    let _ = unb64(&k.salt);
    if k.check().is_ok() {
        let _ = argon2::Params::new(k.m_kib, k.t, k.p, Some(32));
    }
}

/// Blocco cifrato (`nonce || ct+tag`): il primo byte dà la lunghezza dell'AAD.
pub fn sealed_block(data: &[u8]) {
    let Some((&n, rest)) = data.split_first() else { return };
    let (aad, sealed) = rest.split_at((n as usize).min(rest.len()));
    let _ = crypto::open(&crypto::random_key(), aad, sealed);
}

/// Concessione di chiave di collezione (HPKE + firma) da JSON arbitrario.
pub fn grant(data: &[u8]) {
    let kr = test_keyring();
    if let Ok(w) = serde_json::from_slice::<WrappedKey>(data) {
        let _ = kr.unwrap_collection_key("c", &w, &kr.public().ed25519);
    }
}

/// Portachiavi in chiaro (dopo la decifratura dell'header).
pub fn keyring_bytes(data: &[u8]) {
    let _ = Keyring::from_secret_bytes(data);
}

/// Tutto ciò che si deserializza da JSON letto dal disco o uscito da una
/// decifratura: file di collezione, envelope (anche delle lapidi, stesso
/// formato), corpo di voce (anche `{"t":"deleted"}`), dati v1; più id.
pub fn records(data: &[u8]) {
    let _ = serde_json::from_slice::<CollectionFile>(data);
    let _ = serde_json::from_slice::<CollectionMeta>(data);
    let _ = serde_json::from_slice::<Envelope>(data);
    let _ = serde_json::from_slice::<Body>(data);
    let _ = serde_json::from_slice::<VaultData>(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = check_id(s);
    }
    let _ = unb64(&String::from_utf8_lossy(data));
}

/// Oggetti ricevuti dal sync (`remote.rs`): busta o lapide remota così come
/// arriva, la stessa con `data` come contenuto cifrato con la chiave giusta
/// (così si esercitano corpo e controlli di coerenza, non solo l'AEAD), e il
/// portachiavi sigillato con una chiave casuale.
pub fn remote(data: &[u8]) {
    let key: Key = Zeroizing::new([7u8; 32]);
    let collections = HashMap::from([("c".to_string(), Collection { key: key.clone(), root: None })]);
    let _ = remote::verify_remote(&collections, "c", "c", data);
    let mut env = Envelope { id: "a".into(), collection: "c".into(), rev: 1, modified: 0, ct: String::new() };
    if let Ok(ct) = crypto::seal(&key, &env.aad(), data) {
        env.ct = b64(&ct);
        if let Ok(raw) = serde_json::to_vec(&env) {
            let _ = remote::verify_remote(&collections, "c", "c", &raw);
        }
    }
    let _ = remote::open_sealed_keyring(data, &key, &test_keyring().public());
}

/// Manifest ricevuto dal server (JSON con campi base64 di lunghezza fissa),
/// `meta` di una collezione per il suo hash, firma verificata sul messaggio
/// ricostruito, file dello stato locale del sync.
pub fn manifest(data: &[u8]) {
    if let Ok(m) = serde_json::from_slice::<Manifest>(data) {
        let message = manifest_message("c", m.seq, m.count, m.signed_at, &m.digest, &[0; 32]);
        let _ = crypto::verify_signature(&m.signer, &message, &m.sig);
        let _ = serde_json::to_vec(&m);
    }
    let _ = collection_meta_hash(data);
    let _ = serde_json::from_slice::<manifest::SyncStateFile>(data);
}
