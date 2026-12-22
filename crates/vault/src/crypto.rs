//! Primitive: Argon2id per la chiave dalla password, XChaCha20-Poly1305 per i dati,
//! HPKE (RFC 9180, X25519 + HKDF-SHA256 + ChaCha20-Poly1305) per avvolgere le
//! chiavi delle collezioni, Ed25519 per firmarle. Vedi `FORMAT.md`.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, b64, unb64};

pub type Key = Zeroizing<[u8; 32]>;
const NONCE_LEN: usize = 24;

/// Parametri Argon2id salvati in chiaro nell'header (servono per riderivare la chiave).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub salt: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passate: ~0,5 s su un portatile recente.
    pub fn new_random() -> Self {
        Self { salt: crate::b64(&random::<16>()), m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn random_key() -> Key {
    Zeroizing::new(random::<32>())
}

/// Limiti ai parametri letti da `vault.json` (vedi `FORMAT.md`): l'header non è
/// autenticato prima della derivazione, quindi un file alterato non deve poter
/// chiedere memoria o tempo enormi (blocco o crash prima della verifica della
/// password) né parametri più deboli di quanto l'app abbia mai scritto.
const M_KIB_RANGE: std::ops::RangeInclusive<u32> = 19 * 1024..=1024 * 1024;
const T_RANGE: std::ops::RangeInclusive<u32> = 2..=10;
const P_RANGE: std::ops::RangeInclusive<u32> = 1..=16;

impl KdfParams {
    pub(crate) fn check(&self) -> Result<(), Error> {
        if M_KIB_RANGE.contains(&self.m_kib) && T_RANGE.contains(&self.t) && P_RANGE.contains(&self.p) {
            return Ok(());
        }
        Err(Error::Invalid(format!(
            "parametri Argon2id del vault fuori dai limiti (memoria {} KiB, passate {}, parallelismo {}): file vault.json alterato o corrotto",
            self.m_kib, self.t, self.p
        )))
    }
}

/// Deriva la chiave dalla password; rifiuta parametri fuori dai limiti prima di allocare.
pub fn derive_key(password: &str, kdf: &KdfParams) -> Result<Key, Error> {
    kdf.check()?;
    let salt = crate::unb64(&kdf.salt)?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| Error::Crypto(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, out.as_mut())
        .map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(out)
}

/// `nonce || ciphertext+tag`; `aad` lega il blocco al suo ruolo (header, dati, id del file).
pub fn seal(key: &Key, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let nonce = random::<NONCE_LEN>();
    let ct = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| Error::Crypto("cifratura fallita".into()))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < NONCE_LEN {
        return Err(Error::Corrupt);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

type Kem = X25519HkdfSha256;
// prefisso storico `termadv/` (nome precedente del prodotto): cambiarlo renderebbe illeggibili i vault esistenti
const HPKE_INFO: &[u8] = b"termadv/collection-key/v2";
const GRANT_CONTEXT: &[u8] = b"termadv/grant/v2\0";

/// Chiavi pubbliche dell'utente: si possono pubblicare (servono ad altri per
/// avvolgergli una chiave di collezione e per verificare le sue firme).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKeys {
    pub x25519: [u8; 32],
    pub ed25519: [u8; 32],
}

/// Chiave di collezione avvolta per un destinatario con HPKE (modo base) e
/// firmata con Ed25519 da chi la concede. Tutti i campi in base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    /// Chiave pubblica X25519 del destinatario.
    pub recipient: String,
    /// Chiave incapsulata HPKE (`enc`).
    pub enc: String,
    /// Chiave della collezione cifrata (con tag).
    pub ct: String,
    /// Chiave pubblica Ed25519 di chi concede l'accesso.
    pub signer: String,
    pub sig: String,
}

/// Portachiavi dell'utente: X25519 (ricevere chiavi di collezione) ed Ed25519
/// (firmare le concessioni). Le private si azzerano al drop e su disco stanno
/// solo cifrate con la chiave derivata dalla password.
pub struct Keyring {
    x25519: Key,
    ed25519: SigningKey,
}

impl Keyring {
    pub fn generate() -> Self {
        Keyring { x25519: random_key(), ed25519: SigningKey::from_bytes(&random::<32>()) }
    }

    /// `x25519 || seed ed25519`: 64 byte, da sigillare con la chiave della password.
    pub(crate) fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(64));
        out.extend_from_slice(self.x25519.as_ref());
        out.extend_from_slice(Zeroizing::new(self.ed25519.to_bytes()).as_ref());
        out
    }

    pub(crate) fn from_secret_bytes(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != 64 {
            return Err(Error::Corrupt);
        }
        let mut x = Zeroizing::new([0u8; 32]);
        let mut ed = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&raw[..32]);
        ed.copy_from_slice(&raw[32..]);
        Ok(Keyring { x25519: x, ed25519: SigningKey::from_bytes(&ed) })
    }

    fn x25519_secret(&self) -> <Kem as hpke::Kem>::PrivateKey {
        // fallisce solo con una lunghezza diversa da 32, impossibile qui
        <Kem as hpke::Kem>::PrivateKey::from_bytes(self.x25519.as_ref()).expect("chiave X25519 di 32 byte")
    }

    pub fn public(&self) -> PublicKeys {
        let mut x25519 = [0u8; 32];
        x25519.copy_from_slice(&Kem::sk_to_pk(&self.x25519_secret()).to_bytes());
        PublicKeys { x25519, ed25519: self.ed25519.verifying_key().to_bytes() }
    }

    /// Avvolge `key` (chiave della collezione `collection_id`) per il titolare
    /// della chiave pubblica X25519 `recipient`, e firma la concessione.
    pub fn wrap_collection_key_for(&self, collection_id: &str, key: &Key, recipient: &[u8; 32]) -> Result<WrappedKey, Error> {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient).map_err(|_| Error::Invalid("chiave pubblica non valida".into()))?;
        let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &pk,
            HPKE_INFO,
            key.as_ref(),
            collection_id.as_bytes(),
        )
        .map_err(|_| Error::Crypto("cifratura fallita".into()))?;
        let enc = enc.to_bytes();
        let sig = self.ed25519.sign(&grant_message(collection_id, recipient, &enc, &ct));
        Ok(WrappedKey {
            recipient: b64(recipient),
            enc: b64(&enc),
            ct: b64(&ct),
            signer: b64(&self.ed25519.verifying_key().to_bytes()),
            sig: b64(&sig.to_bytes()),
        })
    }

    /// Apre una chiave avvolta per questo portachiavi. La concessione vale solo
    /// se firmata da `trusted_signer`: chiunque può cifrare verso una chiave
    /// pubblica, quindi senza firma un terzo (per esempio un server) potrebbe
    /// far adottare una chiave che conosce.
    pub fn unwrap_collection_key(&self, collection_id: &str, w: &WrappedKey, trusted_signer: &[u8; 32]) -> Result<Key, Error> {
        let recipient = unb64(&w.recipient)?;
        if unb64(&w.signer)? != trusted_signer || recipient != self.public().x25519 {
            return Err(Error::Decrypt);
        }
        let enc = unb64(&w.enc)?;
        let ct = unb64(&w.ct)?;
        let sig = Signature::from_slice(&unb64(&w.sig)?).map_err(|_| Error::Corrupt)?;
        VerifyingKey::from_bytes(trusted_signer)
            .and_then(|vk| vk.verify_strict(&grant_message(collection_id, &recipient, &enc, &ct), &sig))
            .map_err(|_| Error::Decrypt)?;
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| Error::Corrupt)?;
        let plain = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeR::Base,
                &self.x25519_secret(),
                &enc,
                HPKE_INFO,
                &ct,
                collection_id.as_bytes(),
            )
            .map_err(|_| Error::Decrypt)?,
        );
        let mut key = Zeroizing::new([0u8; 32]);
        if plain.len() != 32 {
            return Err(Error::Corrupt);
        }
        key.copy_from_slice(&plain);
        Ok(key)
    }
}

/// Messaggio firmato: contesto, id della collezione, destinatario, `enc` (32 byte) e `ct`.
fn grant_message(collection_id: &str, recipient: &[u8], enc: &[u8], ct: &[u8]) -> Vec<u8> {
    [GRANT_CONTEXT, collection_id.as_bytes(), b"\0", recipient, enc, ct].concat()
}

impl Keyring {
    /// Firma Ed25519 di un messaggio che inizia con un'etichetta di dominio
    /// propria (manifest, stato del sync): mai esposta fuori dal crate.
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.ed25519.sign(message).to_bytes()
    }
}

/// Verifica stretta (`verify_strict`) di una firma Ed25519.
pub(crate) fn verify_signature(public: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public).and_then(|vk| vk.verify_strict(message, &Signature::from_bytes(sig))).is_ok()
}
