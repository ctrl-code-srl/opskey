//! Verifica indipendente di `docs/vectors/*.json`: rilegge i file e li controlla
//! con le sole primitive, ricostruendo AAD, digest e messaggi firmati come li
//! descrive `docs/SYNC-PROTOCOL.md`. Non usa il codice del crate né rigenera
//! i vettori.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, VerifyingKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem, OpModeR, Serializable};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn load(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/vectors").join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().expect("stringa")
}

fn n(v: &Value) -> u64 {
    v.as_u64().expect("intero")
}

fn list(v: &Value) -> &[Value] {
    let a = v.as_array().expect("elenco");
    assert!(!a.is_empty());
    a
}

fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(s(v)).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let h = s(v);
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

fn open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, ct) = sealed.split_at(24);
    XChaCha20Poly1305::new_from_slice(key).unwrap().decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad }).ok()
}

fn verified(public: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let key = VerifyingKey::from_bytes(public.try_into().unwrap()).unwrap();
    key.verify_strict(message, &Signature::from_slice(sig).unwrap()).is_ok()
}

fn x25519_public(private: &[u8]) -> Vec<u8> {
    let sk = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(private).unwrap();
    X25519HkdfSha256::sk_to_pk(&sk).to_bytes().to_vec()
}

#[test]
fn portachiavi_sigillato() {
    let v = load("keyring.json");
    let (x, ed) = (b64(&v["x25519_public_b64"]), b64(&v["ed25519_public_b64"]));
    let aad = [b"termadv/keyring-sealed/v1\0".as_slice(), &x, &ed].concat();
    assert_eq!(aad, hex(&v["aad_hex"]));
    let sealed = b64(&v["sealed_b64"]);
    assert_eq!(sealed.len(), 24 + 64 + 16);
    let secret = open(&hex(&v["recovery_key_hex"]), &aad, &sealed).unwrap();
    assert_eq!(secret, [hex(&v["x25519_private_hex"]), hex(&v["ed25519_seed_hex"])].concat());
    assert_eq!(x25519_public(&secret[..32]), x);
    let signing = ed25519_dalek::SigningKey::from_bytes(secret[32..].try_into().unwrap());
    assert_eq!(signing.verifying_key().to_bytes().as_slice(), ed);

    let wrong = [b"termadv/keyring-sealed/v1\0".as_slice(), &b64(&v["reject_x25519_public_b64"]), &ed].concat();
    assert!(open(&hex(&v["recovery_key_hex"]), &wrong, &sealed).is_none());
}

fn entry_aad(e: &Value) -> Vec<u8> {
    format!("termadv/entry/v2\0{}\0{}\0{}\0{}", s(&e["id"]), s(&e["collection"]), n(&e["rev"]), n(&e["modified"])).into_bytes()
}

/// Le regole di accettazione della sezione 6, scritte dalla specifica.
fn accept(envelope: &str, key: &[u8], collection: &str) -> Result<Vec<u8>, &'static str> {
    let e: Value = serde_json::from_str(envelope).unwrap();
    let id = s(&e["id"]);
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("id");
    }
    if s(&e["collection"]) != collection {
        return Err("collezione");
    }
    if n(&e["rev"]) > 1 << 53 {
        return Err("rev");
    }
    let plain = open(key, &entry_aad(&e), &b64(&e["ct"])).ok_or("aead")?;
    let body: Value = serde_json::from_slice(&plain).unwrap();
    let coherent = match s(&body["t"]) {
        "node" | "item" => s(&body["v"]["id"]) == id && id != "settings",
        "settings" => id == "settings",
        "deleted" => id != "settings",
        _ => false,
    };
    if coherent { Ok(plain) } else { Err("contenuto") }
}

#[test]
fn collezione_buste_lapidi_e_blob() {
    let v = load("records.json");
    let keys = load("keyring.json");
    let cid = s(&v["collection_id"]);
    let key = hex(&v["collection_key_hex"]);

    let file: Value = serde_json::from_str(s(&v["collection_file"])).unwrap();
    assert_eq!(s(&file["id"]), cid);
    let g = &file["grants"][0];
    let (recipient, enc, ct) = (b64(&g["recipient"]), b64(&g["enc"]), b64(&g["ct"]));
    assert_eq!(recipient, b64(&keys["x25519_public_b64"]));
    assert_eq!(b64(&g["signer"]), b64(&keys["ed25519_public_b64"]));
    let message = [b"termadv/grant/v2\0".as_slice(), cid.as_bytes(), b"\0", &recipient, &enc, &ct].concat();
    assert!(verified(&b64(&g["signer"]), &message, &b64(&g["sig"])));
    let unwrapped = hpke::single_shot_open::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &<X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&hex(&keys["x25519_private_hex"])).unwrap(),
        &<X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).unwrap(),
        b"termadv/collection-key/v2",
        &ct,
        cid.as_bytes(),
    )
    .unwrap();
    assert_eq!(unwrapped, key);

    let meta_aad = format!("termadv/collection/v2\0{cid}").into_bytes();
    assert_eq!(meta_aad, hex(&v["meta_aad_hex"]));
    assert_eq!(open(&key, &meta_aad, &b64(&file["meta"])).unwrap(), s(&v["meta_plaintext"]).as_bytes());

    for e in list(&v["envelopes"]) {
        let envelope = s(&e["envelope"]);
        let parsed: Value = serde_json::from_str(envelope).unwrap();
        assert_eq!(entry_aad(&parsed), hex(&e["aad_hex"]));
        assert_eq!(accept(envelope, &key, cid).unwrap(), s(&e["plaintext"]).as_bytes());
        assert_eq!(Sha256::digest(b64(&parsed["ct"])).to_vec(), hex(&e["h_hex"]));
    }
    for e in list(&v["rejected"]) {
        assert_eq!(accept(s(&e["envelope"]), &key, cid).unwrap_err(), s(&e["motivo"]), "{}", s(&e["nome"]));
    }

    let blob = &v["blob"];
    let aad = format!("termadv/blob/v2\0{}\0{cid}", s(&blob["id"])).into_bytes();
    assert_eq!(aad, hex(&blob["aad_hex"]));
    assert_eq!(open(&key, &aad, &b64(&blob["sealed_b64"])).unwrap(), b64(&blob["plaintext_b64"]));
}

#[test]
fn firme() {
    let v = load("signatures.json");
    let public = b64(&v["ed25519_public_b64"]);
    let x = b64(&load("keyring.json")["x25519_public_b64"]);
    let bind = &v["account_bind"];
    let message = [b"opskey/account-bind/v1\0".as_slice(), s(&bind["sub"]).as_bytes(), b"\0", &x].concat();
    assert_eq!(message, hex(&bind["message_hex"]));
    for name in ["grant", "account_bind"] {
        let message = hex(&v[name]["message_hex"]);
        let sig = b64(&v[name]["sig_b64"]);
        assert!(verified(&public, &message, &sig), "{name}");
        let mut altered = message.clone();
        altered[0] ^= 1;
        assert!(!verified(&public, &altered, &sig), "{name}");
    }
}

/// Messaggio firmato di un manifest, ricalcolato dai record ricevuti.
fn manifest_message(cid: &str, records: &Value, meta: &[u8], m: &Value) -> Vec<u8> {
    let mut records: Vec<(&str, Vec<u8>)> = records.as_array().unwrap().iter().map(|r| (s(&r["id"]), hex(&r["h_hex"]))).collect();
    records.sort();
    let mut d = Sha256::new();
    for (id, h) in &records {
        d.update(id.as_bytes());
        d.update([0]);
        d.update(h);
    }
    [
        b"opskey/manifest/v1\0".as_slice(),
        cid.as_bytes(),
        b"\0",
        &n(&m["seq"]).to_be_bytes(),
        &(records.len() as u64).to_be_bytes(),
        &n(&m["signed_at"]).to_be_bytes(),
        &d.finalize(),
        &Sha256::digest(meta),
    ]
    .concat()
}

fn manifest_ok(public: &[u8], cid: &str, records: &Value, meta: &[u8], m: &Value) -> bool {
    let message = manifest_message(cid, records, meta, m);
    // `digest` e `count` del JSON non sono firmati in sé: devono coincidere con quelli ricalcolati
    let digest_at = message.len() - 64;
    n(&m["count"]) == records.as_array().unwrap().len() as u64
        && b64(&m["digest"]) == message[digest_at..digest_at + 32]
        && b64(&m["signer"]) == public
        && verified(public, &message, &b64(&m["sig"]))
}

#[test]
fn manifest_firmato() {
    let v = load("manifest.json");
    let public = b64(&v["ed25519_public_b64"]);
    let cid = s(&v["collection_id"]);
    let meta = b64(&v["meta_b64"]);
    for c in list(&v["valid"]) {
        assert_eq!(manifest_message(cid, &c["records"], &meta, &c["manifest"]), hex(&c["message_hex"]));
        assert!(manifest_ok(&public, cid, &c["records"], &meta, &c["manifest"]), "{}", s(&c["nome"]));
    }
    // i record dei casi validi sono le buste di records.json
    let records = load("records.json");
    let mut from_envelopes: Vec<(String, Vec<u8>)> = list(&records["envelopes"])
        .iter()
        .map(|e| {
            let env: Value = serde_json::from_str(s(&e["envelope"])).unwrap();
            (s(&env["id"]).to_string(), hex(&e["h_hex"]))
        })
        .collect();
    let mut from_manifest: Vec<(String, Vec<u8>)> = list(&v["valid"][0]["records"]).iter().map(|r| (s(&r["id"]).to_string(), hex(&r["h_hex"]))).collect();
    from_envelopes.sort();
    from_manifest.sort();
    assert_eq!(from_envelopes, from_manifest);

    for c in list(&v["rejected"]) {
        assert!(!manifest_ok(&public, cid, &c["records"], &b64(&c["meta_b64"]), &c["manifest"]), "{}", s(&c["nome"]));
    }
}
