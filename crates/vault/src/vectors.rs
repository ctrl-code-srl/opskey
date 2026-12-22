//! Generatore dei vettori di `docs/SYNC-PROTOCOL.md` (solo nei test).
//!
//! Chiavi e nonce derivano da un seme fisso: nulla di questo entra nel codice
//! di produzione, che usa solo casualità del sistema. Il test controlla che
//! `docs/vectors/*.json` coincidano e che il codice di produzione accetti i
//! vettori validi e rifiuti gli altri. Dopo un cambio voluto si riscrivono con
//! `OPSKEY_SCRIVI_VETTORI=1 cargo test -p opskey-vault vettori`.
//!
//! La verifica indipendente, che non usa questo codice, è in
//! `tests/protocol_vectors.rs`.
//!
//! Manifest e legame account-chiavi non esistono ancora nel crate (arrivano con
//! il crate `sync`): qui c'è solo il minimo per produrne i vettori.

use std::convert::Infallible;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, OpModeS, Serializable};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::remote::{open_sealed_keyring, verify_remote};

const SEED: &str = "opskey/test-vectors/v1";
const PERSONAL: &str = "11111111-1111-4111-8111-111111111111";
const OTHER: &str = "22222222-2222-4222-8222-222222222222";
const NODE: &str = "33333333-3333-4333-8333-333333333333";
const ITEM: &str = "44444444-4444-4444-8444-444444444444";
const GONE: &str = "55555555-5555-4555-8555-555555555555";
const FILE: &str = "66666666-6666-4666-8666-666666666666";
const SUB: &str = "99999999-9999-4999-8999-999999999999";
const TIME: u64 = 1_765_000_000;

fn derive<const N: usize>(label: &str) -> [u8; N] {
    let h = Sha256::digest(format!("{SEED}\0{label}").as_bytes());
    h[..N].try_into().expect("al più 32 byte")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// `nonce || testo cifrato` con un nonce scelto: `crypto::seal` lo vuole casuale.
fn seal(key: &[u8; 32], label: &str, aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; 24] = derive(&format!("nonce {label}"));
    let ct = XChaCha20Poly1305::new(key.into()).encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad }).unwrap();
    [nonce.as_slice(), &ct].concat()
}

/// Generatore fisso per la chiave effimera di HPKE.
struct Fixed([u8; 32]);

impl hpke::rand_core::TryRng for Fixed {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Infallible> {
        unreachable!("il KEM chiede solo byte")
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Infallible> {
        unreachable!("il KEM chiede solo byte")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Infallible> {
        dst.copy_from_slice(&self.0[..dst.len()]);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for Fixed {}

struct World {
    secret: [u8; 64],
    keyring: Keyring,
    signing: SigningKey,
    public: PublicKeys,
    key: [u8; 32],
}

fn world() -> World {
    let mut secret = [0u8; 64];
    secret[..32].copy_from_slice(&derive::<32>("x25519"));
    secret[32..].copy_from_slice(&derive::<32>("ed25519"));
    let keyring = Keyring::from_secret_bytes(&secret).unwrap();
    let public = keyring.public();
    let signing = SigningKey::from_bytes(&derive("ed25519"));
    World { secret, keyring, signing, public, key: derive("collection key") }
}

fn keyring_vectors(w: &World) -> Value {
    let recovery: [u8; 32] = derive("recovery key");
    let aad = [b"termadv/keyring-sealed/v1\0".as_slice(), &w.public.x25519, &w.public.ed25519].concat();
    let sealed = seal(&recovery, "keyring", &aad, &w.secret);

    let key = Zeroizing::new(recovery);
    let opened = open_sealed_keyring(&sealed, &key, &w.public).unwrap();
    assert_eq!(*opened.secret_bytes(), w.secret);
    let other = PublicKeys { x25519: derive("altra x25519"), ed25519: w.public.ed25519 };
    assert!(open_sealed_keyring(&sealed, &key, &other).is_err());

    json!({
        "seed": SEED,
        "x25519_private_hex": hex(&w.secret[..32]),
        "ed25519_seed_hex": hex(&w.secret[32..]),
        "x25519_public_b64": b64(&w.public.x25519),
        "ed25519_public_b64": b64(&w.public.ed25519),
        "recovery_key_hex": hex(&recovery),
        "aad_hex": hex(&aad),
        "sealed_b64": b64(&sealed),
        "reject_x25519_public_b64": b64(&other.x25519),
    })
}

/// Busta valida (o volutamente incoerente) sigillata con la chiave di collezione.
fn envelope(w: &World, label: &str, id: &str, rev: u64, plain: &str) -> Envelope {
    let mut env = Envelope { id: id.into(), collection: PERSONAL.into(), rev, modified: TIME, ct: String::new() };
    env.ct = b64(&seal(&w.key, label, &env.aad(), plain.as_bytes()));
    env
}

fn h(env: &Envelope) -> [u8; 32] {
    Sha256::digest(unb64(&env.ct).unwrap()).into()
}

fn collection_file(w: &World) -> CollectionFile {
    let ikm: [u8; 32] = derive("hpke ikm");
    let pk = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&w.public.x25519).unwrap();
    let (enc, ct) = hpke::single_shot_seal_with_rng::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        b"termadv/collection-key/v2",
        &w.key,
        PERSONAL.as_bytes(),
        &mut Fixed(ikm),
    )
    .unwrap();
    let enc = enc.to_bytes();
    let sig = w.signing.sign(&grant_message(w, &enc, &ct)).to_bytes();
    let grant = WrappedKey {
        recipient: b64(&w.public.x25519),
        enc: b64(&enc),
        ct: b64(&ct),
        signer: b64(&w.public.ed25519),
        sig: b64(&sig),
    };
    CollectionFile {
        id: PERSONAL.into(),
        grants: vec![grant],
        meta: b64(&seal(&w.key, "meta", &collection_aad(PERSONAL), br#"{"root":null}"#)),
    }
}

fn grant_message(w: &World, enc: &[u8], ct: &[u8]) -> Vec<u8> {
    [b"termadv/grant/v2\0".as_slice(), PERSONAL.as_bytes(), b"\0", &w.public.x25519, enc, ct].concat()
}

fn live_records(w: &World) -> Vec<(&'static str, Envelope, String)> {
    let node = format!(r#"{{"t":"node","v":{{"id":"{NODE}","parent_id":null,"kind":"client","name":"Cliente di prova","description":"","folders":[]}}}}"#);
    let item = format!(
        r#"{{"t":"item","v":{{"id":"{ITEM}","node_id":"{NODE}","kind":"credential","title":"Credenziale di prova","fields":[{{"name":"password","value":"non-un-segreto","secret":true}}],"updated_at":{TIME}}}}}"#
    );
    let settings = r#"{"t":"settings","v":{"settings":{"auto_lock_minutes":10},"ai_keys":{}}}"#.to_string();
    let deleted = r#"{"t":"deleted"}"#.to_string();
    [("nodo", NODE, 1, node), ("voce", ITEM, 3, item), ("impostazioni", SETTINGS_ID, 2, settings), ("lapide", GONE, 4, deleted)]
        .into_iter()
        .map(|(name, id, rev, plain)| (name, envelope(w, name, id, rev, &plain), plain))
        .collect()
}

fn record_vectors(w: &World) -> Value {
    let file = collection_file(w);
    let raw = serde_json::to_string(&file).unwrap();
    let loaded = load_collection(&w.keyring, PERSONAL, raw.as_bytes()).unwrap();
    assert_eq!(*loaded.key, w.key);
    let collections = HashMap::from([(PERSONAL.to_string(), loaded)]);

    let envelopes: Vec<Value> = live_records(w)
        .into_iter()
        .map(|(name, env, plain)| {
            let json = serde_json::to_string(&env).unwrap();
            verify_remote(&collections, PERSONAL, PERSONAL, json.as_bytes()).unwrap();
            json!({
                "nome": name,
                "plaintext": plain,
                "aad_hex": hex(&env.aad()),
                "envelope": json,
                "h_hex": hex(&h(&env)),
            })
        })
        .collect();

    let base = live_records(w).swap_remove(1).1;
    let item = live_records(w).swap_remove(1).2;
    let changed = |f: &dyn Fn(&mut Envelope)| {
        let mut e: Envelope = serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
        f(&mut e);
        e
    };
    let rejected: Vec<Value> = [
        ("rev alterata", "aead", changed(&|e| e.rev += 1)),
        ("modified alterato", "aead", changed(&|e| e.modified += 1)),
        ("id alterato", "aead", changed(&|e| e.id = GONE.into())),
        ("collezione alterata", "collezione", changed(&|e| e.collection = OTHER.into())),
        ("ultimo byte di ct alterato", "aead", changed(&|e| {
            let mut ct = unb64(&e.ct).unwrap();
            *ct.last_mut().unwrap() ^= 1;
            e.ct = b64(&ct);
        })),
        ("id nel contenuto diverso da quello della busta", "contenuto", envelope(w, "incoerente", GONE, 1, &item)),
        ("lapide delle impostazioni", "contenuto", envelope(w, "lapide impostazioni", SETTINGS_ID, 5, r#"{"t":"deleted"}"#)),
        ("rev oltre 2^53", "rev", envelope(w, "rev enorme", GONE, MAX_REV + 1, r#"{"t":"deleted"}"#)),
        ("id con caratteri non ammessi", "id", envelope(w, "id cattivo", "../x", 1, r#"{"t":"deleted"}"#)),
    ]
    .into_iter()
    .map(|(name, reason, env)| {
        let json = serde_json::to_string(&env).unwrap();
        assert!(verify_remote(&collections, PERSONAL, PERSONAL, json.as_bytes()).is_err(), "{name} accettata");
        json!({ "nome": name, "motivo": reason, "envelope": json })
    })
    .collect();

    let blob_plain = b"contenuto di un file di prova\n";
    let blob = seal(&w.key, "blob", &blob_aad(FILE, PERSONAL), blob_plain);
    crypto::open(&Zeroizing::new(w.key), &blob_aad(FILE, PERSONAL), &blob).unwrap();

    json!({
        "collection_id": PERSONAL,
        "collection_key_hex": hex(&w.key),
        "collection_file": raw,
        "meta_plaintext": r#"{"root":null}"#,
        "meta_aad_hex": hex(&collection_aad(PERSONAL)),
        "envelopes": envelopes,
        "rejected": rejected,
        "blob": {
            "id": FILE,
            "plaintext_b64": b64(blob_plain),
            "aad_hex": hex(&blob_aad(FILE, PERSONAL)),
            "sealed_b64": b64(&blob),
        },
    })
}

fn signature_vectors(w: &World) -> Value {
    let file = collection_file(w);
    let g = &file.grants[0];
    let grant = grant_message(w, &unb64(&g.enc).unwrap(), &unb64(&g.ct).unwrap());
    let bind = [b"opskey/account-bind/v1\0".as_slice(), SUB.as_bytes(), b"\0", &w.public.x25519].concat();
    json!({
        "ed25519_public_b64": b64(&w.public.ed25519),
        "grant": { "collection_id": PERSONAL, "message_hex": hex(&grant), "sig_b64": g.sig },
        "account_bind": { "sub": SUB, "message_hex": hex(&bind), "sig_b64": b64(&w.signing.sign(&bind).to_bytes()) },
    })
}

/// Digest e manifest come in `docs/SYNC-PROTOCOL.md`, sezione 7.
fn manifest(w: &World, seq: u64, meta: &[u8], records: &[(String, [u8; 32])]) -> (Vec<u8>, Value) {
    let mut sorted = records.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut d = Sha256::new();
    for (id, h) in &sorted {
        d.update(id.as_bytes());
        d.update([0]);
        d.update(h);
    }
    let digest: [u8; 32] = d.finalize().into();
    let count = sorted.len() as u64;
    let message = [
        b"opskey/manifest/v1\0".as_slice(),
        PERSONAL.as_bytes(),
        b"\0",
        &seq.to_be_bytes(),
        &count.to_be_bytes(),
        &TIME.to_be_bytes(),
        &digest,
        &Sha256::digest(meta),
    ]
    .concat();
    let manifest = json!({
        "seq": seq,
        "count": count,
        "signed_at": TIME,
        "digest": b64(&digest),
        "signer": b64(&w.public.ed25519),
        "sig": b64(&w.signing.sign(&message).to_bytes()),
    });
    (message, manifest)
}

fn manifest_vectors(w: &World) -> Value {
    let meta_b64 = collection_file(w).meta;
    let meta = unb64(&meta_b64).unwrap();
    let records: Vec<(String, [u8; 32])> = live_records(w).iter().map(|(_, e, _)| (e.id.clone(), h(e))).collect();
    let list = |r: &[(String, [u8; 32])]| r.iter().map(|(id, h)| json!({ "id": id, "h_hex": hex(h) })).collect::<Vec<_>>();
    let case = |name: &str, seq: u64, r: &[(String, [u8; 32])]| {
        let (message, m) = manifest(w, seq, &meta, r);
        json!({ "nome": name, "records": list(r), "message_hex": hex(&message), "manifest": m })
    };

    // il server serve record, meta o contatori diversi da quelli firmati
    let (_, signed) = manifest(w, 7, &meta, &records);
    let omitted = records[1..].to_vec();
    let mut old = records.clone();
    old[1].1 = derive("h di una versione vecchia");
    let mut extra = records.clone();
    extra.push((FILE.to_string(), derive("h di una voce eliminata")));
    let mut seq = signed.clone();
    seq["seq"] = json!(8);
    let mut other_meta = meta.clone();
    other_meta[0] ^= 1;
    let rejected = [
        ("record omesso", &omitted, &signed, &meta),
        ("versione vecchia di una voce", &old, &signed, &meta),
        ("voce eliminata resuscitata", &extra, &signed, &meta),
        ("seq alterato", &records, &seq, &meta),
        ("meta sostituito", &records, &signed, &other_meta),
    ]
    .map(|(name, r, m, meta)| json!({ "nome": name, "records": list(r), "manifest": m, "meta_b64": b64(meta) }));

    json!({
        "collection_id": PERSONAL,
        "ed25519_public_b64": b64(&w.public.ed25519),
        "meta_b64": meta_b64,
        "valid": [case("collezione con nodo, voce, impostazioni e lapide", 7, &records), case("collezione vuota", 0, &[])],
        "rejected": rejected,
    })
}

#[test]
fn vettori_coincidono_con_il_codice() {
    let w = world();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/vectors");
    let write = std::env::var_os("OPSKEY_SCRIVI_VETTORI").is_some();
    for (name, value) in [
        ("keyring.json", keyring_vectors(&w)),
        ("records.json", record_vectors(&w)),
        ("signatures.json", signature_vectors(&w)),
        ("manifest.json", manifest_vectors(&w)),
    ] {
        let path = dir.join(name);
        if write {
            fs::create_dir_all(&dir).unwrap();
            fs::write(&path, serde_json::to_string_pretty(&value).unwrap() + "\n").unwrap();
        }
        let on_disk: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // confronto sul JSON, non sui byte: git su Windows può convertire i fine riga
        assert!(on_disk == value, "{name} non coincide con il codice (vedi l'inizio di src/vectors.rs)");
    }

    // la concessione del vettore si apre con il codice di produzione
    let file = collection_file(&w);
    let key = w.keyring.unwrap_collection_key(PERSONAL, &file.grants[0], &w.public.ed25519).unwrap();
    assert_eq!(*key, w.key);
}
