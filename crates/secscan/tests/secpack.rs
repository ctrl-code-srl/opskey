//! Pacchetto dati di prova firmato con una chiave di test: verifica di firma, hash e
//! anti-rollback, e corrispondenza CVE su dpkg, rpm e apk.

use std::collections::BTreeMap;
use std::io::Write;

use ed25519_dalek::{Signer, SigningKey};
use opskey_secscan::cve::{CveInfo, CveMatch, Entry, KeyBy, ReleaseDb, Scheme, release_key};
use opskey_secscan::fuzzing;
use opskey_secscan::pack::{self, FileEntry, Manifest, PackError, SIGN_LABEL, TRUSTED_KEYS, hex, inflate, verify_manifest};
use opskey_vault::{KernelInfo, OsRelease, Package, ServerInventory};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_797_900_000;
const DAY: u64 = 86_400;

/// Chiave usata solo nei test: mai fra le [`TRUSTED_KEYS`] di produzione.
fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn trusted() -> [[u8; 32]; 1] {
    [test_key().verifying_key().to_bytes()]
}

fn sign(key: &SigningKey, manifest: &[u8]) -> Vec<u8> {
    key.sign(&[SIGN_LABEL, manifest].concat()).to_bytes().to_vec()
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

struct Pack {
    manifest: Vec<u8>,
    sig: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}

fn manifest_for(seq: u64, files: &BTreeMap<String, Vec<u8>>) -> Manifest {
    Manifest {
        format: 1,
        seq,
        generated_at: NOW - DAY,
        expires_at: NOW + 29 * DAY,
        min_engine: 1,
        files: files
            .iter()
            .map(|(name, b)| FileEntry { name: name.clone(), sha256: hex(&Sha256::digest(b)), size: b.len() as u64 })
            .collect(),
        sources: vec![pack::Source { name: "OSV Debian".into(), license: "CC-BY-4.0".into(), ..Default::default() }],
    }
}

fn build(seq: u64, dbs: &[ReleaseDb]) -> Pack {
    let files: BTreeMap<String, Vec<u8>> =
        dbs.iter().map(|db| (format!("cve/{}", db.release), gz(&serde_json::to_vec(db).unwrap()))).collect();
    let manifest = serde_json::to_vec(&manifest_for(seq, &files)).unwrap();
    Pack { sig: sign(&test_key(), &manifest), manifest, files }
}

fn entry(id: &str, fixed: Option<&str>, sev: &str) -> Entry {
    Entry { id: id.into(), fixed: fixed.map(Into::into), sev: sev.into(), adv: None, note: None }
}

fn db(release: &str, scheme: Scheme, by: KeyBy, packages: &[(&str, Vec<Entry>)]) -> ReleaseDb {
    ReleaseDb {
        format: 1,
        release: release.into(),
        ecosystem: String::new(),
        scheme,
        by,
        vendors: vec![],
        suffix: None,
        packages: packages.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        cves: BTreeMap::new(),
        seq: 0,
    }
}

fn pkg(name: &str, version: &str, source: &str, source_version: &str) -> Package {
    Package { name: name.into(), version: version.into(), source: source.into(), source_version: source_version.into(), ..Default::default() }
}

fn inventory(id: &str, version_id: &str, running: &str, packages: Vec<Package>) -> ServerInventory {
    ServerInventory {
        os_release: OsRelease { id: id.into(), version_id: version_id.into(), ..Default::default() },
        packages,
        kernel_info: KernelInfo { package_version: running.into(), ..Default::default() },
        ..Default::default()
    }
}

fn ids(m: &[CveMatch]) -> Vec<(&str, &str)> {
    m.iter().map(|m| (m.id.as_str(), m.package.as_str())).collect()
}

// ---------------------------------------------------------------- pacchetto e firma

fn debian_db() -> ReleaseDb {
    let mut d = db(
        "debian-12",
        Scheme::Dpkg,
        KeyBy::Source,
        &[
            (
                "openssh",
                vec![
                    entry("CVE-2024-0001", Some("1:9.2p1-2+deb12u3"), "high"),
                    // limite: installata = corretta, non vulnerabile
                    entry("CVE-2024-0002", Some("1:9.2p1-2+deb12u2"), "critical"),
                    entry("CVE-2024-0003", None, "low"),
                    // senza epoca: 9.9 < 1:9.2, non vulnerabile
                    entry("CVE-2024-0004", Some("9.9p1-1"), "critical"),
                ],
            ),
            ("foo", vec![entry("CVE-2024-0010", Some("1.6-1"), "medium")]),
            // indicizzato per sorgente: la voce col nome del binario non si usa
            ("libfoo1", vec![entry("CVE-2024-0011", None, "critical")]),
            (
                "linux",
                vec![
                    entry("CVE-2024-1001", Some("6.1.94-1"), "high"),
                    entry("CVE-2024-1002", Some("6.1.110-1"), "critical"),
                    entry("CVE-2024-1003", Some("6.1.85-1"), "critical"),
                ],
            ),
        ],
    );
    d.cves.insert("CVE-2024-0003".into(), CveInfo { kev: true, epss: 10, ..Default::default() });
    d.cves.insert("CVE-2024-0001".into(), CveInfo { summary: "esecuzione di codice".into(), epss: 900, ..Default::default() });
    d.cves.insert("CVE-2024-0010".into(), CveInfo { epss: 950, ..Default::default() });
    d
}

#[test]
fn valid_pack_is_accepted() {
    let p = build(412, &[debian_db()]);
    let m = verify_manifest(&p.manifest, &p.sig, &trusted(), 411, NOW).unwrap();
    assert_eq!(m.seq, 412);
    assert!(!m.is_stale(NOW));
    let loaded = ReleaseDb::load(&m, "debian-12", &p.files["cve/debian-12"]).unwrap();
    assert_eq!(loaded.seq, 412);
    assert_eq!(loaded.packages, debian_db().packages);
    // stesso seq: ricaricare il manifest in uso è lecito
    verify_manifest(&p.manifest, &p.sig, &trusted(), 412, NOW).unwrap();
}

#[test]
fn production_keys_are_a_placeholder() {
    let p = build(1, &[debian_db()]);
    assert!(TRUSTED_KEYS.is_empty(), "chiave di produzione da creare: aggiornare questo test");
    assert_eq!(verify_manifest(&p.manifest, &p.sig, TRUSTED_KEYS, 0, NOW), Err(PackError::Signature));
}

#[test]
fn altered_manifest_is_rejected() {
    let p = build(412, &[debian_db()]);
    let text = String::from_utf8(p.manifest.clone()).unwrap();
    let altered = text.replace("\"seq\":412", "\"seq\":413");
    assert_ne!(altered, text);
    assert_eq!(verify_manifest(altered.as_bytes(), &p.sig, &trusted(), 0, NOW), Err(PackError::Signature));
    let mut flipped = p.manifest.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert_eq!(verify_manifest(&flipped, &p.sig, &trusted(), 0, NOW), Err(PackError::Signature));
    let mut sig = p.sig.clone();
    sig[0] ^= 1;
    assert_eq!(verify_manifest(&p.manifest, &sig, &trusted(), 0, NOW), Err(PackError::Signature));
    assert_eq!(verify_manifest(&p.manifest, &p.sig[..63], &trusted(), 0, NOW), Err(PackError::Signature));
}

#[test]
fn untrusted_key_and_missing_label_are_rejected() {
    let p = build(412, &[debian_db()]);
    let other = SigningKey::from_bytes(&[7u8; 32]);
    assert_eq!(verify_manifest(&p.manifest, &sign(&other, &p.manifest), &trusted(), 0, NOW), Err(PackError::Signature));
    // firma della chiave giusta ma senza l'etichetta di dominio
    let raw = test_key().sign(&p.manifest).to_bytes();
    assert_eq!(verify_manifest(&p.manifest, &raw, &trusted(), 0, NOW), Err(PackError::Signature));
    // la chiave successiva in elenco vale quanto la prima
    let both = [other.verifying_key().to_bytes(), trusted()[0]];
    verify_manifest(&p.manifest, &p.sig, &both, 0, NOW).unwrap();
}

#[test]
fn altered_file_is_rejected() {
    let p = build(412, &[debian_db()]);
    let m = verify_manifest(&p.manifest, &p.sig, &trusted(), 0, NOW).unwrap();
    let file = &p.files["cve/debian-12"];
    let mut altered = file.clone();
    altered[20] ^= 1;
    assert_eq!(ReleaseDb::load(&m, "debian-12", &altered), Err(PackError::Hash("cve/debian-12".into())));
    assert_eq!(ReleaseDb::load(&m, "debian-12", &file[..file.len() - 1]), Err(PackError::Hash("cve/debian-12".into())));
    assert_eq!(ReleaseDb::load(&m, "ubuntu-24.04", file), Err(PackError::MissingFile("cve/ubuntu-24.04".into())));
}

#[test]
fn file_of_another_release_is_rejected() {
    // file corretto per hash, ma il contenuto dichiara un altro rilascio
    let mut other = debian_db();
    other.release = "debian-11".into();
    let bytes = gz(&serde_json::to_vec(&other).unwrap());
    let files = BTreeMap::from([("cve/debian-12".to_string(), bytes.clone())]);
    let manifest = serde_json::to_vec(&manifest_for(1, &files)).unwrap();
    let m = verify_manifest(&manifest, &sign(&test_key(), &manifest), &trusted(), 0, NOW).unwrap();
    assert!(matches!(ReleaseDb::load(&m, "debian-12", &bytes), Err(PackError::WrongRelease { .. })));
}

#[test]
fn old_seq_is_rejected() {
    let p = build(411, &[debian_db()]);
    assert_eq!(verify_manifest(&p.manifest, &p.sig, &trusted(), 412, NOW), Err(PackError::Rollback { have: 412, got: 411 }));
}

#[test]
fn expired_pack_is_rejected_and_old_pack_is_stale() {
    let p = build(412, &[debian_db()]);
    let m = verify_manifest(&p.manifest, &p.sig, &trusted(), 0, NOW + 7 * DAY).unwrap();
    assert!(m.is_stale(NOW + 7 * DAY), "8 giorni dalla generazione");
    assert!(!m.is_stale(NOW + 6 * DAY - 1));
    assert_eq!(verify_manifest(&p.manifest, &p.sig, &trusted(), 0, NOW + 29 * DAY + 1), Err(PackError::Expired));
}

fn signed_json(v: serde_json::Value) -> Result<Manifest, PackError> {
    let bytes = serde_json::to_vec(&v).unwrap();
    verify_manifest(&bytes, &sign(&test_key(), &bytes), &trusted(), 0, NOW)
}

#[test]
fn signed_but_invalid_manifests_are_rejected() {
    let base = serde_json::to_value(manifest_for(1, &build(1, &[debian_db()]).files)).unwrap();
    let with = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = base.clone();
        f(&mut v);
        signed_json(v)
    };
    assert!(with(&|_| {}).is_ok());
    assert!(matches!(with(&|v| v["format"] = 2.into()), Err(PackError::Unsupported { .. })));
    assert!(matches!(with(&|v| v["min_engine"] = 2.into()), Err(PackError::Unsupported { .. })));
    assert!(matches!(with(&|v| {
        let g = v["generated_at"].clone();
        v["expires_at"] = g;
    }), Err(PackError::Malformed(_))));
    for bad in ["../cve/x", "/cve/x", "cve/../x", "CVE/x", "cve//x", "cve/x/", "", "cve\\x"] {
        assert!(matches!(with(&|v| v["files"][0]["name"] = bad.into()), Err(PackError::Malformed(_))), "{bad:?}");
    }
    assert!(matches!(with(&|v| v["files"][0]["sha256"] = "AB".repeat(32).into()), Err(PackError::Malformed(_))));
    assert!(matches!(with(&|v| v["files"][0]["size"] = (1u64 << 40).into()), Err(PackError::TooLarge)));
    assert!(matches!(
        with(&|v| {
            let f = v["files"][0].clone();
            v["files"].as_array_mut().unwrap().push(f);
        }),
        Err(PackError::Malformed(_))
    ));
    assert!(matches!(with(&|v| v["seq"] = (-1).into()), Err(PackError::Malformed(_))));
}

#[test]
fn inflate_rejects_garbage_and_oversize() {
    assert!(matches!(inflate(b"non gzip"), Err(PackError::Malformed(_))));
    assert_eq!(inflate(&vec![0u8; pack::MAX_FILE + 1]), Err(PackError::TooLarge));
    assert_eq!(inflate(&gz(b"{}")).unwrap(), b"{}");
}

// ---------------------------------------------------------------- corrispondenza CVE

#[test]
fn release_keys() {
    let os = |id: &str, v: &str| OsRelease { id: id.into(), version_id: v.into(), ..Default::default() };
    assert_eq!(release_key(&os("debian", "12")).as_deref(), Some("debian-12"));
    assert_eq!(release_key(&os("ubuntu", "24.04")).as_deref(), Some("ubuntu-24.04"));
    assert_eq!(release_key(&os("alpine", "3.20.3")).as_deref(), Some("alpine-3.20"));
    assert_eq!(release_key(&os("rocky", "9.4")).as_deref(), Some("rocky-9"));
    assert_eq!(release_key(&os("debian", "")), None, "testing/sid: non coperto");
    assert_eq!(release_key(&os("arch", "1")), None);
    assert_eq!(release_key(&os("debian", "../12")), None);
}

#[test]
fn dpkg_source_binary_epoch_kernel_and_priority() {
    let inv = inventory(
        "debian",
        "12",
        "6.1.90-1",
        vec![
            pkg("openssh-client", "1:9.2p1-2+deb12u2", "openssh", ""),
            pkg("openssh-server", "1:9.2p1-2+deb12u2", "openssh", ""),
            // versione del binario più alta del sorgente: conta il sorgente
            pkg("libfoo1", "5:2.0-1", "foo", "1.6~rc1-3"),
            // kernel: due immagini installate, in esecuzione la vecchia
            pkg("linux-image-6.1.0-21-amd64", "6.1.90-1", "linux-signed-amd64", ""),
            pkg("linux-image-6.1.0-25-amd64", "6.1.106-3", "linux-signed-amd64", ""),
            // stesso sorgente del kernel ma non è il kernel: non si confronta
            pkg("linux-libc-dev", "6.1.80-1", "linux", ""),
        ],
    );
    let r = debian_db().match_inventory(&inv, &[]).unwrap();
    assert_eq!(
        ids(&r.matches),
        [
            ("CVE-2024-0003", "openssh"), // KEV prima di tutto, anche se "low"
            ("CVE-2024-1002", "linux"),   // critical
            ("CVE-2024-0001", "openssh"), // high
            ("CVE-2024-0010", "foo"),     // medium
        ]
    );
    let ssh = &r.matches[2];
    assert_eq!(ssh.binaries, ["openssh-client", "openssh-server"]);
    assert_eq!((ssh.installed.as_str(), ssh.fixed.as_deref()), ("1:9.2p1-2+deb12u2", Some("1:9.2p1-2+deb12u3")));
    assert_eq!((ssh.summary.as_str(), ssh.epss, ssh.priority), ("esecuzione di codice", 900, 3));
    assert_eq!(r.matches[0].fixed, None, "nessuna correzione disponibile");
    assert_eq!(r.matches[0].priority, 10);
    assert_eq!(r.matches[3].installed, "1.6~rc1-3");
    let k = &r.matches[1];
    assert!(k.kernel);
    assert_eq!((k.installed.as_str(), k.binaries.as_slice()), ("6.1.90-1", ["linux-image-6.1.0-21-amd64".to_string()].as_slice()));
    // corretta nell'immagine già installata: basta riavviare
    assert_eq!(ids(&r.reboot_pending), [("CVE-2024-1001", "linux")]);
    assert!(!r.kernel_running_unknown);

    // esposto su tutte le interfacce: un livello in più, a parità di gravità supera l'altro
    let r = debian_db().match_inventory(&inv, &["openssh".into()]).unwrap();
    assert_eq!(r.matches.iter().find(|m| m.id == "CVE-2024-0001").unwrap().priority, 4);
    assert_eq!(ids(&r.matches)[1], ("CVE-2024-0001", "openssh"), "4 come la critical, EPSS più alto");
}

#[test]
fn kernel_updated_and_running_unknown() {
    let images = || vec![pkg("linux-image-6.1.0-25-amd64", "6.1.106-3", "linux-signed-amd64", "")];
    // in esecuzione la nuova: nessun riavvio, resta solo la CVE non ancora corretta
    let r = debian_db().match_inventory(&inventory("debian", "12", "6.1.106-3", images()), &[]).unwrap();
    assert_eq!(ids(&r.matches), [("CVE-2024-1002", "linux")]);
    assert!(r.reboot_pending.is_empty());
    // kernel in esecuzione non identificato: si usa il più recente e non si promette il riavvio
    let r = debian_db().match_inventory(&inventory("debian", "12", "", images()), &[]).unwrap();
    assert!(r.kernel_running_unknown);
    assert_eq!(ids(&r.matches), [("CVE-2024-1002", "linux")]);
}

#[test]
fn dpkg_suffix_marks_origin_unverified() {
    let mut d = debian_db();
    d.suffix = Some("deb12".into());
    let inv = inventory("debian", "12", "", vec![pkg("libfoo1", "1.5-3", "foo", ""), pkg("openssh-server", "1:9.2p1-2+deb12u2", "openssh", "")]);
    let r = d.match_inventory(&inv, &[]).unwrap();
    let flag: Vec<(&str, bool)> = r.matches.iter().map(|m| (m.id.as_str(), m.origin_unverified)).collect();
    assert_eq!(flag, [("CVE-2024-0003", false), ("CVE-2024-0001", false), ("CVE-2024-0010", true)]);
}

#[test]
fn wrong_or_uncovered_release_gives_error() {
    let inv = inventory("ubuntu", "24.04", "", vec![pkg("openssh-server", "1:9.6p1-3ubuntu13", "openssh", "")]);
    assert!(matches!(debian_db().match_inventory(&inv, &[]), Err(PackError::WrongRelease { .. })));
    let inv = inventory("gentoo", "2.15", "", vec![]);
    assert!(matches!(debian_db().match_inventory(&inv, &[]), Err(PackError::WrongRelease { .. })));
}

#[test]
fn rpm_binary_epoch_vendor_and_kernel() {
    let mut d = db(
        "rocky-9",
        Scheme::Rpm,
        KeyBy::Binary,
        &[
            (
                "openssl-libs",
                vec![
                    entry("CVE-2024-2001", Some("1:3.0.7-28.el9"), "Important"),
                    entry("CVE-2024-2002", Some("3.0.7-99.el9"), "Critical"), // epoca 0 < 1
                    entry("CVE-2024-2003", Some("1:3.0.7-27.el9"), "Critical"), // limite
                ],
            ),
            ("nginx", vec![entry("CVE-2024-2010", Some("2:1.99-1.el9"), "high")]),
            (
                "kernel-core",
                vec![entry("CVE-2024-2101", Some("5.14.0-500.el9"), "Important"), entry("CVE-2024-2102", None, "Moderate")],
            ),
        ],
    );
    d.vendors = vec!["Rocky Enterprise Software Foundation".into()];
    let rocky = |mut p: Package, vendor: &str| {
        p.vendor = vendor.into();
        p
    };
    let inv = inventory(
        "rocky",
        "9.4",
        "5.14.0-427.el9",
        vec![
            rocky(pkg("openssl-libs", "1:3.0.7-27.el9", "openssl", ""), "Rocky Enterprise Software Foundation"),
            rocky(pkg("nginx", "1:1.26.1-1.el9.ngx", "", ""), "nginx inc."),
            rocky(pkg("kernel-core", "5.14.0-427.el9", "kernel", ""), "Rocky Enterprise Software Foundation"),
            rocky(pkg("kernel-core", "5.14.0-503.el9", "kernel", ""), "Rocky Enterprise Software Foundation"),
        ],
    );
    let r = d.match_inventory(&inv, &[]).unwrap();
    assert_eq!(ids(&r.matches), [("CVE-2024-2001", "openssl-libs"), ("CVE-2024-2102", "kernel-core")]);
    assert_eq!(r.matches[0].priority, 3, "Important = high");
    assert!(r.matches[1].kernel && r.matches[1].fixed.is_none());
    assert_eq!(ids(&r.reboot_pending), [("CVE-2024-2101", "kernel-core")]);
}

#[test]
fn rpm_by_source_keeps_binary_epoch() {
    let d = db("almalinux-9", Scheme::Rpm, KeyBy::Source, &[("openssl", vec![entry("CVE-2024-3001", Some("1:3.0.7-28.el9"), "high")])]);
    // sorgente diverso dal binario: lo `.src.rpm` non ha l'epoca, va presa dal binario
    let inv = |sv: &str| inventory("almalinux", "9.4", "", vec![pkg("openssl-libs", "1:3.0.7-29.el9.alma", "openssl", sv)]);
    assert!(d.match_inventory(&inv("3.0.7-29.el9"), &[]).unwrap().matches.is_empty());
    assert_eq!(ids(&d.match_inventory(&inv("3.0.7-27.el9"), &[]).unwrap().matches), [("CVE-2024-3001", "openssl")]);
}

#[test]
fn apk_origin_and_kernel() {
    let d = db(
        "alpine-3.20",
        Scheme::Apk,
        KeyBy::Source,
        &[
            ("busybox", vec![entry("CVE-2024-4001", Some("1.36.1-r30"), "medium"), entry("CVE-2024-4002", Some("1.36.1-r29"), "high")]),
            ("openssl", vec![entry("CVE-2024-4010", Some("3.3.1-r1"), "high"), entry("CVE-2024-4011", Some("3.3.0_alpha1-r0"), "high")]),
            ("linux-lts", vec![entry("CVE-2024-4101", Some("6.6.31-r0"), "high")]),
        ],
    );
    let inv = inventory(
        "alpine",
        "3.20.3",
        "6.6.30-r0",
        vec![
            pkg("busybox", "1.36.1-r29", "", ""),
            pkg("ssl_client", "1.36.1-r29", "busybox", ""),
            pkg("libcrypto3", "3.3.1-r0", "openssl", ""),
            pkg("linux-lts", "6.6.30-r0", "", ""),
        ],
    );
    let r = d.match_inventory(&inv, &[]).unwrap();
    assert_eq!(ids(&r.matches), [("CVE-2024-4010", "openssl"), ("CVE-2024-4101", "linux-lts"), ("CVE-2024-4001", "busybox")]);
    assert_eq!(r.matches[2].binaries, ["busybox", "ssl_client"]);
    assert!(r.matches[1].kernel && r.reboot_pending.is_empty());
}

// ---------------------------------------------------------------- robustezza

#[test]
fn pack_parsers_do_not_panic_on_mutations() {
    let p = build(1, &[debian_db()]);
    let json = serde_json::to_vec(&debian_db()).unwrap();
    let file = &p.files["cve/debian-12"];
    for src in [&p.manifest, &json, file] {
        for i in 0..src.len() {
            for b in [0u8, 0xff, b'"', b'9'] {
                let mut m = src.clone();
                m[i] = b;
                fuzzing::secpack(&m);
            }
            fuzzing::secpack(&src[..i]);
        }
    }
}

proptest! {
    #[test]
    fn pack_parsers_do_not_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        fuzzing::secpack(&data);
    }
}
