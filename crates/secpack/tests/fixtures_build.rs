//! Compilazione dalle fixture (estratti reali di OSV, KEV, EPSS: vedi `fixtures/NOTICE`) e
//! rilettura con il codice del client: firma, hash, file per rilascio, corrispondenza.

use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::SigningKey;
use opskey_secpack::{Options, VALIDITY_SECS, build};
use opskey_secscan::cve::{ReleaseDb, release_file};
use opskey_secscan::lifecycle::{FILE, Lifecycle, Limit};
use opskey_secscan::pack::{PackError, verify_manifest};
use opskey_vault::{OsRelease, Package, ServerInventory};

const NOW: u64 = 1_797_908_400; // 22-12-2026 03:00 UTC
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Chiave di prova fissa: solo per i test, mai fidata dall'app.
fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// Cartella d'ingresso: Debian come `all.zip` (il formato dei dump), Ubuntu come JSON sciolti.
fn input(dir: &Path) {
    let osv = dir.join("osv");
    fs::create_dir_all(osv.join("Debian")).unwrap();
    let mut zip = zip::ZipWriter::new(fs::File::create(osv.join("Debian/all.zip")).unwrap());
    let mut names: Vec<_> = fs::read_dir(Path::new(FIXTURES).join("osv/Debian")).unwrap().map(|e| e.unwrap().path()).collect();
    names.sort();
    for p in names {
        zip.start_file(p.file_name().unwrap().to_str().unwrap(), zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(&fs::read(&p).unwrap()).unwrap();
    }
    zip.finish().unwrap();
    fs::create_dir_all(osv.join("Ubuntu")).unwrap();
    for e in fs::read_dir(Path::new(FIXTURES).join("osv/Ubuntu")).unwrap() {
        let p = e.unwrap().path();
        fs::copy(&p, osv.join("Ubuntu").join(p.file_name().unwrap())).unwrap();
    }
    fs::copy(Path::new(FIXTURES).join("kev.json"), dir.join("kev.json")).unwrap();
    fs::copy(Path::new(FIXTURES).join("epss.csv"), dir.join("epss.csv")).unwrap();
}

fn load(out: &Path, release: &str) -> ReleaseDb {
    let key = test_key().verifying_key().to_bytes();
    let m = verify_manifest(&fs::read(out.join("manifest.json")).unwrap(), &fs::read(out.join("manifest.sig")).unwrap(), &[key], 0, NOW).unwrap();
    let e = m.file(&release_file(release)).unwrap();
    ReleaseDb::load(&m, release, &fs::read(out.join(format!("files/{}.gz", e.sha256))).unwrap()).unwrap()
}

fn pkg(name: &str, version: &str, source: &str) -> Package {
    Package { name: name.into(), version: version.into(), source: source.into(), ..Default::default() }
}

#[test]
fn pacchetto_dalle_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let (inp, out) = (tmp.path().join("in"), tmp.path().join("out"));
    input(&inp);
    let (m, written) = build(&inp, &out, &test_key(), &Options { now: NOW, seq: Some(5), releases: vec![] }).unwrap();
    assert_eq!((m.seq, m.generated_at, m.expires_at), (5, NOW, NOW + VALIDITY_SECS));
    let names: Vec<&str> = m.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["cve/debian-12", "cve/ubuntu-24.04"]);
    assert_eq!(written.len(), 2);
    let licenses: Vec<(&str, &str)> = m.sources.iter().map(|s| (s.name.as_str(), s.license.as_str())).collect();
    assert_eq!(licenses, [("OSV Debian", "CC-BY-4.0"), ("OSV Ubuntu", "CC-BY-SA-4.0"), ("CISA KEV", "CC0-1.0"), ("FIRST EPSS", "FIRST EPSS")]);
    for f in &m.files {
        assert!(out.join(format!("files/{}.gz", f.sha256)).is_file());
    }

    // un'altra chiave non vale; un `seq` più vecchio è rifiutato
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
    let (mb, sig) = (fs::read(out.join("manifest.json")).unwrap(), fs::read(out.join("manifest.sig")).unwrap());
    assert_eq!(verify_manifest(&mb, &sig, &[other], 0, NOW), Err(PackError::Signature));
    assert!(matches!(verify_manifest(&mb, &sig, &[test_key().verifying_key().to_bytes()], 6, NOW), Err(PackError::Rollback { .. })));

    // Debian 12
    let deb = load(&out, "debian-12");
    assert_eq!((deb.ecosystem.as_str(), deb.suffix.as_deref()), ("Debian:12", None));
    let ssh = &deb.packages["openssh"];
    let e = ssh.iter().find(|e| e.id == "CVE-2024-6387").unwrap();
    assert_eq!((e.fixed.as_deref(), e.adv.as_deref(), e.introduced.as_deref()), (Some("1:9.2p1-2+deb12u3"), Some("DSA-5724-1"), None));
    assert!(ssh.iter().all(|e| e.id != "CVE-2004-2760"), "unimportant: escluso");
    let glibc = &deb.packages["glibc"][0];
    assert_eq!((glibc.id.as_str(), glibc.adv.as_deref()), ("CVE-2023-4911", Some("DSA-5514-1")));
    let cu = &deb.packages["coreutils"][0];
    assert_eq!((cu.id.as_str(), cu.fixed.as_deref(), cu.sev.as_str()), ("CVE-2016-2781", None, "low"));
    let info = &deb.cves["CVE-2023-4911"];
    assert!(info.kev && info.epss == 638 && info.published == "2023-10-03", "{info:?}");
    assert_eq!(deb.cves["CVE-2024-6387"].epss, 995);
    assert!(!deb.cves["CVE-2024-6387"].kev);
    assert!(deb.cves.values().all(|c| c.summary.chars().count() <= 160));
    assert!(!deb.cves.contains_key("CVE-2004-2760"));

    // Ubuntu 24.04: negligible escluso, avviso dall'USN, gravità di Ubuntu
    let ub = load(&out, "ubuntu-24.04");
    let e = ub.packages["openssh"].iter().find(|e| e.id == "CVE-2024-6387").unwrap();
    assert_eq!((e.fixed.as_deref(), e.adv.as_deref(), e.sev.as_str()), (Some("1:9.6p1-3ubuntu13.3"), Some("USN-6859-1"), "high"));
    assert!(!ub.cves.contains_key("CVE-2016-20013"), "negligible: escluso");

    // corrispondenza con il motore del client
    let inv = ServerInventory {
        os_release: OsRelease { id: "debian".into(), version_id: "12".into(), ..Default::default() },
        packages: vec![pkg("openssh-server", "1:9.2p1-2+deb12u2", "openssh"), pkg("libc6", "2.36-9+deb12u3", "glibc"), pkg("coreutils", "9.1-1", "")],
        ..Default::default()
    };
    let r = deb.match_inventory(&inv, &[]).unwrap();
    let got: Vec<(&str, &str)> = r.matches.iter().map(|m| (m.id.as_str(), m.package.as_str())).collect();
    assert_eq!(got, [("CVE-2024-6387", "openssh"), ("CVE-2016-2781", "coreutils")], "glibc già corretta");
}

#[test]
fn compilazione_deterministica() {
    let tmp = tempfile::tempdir().unwrap();
    let inp = tmp.path().join("in");
    input(&inp);
    let opts = Options { now: NOW, seq: Some(1), releases: vec!["debian-12".into()] };
    let (a, _) = build(&inp, &tmp.path().join("a"), &test_key(), &opts).unwrap();
    let (b, _) = build(&inp, &tmp.path().join("b"), &test_key(), &opts).unwrap();
    assert_eq!(a.files, b.files, "stessi dati, stessi hash: chiunque può ricostruire e confrontare");
    assert_eq!(a.files.len(), 1);
}

#[test]
fn errori_rumorosi() {
    let tmp = tempfile::tempdir().unwrap();
    let inp = tmp.path().join("in");
    input(&inp);
    let opts = Options { now: NOW, ..Default::default() };
    fs::remove_file(inp.join("kev.json")).unwrap();
    assert!(build(&inp, &tmp.path().join("o"), &test_key(), &opts).unwrap_err().contains("kev.json"));
    fs::copy(Path::new(FIXTURES).join("kev.json"), inp.join("kev.json")).unwrap();
    fs::remove_dir_all(inp.join("osv")).unwrap();
    assert!(build(&inp, &tmp.path().join("o"), &test_key(), &opts).unwrap_err().contains("nessun rilascio"));
}

#[test]
fn ciclo_di_vita_da_endoflife() {
    let tmp = tempfile::tempdir().unwrap();
    let (inp, out) = (tmp.path().join("in"), tmp.path().join("out"));
    input(&inp);
    fs::create_dir_all(inp.join("eol")).unwrap();
    for f in ["php.json", "debian.json"] {
        fs::copy(Path::new(FIXTURES).join("eol").join(f), inp.join("eol").join(f)).unwrap();
    }
    let (m, _) = build(&inp, &out, &test_key(), &Options { now: NOW, seq: Some(5), releases: vec![] }).unwrap();
    assert!(m.sources.iter().any(|s| s.name == "endoflife.date" && s.license == "MIT"));
    let e = m.file(FILE).unwrap();
    let lc = Lifecycle::load(&m, &fs::read(out.join(format!("files/{}.gz", e.sha256))).unwrap()).unwrap();
    assert_eq!(lc.products.keys().collect::<Vec<_>>(), ["os:debian", "php"]);
    let php = &lc.products["php"];
    assert_eq!(php.cycles.iter().map(|c| c.cycle.as_str()).collect::<Vec<_>>(), ["8.4", "8.3", "7.4"]);
    assert_eq!((php.cycles[0].latest.as_str(), &php.cycles[0].eol, &php.cycles[0].support), ("8.4.29", &Limit::Date("2028-12-31".into()), &Some(Limit::Date("2026-12-31".into()))));
    let (_, c) = lc.find("os:debian", "12").unwrap();
    assert_eq!(c.eol, Limit::Date("2028-06-30".into()));
    // senza cartella eol/ il pacchetto resta quello di prima
    let inp2 = tmp.path().join("in2");
    input(&inp2);
    let (m2, _) = build(&inp2, &tmp.path().join("out2"), &test_key(), &Options { now: NOW, seq: Some(5), releases: vec![] }).unwrap();
    assert!(m2.file(FILE).is_none());
}

#[test]
fn rami_con_booleani_e_numeri() {
    let c = opskey_secpack::endoflife_cycles(br#"[{"cycle":7.4,"eol":true,"latest":"7.4.33"},{"cycle":"8","eol":false},{"cycle":"x","eol":null}]"#).unwrap();
    assert_eq!(c.iter().map(|c| (c.cycle.as_str(), c.eol.clone())).collect::<Vec<_>>(), [("8", Limit::Flag(false)), ("7.4", Limit::Flag(true))]);
}
