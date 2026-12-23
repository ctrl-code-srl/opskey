//! Pacchetto dati di sicurezza da una cartella locale (`docs/SECPACK-FORMAT.md`): manifest
//! firmato, file del rilascio, corrispondenza con l'inventario salvato. Lo scaricamento dal CDN
//! è il passo S10.

use std::collections::BTreeSet;
use std::path::Path;

use opskey_secscan::cve::{ReleaseDb, release_file, release_key};
use opskey_secscan::pack::{self, PackError, TRUSTED_KEYS, verify_manifest};
use opskey_secscan::register::{self, Observed};
use opskey_vault::{Fact, OsRelease, SecurityRegister, ServerInventory};

/// Variabile d'ambiente con una chiave pubblica di prova (64 cifre esadecimali) da accettare
/// oltre a `TRUSTED_KEYS`. Letta solo nelle build di debug: in release non esiste.
pub const DEV_KEY_ENV: &str = "OPSKEY_SECPACK_DEV_KEY";

/// Chiavi fidate: quelle di produzione più, solo in debug, la chiave di prova.
pub fn trusted_keys() -> Vec<[u8; 32]> {
    let mut keys = TRUSTED_KEYS.to_vec();
    #[cfg(debug_assertions)]
    if let Some(k) = std::env::var(DEV_KEY_ENV).ok().as_deref().and_then(parse_key) {
        keys.push(k);
    }
    keys
}

#[cfg_attr(not(any(debug_assertions, test)), allow(dead_code))]
fn parse_key(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

/// File con l'ultimo `seq` accettato (anti-rollback), nella cartella dati dell'app accanto a
/// `device-id`: è di questo dispositivo, non del vault.
pub const SEQ_FILE: &str = "secpack-seq";

/// Stato del pacchetto verificato, per l'interfaccia.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PackStatus {
    pub release: String,
    pub seq: u64,
    pub generated_at: u64,
    pub expires_at: u64,
}

/// Verifica `dir/manifest.json` con le chiavi date e carica il file di `release`.
pub fn load_release(dir: &Path, trusted: &[[u8; 32]], last_seq: u64, now: u64, release: &str) -> Result<(PackStatus, ReleaseDb), String> {
    let read = |name: &str, max: usize| -> Result<Vec<u8>, String> {
        let p = dir.join(name);
        let len = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?.len();
        if len > max as u64 {
            return Err(PackError::TooLarge.to_string());
        }
        std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let manifest = read("manifest.json", pack::MAX_MANIFEST)?;
    let sig = read("manifest.sig", 64)?;
    let m = verify_manifest(&manifest, &sig, trusted, last_seq, now).map_err(|e| e.to_string())?;
    let entry = m.file(&release_file(release)).ok_or_else(|| format!("nessun dato CVE per {release} nel pacchetto"))?;
    // il nome viene dal manifest firmato, e `parse_manifest` ha già controllato che sia esadecimale
    let gz = read(&format!("files/{}.gz", entry.sha256), pack::MAX_FILE)?;
    let db = ReleaseDb::load(&m, release, &gz).map_err(|e| e.to_string())?;
    Ok((PackStatus { release: release.into(), seq: m.seq, generated_at: m.generated_at, expires_at: m.expires_at }, db))
}

/// Ultimo `seq` accettato; 0 se non ce n'è ancora uno. Un file illeggibile è un errore: ripartire
/// da 0 riaprirebbe la porta a un pacchetto vecchio.
fn last_seq(file: &Path) -> Result<u64, String> {
    match std::fs::read_to_string(file) {
        Ok(s) => s.trim().parse().map_err(|_| format!("{} è danneggiato", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// Salva `seq` come ultimo accettato (solo se avanza), con scrittura atomica.
pub fn accept_seq(file: &Path, seq: u64) -> Result<(), String> {
    if seq <= last_seq(file)? {
        return Ok(());
    }
    let write = || -> std::io::Result<()> {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = file.with_extension("tmp");
        std::fs::write(&tmp, seq.to_string())?;
        std::fs::rename(&tmp, file)
    };
    write().map_err(|e| format!("{}: {e}", file.display()))
}

/// Pacchetto della cartella `dir` (vuota = non impostata) per la distribuzione `os`.
pub fn open(dir: &str, trusted: &[[u8; 32]], seq_file: &Path, now: u64, os: &OsRelease) -> Result<(PackStatus, ReleaseDb), String> {
    if dir.is_empty() {
        return Err("cartella del pacchetto dati non impostata (Impostazioni → Dati CVE)".into());
    }
    let release = release_key(os).ok_or("CVE non verificate per questa distribuzione")?;
    load_release(Path::new(dir), trusted, last_seq(seq_file)?, now, &release)
}

/// Riscontri CVE dell'inventario e ambiti non valutabili (vedi `register::cve_findings`).
/// `db` = `None` se il pacchetto non è disponibile.
pub fn cve_findings(reg: &SecurityRegister, db: Option<&ReleaseDb>, inv: &ServerInventory) -> (Vec<Observed>, BTreeSet<String>) {
    // senza l'elenco completo dei pacchetti una CVE non trovata non è una CVE corretta
    let complete = matches!(inv.fact("packages"), Fact::Value(_));
    let report = db.filter(|_| complete).and_then(|db| db.match_inventory(inv, &[]).ok());
    register::cve_findings(reg, report.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;
    use std::path::PathBuf;

    use ed25519_dalek::{Signer, SigningKey};
    use opskey_secscan::cve::{CveInfo, Entry, KeyBy, Scheme};
    use opskey_secscan::pack::{FileEntry, Manifest, SIGN_LABEL, hex};
    use opskey_secscan::register::{ScanContext, reconcile};
    use opskey_vault::{FindingStatus, Package};
    use sha2::{Digest, Sha256};

    const NOW: u64 = 1_797_900_000;
    const ID: &str = "cve:CVE-2024-6387:openssh";

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    /// Cartella con un pacchetto firmato con la chiave di test: su openssh una CVE (in KEV)
    /// con correzione e una senza.
    fn pack_dir(root: &Path, seq: u64) -> PathBuf {
        let entry = |id: &str, fixed: Option<&str>| Entry { id: id.into(), introduced: None, fixed: fixed.map(Into::into), sev: "high".into(), adv: None, note: None };
        let db = ReleaseDb {
            format: 1,
            release: "debian-12".into(),
            ecosystem: String::new(),
            scheme: Scheme::Dpkg,
            by: KeyBy::Source,
            vendors: vec![],
            suffix: None,
            packages: [("openssh".to_string(), vec![entry("CVE-2024-6387", Some("2.0")), entry("CVE-2000-0001", None)])].into(),
            cves: [("CVE-2024-6387".to_string(), CveInfo { kev: true, epss: 941, ..Default::default() })].into(),
            seq: 0,
        };
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&serde_json::to_vec(&db).unwrap()).unwrap();
        let gz = gz.finish().unwrap();
        let sha = hex(&Sha256::digest(&gz));
        let m = Manifest {
            format: 1,
            seq,
            generated_at: NOW - 10,
            expires_at: NOW + 1000,
            min_engine: 1,
            files: vec![FileEntry { name: "cve/debian-12".into(), sha256: sha.clone(), size: gz.len() as u64 }],
            sources: vec![],
        };
        let manifest = serde_json::to_vec(&m).unwrap();
        let dir = root.join(format!("pack{seq}"));
        std::fs::create_dir_all(dir.join("files")).unwrap();
        std::fs::write(dir.join("files").join(format!("{sha}.gz")), gz).unwrap();
        std::fs::write(dir.join("manifest.sig"), key().sign(&[SIGN_LABEL, &manifest].concat()).to_bytes()).unwrap();
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
        dir
    }

    fn inventory(version: &str) -> ServerInventory {
        ServerInventory {
            os_release: OsRelease { id: "debian".into(), version_id: "12".into(), ..Default::default() },
            packages: vec![Package { name: "openssh-server".into(), source: "openssh".into(), version: version.into(), ..Default::default() }],
            facts: [("packages".to_string(), Fact::Value("dpkg".into()))].into(),
            ..Default::default()
        }
    }

    /// Una scansione come in `security_scan`.
    fn scan(reg: &mut SecurityRegister, dir: &str, seq_file: &Path, inv: &ServerInventory, at: u64) -> Result<(), String> {
        let pack = open(dir, &[key().verifying_key().to_bytes()], seq_file, NOW, &inv.os_release);
        let db = pack.as_ref().ok().map(|p| &p.1);
        let (found, unknown) = cve_findings(reg, db, inv);
        reconcile(reg, &found, &unknown, &ScanContext { now: at, pack_seq: db.map_or(0, |d| d.seq), ..Default::default() });
        if let Some(db) = db {
            accept_seq(seq_file, db.seq).unwrap();
        }
        pack.map(|_| ())
    }

    #[test]
    fn cve_nel_registro_con_kev_chiuse_solo_con_dati() {
        let t = tempfile::tempdir().unwrap();
        let seq = t.path().join(SEQ_FILE);
        let dir = pack_dir(t.path(), 5).to_string_lossy().into_owned();
        let mut reg = SecurityRegister::default();

        scan(&mut reg, &dir, &seq, &inventory("1.0"), NOW).unwrap();
        // quella senza correzione e fuori da KEV non entra
        assert_eq!(reg.findings.keys().collect::<Vec<_>>(), [ID]);
        let st = &reg.findings[ID];
        assert!(st.kev && st.status == FindingStatus::Open);
        let c = st.cve.clone().unwrap();
        assert_eq!((c.package.as_str(), c.installed.as_str(), c.fixed.as_deref(), c.epss), ("openssh", "1.0", Some("2.0"), 941));
        assert_eq!((reg.events[0].pack_seq, std::fs::read_to_string(&seq).unwrap().as_str()), (5, "5"));

        // pacchetto assente, cartella non impostata, elenco incompleto: nessuna chiusura
        assert!(scan(&mut reg, &t.path().join("manca").to_string_lossy(), &seq, &inventory("2.0"), NOW + 1).is_err());
        assert!(scan(&mut reg, "", &seq, &inventory("2.0"), NOW + 2).is_err());
        let mut partial = inventory("1.0");
        (partial.packages, partial.facts) = Default::default();
        scan(&mut reg, &dir, &seq, &partial, NOW + 3).unwrap();
        assert!(reg.findings[ID].status == FindingStatus::Open && reg.findings[ID].not_verifiable);

        // un pacchetto più vecchio di quello accettato è rifiutato
        let old = pack_dir(t.path(), 4).to_string_lossy().into_owned();
        assert!(scan(&mut reg, &old, &seq, &inventory("2.0"), NOW + 4).is_err());
        assert_eq!(reg.findings[ID].status, FindingStatus::Open);

        scan(&mut reg, &dir, &seq, &inventory("2.0"), NOW + 5).unwrap();
        assert_eq!(reg.findings[ID].status, FindingStatus::Fixed);

        // un file del seq danneggiato non riparte da zero
        std::fs::write(&seq, "x").unwrap();
        assert!(scan(&mut reg, &dir, &seq, &inventory("1.0"), NOW + 6).is_err());
    }

    #[test]
    fn chiave_di_prova() {
        assert_eq!(parse_key(&"ab".repeat(32)), Some([0xab; 32]));
        assert_eq!(parse_key("ab"), None);
        assert_eq!(parse_key(&"zz".repeat(32)), None);
        assert_eq!(parse_key(&"é".repeat(32)), None, "non ASCII: niente panico sui confini dei caratteri");
    }

    /// Confronto su dati reali, a mano: `OPSKEY_SECPACK_DIR` (pacchetto compilato),
    /// `OPSKEY_SECPACK_DEV_KEY`, `OPSKEY_SECPACK_INV` (uscita di `scan::SCRIPT`). Stampa tempi e
    /// riscontri `CVE<TAB>chiave<TAB>fixed` su stdout.
    #[test]
    #[ignore]
    fn misura_su_dati_reali() {
        let dir = std::env::var("OPSKEY_SECPACK_DIR").expect("OPSKEY_SECPACK_DIR");
        let inv = crate::scan::parse(&std::fs::read_to_string(std::env::var("OPSKEY_SECPACK_INV").expect("OPSKEY_SECPACK_INV")).unwrap());
        let release = release_key(&inv.os_release).unwrap();
        let t = std::time::Instant::now();
        // anche in `--release`, dove `trusted_keys()` ignora la chiave di prova
        let key = parse_key(&std::env::var(DEV_KEY_ENV).expect(DEV_KEY_ENV)).expect("chiave di prova");
        let db = load_release(Path::new(&dir), &[key], 0, opskey_vault::now(), &release).unwrap().1;
        let load = t.elapsed();
        let t = std::time::Instant::now();
        let r = db.match_inventory(&inv, &[]).unwrap();
        let query = t.elapsed();
        eprintln!("{release}: caricamento {load:?}, corrispondenza {query:?}, {} riscontri, {} al riavvio", r.matches.len(), r.reboot_pending.len());
        for m in r.matches.iter().chain(&r.reboot_pending) {
            println!("{}\t{}\t{}\t{}", m.id, m.package, m.fixed.as_deref().unwrap_or("-"), m.severity);
        }
    }
}
