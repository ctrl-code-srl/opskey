//! Pacchetto dati di sicurezza da una cartella locale (`docs/SECPACK-FORMAT.md`): manifest
//! firmato, file del rilascio, corrispondenza con l'inventario salvato. Lo scaricamento dal CDN
//! è il passo S10.

use std::collections::BTreeSet;
use std::path::Path;

use opskey_secscan::cve::{ReleaseDb, release_file, release_key};
use opskey_secscan::lifecycle::{self, Lifecycle};
use opskey_secscan::pack::{self, Manifest, PackError, TRUSTED_KEYS, verify_manifest};
use opskey_secscan::register::{self, Observed};
use opskey_vault::{CveEval, Fact, OsRelease, SecurityRegister, ServerInventory};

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
/// `device-id`: è di questo dispositivo, non del vault. Con la chiave di prova attiva il file è
/// un altro, così le prove non alzano la soglia dei pacchetti di produzione.
pub fn seq_file_name() -> &'static str {
    // oltre alle chiavi di produzione c'è quella di prova
    if trusted_keys().len() > TRUSTED_KEYS.len() { "secpack-seq-dev" } else { "secpack-seq" }
}

/// Verifica `dir/manifest.json` con le chiavi date e carica il file di `release`; ritorna anche
/// la data di generazione del pacchetto.
pub fn load_release(dir: &Path, trusted: &[[u8; 32]], last_seq: u64, now: u64, release: &str) -> Result<(u64, ReleaseDb), String> {
    let m = manifest(dir, trusted, last_seq, now)?;
    let read = |name: &str, max: usize| read_limited(dir, name, max);
    let entry = m.file(&release_file(release)).ok_or_else(|| format!("nessun dato CVE per {release} nel pacchetto"))?;
    // il nome viene dal manifest firmato, e `parse_manifest` ha già controllato che sia esadecimale
    let gz = read(&format!("files/{}.gz", entry.sha256), pack::MAX_FILE)?;
    let db = ReleaseDb::load(&m, release, &gz).map_err(|e| e.to_string())?;
    Ok((m.generated_at, db))
}

fn read_limited(dir: &Path, name: &str, max: usize) -> Result<Vec<u8>, String> {
    let p = dir.join(name);
    let len = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?.len();
    if len > max as u64 {
        return Err(PackError::TooLarge.to_string());
    }
    std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
}

fn manifest(dir: &Path, trusted: &[[u8; 32]], last_seq: u64, now: u64) -> Result<Manifest, String> {
    let manifest = read_limited(dir, "manifest.json", pack::MAX_MANIFEST)?;
    let sig = read_limited(dir, "manifest.sig", 64)?;
    verify_manifest(&manifest, &sig, trusted, last_seq, now).map_err(|e| e.to_string())
}

/// Ciclo di vita dal file `lifecycle` del pacchetto di `dir`; la tabella inclusa se la cartella
/// non è impostata, il pacchetto non si verifica o non ha il file (pacchetti precedenti).
pub fn lifecycle(dir: &str, trusted: &[[u8; 32]], seq_file: &Path, now: u64) -> Lifecycle {
    let load = || -> Result<Option<Lifecycle>, String> {
        if dir.is_empty() {
            return Ok(None);
        }
        let dir = Path::new(dir);
        let m = manifest(dir, trusted, last_seq(seq_file)?, now)?;
        let Some(entry) = m.file(lifecycle::FILE) else { return Ok(None) };
        let gz = read_limited(dir, &format!("files/{}.gz", entry.sha256), pack::MAX_FILE)?;
        Lifecycle::load(&m, &gz).map(Some).map_err(|e| e.to_string())
    };
    // l'errore del pacchetto lo riporta già la valutazione delle CVE
    load().ok().flatten().unwrap_or_else(|| Lifecycle::builtin().clone())
}

/// Ultimo `seq` accettato; 0 se non ce n'è ancora uno. Un file illeggibile è un errore: ripartire
/// da 0 riaprirebbe la porta a un pacchetto vecchio.
fn last_seq(file: &Path) -> Result<u64, String> {
    match std::fs::read_to_string(file) {
        Ok(s) => s.trim().parse().map_err(|_| format!("{} è danneggiato: cancellalo per ripartire (resta la soglia scritta nel registro di ogni server)", file.display())),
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
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, seq.to_string().as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, file)
    };
    write().map_err(|e| format!("{}: {e}", file.display()))
}

/// Pacchetto della cartella `dir` (vuota = non impostata) per la distribuzione `os`.
pub fn open(dir: &str, trusted: &[[u8; 32]], seq_file: &Path, now: u64, os: &OsRelease) -> Result<(u64, ReleaseDb), String> {
    if dir.is_empty() {
        return Err("cartella del pacchetto dati non impostata (Impostazioni → Dati CVE)".into());
    }
    let release = release_key(os).ok_or("CVE non verificate per questa distribuzione")?;
    load_release(Path::new(dir), trusted, last_seq(seq_file)?, now, &release)
}

/// Il risultato di [`evaluate`].
pub struct CveScan {
    pub found: Vec<Observed>,
    pub not_evaluable: BTreeSet<String>,
    pub removed: BTreeSet<String>,
    pub external: BTreeSet<String>,
    /// Da salvare nel registro.
    pub state: CveEval,
}

/// Riscontri CVE dell'inventario con il pacchetto `pack` (o il motivo per cui non c'è).
pub fn evaluate(reg: &SecurityRegister, pack: &Result<(u64, ReleaseDb), String>, inv: &ServerInventory, scanned_at: u64) -> CveScan {
    let floor = register::pack_floor(reg);
    let result = pack.as_ref().map_err(String::clone).and_then(|(generated_at, db)| {
        if db.seq < floor {
            return Err("pacchetto dati più vecchio di quello già usato per questo server".into());
        }
        // senza l'elenco completo dei pacchetti una CVE non trovata non è una CVE corretta
        if !matches!(inv.fact("packages"), Fact::Value(_)) {
            return Err("elenco dei pacchetti non disponibile nell'ultima scansione".into());
        }
        let report = db.match_inventory(inv, &[]).map_err(|e| e.to_string())?;
        Ok((*generated_at, report))
    });
    let mut state = CveEval { scanned_at, max_seq: floor, ..Default::default() };
    let mut removed = BTreeSet::new();
    let report = match result {
        Ok((generated_at, report)) => {
            (state.release, state.seq, state.generated_at) = (report.release.clone(), report.seq, generated_at);
            state.max_seq = report.seq;
            let installed = |name: &str| inv.packages.iter().any(|p| p.name == name || p.source == name);
            removed = reg.findings.iter().filter(|(_, s)| s.cve.as_ref().is_some_and(|c| !c.kernel && !installed(&c.package))).map(|(id, _)| id.clone()).collect();
            Some(report)
        }
        Err(reason) => {
            state.reason = reason;
            None
        }
    };
    let (found, not_evaluable) = register::cve_findings(reg, report.as_ref());
    let external = register::external_ids(reg, report.as_ref());
    CveScan { found, not_evaluable, removed, external, state }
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
    const ID: &str = "cve-pkg:openssh";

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

    /// Una scansione come in `security_scan`; errore = motivo per cui le CVE non sono valutate.
    fn scan(reg: &mut SecurityRegister, dir: &str, seq_file: &Path, inv: &ServerInventory, at: u64) -> Result<(), String> {
        let pack = open(dir, &[key().verifying_key().to_bytes()], seq_file, NOW, &inv.os_release);
        let cve = evaluate(reg, &pack, inv, at);
        reconcile(reg, &cve.found, &cve.not_evaluable, &ScanContext { now: at, pack_seq: cve.state.seq, removed: cve.removed, external: cve.external, ..Default::default() });
        reg.cve = Some(cve.state.clone());
        if cve.state.seq > 0 {
            accept_seq(seq_file, cve.state.seq).unwrap();
        }
        if cve.state.reason.is_empty() { Ok(()) } else { Err(cve.state.reason) }
    }

    #[test]
    fn un_altro_dispositivo_con_un_pacchetto_vecchio_non_chiude() {
        let t = tempfile::tempdir().unwrap();
        let (seq_a, seq_b) = (t.path().join("a"), t.path().join("b"));
        let new = pack_dir(t.path(), 5).to_string_lossy().into_owned();
        let old = pack_dir(t.path(), 4).to_string_lossy().into_owned();
        let mut a = SecurityRegister::default();
        scan(&mut a, &new, &seq_a, &inventory("1.0"), NOW).unwrap();

        // il registro arriva col sync a B, che non ha un file del seq e ha il pacchetto vecchio
        let mut b = a.clone();
        let err = scan(&mut b, &old, &seq_b, &inventory("2.0"), NOW + 1).unwrap_err();
        assert!(err.contains("più vecchio di quello già usato"), "{err}");
        assert_eq!((b.findings[ID].status, b.cve.as_ref().unwrap().max_seq), (FindingStatus::Open, 5));
        assert!(!seq_b.exists());

        // la soglia resta anche senza eventi (compattati o tolti)
        b.events.clear();
        assert!(scan(&mut b, &old, &seq_b, &inventory("2.0"), NOW + 2).is_err());
        // e con il solo registro degli eventi (scritto senza lo stato CVE)
        a.cve = None;
        assert!(scan(&mut a, &old, &seq_b, &inventory("2.0"), NOW + 3).is_err());
    }

    #[test]
    fn pacchetto_rimosso_non_risulta_corretto() {
        let t = tempfile::tempdir().unwrap();
        let dir = pack_dir(t.path(), 5).to_string_lossy().into_owned();
        let mut reg = SecurityRegister::default();
        scan(&mut reg, &dir, &t.path().join("seq"), &inventory("1.0"), NOW).unwrap();
        let mut inv = inventory("1.0");
        inv.packages.clear();
        scan(&mut reg, &dir, &t.path().join("seq"), &inv, NOW + 1).unwrap();
        let last = reg.events.last().unwrap();
        assert_eq!((reg.findings[ID].status, last.note.as_str()), (FindingStatus::Fixed, "pacchetto non più installato"));
    }

    #[test]
    fn cve_nel_registro_con_kev_chiuse_solo_con_dati() {
        let t = tempfile::tempdir().unwrap();
        let seq = t.path().join(seq_file_name());
        let dir = pack_dir(t.path(), 5).to_string_lossy().into_owned();
        let mut reg = SecurityRegister::default();

        scan(&mut reg, &dir, &seq, &inventory("1.0"), NOW).unwrap();
        // quella senza correzione e fuori da KEV non entra
        assert_eq!(reg.findings.keys().collect::<Vec<_>>(), [ID]);
        let st = &reg.findings[ID];
        assert!(st.kev && st.status == FindingStatus::Open);
        let c = st.cve.clone().unwrap();
        assert_eq!((c.package.as_str(), c.installed.as_str(), c.fixed.as_deref(), c.epss, c.total), ("openssh", "1.0", Some("2.0"), 941, 1));
        assert_eq!(c.cves[0].id, "CVE-2024-6387");
        assert_eq!((reg.events[0].pack_seq, std::fs::read_to_string(&seq).unwrap().as_str()), (5, "5"));

        // pacchetto assente, cartella non impostata, elenco incompleto: nessuna chiusura
        assert!(scan(&mut reg, &t.path().join("manca").to_string_lossy(), &seq, &inventory("2.0"), NOW + 1).is_err());
        assert!(scan(&mut reg, "", &seq, &inventory("2.0"), NOW + 2).is_err());
        let mut partial = inventory("1.0");
        (partial.packages, partial.facts) = Default::default();
        assert!(scan(&mut reg, &dir, &seq, &partial, NOW + 3).is_err());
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

    #[test]
    fn ciclo_di_vita_senza_file_usa_la_tabella_inclusa() {
        let tmp = tempfile::tempdir().unwrap();
        let seq = tmp.path().join("seq");
        let k = [key().verifying_key().to_bytes()];
        assert_eq!(lifecycle("", &k, &seq, NOW).origin, "builtin");
        // pacchetto valido ma senza `lifecycle` (formato precedente)
        let dir = pack_dir(tmp.path(), 3);
        assert_eq!(lifecycle(dir.to_str().unwrap(), &k, &seq, NOW).origin, "builtin");
        // firma non fidata: mai i dati del pacchetto
        assert_eq!(lifecycle(dir.to_str().unwrap(), &[[0; 32]], &seq, NOW).origin, "builtin");
    }
}
