//! Pacchetto dati di sicurezza da una cartella locale (`docs/SECPACK-FORMAT.md`): manifest
//! firmato, file del rilascio, corrispondenza con l'inventario salvato. Lo scaricamento dal CDN
//! è il passo S10.

use std::path::Path;

use opskey_secscan::cve::{CveReport, ReleaseDb, release_file, release_key};
use opskey_secscan::pack::{self, PackError, TRUSTED_KEYS, verify_manifest};
use opskey_vault::ServerInventory;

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

/// Verifica `dir/manifest.json` con le chiavi date e carica il file di `release`.
pub fn load_release(dir: &Path, trusted: &[[u8; 32]], last_seq: u64, now: u64, release: &str) -> Result<ReleaseDb, String> {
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
    ReleaseDb::load(&m, release, &gz).map_err(|e| e.to_string())
}

/// CVE dell'inventario con il pacchetto della cartella `dir`.
pub fn match_dir(dir: &Path, inv: &ServerInventory, now: u64) -> Result<CveReport, String> {
    let release = release_key(&inv.os_release).ok_or("CVE non verificate per questa distribuzione")?;
    // shortcut: niente anti-rollback (last_seq 0) finché S10 non conserva l'ultimo seq accettato
    let db = load_release(dir, &trusted_keys(), 0, now, &release)?;
    db.match_inventory(inv, &[]).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let db = load_release(Path::new(&dir), &[key], 0, opskey_vault::now(), &release).unwrap();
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
