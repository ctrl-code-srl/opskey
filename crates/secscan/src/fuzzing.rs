//! Punti d'ingresso per il fuzzing (`crates/vault/fuzz/`, target `secpack`) e per i test di
//! robustezza: byte arbitrari dati al parser del pacchetto dati. Niente panic, errori scartati.

use opskey_vault::{KernelInfo, OsRelease, Package, ServerInventory};

use crate::cve::ReleaseDb;
use crate::pack;

/// Manifest (con firma casuale, poi come se fosse già autenticato), gzip e file di rilascio.
pub fn secpack(data: &[u8]) {
    let (sig, rest) = data.split_at(data.len().min(64));
    let _ = pack::verify_manifest(rest, sig, &[[7u8; 32]], 0, 0);
    if let Ok(m) = pack::parse_manifest(data) {
        let _ = (m.is_stale(u64::MAX), m.verify_file("cve/debian-12", data));
    }
    let db = pack::inflate(data).ok().and_then(|j| ReleaseDb::parse(&j).ok()).or_else(|| ReleaseDb::parse(data).ok());
    if let Some(db) = db {
        let _ = db.match_inventory(&inventory(&db.release), &[]);
    }
}

/// Inventario fisso con kernel e qualche pacchetto, per esercitare la corrispondenza.
fn inventory(release: &str) -> ServerInventory {
    let (id, version_id) = release.split_once('-').unwrap_or(("debian", "12"));
    let pkg = |name: &str, version: &str, source: &str| Package { name: name.into(), version: version.into(), source: source.into(), ..Default::default() };
    ServerInventory {
        os_release: OsRelease { id: id.into(), version_id: version_id.into(), ..Default::default() },
        packages: vec![
            pkg("openssh-server", "1:9.2p1-2+deb12u2", "openssh"),
            pkg("linux-image-6.1.0-21-amd64", "6.1.90-1", "linux-signed-amd64"),
            pkg("kernel-core", "5.14.0-427.el9", "kernel"),
            pkg("linux-lts", "6.6.30-r0", ""),
            pkg("busybox", "1.36.1-r29", ""),
        ],
        kernel_info: KernelInfo { package_version: "6.1.90-1".into(), ..Default::default() },
        ..Default::default()
    }
}
