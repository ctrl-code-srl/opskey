//! Corrispondenza fra i pacchetti installati e le CVE del file di un rilascio (`cve/<rilascio>`
//! del pacchetto dati), con priorità da KEV, gravità ed EPSS e il caso del kernel
//! (`docs/SECURITY-ANALYSIS-DESIGN.md` §3.5, formato in `docs/SECPACK-FORMAT.md`).

use std::cmp::{Ordering, Reverse};
use std::collections::btree_map::Entry as Entry_;
use std::collections::{BTreeMap, BTreeSet};

use opskey_vault::{OsRelease, Package, ServerInventory};
use serde::{Deserialize, Serialize};

use crate::component::{Origin, package_provenance};
use crate::pack::{FORMAT, Manifest, PackError, inflate};
use crate::vercmp;

/// Confronto versioni della distribuzione.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    #[default]
    Dpkg,
    Rpm,
    Apk,
}

impl Scheme {
    pub(crate) fn cmp(self, a: &str, b: &str) -> Ordering {
        match self {
            Self::Dpkg => vercmp::dpkg(a, b),
            Self::Rpm => vercmp::rpm(a, b),
            Self::Apk => vercmp::apk(a, b),
        }
    }
}

/// Su che nome sono indicizzate le voci: pacchetto sorgente (Debian, Ubuntu, Alpine `o`) o
/// binario (gli avvisi RPM elencano i binari).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyBy {
    Source,
    Binary,
}

/// Contenuto (decompresso) di `cve/<rilascio>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseDb {
    pub format: u32,
    /// Chiave del rilascio, uguale a [`release_key`]: `debian-12`, `ubuntu-24.04`…
    pub release: String,
    /// Ecosistema OSV di provenienza, solo informativo (`Debian:12`).
    #[serde(default)]
    pub ecosystem: String,
    pub scheme: Scheme,
    pub by: KeyBy,
    /// Solo rpm: `VENDOR` della distribuzione. Un pacchetto con un altro vendor non vuoto è di
    /// terzi e non si confronta. Vuoto = nessun filtro.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vendors: Vec<String>,
    /// Solo dpkg: suffisso delle versioni del rilascio (`deb12`); senza, il riscontro esce
    /// "origine da verificare". Assente = nessun controllo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    pub packages: BTreeMap<String, Vec<Entry>>,
    #[serde(default)]
    pub cves: BTreeMap<String, CveInfo>,
    /// `seq` del manifest da cui viene, per registrarlo nel risultato. Non è nel file.
    #[serde(skip)]
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    /// Prima versione vulnerabile (evento `introduced` di OSV); assente o `"0"` = da sempre.
    /// Separa i rami (stream dei moduli RHEL, kernel HWE) che hanno voci diverse per la stessa CVE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    /// Prima versione corretta; `null` = nessuna correzione pubblicata.
    pub fixed: Option<String>,
    #[serde(default)]
    pub sev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CveInfo {
    pub summary: String,
    pub published: String,
    /// In CISA KEV: sfruttata attivamente.
    pub kev: bool,
    /// EPSS in millesimi (0–1000).
    pub epss: u16,
}

/// Una CVE che tocca un pacchetto installato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CveMatch {
    pub id: String,
    /// Nome su cui è indicizzato l'avviso (sorgente o binario, vedi [`KeyBy`]).
    pub package: String,
    /// Pacchetti binari installati coinvolti.
    pub binaries: Vec<String>,
    /// Versione confrontata (per il kernel: quella in esecuzione).
    pub installed: String,
    /// `Some(v)`: corretta nella versione `v`; `None`: nessuna correzione disponibile.
    pub fixed: Option<String>,
    pub severity: String,
    pub advisory: Option<String>,
    pub note: Option<String>,
    pub summary: String,
    pub kev: bool,
    pub epss: u16,
    /// Più alto = più urgente; vedi [`priority`].
    pub priority: u8,
    pub kernel: bool,
    /// dpkg: versione senza il suffisso del rilascio, forse un pacchetto di terzi.
    pub origin_unverified: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CveReport {
    /// Come si confrontano le versioni del rilascio.
    #[serde(skip)]
    pub scheme: Scheme,
    pub release: String,
    /// `seq` del pacchetto dati usato.
    pub seq: u64,
    /// Ordinati per priorità decrescente, poi EPSS decrescente, id e pacchetto.
    pub matches: Vec<CveMatch>,
    /// CVE del kernel in esecuzione già corrette nel kernel installato: le chiude un riavvio
    /// (un solo riscontro [`REBOOT_FIXES_CVES`]). Stesso ordine di `matches`.
    pub reboot_pending: Vec<CveMatch>,
    /// Kernel in esecuzione non identificato fra i pacchetti: si è usato il più recente
    /// installato e non si può dire se serve un riavvio.
    pub kernel_running_unknown: bool,
    /// Chiavi (come in [`CveMatch::package`]) con pacchetti di terzi installati, non confrontati.
    pub external: BTreeSet<String>,
    /// Kernel di terzi: non confrontato.
    pub kernel_external: bool,
}

/// Id del riscontro unico per le CVE di [`CveReport::reboot_pending`]. Distinto dalla regola
/// `kernel.reboot-pending` del motore (indicatore della distribuzione, `/var/run/reboot-required`):
/// fonte, gravità e distribuzioni coperte sono diverse, e un id appartiene a una sola regola.
pub const REBOOT_FIXES_CVES: &str = "kernel.reboot-fixes-cves";

/// Chiave del rilascio per `/etc/os-release`, `None` se la distribuzione non è coperta: in quel
/// caso nessun riscontro CVE e un avviso esplicito.
pub fn release_key(os: &OsRelease) -> Option<String> {
    let v = os.version_id.as_str();
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let major_minor = || v.split('.').take(2).collect::<Vec<_>>().join(".");
    let major = || v.split('.').next().unwrap_or_default().to_string();
    let rel = match os.id.as_str() {
        "debian" => major(),
        "ubuntu" => major_minor(),
        "alpine" => major_minor(),
        "rhel" | "rocky" | "almalinux" => major(),
        _ => return None,
    };
    Some(format!("{}-{rel}", os.id))
}

/// Nome del file del rilascio nel manifest.
pub fn release_file(key: &str) -> String {
    format!("cve/{key}")
}

impl ReleaseDb {
    /// Interpreta il JSON decompresso di un file di rilascio.
    pub fn parse(json: &[u8]) -> Result<Self, PackError> {
        let db: Self = serde_json::from_slice(json).map_err(|e| PackError::Malformed(e.to_string()))?;
        if db.format != FORMAT {
            return Err(PackError::Unsupported { format: db.format, min_engine: 0 });
        }
        Ok(db)
    }

    /// Verifica hash e dimensione contro il manifest (già verificato), decomprime e interpreta.
    pub fn load(manifest: &Manifest, release: &str, gz: &[u8]) -> Result<Self, PackError> {
        let name = release_file(release);
        manifest.verify_file(&name, gz)?;
        let mut db = Self::parse(&inflate(gz)?)?;
        if db.release != release {
            return Err(PackError::WrongRelease { expected: release.into(), got: db.release });
        }
        db.seq = manifest.seq;
        Ok(db)
    }

    /// Nome dell'indice e versione da confrontare per un pacchetto installato.
    fn key_of<'a>(&self, p: &'a Package) -> (&'a str, String) {
        if self.by == KeyBy::Binary {
            return (&p.name, p.version.clone());
        }
        let name = if p.source.is_empty() { &p.name } else { &p.source };
        if p.source_version.is_empty() {
            return (name, p.version.clone());
        }
        // rpm: la versione del sorgente (dal nome dello `.src.rpm`) non ha l'epoca del binario
        let epoch = match (self.scheme, p.version.split_once(':')) {
            (Scheme::Rpm, Some((e, _))) if !p.source_version.contains(':') => format!("{e}:"),
            _ => String::new(),
        };
        (name, format!("{epoch}{}", p.source_version))
    }

    fn vulnerable(&self, installed: &str, e: &Entry) -> bool {
        e.introduced.as_deref().is_none_or(|i| i == "0" || self.scheme.cmp(installed, i) != Ordering::Less)
            && e.fixed.as_deref().is_none_or(|f| self.scheme.cmp(installed, f) == Ordering::Less)
    }

    /// Pacchetto di terzi: le sue versioni non sono confrontabili con quelle della
    /// distribuzione. Su rpm vale l'elenco `vendors` dei dati; altrove la provenienza.
    /// La provenienza sconosciuta si confronta: di solito sono pacchetti della distribuzione
    /// (scansioni senza origine apt), escluderli nasconderebbe le loro CVE.
    fn third_party(&self, inv: &ServerInventory, p: &Package) -> bool {
        match self.scheme {
            Scheme::Rpm => !self.vendors.is_empty() && !p.vendor.is_empty() && !self.vendors.contains(&p.vendor),
            Scheme::Dpkg | Scheme::Apk => package_provenance(inv, p).kind == Origin::External,
        }
    }

    /// Pacchetti dell'immagine del kernel (come in `scan.rs::kernel_package`). Su dpkg solo le
    /// immagini vere (`linux-image-6.8.0-45-generic`, `linux-image-unsigned-…`), non i
    /// metapacchetti (`linux-image-generic` di `linux-meta`, `linux-image-amd64` di Debian): le
    /// loro versioni (`5.15.0.217.182` su Ubuntu 22.04) superano quelle delle immagini.
    fn is_kernel_image(&self, p: &Package) -> bool {
        match self.scheme {
            Scheme::Dpkg => image_release(&p.name).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())) && !p.source.starts_with("linux-meta"),
            Scheme::Rpm => matches!(p.name.as_str(), "kernel" | "kernel-core" | "kernel-uek" | "kernel-uek-core"),
            Scheme::Apk => matches!(p.name.as_str(), "linux-lts" | "linux-virt" | "linux-edge" | "linux-stable" | "linux-rpi" | "linux-rpi4"),
        }
    }

    /// Chiavi candidate per gli avvisi del kernel di un'immagine, dalla più specifica. Su dpkg
    /// le immagini firmate vengono da `linux-signed[-flavour]` mentre gli avvisi stanno su
    /// `linux[-flavour]` (Ubuntu) o solo su `linux` (Debian).
    fn kernel_candidates(&self, image: &Package) -> Vec<String> {
        let (key, _) = self.key_of(image);
        match self.scheme {
            Scheme::Dpkg => vec![key.replacen("linux-signed", "linux", 1), "linux".into()],
            Scheme::Rpm => vec![key.to_string(), "kernel".into()],
            Scheme::Apk => vec![key.to_string()],
        }
    }

    /// Chiave dell'indice che porta le CVE di un'immagine: la prima candidata presente.
    fn kernel_key(&self, image: &Package) -> Option<(&str, &Vec<Entry>)> {
        self.kernel_candidates(image).iter().find_map(|k| self.packages.get_key_value(k.as_str())).map(|(k, v)| (k.as_str(), v))
    }

    /// Pacchetti dello stesso sorgente del kernel (moduli, intestazioni, metapacchetti,
    /// `linux-libc-dev`): non si confrontano, il rischio è del kernel in esecuzione. Su rpm i
    /// binari `installonly` (`kernel-modules`…) tengono anche le versioni vecchie.
    fn kernel_related(&self, p: &Package, kernel_keys: &BTreeSet<String>) -> bool {
        let src = if p.source.is_empty() { p.name.as_str() } else { p.source.as_str() };
        kernel_keys.contains(self.key_of(p).0)
            || kernel_keys.contains(src)
            || match self.scheme {
                Scheme::Dpkg => src == "linux" || src.starts_with("linux-signed") || src.starts_with("linux-meta"),
                Scheme::Rpm => matches!(src, "kernel" | "kernel-rt") || src.starts_with("kernel-uek"),
                Scheme::Apk => false,
            }
    }

    fn make(&self, key: &str, binaries: Vec<String>, installed: String, e: &Entry, exposed: bool, kernel: bool) -> CveMatch {
        let info = self.cves.get(&e.id).cloned().unwrap_or_default();
        let origin_unverified = self.scheme == Scheme::Dpkg && !kernel && self.suffix.as_deref().is_some_and(|s| !installed.contains(s));
        CveMatch {
            id: e.id.clone(),
            package: key.to_string(),
            binaries,
            fixed: e.fixed.clone(),
            severity: e.sev.clone(),
            advisory: e.adv.clone(),
            note: e.note.clone(),
            summary: info.summary,
            kev: info.kev,
            epss: info.epss,
            priority: priority(info.kev, &e.sev, exposed),
            kernel,
            origin_unverified,
            installed,
        }
    }

    /// CVE che toccano i pacchetti installati in `inv`. `exposed` sono le chiavi (come in
    /// [`CveMatch::package`]) dei pacchetti con un processo in ascolto su tutte le interfacce,
    /// dalla tabella pacchetto→processo dei dati delle regole: alzano la priorità di un livello.
    pub fn match_inventory(&self, inv: &ServerInventory, exposed: &[String]) -> Result<CveReport, PackError> {
        let expected = release_key(&inv.os_release).unwrap_or_default();
        if expected != self.release {
            return Err(PackError::WrongRelease { expected, got: self.release.clone() });
        }
        let mut report = CveReport { scheme: self.scheme, release: self.release.clone(), seq: self.seq, ..Default::default() };
        let is_exposed = |k: &str| exposed.iter().any(|x| x == k);

        // Kernel: si confronta il kernel in esecuzione, non i pacchetti installati.
        let (external, mut images): (Vec<&Package>, Vec<&Package>) = inv.packages.iter().filter(|p| self.is_kernel_image(p)).partition(|p| self.third_party(inv, p));
        let k = &inv.kernel_info;
        // dpkg: il nome dell'immagine porta `uname -r`, indizio più forte della sola versione
        let by_name = |p: &Package| self.scheme == Scheme::Dpkg && !k.running.is_empty() && image_release(&p.name) == Some(k.running.as_str());
        let is_running = |p: &Package| by_name(p) || (!k.package_version.is_empty() && p.version == k.package_version);
        // Kernel di terzi in esecuzione (o nessun altro installato): quelli della distribuzione
        // fermi su disco non dicono nulla sul rischio.
        report.kernel_external = !external.is_empty() && (images.is_empty() || external.iter().any(|p| is_running(p)));
        if report.kernel_external {
            images.clear();
        }
        let mut kernel_keys: BTreeSet<String> = match self.scheme {
            Scheme::Dpkg => ["linux".to_string()].into(),
            Scheme::Rpm => ["kernel".to_string()].into(),
            Scheme::Apk => BTreeSet::new(),
        };
        for img in &images {
            kernel_keys.extend(self.kernel_candidates(img));
        }
        // A parità di versione vince il nome minore: il risultato non dipende dall'ordine dell'inventario.
        let newest_of = |a: &&Package, b: &&Package| self.scheme.cmp(&a.version, &b.version).then_with(|| b.name.cmp(&a.name));
        let running = images
            .iter()
            .copied()
            .filter(|p| is_running(p))
            .min_by_key(|p| (!by_name(p), p.name.as_str()));
        let (run_img, unknown) = match running {
            Some(p) => (Some(p), false),
            None => (images.iter().copied().max_by(|a, b| newest_of(a, b)), !images.is_empty()),
        };
        report.kernel_running_unknown = unknown;
        if let Some(img) = run_img
            && let Some((key, entries)) = self.kernel_key(img)
        {
            // l'installata più recente fra le immagini dello stesso ramo (stessa chiave risolta)
            let newest = images
                .iter()
                .filter(|p| self.kernel_key(p).is_some_and(|(k, _)| k == key))
                .max_by(|a, b| newest_of(a, b))
                .map_or_else(|| img.version.clone(), |p| p.version.clone());
            for e in entries.iter().filter(|e| self.vulnerable(&img.version, e)) {
                let m = self.make(key, vec![img.name.clone()], img.version.clone(), e, is_exposed(key), true);
                if !unknown && e.fixed.is_some() && !self.vulnerable(&newest, e) {
                    report.reboot_pending.push(m);
                } else {
                    report.matches.push(m);
                }
            }
        }

        // Tutti gli altri pacchetti, raggruppati per chiave dell'indice.
        let mut by_key: BTreeMap<&str, Vec<(&str, String)>> = BTreeMap::new();
        for p in &inv.packages {
            if self.is_kernel_image(p) || self.kernel_related(p, &kernel_keys) {
                continue;
            }
            let (key, version) = self.key_of(p);
            if self.third_party(inv, p) {
                report.external.insert(key.to_string());
                continue;
            }
            by_key.entry(key).or_default().push((p.name.as_str(), version));
        }
        for (key, installed) in by_key {
            let Some(entries) = self.packages.get(key) else { continue };
            for e in entries {
                let mut hit: Vec<&(&str, String)> = installed.iter().filter(|(_, v)| self.vulnerable(v, e)).collect();
                if hit.is_empty() {
                    continue;
                }
                hit.sort_by(|a, b| self.scheme.cmp(&a.1, &b.1).then(a.0.cmp(b.0)));
                let mut binaries: Vec<String> = hit.iter().map(|(n, _)| n.to_string()).collect();
                binaries.sort();
                binaries.dedup();
                report.matches.push(self.make(key, binaries, hit[0].1.clone(), e, is_exposed(key), false));
            }
        }

        report.matches = best_per_cve(std::mem::take(&mut report.matches));
        // una CVE che resta vulnerabile per un'altra voce non si chiude col riavvio
        let open: BTreeSet<(String, String)> = report.matches.iter().map(|m| (m.id.clone(), m.package.clone())).collect();
        report.reboot_pending = best_per_cve(std::mem::take(&mut report.reboot_pending)).into_iter().filter(|m| !open.contains(&(m.id.clone(), m.package.clone()))).collect();
        Ok(report)
    }
}

/// Un riscontro per (CVE, chiave), il più prioritario (più voci possono nominare la stessa CVE
/// con gravità o rami diversi), poi in ordine: priorità e EPSS decrescenti, id, pacchetto.
fn best_per_cve(list: Vec<CveMatch>) -> Vec<CveMatch> {
    let mut best: BTreeMap<(String, String), CveMatch> = BTreeMap::new();
    for m in list {
        match best.entry((m.id.clone(), m.package.clone())) {
            Entry_::Vacant(v) => {
                v.insert(m);
            }
            Entry_::Occupied(mut o) if (m.priority, m.epss) > (o.get().priority, o.get().epss) => {
                o.insert(m);
            }
            Entry_::Occupied(_) => {}
        }
    }
    let mut out: Vec<CveMatch> = best.into_values().collect();
    out.sort_by_key(|m| (Reverse(m.priority), Reverse(m.epss), m.id.clone(), m.package.clone()));
    out
}

/// `linux-image-[unsigned-]<release>` → `<release>`.
fn image_release(name: &str) -> Option<&str> {
    name.strip_prefix("linux-image-").map(|r| r.strip_prefix("unsigned-").unwrap_or(r))
}

/// Priorità calcolata: KEV prima di tutto, poi la gravità (critical 4 … low 1, altro 0), un
/// livello in più se il pacchetto è esposto su tutte le interfacce.
pub fn priority(kev: bool, severity: &str, exposed: bool) -> u8 {
    if kev {
        return 10;
    }
    let sev = match severity.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" | "important" => 3,
        "medium" | "moderate" => 2,
        "low" => 1,
        _ => 0,
    };
    sev + u8::from(exposed)
}
