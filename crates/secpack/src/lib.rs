//! Compilatore del pacchetto dati di sicurezza ("secpack", `docs/SECPACK-FORMAT.md`): legge i
//! dump OSV delle distribuzioni, CISA KEV ed EPSS da una cartella, li riduce per rilascio e
//! scrive manifest firmato e file `files/<sha256>.gz`. Niente rete: lo scaricamento è a parte
//! (`docs/SECURITY-ANALYSIS-DESIGN.md` §3.4), così lo stesso codice gira sui test offline, in
//! locale e nella futura Lambda.
//!
//! Cartella d'ingresso:
//!
//! ```text
//! osv/<Ecosistema>/all.zip     dump OSV (`Debian`, `Ubuntu`), oppure
//! osv/<Ecosistema>/*.json      record sciolti (fixture dei test)
//! kev.json                     catalogo CISA KEV
//! epss.csv.gz | epss.csv       punteggi EPSS del giorno
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use ed25519_dalek::{Signer, SigningKey};
use opskey_secscan::cve::{CveInfo, Entry, KeyBy, ReleaseDb, Scheme, release_file};
use opskey_secscan::lifecycle::{self, Cycle, Lifecycle, Limit, Product};
use opskey_secscan::pack::{self, FORMAT, FileEntry, Manifest, SIGN_LABEL, hex};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub type Res<T> = Result<T, String>;

/// Validità del pacchetto: `expires_at = generated_at + 30 giorni` (SECPACK-FORMAT).
pub const VALIDITY_SECS: u64 = 30 * 24 * 3600;
/// Lunghezza massima del sommario di una CVE, in caratteri.
pub const SUMMARY_CHARS: usize = 160;

/// Un rilascio coperto: chiave del client, cartella OSV ed ecosistema dentro i record.
#[derive(Debug, Clone, Copy)]
pub struct Release {
    pub key: &'static str,
    pub osv: &'static str,
    pub ecosystem: &'static str,
}

/// Rilasci compilati. Nomi degli ecosistemi verificati sui dump del 22-12-2026 (OSV non ha più
/// cartelle per rilascio: il rilascio sta in `affected[].package.ecosystem`). Ubuntu Pro/ESM
/// (`Ubuntu:Pro:24.04:LTS`…) resta fuori: vedi S14.
pub const RELEASES: &[Release] = &[
    Release { key: "debian-12", osv: "Debian", ecosystem: "Debian:12" },
    Release { key: "debian-13", osv: "Debian", ecosystem: "Debian:13" },
    Release { key: "ubuntu-22.04", osv: "Ubuntu", ecosystem: "Ubuntu:22.04:LTS" },
    Release { key: "ubuntu-24.04", osv: "Ubuntu", ecosystem: "Ubuntu:24.04:LTS" },
];

/// Licenza e nome mostrato della fonte OSV di una distribuzione (`vulnfeeds/DATA_LICENSE.md`
/// di osv.dev per Debian, `LICENSE` di canonical/ubuntu-security-notices per Ubuntu).
fn osv_source(osv: &str) -> (&'static str, &'static str) {
    match osv {
        "Debian" => ("OSV Debian", "CC-BY-4.0"),
        _ => ("OSV Ubuntu", "CC-BY-SA-4.0"),
    }
}

// --- record OSV: solo i campi usati, il resto si ignora ---

#[derive(Deserialize)]
struct Osv {
    id: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    published: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    related: Vec<String>,
    #[serde(default)]
    severity: Vec<Severity>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Deserialize)]
struct Severity {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    score: String,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    ecosystem_specific: Option<EcoSpecific>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default)]
struct EcoSpecific {
    /// Debian: urgenza del security tracker per il rilascio.
    urgency: Option<String>,
    /// Ubuntu: priorità per il singolo pacchetto, prevale su quella della CVE.
    ubuntu_priority: Option<String>,
}

/// Avvisi delle distribuzioni: danno solo `adv` alle voci delle CVE.
fn is_advisory(id: &str) -> bool {
    ["DSA-", "DLA-", "DTSA-", "USN-"].iter().any(|p| id.starts_with(p))
}

/// `DEBIAN-CVE-…`, `UBUNTU-CVE-…` → `CVE-…`.
fn cve_id(id: &str) -> &str {
    id.strip_prefix("DEBIAN-").or_else(|| id.strip_prefix("UBUNTU-")).unwrap_or(id)
}

/// Gravità di una voce: `None` = trascurabile per la distribuzione, non si scrive.
fn severity(osv: &str, rec: &Osv, es: &EcoSpecific) -> Option<(String, Option<String>)> {
    let cvss = || rec.severity.iter().find(|s| s.kind == "CVSS_V3").and_then(|s| cvss3_band(&s.score)).unwrap_or("").to_string();
    if osv == "Debian" {
        let u = es.urgency.as_deref().unwrap_or("").trim_end_matches('*').to_ascii_lowercase();
        return match u.as_str() {
            "unimportant" => None,
            "low" | "medium" | "high" => Some((u, None)),
            // pacchetto senza supporto di sicurezza nel rilascio: si segnala, con la gravità CVSS
            "end-of-life" => Some((cvss(), Some("end-of-life".into()))),
            // "not yet assigned" (la maggioranza) o assente: CVSS del record
            _ => Some((cvss(), None)),
        };
    }
    let p = es.ubuntu_priority.clone().or_else(|| rec.severity.iter().find(|s| s.kind == "Ubuntu").map(|s| s.score.clone())).unwrap_or_default().to_ascii_lowercase();
    match p.as_str() {
        "negligible" => None,
        "low" | "medium" | "high" | "critical" => Some((p, None)),
        _ => Some((cvss(), None)),
    }
}

/// Fascia di gravità del punteggio base CVSS 3.x (specifica FIRST 3.1, §7.1 e §5).
/// `None` se il vettore non è leggibile.
pub fn cvss3_band(vector: &str) -> Option<&'static str> {
    let m: HashMap<&str, &str> = vector.split('/').filter_map(|p| p.split_once(':')).collect();
    let changed = *m.get("S")? == "C";
    let cia = |k| match m.get(k) {
        Some(&"H") => Some(0.56),
        Some(&"L") => Some(0.22),
        Some(&"N") => Some(0.0),
        _ => None,
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * f64::powi(iss - 0.02, 15) } else { 6.42 * iss };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let expl = 8.22 * av * ac * pr * ui;
    let score = if impact <= 0.0 {
        0.0
    } else if changed {
        roundup(f64::min(1.08 * (impact + expl), 10.0))
    } else {
        roundup(f64::min(impact + expl, 10.0))
    };
    Some(match score {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => "",
    })
}

/// Arrotondamento per eccesso a un decimale della specifica 3.1 (Appendice A).
fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 { i as f64 / 100_000.0 } else { ((i / 10_000) + 1) as f64 / 10.0 }
}

/// `(introduced, fixed)`: `None` = da sempre / nessuna correzione.
type Interval = (Option<String>, Option<String>);

/// Intervalli `[introduced, fixed)` di un `affected`, come nelle voci del formato.
/// Ritorna anche quanti eventi non sono gestiti (`last_affected`, `limit`, intervalli non
/// `ECOSYSTEM`): il chiamante li conta e li segnala.
fn intervals(ranges: &[Range]) -> (Vec<Interval>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for r in ranges {
        if r.kind != "ECOSYSTEM" {
            skipped += 1;
            continue;
        }
        let mut open: Option<String> = None;
        for ev in &r.events {
            if let Some(i) = ev.get("introduced") {
                if let Some(prev) = open.replace(i.clone()) {
                    out.push((Some(prev), None));
                }
            } else if let Some(f) = ev.get("fixed") {
                if let Some(i) = open.take() {
                    out.push((Some(i), Some(f.clone())));
                }
            } else {
                skipped += 1;
            }
        }
        if let Some(i) = open {
            out.push((Some(i), None));
        }
    }
    // `introduced: "0"` = da sempre: nel formato si omette; `fixed` "0" o uguale = non affetto
    let out = out
        .into_iter()
        .filter(|(i, f)| f.as_deref() != Some("0") && (f.is_none() || f != i))
        .map(|(i, f)| (i.filter(|v| v != "0"), f))
        .collect();
    (out, skipped)
}

#[derive(Default)]
struct RelState {
    packages: BTreeMap<String, BTreeSet<EntryKey>>,
    cves: BTreeMap<String, CveInfo>,
    /// (pacchetto, CVE, versione corretta) → avviso, dagli avvisi DSA/DLA/USN.
    adv: HashMap<(String, String, String), String>,
}

/// Voce ordinabile, per togliere i doppioni (più record OSV per la stessa CVE).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EntryKey {
    id: String,
    introduced: Option<String>,
    fixed: Option<String>,
    sev: String,
    note: Option<String>,
}

/// Stato della compilazione: KEV, EPSS e voci per rilascio.
#[derive(Default)]
pub struct Builder {
    kev: HashSet<String>,
    epss: HashMap<String, u16>,
    rels: BTreeMap<&'static str, RelState>,
    /// Eventi o intervalli OSV non gestiti, per l'avviso finale.
    pub skipped_events: usize,
}

impl Builder {
    fn add(&mut self, osv: &str, rec: Osv) {
        if rec.withdrawn.is_some() || rec.id.starts_with("LSN-") {
            return;
        }
        let advisory = is_advisory(&rec.id);
        for a in &rec.affected {
            let Some(p) = &a.package else { continue };
            let Some(rel) = RELEASES.iter().find(|r| r.osv == osv && r.ecosystem == p.ecosystem) else { continue };
            let (ivs, skipped) = intervals(&a.ranges);
            self.skipped_events += skipped;
            let st = self.rels.entry(rel.key).or_default();
            if advisory {
                let cves = rec.upstream.iter().chain(&rec.aliases).chain(&rec.related).map(|x| cve_id(x)).filter(|x| x.starts_with("CVE-"));
                for cve in cves {
                    for f in ivs.iter().filter_map(|(_, f)| f.as_ref()) {
                        let k = (p.name.clone(), cve.to_string(), f.clone());
                        // più avvisi per la stessa correzione: il nome minore, indipendente dall'ordine dei record
                        st.adv.entry(k).and_modify(|v| *v = v.clone().min(rec.id.clone())).or_insert_with(|| rec.id.clone());
                    }
                }
                continue;
            }
            let es = a.ecosystem_specific.as_ref().map_or_else(EcoSpecific::default, |e| EcoSpecific { urgency: e.urgency.clone(), ubuntu_priority: e.ubuntu_priority.clone() });
            let Some((sev, note)) = severity(osv, &rec, &es) else { continue };
            if ivs.is_empty() {
                continue;
            }
            let id = cve_id(&rec.id).to_string();
            let set = st.packages.entry(p.name.clone()).or_default();
            for (introduced, fixed) in ivs {
                set.insert(EntryKey { id: id.clone(), introduced, fixed, sev: sev.clone(), note: note.clone() });
            }
            st.cves.entry(id).or_insert_with(|| CveInfo { summary: summary(&rec), published: rec.published.chars().take(10).collect(), ..Default::default() });
        }
    }

    /// Legge tutti i record OSV della cartella `osv/<osv>` (zip o JSON sciolti).
    /// `false` se la cartella non c'è.
    pub fn read_osv(&mut self, input: &Path, osv: &str) -> Res<bool> {
        let dir = input.join("osv").join(osv);
        let zip_path = dir.join("all.zip");
        if zip_path.is_file() {
            let f = fs::File::open(&zip_path).map_err(|e| format!("{}: {e}", zip_path.display()))?;
            let mut z = zip::ZipArchive::new(f).map_err(|e| format!("{}: {e}", zip_path.display()))?;
            let mut buf = Vec::new();
            for i in 0..z.len() {
                let mut file = z.by_index(i).map_err(|e| format!("{}: {e}", zip_path.display()))?;
                let name = file.name().map_err(|e| format!("{}: {e}", zip_path.display()))?.to_string();
                if !name.ends_with(".json") {
                    continue;
                }
                buf.clear();
                file.read_to_end(&mut buf).map_err(|e| format!("{name}: {e}"))?;
                self.add(osv, serde_json::from_slice(&buf).map_err(|e| format!("{name}: {e}"))?);
            }
            return Ok(true);
        }
        if !dir.is_dir() {
            return Ok(false);
        }
        let mut names: Vec<PathBuf> = fs::read_dir(&dir).map_err(|e| e.to_string())?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "json")).collect();
        names.sort();
        for p in names {
            let b = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            self.add(osv, serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?);
        }
        Ok(true)
    }

    /// `kev.json` di CISA: l'insieme dei `cveID`.
    pub fn read_kev(&mut self, bytes: &[u8]) -> Res<()> {
        #[derive(Deserialize)]
        struct Kev {
            vulnerabilities: Vec<KevItem>,
        }
        #[derive(Deserialize)]
        struct KevItem {
            #[serde(rename = "cveID")]
            cve_id: String,
        }
        let k: Kev = serde_json::from_slice(bytes).map_err(|e| format!("kev.json: {e}"))?;
        if k.vulnerabilities.is_empty() {
            return Err("kev.json: catalogo vuoto".into());
        }
        self.kev = k.vulnerabilities.into_iter().map(|v| v.cve_id).collect();
        Ok(())
    }

    /// CSV EPSS (`cve,epss,percentile`, righe `#` di commento): EPSS in millesimi.
    pub fn read_epss(&mut self, text: &str) -> Res<()> {
        for line in text.lines() {
            let mut it = line.split(',');
            let (Some(cve), Some(p)) = (it.next(), it.next()) else { continue };
            if !cve.starts_with("CVE-") {
                continue; // commento `#model_version…` e intestazione
            }
            let p: f64 = p.trim().parse().map_err(|_| format!("epss: valore non valido: {line}"))?;
            self.epss.insert(cve.to_string(), (p.clamp(0.0, 1.0) * 1000.0).round() as u16);
        }
        if self.epss.is_empty() {
            return Err("epss: nessun punteggio".into());
        }
        Ok(())
    }

    /// File di rilascio finali, con avvisi, KEV ed EPSS fusi.
    pub fn finish(self) -> Vec<ReleaseDb> {
        let mut out = Vec::new();
        for rel in RELEASES {
            let Some(st) = self.rels.get(rel.key) else { continue };
            if st.packages.is_empty() {
                continue;
            }
            let packages: BTreeMap<String, Vec<Entry>> = st
                .packages
                .iter()
                .map(|(pkg, set)| {
                    let list = set
                        .iter()
                        .map(|k| Entry {
                            adv: k.fixed.as_ref().and_then(|f| st.adv.get(&(pkg.clone(), k.id.clone(), f.clone())).cloned()),
                            id: k.id.clone(),
                            introduced: k.introduced.clone(),
                            fixed: k.fixed.clone(),
                            sev: k.sev.clone(),
                            note: k.note.clone(),
                        })
                        .collect();
                    (pkg.clone(), list)
                })
                .collect();
            let cves = st
                .cves
                .iter()
                .map(|(id, c)| (id.clone(), CveInfo { kev: self.kev.contains(id), epss: self.epss.get(id).copied().unwrap_or(0), ..c.clone() }))
                .collect();
            out.push(ReleaseDb {
                format: FORMAT,
                release: rel.key.into(),
                ecosystem: rel.ecosystem.into(),
                scheme: Scheme::Dpkg,
                by: KeyBy::Source,
                vendors: vec![],
                // `suffix` non si scrive: su Debian e Ubuntu le versioni originali del rilascio
                // non hanno `deb12`/`ubuntu0.24.04`, e sono proprio quelle vulnerabili.
                suffix: None,
                packages,
                cves,
                seq: 0,
            });
        }
        out
    }
}

/// Sommario di al più [`SUMMARY_CHARS`] caratteri, spazi compressi.
fn summary(rec: &Osv) -> String {
    let text = if rec.details.trim().is_empty() { &rec.summary } else { &rec.details };
    let one: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= SUMMARY_CHARS {
        return one;
    }
    let cut: String = one.chars().take(SUMMARY_CHARS - 1).collect();
    format!("{}…", cut.trim_end())
}

/// Opzioni di [`build`].
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// `generated_at` (secondi Unix).
    pub now: u64,
    /// `seq` del manifest; `None` = `now`, crescente a ogni compilazione.
    pub seq: Option<u64>,
    /// Solo questi rilasci (chiavi di [`RELEASES`]); vuoto = tutti quelli con dati.
    pub releases: Vec<String>,
}

/// Misure di un file di rilascio scritto.
#[derive(Debug, Clone)]
pub struct Written {
    pub release: String,
    pub packages: usize,
    pub entries: usize,
    pub cves: usize,
    pub json_bytes: usize,
    pub gz_bytes: usize,
}

/// Compila la cartella `input` e scrive il pacchetto firmato in `out`
/// (`manifest.json`, `manifest.sig`, `files/<sha256>.gz`).
pub fn build(input: &Path, out: &Path, key: &SigningKey, opts: &Options) -> Res<(Manifest, Vec<Written>)> {
    let mut b = Builder::default();
    let kev_path = input.join("kev.json");
    b.read_kev(&fs::read(&kev_path).map_err(|e| format!("{}: {e}", kev_path.display()))?)?;
    let (epss_text, epss_path) = read_epss(input)?;
    b.read_epss(&epss_text)?;

    let mut sources = Vec::new();
    let osvs: BTreeSet<&str> = RELEASES.iter().filter(|r| opts.releases.is_empty() || opts.releases.iter().any(|k| k == r.key)).map(|r| r.osv).collect();
    for osv in osvs {
        if b.read_osv(input, osv)? {
            let (name, license) = osv_source(osv);
            sources.push(pack::Source { name: name.into(), license: license.into(), url: "https://osv.dev".into(), fetched_at: mtime(&input.join("osv").join(osv)) });
        }
    }
    sources.push(pack::Source { name: "CISA KEV".into(), license: "CC0-1.0".into(), url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog".into(), fetched_at: mtime(&kev_path) });
    sources.push(pack::Source { name: "FIRST EPSS".into(), license: "FIRST EPSS".into(), url: "https://www.first.org/epss/".into(), fetched_at: mtime(&epss_path) });

    let skipped = b.skipped_events;
    let dbs: Vec<ReleaseDb> = b.finish().into_iter().filter(|d| opts.releases.is_empty() || opts.releases.contains(&d.release)).collect();
    if dbs.is_empty() {
        return Err("nessun rilascio con dati: mancano i dump OSV in osv/<Ecosistema>/".into());
    }
    if skipped > 0 {
        eprintln!("avviso: {skipped} eventi o intervalli OSV non gestiti (last_affected, limit, non ECOSYSTEM)");
    }

    let files_dir = out.join("files");
    fs::create_dir_all(&files_dir).map_err(|e| format!("{}: {e}", files_dir.display()))?;
    let mut entries = Vec::new();
    let mut written = Vec::new();
    let mut put = |name: String, json: &[u8]| -> Res<usize> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(json).map_err(|e| e.to_string())?;
        let gz = enc.finish().map_err(|e| e.to_string())?;
        if gz.len() > pack::MAX_FILE || json.len() > pack::MAX_INFLATED {
            return Err(format!("{name}: {} byte compressi, {} decompressi: oltre i limiti del formato", gz.len(), json.len()));
        }
        let sha = hex(&Sha256::digest(&gz));
        fs::write(files_dir.join(format!("{sha}.gz")), &gz).map_err(|e| e.to_string())?;
        entries.push(FileEntry { name, sha256: sha, size: gz.len() as u64 });
        Ok(gz.len())
    };
    // ciclo di vita: facoltativo, i client vecchi ignorano il file e quelli nuovi senza file usano la tabella inclusa
    let eol_dir = input.join("eol");
    if eol_dir.is_dir() {
        let lc = read_lifecycle(&eol_dir)?;
        if !lc.products.is_empty() {
            let json = serde_json::to_vec(&lc).map_err(|e| e.to_string())?;
            // il client rilegge con le sue regole
            Lifecycle::parse(&json).map_err(|e| format!("lifecycle non valido: {e}"))?;
            put(lifecycle::FILE.into(), &json)?;
            sources.push(pack::Source { name: "endoflife.date".into(), license: "MIT".into(), url: "https://endoflife.date".into(), fetched_at: mtime(&eol_dir) });
        }
    }
    for db in &dbs {
        let json = serde_json::to_vec(db).map_err(|e| e.to_string())?;
        let gz_len = put(release_file(&db.release), &json)?;
        written.push(Written {
            release: db.release.clone(),
            packages: db.packages.len(),
            entries: db.packages.values().map(Vec::len).sum(),
            cves: db.cves.len(),
            json_bytes: json.len(),
            gz_bytes: gz_len,
        });
    }
    let manifest = Manifest {
        format: FORMAT,
        seq: opts.seq.unwrap_or(opts.now),
        generated_at: opts.now,
        expires_at: opts.now + VALIDITY_SECS,
        min_engine: pack::ENGINE,
        files: entries,
        sources,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    // il client rilegge con le sue regole: un manifest che non passerebbe non si pubblica
    pack::parse_manifest(&bytes).map_err(|e| format!("manifest non valido: {e}"))?;
    let sig = key.sign(&[SIGN_LABEL, &bytes].concat());
    fs::write(out.join("manifest.json"), &bytes).map_err(|e| e.to_string())?;
    fs::write(out.join("manifest.sig"), sig.to_bytes()).map_err(|e| e.to_string())?;
    Ok((manifest, written))
}

/// Legge `eol/<prodotto>.json` (risposte di `https://endoflife.date/api/<prodotto>.json`) per i
/// prodotti di [`lifecycle::PRODUCTS`]; un prodotto senza file manca dal pacchetto.
pub fn read_lifecycle(dir: &Path) -> Res<Lifecycle> {
    let mut lc = Lifecycle { format: lifecycle::FORMAT, ..Default::default() };
    for (id, name, slug) in lifecycle::PRODUCTS {
        let path = dir.join(format!("{slug}.json"));
        if !path.is_file() {
            continue;
        }
        let cycles = endoflife_cycles(&fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?).map_err(|e| format!("{}: {e}", path.display()))?;
        lc.products.insert((*id).into(), Product { name: (*name).into(), slug: (*slug).into(), cycles });
    }
    Ok(lc)
}

/// Rami di una risposta di endoflife.date, dal più recente. `support` e `eol` possono essere
/// una data o un booleano; il ramo può essere un numero.
pub fn endoflife_cycles(json: &[u8]) -> Res<Vec<Cycle>> {
    let list: Vec<serde_json::Value> = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let limit = |v: Option<&serde_json::Value>| match v {
        Some(serde_json::Value::String(d)) if lifecycle::valid_date(d) => Some(Limit::Date(d.clone())),
        Some(serde_json::Value::Bool(b)) => Some(Limit::Flag(*b)),
        _ => None,
    };
    let mut out = Vec::new();
    for c in &list {
        let cycle = match c.get("cycle") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => continue,
        };
        // senza data di fine il ramo non si valuta: meglio sconosciuto che "supportato"
        let Some(eol) = limit(c.get("eol")) else { continue };
        let latest = c.get("latest").and_then(|v| v.as_str()).unwrap_or("").chars().take(40).collect();
        out.push(Cycle { cycle: cycle.chars().take(40).collect(), support: limit(c.get("support")), eol, latest });
    }
    out.sort_by(|a, b| lifecycle::numbers(&b.cycle).cmp(&lifecycle::numbers(&a.cycle)).then_with(|| a.cycle.cmp(&b.cycle)));
    Ok(out)
}

fn read_epss(input: &Path) -> Res<(String, PathBuf)> {
    let gz = input.join("epss.csv.gz");
    if gz.is_file() {
        let mut s = String::new();
        flate2::read::GzDecoder::new(fs::File::open(&gz).map_err(|e| e.to_string())?).read_to_string(&mut s).map_err(|e| format!("{}: {e}", gz.display()))?;
        return Ok((s, gz));
    }
    let csv = input.join("epss.csv");
    Ok((fs::read_to_string(&csv).map_err(|e| format!("{}: {e}", csv.display()))?, csv))
}

/// Data di modifica del file (o di `all.zip` dentro la cartella) in RFC 3339, come ora di
/// scaricamento; vuota se non si legge.
fn mtime(p: &Path) -> String {
    let p = if p.is_dir() && p.join("all.zip").is_file() { p.join("all.zip") } else { p.to_path_buf() };
    fs::metadata(&p).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or_else(String::new, |d| rfc3339(d.as_secs()))
}

/// Secondi Unix → `AAAA-MM-GGThh:mm:ssZ` (algoritmo dei giorni civili di H. Hinnant).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Chiave di firma da 64 cifre esadecimali (il seme Ed25519 di 32 byte).
pub fn signing_key_from_hex(text: &str) -> Res<SigningKey> {
    let text = zeroize::Zeroizing::new(text.trim().to_string());
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("chiave di firma: servono 64 cifre esadecimali".into());
    }
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| "chiave di firma: cifre non esadecimali".to_string())?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss3_bande() {
        // punteggi del calcolatore FIRST: 8.1, 9.8, 10.0, 5.3, 3.3, 0
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some("high"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some("critical"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some("critical"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"), Some("medium"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"), Some("low"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(""));
        // 6.4 → medium al confine con S:C; 7.0 esatto → high
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"), Some("medium"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"), Some("high"));
        assert_eq!(cvss3_band("CVSS:3.1/AV:X/AC:L"), None);
    }

    #[test]
    fn intervalli() {
        let r = |ev: &[(&str, &str)]| Range { kind: "ECOSYSTEM".into(), events: ev.iter().map(|(k, v)| BTreeMap::from([(k.to_string(), v.to_string())])).collect() };
        let (iv, s) = intervals(&[r(&[("introduced", "0"), ("fixed", "1.2-1")])]);
        assert_eq!((iv, s), (vec![(None, Some("1.2-1".into()))], 0));
        let (iv, _) = intervals(&[r(&[("introduced", "1.0"), ("fixed", "1.2"), ("introduced", "2.0")])]);
        assert_eq!(iv, vec![(Some("1.0".into()), Some("1.2".into())), (Some("2.0".into()), None)]);
        // fixed "0": non affetto, si toglie; last_affected contato come non gestito
        let (iv, s) = intervals(&[r(&[("introduced", "0"), ("fixed", "0")]), r(&[("introduced", "0"), ("last_affected", "3")])]);
        assert_eq!((iv, s), (vec![(None, None)], 1));
    }

    #[test]
    fn date() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_797_908_400), "2026-12-22T03:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn sommario_troncato() {
        let rec: Osv = serde_json::from_str(&format!(r#"{{"id":"x","details":"{}"}}"#, "à ".repeat(200))).unwrap();
        let s = summary(&rec);
        assert_eq!(s.chars().count(), SUMMARY_CHARS);
        assert!(s.ends_with('…'));
    }
}
