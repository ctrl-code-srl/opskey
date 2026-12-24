//! Scheda per componente (schema in `docs/component-card.schema.json`): provenienza, ramo,
//! stato di supporto, ultima versione, CVE note e azione consigliata. Deterministica: stessi
//! inventario, registro, dati di ciclo di vita e data → stessa scheda.
//!
//! La regola che conta: un componente installato dal repository ufficiale della distribuzione
//! segue il supporto della distribuzione (che fa i backport), non quello del progetto; uno di
//! terzi segue il progetto.

use serde::Serialize;

use opskey_vault::{Component, Fact, FindingStatus, Package, SecurityRegister, ServerInventory};

use crate::engine::date;
use crate::lifecycle::{ENDING_DAYS, Lifecycle, State, numbers};

/// Prefisso dei fatti con l'origine apt di un pacchetto (`origin.<pacchetto>`): valore = origini
/// (`o=` del Release) che offrono la versione installata, separate da virgola; assente = in
/// nessun repository configurato; sconosciuto = non raccolto.
pub const ORIGIN_FACT: &str = "origin.";

/// Pacchetti che forniscono un componente, nell'ordine in cui cercarli (`*` = qualsiasi
/// sequenza). Gli stessi nomi dpkg sono nella sonda `aptorigin` di `scan.rs` (test lì).
#[rustfmt::skip]
pub const PACKAGES: &[(&str, &[&str])] = &[
    ("nginx", &["nginx", "nginx-core"]),
    ("apache", &["apache2", "httpd"]),
    ("haproxy", &["haproxy"]),
    ("caddy", &["caddy"]),
    ("php-fpm", &["php*-fpm"]),
    ("php", &["php*-cli", "php*-fpm", "php*-common"]),
    ("node", &["nodejs"]),
    ("python", &["python3", "python3.*-minimal", "python3.*"]),
    ("java", &["openjdk*-jre-headless", "java-*-openjdk-headless"]),
    ("mysql", &["mariadb-server*", "mysql*-server*", "MariaDB-server"]),
    ("postgres", &["postgresql-1*", "postgresql*-server", "postgresql"]),
    ("redis", &["redis-server", "redis"]),
    ("mongod", &["mongodb*-server", "mongodb-org-server"]),
    ("rabbitmq", &["rabbitmq-server"]),
    ("elasticsearch", &["elasticsearch"]),
    ("docker", &["docker-ce", "docker.io", "moby-engine", "docker"]),
    ("containerd", &["containerd.io", "containerd"]),
    ("podman", &["podman"]),
    ("openssh", &["openssh-server"]),
    ("openssl", &["openssl"]),
    ("certbot", &["certbot"]),
    ("fail2ban", &["fail2ban"]),
    ("netbird", &["netbird"]),
    ("wireguard", &["wireguard-tools"]),
];

/// Vendor rpm delle distribuzioni (in minuscolo, per contenimento). EPEL ha vendor
/// "Fedora Project": su RHEL e derivate conta come distribuzione (limite noto).
const RPM_VENDORS: &[&str] = &["red hat", "almalinux", "rocky enterprise software foundation", "centos", "fedora project", "oracle america", "amazon", "suse", "opensuse"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Repository ufficiale della distribuzione (con backport).
    Distro,
    /// Repository terzi, binario fuori dal gestore pacchetti.
    External,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provenance {
    pub kind: Origin,
    /// Il dato da cui si ricava, in italiano.
    pub evidence: String,
}

fn prov(kind: Origin, evidence: impl Into<String>) -> Provenance {
    Provenance { kind, evidence: evidence.into() }
}

/// `*` = qualsiasi sequenza (anche vuota); il resto è letterale.
fn glob(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((pre, rest)) => s.strip_prefix(pre).is_some_and(|tail| (0..=tail.len()).any(|i| tail.is_char_boundary(i) && glob(rest, &tail[i..]))),
    }
}

fn manager(inv: &ServerInventory) -> Option<String> {
    match inv.fact("packages") {
        Fact::Value(m) => Some(m),
        _ => None,
    }
}

/// Origine apt ufficiale: Debian (anche Backports) e Ubuntu (anche ESM), non i PPA.
fn official_apt(origin: &str) -> bool {
    matches!(origin, "Debian" | "Debian Backports") || origin.starts_with("Ubuntu")
}

/// Il formato della versione tradisce un repository terzo.
fn third_party_version(v: &str) -> Option<Provenance> {
    if v.contains("deb.sury.org") || (v.contains("+0~") && v.contains(".gbp")) {
        Some(prov(Origin::External, format!("versione {v} nel formato di packages.sury.org")))
    } else if v.contains("~ppa") || v.contains("+ppa") || v.contains("nodesource") {
        Some(prov(Origin::External, format!("versione {v} di un repository terzo")))
    } else {
        None
    }
}

/// Pacchetto che ha l'aspetto di una build della distribuzione: aggiornamenti Debian
/// (`+deb12u1`), Ubuntu (`3ubuntu1`, `~22.04`) e immagini del kernel (versione senza suffisso).
/// Serve perché i repository tengono solo l'ultima versione: proprio il pacchetto da aggiornare
/// non è più in nessuno.
fn distro_build(p: &Package) -> bool {
    let digit = |s: &str| s.starts_with(|c: char| c.is_ascii_digit());
    let v = p.version.as_str();
    p.name.starts_with("linux-image-")
        || v.match_indices("ubuntu").any(|(i, _)| v[..i].ends_with(|c: char| c.is_ascii_digit()))
        || v.split(['+', '~']).skip(1).any(|t| {
            let debian = t.strip_prefix("deb").filter(|r| digit(r)).is_some_and(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()).strip_prefix('u').is_some_and(digit));
            let ubuntu = t.split_once('.').is_some_and(|(y, m)| y.len() == 2 && y.bytes().all(|b| b.is_ascii_digit()) && (m.starts_with("04") || m.starts_with("10")));
            debian || ubuntu
        })
}

/// Provenienza di un pacchetto installato.
pub fn package_provenance(inv: &ServerInventory, p: &Package) -> Provenance {
    match manager(inv).as_deref() {
        Some("dpkg") => match inv.fact(&format!("{ORIGIN_FACT}{}", p.name)) {
            Fact::Value(list) if list.split(',').any(official_apt) => prov(Origin::Distro, format!("apt: origine {list}")),
            Fact::Value(list) => prov(Origin::External, format!("apt: origine {list}")),
            Fact::Absent => third_party_version(&p.version).unwrap_or_else(|| {
                if distro_build(p) {
                    prov(Origin::Unknown, "apt: versione della distribuzione non più offerta dai repository configurati")
                } else {
                    prov(Origin::External, "apt: la versione installata non è in nessun repository configurato")
                }
            }),
            Fact::Unknown => third_party_version(&p.version).unwrap_or_else(|| prov(Origin::Unknown, "origine apt non raccolta (scansione precedente o apt-cache assente)")),
        },
        Some("rpm") if p.vendor.is_empty() => prov(Origin::Unknown, "rpm senza vendor"),
        Some("rpm") => {
            let v = p.vendor.to_lowercase();
            let kind = if RPM_VENDORS.iter().any(|x| v.contains(x)) { Origin::Distro } else { Origin::External };
            prov(kind, format!("vendor rpm: {}", p.vendor))
        }
        Some(m) => prov(Origin::Unknown, format!("{m}: origine del pacchetto non verificata")),
        None => prov(Origin::Unknown, "elenco dei pacchetti non disponibile"),
    }
}

/// Pacchetto che fornisce il componente `id`, se installato.
pub fn package_of<'a>(inv: &'a ServerInventory, id: &str) -> Option<&'a Package> {
    let (_, pats) = PACKAGES.iter().find(|(c, _)| *c == id)?;
    pats.iter().find_map(|pat| inv.packages.iter().find(|p| glob(pat, &p.name)))
}

/// Versione upstream di una versione di pacchetto: senza epoca.
fn upstream(v: &str) -> &str {
    match v.split_once(':') {
        Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => v,
    }
}

fn same_upstream(a: &str, b: &str) -> bool {
    let (x, y) = (numbers(a), numbers(upstream(b)));
    !x.is_empty() && !y.is_empty() && (x.starts_with(&y) || y.starts_with(&x))
}

/// Provenienza di un componente dell'inventario e il pacchetto che lo fornisce.
pub fn provenance<'a>(inv: &'a ServerInventory, c: &Component) -> (Provenance, Option<&'a Package>) {
    let pkg = package_of(inv, &c.id);
    let p = match (c.source.as_str(), pkg) {
        ("binary", Some(p)) if !same_upstream(&c.version, &p.version) => prov(Origin::External, format!("binario {} diverso dal pacchetto {} {}", c.version, p.name, p.version)),
        (_, Some(p)) => package_provenance(inv, p),
        ("binary", None) if manager(inv).is_some() => prov(Origin::External, format!("binario {} non installato dal gestore pacchetti", c.version)),
        (_, None) => prov(Origin::Unknown, "nessun pacchetto installato corrispondente"),
    };
    (p, pkg)
}

/// Pacchetto del kernel in esecuzione.
fn kernel_package(inv: &ServerInventory) -> Option<&Package> {
    let k = &inv.kernel_info;
    let image = |p: &&Package| p.name.strip_prefix("linux-image-").is_some_and(|r| r.strip_prefix("unsigned-").unwrap_or(r) == k.running);
    inv.packages.iter().find(image).or_else(|| {
        (!k.package_version.is_empty()).then(|| inv.packages.iter().find(|p| p.version == k.package_version && (p.name.starts_with("kernel") || p.name.starts_with("linux-")))).flatten()
    })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sheet {
    /// Fonte dei dati di ciclo di vita: `secpack` (endoflife.date) o `builtin` (`data/eol.json`).
    pub lifecycle: &'static str,
    /// Data di riferimento `AAAA-MM-GG`.
    pub date: String,
    pub components: Vec<Card>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Card {
    pub id: String,
    pub name: String,
    /// Vuota se non rilevata.
    pub version: String,
    pub package: Option<PackageRef>,
    pub provenance: Provenance,
    /// Prodotto upstream e ramo della versione, se noti.
    pub product: String,
    pub branch: Option<String>,
    pub support: Support,
    pub latest_in_branch: Option<String>,
    pub latest_branch: Option<String>,
    pub cves: Cves,
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageRef {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Support {
    /// `distribution`: segue la distribuzione; `upstream`: il progetto; `none`: non valutabile.
    pub basis: &'static str,
    /// Prodotto e ramo valutati (es. `os:debian` `12`, oppure `php` `8.3`).
    pub product: String,
    pub cycle: Option<String>,
    pub state: State,
    /// Fine degli aggiornamenti di sicurezza; `None` = nessuna data (nessuna fine annunciata o
    /// ramo non noto).
    pub until: Option<String>,
    /// Fine del supporto attivo, se distinta.
    pub active_until: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Cves {
    /// CVE del registro (con correzione o in KEV) sul pacchetto della distribuzione.
    Counted { count: u32, fixed: Option<String>, findings: Vec<String> },
    /// Mai "nessuna CVE": per questa provenienza i dati non ci sono.
    NotCovered { reason: String },
    /// Dati CVE non disponibili (pacchetto dati assente, analisi non eseguita…).
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Action {
    /// `update_package`, `plan_distro_upgrade`, `update_to`, `switch_branch`, `check_origin`.
    pub kind: &'static str,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

fn action(kind: &'static str, text: String, target: Option<String>) -> Action {
    Action { kind, text, target }
}

/// Prodotto del ciclo di vita del componente.
pub fn product_of(inv: &ServerInventory, id: &str) -> String {
    match id {
        "php-fpm" => "php".into(),
        "mysql" if inv.packages.iter().any(|p| p.name.to_lowercase().starts_with("mariadb")) => "mariadb".into(),
        _ => id.into(),
    }
}

/// Prodotto `os:<id>` e ramo della distribuzione.
pub fn os_cycle(inv: &ServerInventory) -> Option<(String, String)> {
    let id = inv.os_release.id.trim().to_lowercase();
    let ver = if inv.os_release.version_id.is_empty() { &inv.os } else { &inv.os_release.version_id };
    let id = if id.is_empty() {
        let os = inv.os.to_lowercase();
        ["ubuntu", "debian", "centos", "almalinux", "rocky", "alpine"].into_iter().find(|k| os.contains(k))?.to_string()
    } else {
        id
    };
    Some((format!("os:{id}"), ver.clone()))
}

/// Supporto della distribuzione installata.
pub fn distro_support(inv: &ServerInventory, lc: &Lifecycle, today: &str, soon: &str) -> Support {
    let Some((product, version)) = os_cycle(inv) else {
        return Support { basis: "distribution", product: String::new(), cycle: None, state: State::Unknown, until: None, active_until: None };
    };
    match lc.find(&product, &version) {
        Some((_, c)) => Support {
            basis: "distribution",
            product,
            cycle: Some(c.cycle.clone()),
            state: c.eol.state(today, soon),
            until: c.eol.date().map(str::to_string),
            active_until: c.support.as_ref().and_then(|s| s.date()).map(str::to_string),
        },
        None => Support { basis: "distribution", product, cycle: None, state: State::Unknown, until: None, active_until: None },
    }
}

/// Schede dei componenti dell'inventario, più OpenSSL e kernel se rilevati; esclusi i processi
/// non riconosciuti (`proc:*`), che non hanno versione.
pub fn sheet(inv: &ServerInventory, reg: Option<&SecurityRegister>, lc: &Lifecycle, now: u64) -> Sheet {
    let (today, soon) = (date(now), date(now + ENDING_DAYS * 86_400));
    let distro = distro_support(inv, lc, &today, &soon);
    let mut list: Vec<(Component, Provenance, Option<&Package>)> = inv
        .components
        .iter()
        .filter(|c| !c.id.starts_with("proc:"))
        .map(|c| {
            let (p, pkg) = provenance(inv, c);
            (c.clone(), p, pkg)
        })
        .collect();
    if let Some(p) = package_of(inv, "openssl") {
        let c = Component { id: "openssl".into(), name: "OpenSSL".into(), version: numbers(upstream(&p.version)).iter().map(u64::to_string).collect::<Vec<_>>().join("."), kind: "security".into(), source: "package".into(), ..Default::default() };
        list.push((c, package_provenance(inv, p), Some(p)));
    }
    if !inv.kernel_info.running.is_empty() {
        let c = Component { id: "kernel".into(), name: "Kernel Linux".into(), version: inv.kernel_info.running.clone(), kind: "system".into(), source: "running".into(), ..Default::default() };
        let pkg = kernel_package(inv);
        let p = pkg.map_or_else(|| prov(Origin::Unknown, "kernel in esecuzione non trovato fra i pacchetti"), |p| package_provenance(inv, p));
        list.push((c, p, pkg));
    }
    let components = list.into_iter().map(|(c, p, pkg)| card(inv, reg, lc, &c, p, pkg, &distro, &today, &soon)).collect();
    Sheet { lifecycle: lc.origin, date: today, components }
}

#[allow(clippy::too_many_arguments)]
fn card(inv: &ServerInventory, reg: Option<&SecurityRegister>, lc: &Lifecycle, c: &Component, p: Provenance, pkg: Option<&Package>, distro: &Support, today: &str, soon: &str) -> Card {
    let product = product_of(inv, &c.id);
    let found = lc.find(&product, &c.version);
    let newest = lc.products.get(&product).and_then(|x| x.newest_supported(today));
    let upstream_support = match found {
        Some((_, cy)) => Support {
            basis: "upstream",
            product: product.clone(),
            cycle: Some(cy.cycle.clone()),
            state: cy.eol.state(today, soon),
            until: cy.eol.date().map(str::to_string),
            active_until: cy.support.as_ref().and_then(|s| s.date()).map(str::to_string),
        },
        None => Support { basis: "upstream", product: product.clone(), cycle: None, state: State::Unknown, until: None, active_until: None },
    };
    let support = match p.kind {
        Origin::Distro => distro.clone(),
        Origin::External => upstream_support,
        Origin::Unknown => Support { basis: "none", ..upstream_support },
    };
    let latest_in_branch = found.map(|(_, cy)| cy.latest.clone()).filter(|l| !l.is_empty());
    let cves = cves(reg, &p, pkg, c.id == "kernel");
    let mut actions = Vec::new();
    match p.kind {
        Origin::Distro => {
            let os = format!("{} {}", support.product.trim_start_matches("os:"), support.cycle.clone().unwrap_or_default());
            let until = support.until.clone().unwrap_or_else(|| "data non nota".into());
            if support.state == State::Eol {
                actions.push(action("plan_distro_upgrade", format!("La distribuzione ({os}) è fuori supporto dal {until}: pianifica l'aggiornamento della distribuzione"), None));
            }
            if let (Cves::Counted { fixed: Some(f), .. }, Some(pk)) = (&cves, pkg) {
                actions.push(action("update_package", format!("Aggiorna il pacchetto {} (correzione in {f})", pk.name), Some(f.clone())));
            }
            if support.state == State::Ending {
                actions.push(action("plan_distro_upgrade", format!("Il supporto della distribuzione ({os}) termina il {until}: pianifica l'aggiornamento della distribuzione"), None));
            }
        }
        Origin::External => {
            let cycle = support.cycle.clone().unwrap_or_default();
            let target = newest.filter(|n| n.cycle != cycle).map(|n| n.cycle.clone());
            match (support.state, &target) {
                (State::Eol, Some(t)) => actions.push(action("switch_branch", format!("Il ramo {cycle} è fuori supporto dal {}: passa al ramo {t}", support.until.clone().unwrap_or_else(|| "data non nota".into())), Some(t.clone()))),
                (State::Ending, Some(t)) => actions.push(action("switch_branch", format!("Il ramo {cycle} esce dal supporto il {}: pianifica il passaggio al ramo {t}", support.until.clone().unwrap_or_default()), Some(t.clone()))),
                _ => {}
            }
            if let Some(l) = &latest_in_branch
                && support.state != State::Eol
                && !numbers(&c.version).is_empty()
                && numbers(&c.version) < numbers(l)
            {
                actions.push(action("update_to", format!("Aggiorna a {l}, ultima versione del ramo {cycle}"), Some(l.clone())));
            }
        }
        Origin::Unknown => actions.push(action("check_origin", format!("Verifica da dove è installato ({})", p.evidence), None)),
    }
    Card {
        id: c.id.clone(),
        name: c.name.clone(),
        version: c.version.clone(),
        package: pkg.map(|p| PackageRef { name: p.name.clone(), version: p.version.clone() }),
        provenance: p,
        product,
        branch: found.map(|(_, cy)| cy.cycle.clone()),
        support,
        latest_in_branch,
        latest_branch: lc.products.get(&product_of(inv, &c.id)).and_then(|x| x.cycles.first()).map(|cy| cy.cycle.clone()),
        cves,
        actions,
    }
}

/// CVE note dal registro: solo per i pacchetti della distribuzione, gli unici coperti dal
/// pacchetto dati.
fn cves(reg: Option<&SecurityRegister>, p: &Provenance, pkg: Option<&Package>, kernel: bool) -> Cves {
    match p.kind {
        Origin::External => return Cves::NotCovered { reason: "componente di terzi: le sue CVE non sono coperte dal pacchetto dati (solo pacchetti della distribuzione)".into() },
        Origin::Unknown => return Cves::NotCovered { reason: "provenienza non determinata: CVE non attribuibili".into() },
        Origin::Distro => {}
    }
    let Some(r) = reg else { return Cves::Unavailable { reason: "analisi di sicurezza mai eseguita".into() } };
    let Some(eval) = &r.cve else { return Cves::Unavailable { reason: "analisi CVE mai eseguita".into() } };
    if !eval.reason.is_empty() {
        return Cves::Unavailable { reason: eval.reason.clone() };
    }
    let Some(pkg) = pkg else { return Cves::Unavailable { reason: "pacchetto non identificato".into() } };
    let keys = [format!("cve-pkg:{}", if pkg.source.is_empty() { &pkg.name } else { &pkg.source }), format!("cve-pkg:{}", pkg.name)];
    let (mut count, mut fixed, mut findings) = (0, None::<String>, Vec::new());
    for (id, s) in &r.findings {
        let Some(cf) = &s.cve else { continue };
        let ours = if kernel { cf.kernel } else { !cf.kernel && keys.contains(id) };
        if ours && matches!(s.status, FindingStatus::Open | FindingStatus::Accepted) {
            count += cf.total;
            fixed = fixed.or_else(|| cf.fixed.clone());
            findings.push(id.clone());
        }
    }
    Cves::Counted { count, fixed, findings }
}

#[cfg(test)]
#[path = "component_tests.rs"]
mod tests;
