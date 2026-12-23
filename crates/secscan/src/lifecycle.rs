//! Ciclo di vita dei prodotti (date di fine supporto, ultima versione per ramo): file
//! `lifecycle` del pacchetto dati, compilato da endoflife.date (`docs/SECPACK-FORMAT.md`), o la
//! tabella inclusa `data/eol.json` quando il pacchetto non c'è o non ha quel file.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::pack::{Manifest, PackError, inflate};

/// Versione del formato del file `lifecycle`.
pub const FORMAT: u32 = 1;
/// Nome del file nel manifest.
pub const FILE: &str = "lifecycle";
/// Prodotti compilati da endoflife.date: id dell'inventario, nome mostrato, prodotto sul sito.
/// Java manca di proposito: `java -version` non dice di quale distribuzione di OpenJDK si tratta
/// e le date cambiano molto fra fornitori.
pub const PRODUCTS: &[(&str, &str, &str)] = &[
    ("os:debian", "Debian", "debian"),
    ("os:ubuntu", "Ubuntu", "ubuntu"),
    ("os:rhel", "Red Hat Enterprise Linux", "rhel"),
    ("os:almalinux", "AlmaLinux", "almalinux"),
    ("os:rocky", "Rocky Linux", "rocky-linux"),
    ("os:centos", "CentOS", "centos"),
    ("os:alpine", "Alpine Linux", "alpine-linux"),
    ("kernel", "Kernel Linux", "linux"),
    ("nginx", "nginx", "nginx"),
    ("apache", "Apache HTTP Server", "apache-http-server"),
    ("haproxy", "HAProxy", "haproxy"),
    ("traefik", "Traefik", "traefik"),
    ("caddy", "Caddy", "caddy"),
    ("php", "PHP", "php"),
    ("node", "Node.js", "nodejs"),
    ("python", "Python", "python"),
    ("dotnet", ".NET", "dotnet"),
    ("go", "Go", "go"),
    ("mysql", "MySQL", "mysql"),
    ("mariadb", "MariaDB", "mariadb"),
    ("postgres", "PostgreSQL", "postgresql"),
    ("redis", "Redis", "redis"),
    ("mongod", "MongoDB", "mongodb"),
    ("rabbitmq", "RabbitMQ", "rabbitmq"),
    ("elasticsearch", "Elasticsearch", "elasticsearch"),
    ("docker", "Docker Engine", "docker-engine"),
    ("containerd", "containerd", "containerd"),
    ("podman", "Podman", "podman"),
    ("kubectl", "Kubernetes", "kubernetes"),
    ("openssl", "OpenSSL", "openssl"),
];

/// Giorni prima della fine supporto da cui un ramo è "in scadenza".
pub const ENDING_DAYS: u64 = 180;

/// Contenuto (decompresso) del file `lifecycle`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Lifecycle {
    pub format: u32,
    /// Per id di prodotto dell'inventario (`php`, `os:debian`…).
    pub products: BTreeMap<String, Product>,
    /// Da dove vengono i dati: `secpack` o `builtin`. Non è nel file.
    #[serde(skip)]
    pub origin: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Product {
    pub name: String,
    /// Prodotto su endoflife.date, solo informativo.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub slug: String,
    /// Dal ramo più recente al più vecchio.
    pub cycles: Vec<Cycle>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cycle {
    pub cycle: String,
    /// Fine del supporto attivo (correzioni non di sicurezza); assente = non distinto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support: Option<Limit>,
    /// Fine degli aggiornamenti di sicurezza.
    pub eol: Limit,
    /// Ultima versione del ramo; vuota se non nota.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub latest: String,
}

/// Una data `AAAA-MM-GG`, oppure `true` (già finito, data non nota) / `false` (nessuna fine
/// annunciata): come endoflife.date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Limit {
    Date(String),
    Flag(bool),
}

/// Stato di supporto alla data data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Supported,
    /// Finisce entro [`ENDING_DAYS`].
    Ending,
    Eol,
    Unknown,
}

impl Limit {
    /// Stato a `today`, con `soon` = `today` + [`ENDING_DAYS`] (date `AAAA-MM-GG`).
    pub fn state(&self, today: &str, soon: &str) -> State {
        match self {
            Limit::Flag(true) => State::Eol,
            Limit::Flag(false) => State::Supported,
            Limit::Date(d) if d.as_str() < today => State::Eol,
            Limit::Date(d) if d.as_str() <= soon => State::Ending,
            Limit::Date(_) => State::Supported,
        }
    }

    pub fn date(&self) -> Option<&str> {
        match self {
            Limit::Date(d) => Some(d),
            Limit::Flag(_) => None,
        }
    }
}

/// `AAAA-MM-GG` con sole cifre.
pub fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() })
}

/// Cicli candidati dal primo numero del testo: `"18.04.6 LTS"` → `["18.04", "18"]`.
pub fn cycles(version: &str) -> Vec<String> {
    let Some(start) = version.find(|c: char| c.is_ascii_digit()) else { return Vec::new() };
    let rest = &version[start..];
    let major: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let minor: String = rest[major.len()..].strip_prefix('.').map(|r| r.chars().take_while(char::is_ascii_digit).collect()).unwrap_or_default();
    let mut out = Vec::new();
    if !minor.is_empty() {
        out.push(format!("{major}.{minor}"));
    }
    out.push(major);
    out
}

/// Numeri di una versione (`"v20.11.0"` → `[20, 11, 0]`), dal primo numero fino al primo carattere
/// che non è cifra o punto; per confrontare versioni upstream.
pub fn numbers(version: &str) -> Vec<u64> {
    let Some(start) = version.find(|c: char| c.is_ascii_digit()) else { return Vec::new() };
    let rest = &version[start..];
    let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
    rest[..end].split('.').map_while(|n| n.parse().ok()).collect()
}

impl Lifecycle {
    /// Interpreta il JSON decompresso e ne controlla le date.
    pub fn parse(json: &[u8]) -> Result<Self, PackError> {
        let lc: Self = serde_json::from_slice(json).map_err(|e| PackError::Malformed(e.to_string()))?;
        if lc.format != FORMAT {
            return Err(PackError::Unsupported { format: lc.format, min_engine: 0 });
        }
        let bad = |l: &Limit| matches!(l, Limit::Date(d) if !valid_date(d));
        for (id, p) in &lc.products {
            if let Some(c) = p.cycles.iter().find(|c| c.cycle.is_empty() || bad(&c.eol) || c.support.as_ref().is_some_and(bad)) {
                return Err(PackError::Malformed(format!("ciclo non valido in {id}: {:?}", c.cycle)));
            }
        }
        Ok(Lifecycle { origin: "secpack", ..lc })
    }

    /// Verifica hash e dimensione contro il manifest (già verificato), decomprime e interpreta.
    pub fn load(manifest: &Manifest, gz: &[u8]) -> Result<Self, PackError> {
        manifest.verify_file(FILE, gz)?;
        Self::parse(&inflate(gz)?)
    }

    /// Tabella inclusa (`data/eol.json`): solo la data di fine supporto per ramo.
    pub fn builtin() -> &'static Lifecycle {
        static LC: OnceLock<Lifecycle> = OnceLock::new();
        LC.get_or_init(|| {
            let products = crate::rules::eol_table()
                .iter()
                .map(|e| {
                    let mut cycles: Vec<Cycle> = e.cycles.iter().map(|(c, d)| Cycle { cycle: c.clone(), support: None, eol: Limit::Date(d.clone()), latest: String::new() }).collect();
                    cycles.sort_by_key(|c| std::cmp::Reverse(numbers(&c.cycle)));
                    (e.product.clone(), Product { name: e.name.clone(), slug: String::new(), cycles })
                })
                .collect();
            Lifecycle { format: FORMAT, products, origin: "builtin" }
        })
    }

    /// Prodotto e ramo di `version`, se noti.
    pub fn find(&self, product: &str, version: &str) -> Option<(&Product, &Cycle)> {
        let p = self.products.get(product)?;
        cycles(version).iter().find_map(|c| p.cycles.iter().find(|x| &x.cycle == c)).map(|c| (p, c))
    }
}

impl Product {
    /// Ramo più recente ancora supportato a `today` (il primo dell'elenco non finito).
    pub fn newest_supported(&self, today: &str) -> Option<&Cycle> {
        self.cycles.iter().find(|c| c.eol.state(today, today) != State::Eol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_stati_e_versioni() {
        assert!(valid_date("2026-12-31") && !valid_date("2026-1-31") && !valid_date("31-12-2026"));
        let d = Limit::Date("2027-03-01".into());
        assert_eq!(d.state("2026-12-24", "2027-06-22"), State::Ending);
        assert_eq!(d.state("2026-01-01", "2026-06-30"), State::Supported);
        assert_eq!(d.state("2027-03-02", "2027-08-29"), State::Eol);
        assert_eq!(Limit::Flag(true).state("2026-12-24", "2027-06-22"), State::Eol);
        assert_eq!(numbers("v20.11.0"), [20, 11, 0]);
        assert_eq!(numbers("OpenSSH_9.2p1"), [9, 2]);
        assert_eq!(cycles("3.9.18"), ["3.9", "3"]);
    }

    #[test]
    fn tabella_inclusa_e_file_del_pacchetto() {
        let b = Lifecycle::builtin();
        assert_eq!(b.origin, "builtin");
        let (_, c) = b.find("python", "3.12.3").unwrap();
        assert_eq!(c.cycle, "3.12");
        // dal più recente
        assert!(numbers(&b.products["php"].cycles[0].cycle) > numbers(&b.products["php"].cycles[1].cycle));

        let json = br#"{"format":1,"products":{"php":{"name":"PHP","slug":"php","cycles":[
            {"cycle":"8.4","support":"2026-12-31","eol":"2028-12-31","latest":"8.4.29"},
            {"cycle":"8.0","eol":true,"latest":"8.0.30"}]}}}"#;
        let lc = Lifecycle::parse(json).unwrap();
        assert_eq!(lc.origin, "secpack");
        assert_eq!(lc.products["php"].newest_supported("2026-12-24").unwrap().cycle, "8.4");
        assert!(Lifecycle::parse(br#"{"format":1,"products":{"x":{"name":"X","cycles":[{"cycle":"1","eol":"2026/01/01"}]}}}"#).is_err());
        assert!(Lifecycle::parse(br#"{"format":2,"products":{}}"#).is_err());
    }
}
