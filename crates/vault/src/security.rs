//! Regole di sicurezza locali sull'inventario di una scansione: nessuna AI,
//! nessuna rete. Il risultato va nel [`SecurityReport`] insieme agli alert AI.

use crate::model::{Alert, AlertCategory, ServerInventory, Severity};

/// Porte di servizi che non dovrebbero mai ascoltare su tutte le interfacce.
const DATA_PORTS: &[(u16, &str)] = &[
    (3306, "MySQL/MariaDB"),
    (5432, "PostgreSQL"),
    (6379, "Redis"),
    (27017, "MongoDB"),
    (9200, "Elasticsearch"),
    (5672, "RabbitMQ"),
    (15672, "RabbitMQ management"),
    (11211, "Memcached"),
];

/// shortcut: tabella minima di rilasci sicuramente fuori supporto (dicembre 2026),
/// confronto solo su major.minor; va aggiornata a mano quando un rilascio va in EOL.
/// (id componente o "os:<distro>", versione massima EOL inclusa, severità)
const EOL: &[(&str, (u32, u32), Severity)] = &[
    ("os:ubuntu", (18, 4), Severity::High),
    ("os:debian", (10, 99), Severity::High),
    ("os:centos", (8, 99), Severity::High),
    ("php", (8, 0), Severity::High),
    ("php-fpm", (8, 0), Severity::High),
    ("node", (17, 99), Severity::Warning),
    ("python", (3, 7), Severity::Warning),
    ("mysql", (5, 99), Severity::Warning),
];

fn wildcard(addr: &str) -> bool {
    matches!(addr, "0.0.0.0" | "::" | "*" | "")
}

/// Primo "major.minor" nel testo (`"8.0.30"` → (8, 0), `"Debian GNU/Linux 10 (buster)"` → (10, 0)).
fn major_minor(s: &str) -> Option<(u32, u32)> {
    let start = s.find(|c: char| c.is_ascii_digit())?;
    let mut it = s[start..].split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let rest = &s[start..].trim_start_matches(|c: char| c.is_ascii_digit());
    let minor = rest.strip_prefix('.').and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

fn pct(s: &str) -> u32 {
    s.trim_end_matches('%').trim().parse().unwrap_or(0)
}

fn alert(id: String, severity: Severity, category: AlertCategory, title: String, detail: String, remediation: &str) -> Alert {
    Alert { id, severity, category, title, detail, remediation: remediation.into(), source: "rule".into(), ..Default::default() }
}

/// Alert deterministici: porte di dati e API Docker esposte, SSH su tutte le
/// interfacce, rilasci fuori supporto (tabella [`EOL`]), disco e RAM ≥ 90%.
pub fn security_rules(inv: &ServerInventory) -> Vec<Alert> {
    let mut out = Vec::new();
    // componente che possiede la porta: servizio dell'host o container che la pubblica
    let owner = |port: u16| {
        inv.components
            .iter()
            .find(|c| c.ports.contains(&port))
            .map(|c| c.id.clone())
            .or_else(|| inv.containers.iter().find(|c| c.ports.contains(&format!(":{port}->"))).map(|c| c.id.clone()))
    };
    let mut seen = std::collections::HashSet::new();
    for p in inv.ports.iter().filter(|p| wildcard(&p.addr)) {
        if !seen.insert(p.port) {
            continue; // 0.0.0.0 e :: della stessa porta
        }
        let bind = if p.addr.is_empty() { "*".to_string() } else { p.addr.clone() };
        let mut a = if let Some((_, name)) = DATA_PORTS.iter().find(|(port, _)| *port == p.port) {
            alert(
                format!("rule:exposed:{}", p.port),
                Severity::Critical,
                AlertCategory::Exposure,
                format!("{name} in ascolto su tutte le interfacce ({bind}:{})", p.port),
                "Un archivio dati raggiungibile da ogni interfaccia è esposto a scansioni e attacchi se il firewall non lo filtra.".into(),
                "Limita il bind a 127.0.0.1 o alla rete privata e filtra la porta nel firewall.",
            )
        } else if p.port == 2375 {
            alert(
                "rule:exposed:2375".into(),
                Severity::Critical,
                AlertCategory::Exposure,
                format!("API Docker senza TLS su {bind}:2375"),
                "L'API Docker in chiaro dà il controllo completo dell'host a chi la raggiunge.".into(),
                "Disattiva il listener TCP o usa TLS con certificati client (porta 2376) e firewall.",
            )
        } else if p.port == 22 {
            alert(
                "rule:exposed:22".into(),
                Severity::Info,
                AlertCategory::Hardening,
                format!("SSH in ascolto su tutte le interfacce ({bind}:22)"),
                "Normale per l'accesso remoto, ma esposto a tentativi di accesso.".into(),
                "Solo chiavi (PasswordAuthentication no), niente login root, fail2ban o accesso via VPN.",
            )
        } else {
            continue;
        };
        a.port = Some(p.port);
        a.component = owner(p.port);
        out.push(a);
    }

    let os = inv.os.to_lowercase();
    let os_key = ["ubuntu", "debian", "centos"].into_iter().find(|d| os.contains(d)).map(|d| format!("os:{d}"));
    let checks = os_key.iter().map(|k| (k.as_str(), inv.os.as_str(), None)).chain(inv.components.iter().map(|c| (c.id.as_str(), c.version.as_str(), Some(c))));
    for (key, version, comp) in checks {
        let Some(&(_, max, severity)) = EOL.iter().find(|(k, ..)| *k == key) else { continue };
        let Some(v) = major_minor(version).filter(|v| *v <= max) else { continue };
        let name = comp.map_or(inv.os.as_str(), |c| c.name.as_str());
        let mut a = alert(
            format!("rule:eol:{key}"),
            severity,
            AlertCategory::Version,
            format!("{name} {}.{} fuori supporto", v.0, v.1),
            format!("La versione rilevata ({version}) non riceve più aggiornamenti di sicurezza."),
            "Pianifica l'aggiornamento a una versione supportata.",
        );
        a.component = comp.map(|c| c.id.clone());
        out.push(a);
    }

    for d in inv.disks.iter().filter(|d| pct(&d.use_pct) >= 90) {
        out.push(alert(
            format!("rule:disk:{}", d.mount),
            Severity::Warning,
            AlertCategory::Resources,
            format!("Disco {} al {}", d.mount, d.use_pct),
            format!("{} usati su {}.", d.used, d.size),
            "Libera spazio (log, immagini Docker, backup) o amplia il volume.",
        ));
    }
    if inv.mem_total_mb > 0 && inv.mem_used_mb * 100 / inv.mem_total_mb >= 90 {
        out.push(alert(
            "rule:ram".into(),
            Severity::Warning,
            AlertCategory::Resources,
            format!("RAM al {}%", inv.mem_used_mb * 100 / inv.mem_total_mb),
            format!("{} MB usati su {} MB al momento della scansione.", inv.mem_used_mb, inv.mem_total_mb),
            "Verifica i processi più pesanti o aumenta la memoria.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, Container, Disk, ListenPort};

    fn port(port: u16, addr: &str) -> ListenPort {
        ListenPort { port, addr: addr.into(), process: String::new() }
    }

    #[test]
    fn versions() {
        assert_eq!(major_minor("8.0.30"), Some((8, 0)));
        assert_eq!(major_minor("Debian GNU/Linux 10 (buster)"), Some((10, 0)));
        assert_eq!(major_minor("Ubuntu 18.04.6 LTS"), Some((18, 4)));
        assert_eq!(major_minor("v16.20.2"), Some((16, 20)));
        assert_eq!(major_minor("n/d"), None);
    }

    #[test]
    fn rules() {
        let inv = ServerInventory {
            os: "Ubuntu 18.04.6 LTS".into(),
            mem_total_mb: 1000,
            mem_used_mb: 950,
            disks: vec![Disk { mount: "/".into(), use_pct: "93%".into(), ..Default::default() }, Disk { mount: "/boot".into(), use_pct: "40%".into(), ..Default::default() }],
            ports: vec![port(6379, "0.0.0.0"), port(6379, "::"), port(5432, "127.0.0.1"), port(22, "*"), port(2375, "::"), port(3306, "0.0.0.0"), port(8080, "0.0.0.0")],
            components: vec![
                Component { id: "redis".into(), name: "Redis".into(), version: "6.0.16".into(), ports: vec![6379], ..Default::default() },
                Component { id: "php".into(), name: "PHP".into(), version: "8.0.30".into(), ..Default::default() },
                Component { id: "node".into(), name: "Node.js".into(), version: "v20.11.0".into(), ..Default::default() },
                Component { id: "mysql".into(), name: "MySQL".into(), version: "10.11.6".into(), ..Default::default() },
            ],
            containers: vec![Container { id: "ct:db".into(), ports: "0.0.0.0:3306->3306/tcp".into(), ..Default::default() }],
            ..Default::default()
        };
        let a = security_rules(&inv);
        let get = |id: &str| a.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("manca {id}"));
        assert_eq!(a.iter().filter(|x| x.id == "rule:exposed:6379").count(), 1, "0.0.0.0 e :: insieme");
        assert_eq!((get("rule:exposed:6379").severity, get("rule:exposed:6379").component.as_deref()), (Severity::Critical, Some("redis")));
        assert_eq!(get("rule:exposed:3306").component.as_deref(), Some("ct:db"));
        assert_eq!(get("rule:exposed:2375").severity, Severity::Critical);
        assert_eq!(get("rule:exposed:22").severity, Severity::Info);
        assert!(!a.iter().any(|x| x.id == "rule:exposed:5432" || x.id == "rule:exposed:8080"), "loopback e porte generiche: niente");
        assert_eq!(get("rule:eol:os:ubuntu").severity, Severity::High);
        assert_eq!(get("rule:eol:php").component.as_deref(), Some("php"));
        assert!(!a.iter().any(|x| x.id == "rule:eol:node" || x.id == "rule:eol:mysql"), "Node 20 e MariaDB 10 sono supportati");
        assert_eq!(get("rule:disk:/").category, AlertCategory::Resources);
        assert!(!a.iter().any(|x| x.id == "rule:disk:/boot"));
        assert_eq!(get("rule:ram").severity, Severity::Warning);
        assert!(a.iter().all(|x| x.source == "rule"));
        assert!(security_rules(&ServerInventory { os: "Debian GNU/Linux 12 (bookworm)".into(), ..Default::default() }).is_empty());
    }
}
