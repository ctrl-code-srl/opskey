use super::*;
use crate::lifecycle::cycles;
use crate::rules::{EXAMPLE_NOW, Example, builtin, parse_files};
use opskey_vault::{Component, ContainerSecurity, Disk, ListenPort};

fn example_inventory(ex: &Example) -> ServerInventory {
    let v = if ex.inventory.is_null() { serde_json::json!({}) } else { ex.inventory.clone() };
    let mut inv: ServerInventory = serde_json::from_value(v).expect("inventario dell'esempio");
    for (k, v) in &ex.facts {
        inv.facts.insert(k.clone(), v.clone().map_or(Fact::Absent, Fact::Value));
    }
    inv
}

#[test]
fn builtin_rules_are_valid_and_about_forty() {
    let rules = builtin();
    assert!(rules.len() >= 40, "{} regole", rules.len());
    assert!(rules.windows(2).all(|w| w[0].id < w[1].id), "ordinate e uniche");
}

#[test]
fn every_rule_example_holds() {
    for r in builtin() {
        for (i, ex) in r.examples.iter().enumerate() {
            let (got, findings) = evaluate_rule(r, &example_inventory(ex), ex.now.unwrap_or(EXAMPLE_NOW));
            assert_eq!(got, ex.expect, "{} esempio {i}", r.id);
            for f in &findings {
                assert!(!f.title.contains('{') && !f.detail.contains('{'), "{}: segnaposto non risolto in «{}» / «{}»", r.id, f.title, f.detail);
                assert!(f.id == r.id || f.id.starts_with(&format!("{}:", r.id)), "{}", f.id);
                assert_eq!(f.evidence.fingerprint.len(), 16);
            }
        }
    }
}

#[test]
fn invalid_rule_files_are_rejected() {
    let rule = |id: &str, examples: &str| format!(r#"[{{"id":"{id}","rev":1,"severity":"info","category":"config","when":{{"fact":"a","op":"eq","value":"1"}},"title":"t","detail":"d","remediation":"r","examples":{examples}}}]"#);
    let both = r#"[{"facts":{"a":"1"},"expect":"fail"},{"facts":{"a":"2"},"expect":"pass"}]"#;
    assert!(parse_files(&[("x.json", &rule("x.ok", both))]).is_ok());
    assert!(parse_files(&[("x.json", &rule("x.ok", r#"[{"facts":{"a":"1"},"expect":"fail"}]"#))]).unwrap_err().contains("Pass"));
    assert!(parse_files(&[("x.json", &rule("Senza punto", both))]).unwrap_err().contains("id non valido"));
    assert!(parse_files(&[("x.json", &rule("x.ok", both)), ("y.json", &rule("x.ok", both))]).unwrap_err().contains("duplicato"));
    let bad_op = rule("x.ok", both).replace(r#""op":"eq","value":"1""#, r#""op":"in","value":"1""#);
    assert!(parse_files(&[("x.json", &bad_op)]).unwrap_err().contains("lista"));
}

#[test]
fn dates_and_cycles() {
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(date(EXAMPLE_NOW), "2026-12-01");
    assert_eq!(date(951_782_400), "2000-02-29");
    assert_eq!(cycles("Ubuntu 18.04.6 LTS"), ["18.04", "18"]);
    assert_eq!(cycles("Debian GNU/Linux 10 (buster)"), ["10"]);
    assert_eq!(cycles("v16.20.2"), ["16.20", "16"]);
    assert!(cycles("n/d").is_empty());
}

fn port(port: u16, addr: &str) -> ListenPort {
    ListenPort { port, addr: addr.into(), process: String::new() }
}

/// Inventario con molti riscontri: base del golden e dei test di determinismo.
fn rich() -> ServerInventory {
    let mut inv = ServerInventory {
        os: "Ubuntu 18.04.6 LTS".into(),
        mem_total_mb: 1000,
        mem_used_mb: 950,
        disks: vec![Disk { mount: "/".into(), use_pct: "93%".into(), used: "19G".into(), size: "20G".into(), ..Default::default() }, Disk { mount: "/boot".into(), use_pct: "40%".into(), ..Default::default() }],
        ports: vec![port(6379, "0.0.0.0"), port(6379, "::"), port(5432, "127.0.0.1"), port(22, "*"), port(2375, "::"), port(3306, "0.0.0.0"), port(8080, "0.0.0.0")],
        udp_ports: vec![ListenPort { port: 161, addr: "0.0.0.0".into(), process: "snmpd".into() }],
        components: vec![
            Component { id: "redis".into(), name: "Redis".into(), version: "6.0.16".into(), ports: vec![6379], ..Default::default() },
            Component { id: "php".into(), name: "PHP".into(), version: "8.0.30".into(), ..Default::default() },
            Component { id: "node".into(), name: "Node.js".into(), version: "v20.11.0".into(), ..Default::default() },
            Component { id: "mysql".into(), name: "MySQL / MariaDB".into(), version: "10.11.6".into(), ..Default::default() },
        ],
        containers: vec![
            Container { id: "ct:db".into(), name: "db".into(), ports: "0.0.0.0:3306->3306/tcp".into(), security: Some(ContainerSecurity { user: "999".into(), mounts: vec!["/srv/db".into()], network_mode: "bridge".into(), ..Default::default() }), ..Default::default() },
            Container { id: "ct:traefik".into(), name: "traefik".into(), security: Some(ContainerSecurity { privileged: true, network_mode: "host".into(), mounts: vec!["/var/run/docker.sock".into(), "/etc/".into()], ..Default::default() }), ..Default::default() },
        ],
        ..Default::default()
    };
    for (k, v) in [("sshd.source", "effective"), ("sshd.permitrootlogin", "yes"), ("sshd.passwordauthentication", "yes"), ("sshd.maxauthtries", "6"), ("firewall.active", "no"), ("accounts.uid0", "2"), ("accounts.login", "root,www-data"), ("sysctl.kernel.randomize_va_space", "2"), ("user.uid", "1000"), ("docker", "ok")] {
        inv.facts.insert(k.into(), Fact::Value(v.into()));
    }
    inv.facts.insert("podman".into(), Fact::Absent);
    inv.facts.insert("updates.auto".into(), Fact::Absent);
    inv
}

#[test]
fn rules_ported_from_the_rust_version() {
    let ev = scan(&rich(), EXAMPLE_NOW);
    let get = |id: &str| ev.findings.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("manca {id}"));
    assert_eq!(ev.findings.iter().filter(|x| x.id == "net.data-port-exposed:6379").count(), 1, "0.0.0.0 e :: insieme");
    let redis = get("net.data-port-exposed:6379");
    assert_eq!((redis.severity, redis.component.as_deref(), redis.port), (Severity::Critical, Some("redis"), Some(6379)));
    assert_eq!(redis.title, "Redis in ascolto su tutte le interfacce (0.0.0.0:6379)");
    assert_eq!(get("net.data-port-exposed:3306").component.as_deref(), Some("ct:db"));
    assert_eq!(get("net.docker-api-exposed:2375").severity, Severity::Critical);
    assert_eq!(get("net.ssh-exposed:22").severity, Severity::Info);
    assert!(!ev.findings.iter().any(|x| x.id.ends_with(":5432") || x.id.ends_with(":8080")), "loopback e porte generiche: niente");
    assert_eq!(get("eol.os").severity, Severity::High);
    assert_eq!(get("eol.os").title, "Ubuntu 18.04 fuori supporto");
    assert_eq!(get("eol.php:php").component.as_deref(), Some("php"));
    // la tabella è a date: Node 20 è fuori supporto dal 30 aprile 2026, la vecchia tabella a mano non lo sapeva
    assert_eq!(get("eol.runtime:node").detail, "La versione rilevata (v20.11.0) non riceve aggiornamenti di sicurezza dal progetto dal 2026-04-30; la distribuzione può continuare a correggere quella dei suoi pacchetti.");
    assert!(!ev.findings.iter().any(|x| x.id == "eol.database:mysql"), "MariaDB 10.11 non è nella tabella di MySQL");
    assert!(ev.not_evaluable.iter().any(|x| x == "eol.database"), "MariaDB 10.11 fuori tabella: non valutabile, non superata");
    assert_eq!(get("res.disk-full:/").category, AlertCategory::Resources);
    assert!(!ev.findings.iter().any(|x| x.id == "res.disk-full:/boot"));
    assert_eq!(get("res.memory-full").severity, Severity::Warning);
    assert_eq!(get("ssh.root-login").evidence.values["sshd.permitrootlogin"], "yes");
    assert_eq!(get("container.privileged:ct:traefik").component.as_deref(), Some("ct:traefik"));
    assert_eq!(get("container.sensitive-mount:ct:traefik").detail, "Il container monta /etc dell'host.");
    assert!(ev.findings.iter().all(|f| f.alert().source == "rule"));
    let sev: Vec<Severity> = ev.findings.iter().map(|f| f.severity).collect();
    assert!(sev.windows(2).all(|w| w[0] <= w[1]), "gravità decrescente");
}

#[test]
fn unknown_facts_are_never_a_pass() {
    let ev = scan(&ServerInventory::default(), EXAMPLE_NOW);
    assert!(ev.findings.is_empty());
    for id in ["ssh.root-login", "firewall.inactive", "net.data-port-exposed", "container.privileged", "eol.os", "res.disk-full", "updates.auto-disabled"] {
        assert!(ev.not_evaluable.iter().any(|x| x == id), "{id} dovrebbe essere non valutabile");
    }
    // sshd non installato: le regole SSH passano, non restano sconosciute
    let mut inv = ServerInventory::default();
    inv.facts.insert("sshd.source".into(), Fact::Absent);
    for k in ["permitrootlogin", "passwordauthentication"] {
        inv.facts.insert(format!("sshd.{k}"), Fact::Absent);
    }
    let ev = scan(&inv, EXAMPLE_NOW);
    assert!(!ev.not_evaluable.iter().any(|x| x == "ssh.root-login" || x == "ssh.password-auth"));
}

#[test]
fn reboot_flag_is_read_from_kernel_info() {
    // la raccolta sposta i fatti `kernel.*` in `kernel_info`
    let mut inv = ServerInventory::default();
    inv.kernel_info.reboot_required = Fact::Value("yes".into());
    assert!(scan(&inv, EXAMPLE_NOW).findings.iter().any(|f| f.id == "kernel.reboot-pending"));
    inv.kernel_info.reboot_required = Fact::Absent;
    let ev = scan(&inv, EXAMPLE_NOW);
    assert!(!ev.findings.iter().any(|f| f.id == "kernel.reboot-pending") && !ev.not_evaluable.iter().any(|x| x == "kernel.reboot-pending"));
}

#[test]
fn fingerprint_follows_the_evidence() {
    let mut inv = rich();
    let fp = |inv: &ServerInventory| scan(inv, EXAMPLE_NOW).findings.into_iter().find(|f| f.id == "accounts.extra-uid0").unwrap().evidence.fingerprint;
    let a = fp(&inv);
    inv.mem_used_mb = 990; // altro riscontro: questa impronta non cambia
    assert_eq!(fp(&inv), a);
    inv.facts.insert("accounts.uid0".into(), Fact::Value("3".into()));
    assert_ne!(fp(&inv), a);
}

/// Stesso inventario con elenchi in ordine diverso → stessa uscita, byte per byte.
#[test]
fn output_does_not_depend_on_input_order() {
    let base = serde_json::to_string(&scan(&rich(), EXAMPLE_NOW)).unwrap();
    for rot in 0..4 {
        let mut inv = rich();
        inv.ports.reverse();
        let n = inv.ports.len();
        inv.ports.rotate_left(rot % n);
        inv.components.reverse();
        let n = inv.components.len();
        inv.components.rotate_left(rot % n);
        let n = inv.containers.len();
        inv.containers.rotate_left(rot % n);
        inv.disks.reverse();
        for c in &mut inv.containers {
            if let Some(s) = &mut c.security {
                s.mounts.reverse();
            }
        }
        // stesso componente su due porte: il proprietario resta il minimo
        inv.components.push(Component { id: "zz-proxy".into(), ports: vec![6379], ..Default::default() });
        inv.components.rotate_right(rot);
        assert_eq!(serde_json::to_string(&scan(&inv, EXAMPLE_NOW)).unwrap(), base, "rotazione {rot}");
    }
    assert_eq!(serde_json::to_string(&scan(&rich(), EXAMPLE_NOW)).unwrap(), base, "seconda valutazione");
}

/// Riscontri attesi in `tests/golden/rich.json`, confrontati byte per byte.
/// Per rigenerarli: `OPSKEY_BLESS=1 cargo test -p opskey-secscan`.
#[test]
fn golden() {
    let got = serde_json::to_string_pretty(&scan(&rich(), EXAMPLE_NOW)).unwrap() + "\n";
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/rich.json");
    if std::env::var_os("OPSKEY_BLESS").is_some() {
        std::fs::write(path, &got).unwrap();
    }
    let want = std::fs::read_to_string(path).expect("golden mancante: OPSKEY_BLESS=1").replace("\r\n", "\n");
    assert_eq!(got, want, "uscita diversa dal golden");
}
