use super::*;
use crate::lifecycle::{Cycle, Limit, Product};
use opskey_vault::{CveEval, CveFinding, FindingState, OsRelease};

const NOW: u64 = 1_798_070_400; // 24-12-2026

fn pkg(name: &str, version: &str, vendor: &str) -> Package {
    Package { name: name.into(), version: version.into(), vendor: vendor.into(), ..Default::default() }
}

fn comp(id: &str, version: &str, source: &str) -> Component {
    Component { id: id.into(), name: id.into(), version: version.into(), source: source.into(), ..Default::default() }
}

fn inv(manager: &str, os: (&str, &str), packages: Vec<Package>, components: Vec<Component>) -> ServerInventory {
    let mut inv = ServerInventory { os_release: OsRelease { id: os.0.into(), version_id: os.1.into(), ..Default::default() }, packages, components, ..Default::default() };
    inv.facts.insert("packages".into(), Fact::Value(manager.into()));
    inv
}

fn origin(inv: &mut ServerInventory, pkg: &str, f: Fact) {
    inv.facts.insert(format!("{ORIGIN_FACT}{pkg}"), f);
}

fn cycle(c: &str, eol: &str, latest: &str) -> Cycle {
    Cycle { cycle: c.into(), support: None, eol: Limit::Date(eol.into()), latest: latest.into() }
}

fn lc() -> Lifecycle {
    let mut products = std::collections::BTreeMap::new();
    let mut add = |id: &str, cycles: Vec<Cycle>| products.insert(id.into(), Product { name: id.into(), slug: String::new(), cycles });
    add("php", vec![cycle("8.5", "2029-12-31", "8.5.14"), cycle("8.4", "2028-12-31", "8.4.29"), cycle("8.2", "2026-12-31", "8.2.30"), cycle("8.0", "2023-11-26", "8.0.30")]);
    add("python", vec![cycle("3.13", "2029-10-31", "3.13.11"), cycle("3.9", "2025-10-31", "3.9.25"), cycle("3.6", "2021-12-23", "3.6.15")]);
    add("os:debian", vec![cycle("13", "2030-06-30", "13.8"), cycle("12", "2028-06-30", "12.15"), cycle("11", "2026-08-31", "11.11")]);
    add("os:ubuntu", vec![cycle("24.04", "2029-05-31", "24.04.3"), cycle("22.04", "2027-04-01", "22.04.5")]);
    add("os:rhel", vec![cycle("9", "2032-05-31", "9.7"), cycle("8", "2029-05-31", "8.10")]);
    Lifecycle { format: 1, products, origin: "secpack" }
}

#[test]
fn provenienza_sury_contro_debian() {
    let sury = pkg("php8.3-fpm", "8.3.14-1+0~20241122.43+debian12~1.gbp2bdb1c", "");
    let deb = pkg("php8.2-fpm", "8.2.26-1~deb12u1", "");
    let mut i = inv("dpkg", ("debian", "12"), vec![deb.clone(), sury.clone()], vec![]);
    // senza la sonda apt: il formato della versione di sury basta, quello di Debian no
    assert_eq!(package_provenance(&i, &sury).kind, Origin::External);
    assert_eq!(package_provenance(&i, &deb).kind, Origin::Unknown);
    origin(&mut i, "php8.3-fpm", Fact::Value("deb.sury.org".into()));
    origin(&mut i, "php8.2-fpm", Fact::Value("Debian,Debian".into()));
    assert_eq!(package_provenance(&i, &sury).kind, Origin::External);
    assert_eq!(package_provenance(&i, &deb).kind, Origin::Distro);
    // installato a mano (.deb) o repository tolto
    origin(&mut i, "php8.2-fpm", Fact::Absent);
    // aggiornamento superato: la versione non è più nei repository ma è della distribuzione
    assert_eq!(package_provenance(&i, &deb).kind, Origin::Unknown);
    for v in ["3.0.2-0ubuntu1.15", "17.0.10+7-1~22.04.1"] {
        assert_eq!(package_provenance(&i, &pkg("php8.2-fpm", v, "")).kind, Origin::Unknown, "{v}");
    }
    for v in ["1.0-1", "5:27.0.3-1~ubuntu.22.04~jammy", "8.3.1-1+ubuntu22.04.1+deb.sury.org+1"] {
        assert_eq!(package_provenance(&i, &pkg("php8.2-fpm", v, "")).kind, Origin::External, "{v}");
    }
}

#[test]
fn provenienza_ppa_contro_ubuntu() {
    let ppa = pkg("php8.3-cli", "8.3.14-1+ubuntu22.04.1+deb.sury.org+1", "");
    let ubu = pkg("python3.10", "3.10.12-1~22.04.7", "");
    let mut i = inv("dpkg", ("ubuntu", "22.04"), vec![ppa.clone(), ubu.clone()], vec![]);
    origin(&mut i, "php8.3-cli", Fact::Value("LP-PPA-ondrej-php".into()));
    origin(&mut i, "python3.10", Fact::Value("Ubuntu".into()));
    assert_eq!(package_provenance(&i, &ppa).kind, Origin::External);
    assert_eq!(package_provenance(&i, &ubu).kind, Origin::Distro);
    origin(&mut i, "python3.10", Fact::Value("UbuntuESMApps".into()));
    assert_eq!(package_provenance(&i, &ubu).kind, Origin::Distro, "ESM è Canonical");
}

#[test]
fn provenienza_vendor_rpm_e_binari() {
    let rh = pkg("python3", "3.6.8-56.el8", "Red Hat, Inc.");
    let remi = pkg("php-cli", "8.3.14-1.el8.remi", "Remi's RPM repository <https://rpms.remirepo.net/>");
    let i = inv("rpm", ("rhel", "8.10"), vec![rh.clone(), remi.clone()], vec![]);
    assert_eq!(package_provenance(&i, &rh).kind, Origin::Distro);
    assert_eq!(package_provenance(&i, &remi).kind, Origin::External);
    assert_eq!(package_provenance(&i, &pkg("x", "1", "")).kind, Origin::Unknown);

    // binario senza pacchetto, o con una versione diversa da quella del pacchetto: di terzi
    let i = inv("rpm", ("rhel", "8.10"), vec![rh], vec![]);
    assert_eq!(provenance(&i, &comp("node", "v22.1.0", "binary")).0.kind, Origin::External);
    assert_eq!(provenance(&i, &comp("python", "3.12.1", "binary")).0.kind, Origin::External, "/usr/local/bin/python3");
    assert_eq!(provenance(&i, &comp("python", "3.6.8", "binary")).0.kind, Origin::Distro);
    assert!(glob("php*-fpm", "php8.2-fpm") && !glob("php*-fpm", "php8.2-cli") && glob("python3.*", "python3.11"));
}

#[test]
fn azione_distro_contro_esterno() {
    let mut i = inv(
        "dpkg",
        ("debian", "12"),
        vec![pkg("php8.2-fpm", "8.2.7-1~deb12u1", ""), pkg("php8.0-fpm", "8.0.30-1+0~20240101.1+debian12~1.gbp1", ""), pkg("nodejs", "18.19.0+dfsg-6~deb12u2", "")],
        vec![comp("php-fpm", "8.2.7", "binary")],
    );
    origin(&mut i, "php8.2-fpm", Fact::Value("Debian".into()));
    let mut reg = SecurityRegister { cve: Some(CveEval { release: "debian-12".into(), ..Default::default() }), ..Default::default() };
    let cf = CveFinding { package: "php8.2".into(), fixed: Some("8.2.26-1~deb12u1".into()), total: 3, ..Default::default() };
    reg.findings.insert("cve-pkg:php8.2".into(), FindingState { cve: Some(cf), ..Default::default() });
    i.packages[0].source = "php8.2".into();

    // distro: ramo PHP 8.2 fuori supporto a fine 2026, ma lo segue Debian 12: aggiorna il pacchetto
    let s = sheet(&i, Some(&reg), &lc(), NOW);
    let c = &s.components[0];
    assert_eq!((c.provenance.kind, c.support.basis, c.support.state), (Origin::Distro, "distribution", State::Supported));
    assert_eq!(c.support.until.as_deref(), Some("2028-06-30"));
    assert_eq!(c.cves, Cves::Counted { count: 3, fixed: Some("8.2.26-1~deb12u1".into()), findings: vec!["cve-pkg:php8.2".into()] });
    let kinds: Vec<&str> = c.actions.iter().map(|a| a.kind).collect();
    assert_eq!(kinds, ["update_package"]);
    assert!(!c.actions.iter().any(|a| a.text.contains("8.5")), "mai «passa a PHP 8.5» per un pacchetto della distribuzione");

    // stesso server con Debian 11 vicino alla fine: pianifica l'aggiornamento della distribuzione
    let mut old = i.clone();
    old.os_release.version_id = "11".into();
    let s = sheet(&old, Some(&reg), &lc(), 1_782_864_000); // 01-07-2026
    assert_eq!(s.components[0].support.state, State::Ending);
    assert_eq!(s.components[0].actions.iter().map(|a| a.kind).collect::<Vec<_>>(), ["update_package", "plan_distro_upgrade"]);

    // esterno (sury) su ramo morto: passa al ramo più recente; CVE «non coperte», mai zero
    i.components = vec![comp("php-fpm", "8.0.30", "package")];
    i.packages.remove(0);
    let s = sheet(&i, Some(&reg), &lc(), NOW);
    let c = &s.components[0];
    assert_eq!((c.provenance.kind, c.support.basis, c.support.state), (Origin::External, "upstream", State::Eol));
    assert_eq!((c.branch.as_deref(), c.latest_in_branch.as_deref(), c.latest_branch.as_deref()), (Some("8.0"), Some("8.0.30"), Some("8.5")));
    assert_eq!(c.actions.iter().map(|a| (a.kind, a.target.as_deref())).collect::<Vec<_>>(), [("switch_branch", Some("8.5"))]);
    assert!(matches!(c.cves, Cves::NotCovered { .. }));

    // esterno su ramo vivo ma indietro: aggiorna all'ultima del ramo
    i.components = vec![comp("php-fpm", "8.4.1", "binary")];
    i.packages.clear();
    let c = &sheet(&i, None, &lc(), NOW).components[0];
    assert_eq!(c.actions.iter().map(|a| (a.kind, a.target.as_deref())).collect::<Vec<_>>(), [("update_to", Some("8.4.29"))]);
    assert!(matches!(c.cves, Cves::NotCovered { .. }));
}

#[test]
fn python_di_rhel_non_eol() {
    let rh = inv("rpm", ("rhel", "8.10"), vec![pkg("python3", "3.6.8-56.el8", "Red Hat, Inc.")], vec![comp("python", "3.6.8", "binary")]);
    let ids = |inv: &ServerInventory| crate::engine::scan_with(inv, NOW, &lc()).findings.into_iter().map(|f| f.id).collect::<Vec<_>>();
    assert!(!ids(&rh).iter().any(|id| id.starts_with("eol.runtime")), "Python 3.6 di RHEL 8 è mantenuto da Red Hat");
    let c = &sheet(&rh, None, &lc(), NOW).components[0];
    assert_eq!((c.support.state, c.support.until.as_deref()), (State::Supported, Some("2029-05-31")));

    // lo stesso Python compilato a mano resta fuori supporto
    let local = inv("rpm", ("rhel", "8.10"), vec![], vec![comp("python", "3.6.8", "binary")]);
    assert!(ids(&local).contains(&"eol.runtime:python".to_string()));
}

#[test]
fn scheda_deterministica_e_conforme_allo_schema() {
    let mut i = inv("dpkg", ("debian", "12"), vec![pkg("openssl", "3.0.15-1~deb12u1", ""), pkg("nginx", "1.22.1-9+deb12u1", "")], vec![comp("nginx", "1.22.1", "binary"), comp("proc:myapp", "", "port")]);
    origin(&mut i, "nginx", Fact::Value("Debian".into()));
    origin(&mut i, "openssl", Fact::Unknown);
    i.kernel_info.running = "6.1.0-28-amd64".into();
    let a = serde_json::to_value(sheet(&i, None, &lc(), NOW)).unwrap();
    let mut shuffled = i.clone();
    shuffled.packages.reverse();
    assert_eq!(a, serde_json::to_value(sheet(&shuffled, None, &lc(), NOW)).unwrap());
    let ids: Vec<&str> = a["components"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["nginx", "openssl", "kernel"]);
    assert_eq!(a["components"][1]["version"], "3.0.15");
    assert_eq!(a["components"][2]["cves"]["state"], "not_covered", "kernel senza pacchetto: provenienza sconosciuta");

    let schema: serde_json::Value = serde_json::from_str(include_str!("../../../docs/component-card.schema.json")).unwrap();
    let errors = validate(&schema, &schema, &a, "$");
    assert!(errors.is_empty(), "{errors:#?}");
    // il validatore stesso rifiuta un errore evidente
    let mut bad = a.clone();
    bad["components"][0]["provenance"]["kind"] = "boh".into();
    assert!(!validate(&schema, &schema, &bad, "$").is_empty());
}

/// Validatore del sottoinsieme di JSON Schema usato da `docs/component-card.schema.json`
/// (`type`, `properties`, `required`, `additionalProperties: false`, `items`, `enum`, `$ref`,
/// `oneOf`, `pattern` solo per le date). shortcut: niente crate di JSON Schema, se lo schema
/// cresce oltre questo sottoinsieme si aggiunge `jsonschema` come dipendenza di sviluppo.
fn validate(root: &serde_json::Value, s: &serde_json::Value, v: &serde_json::Value, at: &str) -> Vec<String> {
    use serde_json::Value;
    if let Some(r) = s["$ref"].as_str() {
        let name = r.trim_start_matches("#/$defs/");
        return validate(root, &root["$defs"][name], v, at);
    }
    if let Some(list) = s["oneOf"].as_array() {
        let ok = list.iter().filter(|x| validate(root, x, v, at).is_empty()).count();
        return if ok == 1 { vec![] } else { vec![format!("{at}: {ok} alternative oneOf valide")] };
    }
    let mut e = Vec::new();
    let types: Vec<&str> = match &s["type"] {
        Value::String(t) => vec![t],
        Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    let ty = match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_u64() || n.is_i64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    if !types.is_empty() && !types.contains(&ty) && !(ty == "integer" && types.contains(&"number")) {
        return vec![format!("{at}: tipo {ty}, atteso {types:?}")];
    }
    if let Some(en) = s["enum"].as_array()
        && !en.contains(v)
    {
        e.push(format!("{at}: {v} non in enum"));
    }
    if let (Some("^\\d{4}-\\d{2}-\\d{2}$"), Some(d)) = (s["pattern"].as_str(), v.as_str())
        && !crate::lifecycle::valid_date(d)
    {
        e.push(format!("{at}: data non valida {d}"));
    }
    if let Value::Object(o) = v {
        for k in s["required"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if !o.contains_key(k) {
                e.push(format!("{at}: manca {k}"));
            }
        }
        for (k, x) in o {
            match s["properties"].get(k) {
                Some(ps) => e.extend(validate(root, ps, x, &format!("{at}.{k}"))),
                None if s["additionalProperties"] == Value::Bool(false) => e.push(format!("{at}: campo non previsto {k}")),
                None => {}
            }
        }
    }
    if let (Value::Array(a), Some(items)) = (v, s.get("items")) {
        for (n, x) in a.iter().enumerate() {
            e.extend(validate(root, items, x, &format!("{at}[{n}]")));
        }
    }
    e
}
