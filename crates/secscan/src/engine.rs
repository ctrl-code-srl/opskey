//! Motore delle regole: inventario + regole → riscontri. Deterministico: nessun orologio
//! (la data è un parametro), nessuna `HashMap` in uscita, ordine dell'ingresso irrilevante.
//!
//! Tre esiti per regola: un fatto sconosciuto rende la regola "non valutabile", mai "superata".

use std::collections::BTreeMap;

use opskey_vault::{Alert, AlertCategory, Container, Fact, ServerInventory, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::rules::{self, ContainerCond, EolCond, FactCond, Op, Outcome, PortCond, Proto, ResourceCond, Rule, When};

/// Riscontro di una regola. Id stabile: `<regola>` o `<regola>:<soggetto>`, senza versioni né testo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    pub category: AlertCategory,
    /// `"6379"`, `"161/udp"`, `"ct:db"`, `"/"`, `"php"` o vuoto per le regole sul server.
    pub subject: String,
    pub title: String,
    pub detail: String,
    pub evidence: Evidence,
    pub remediation: String,
    /// Le regole valgono 0: la priorità calcolata serve alle CVE (sezione 3.5).
    pub priority: u8,
    /// Componente o container dell'inventario, per evidenziarlo sulla mappa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// Fatti che provano il riscontro e impronta della loro forma canonica: se l'impronta cambia,
/// uno scarto registrato per il riscontro va rivisto.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub values: BTreeMap<String, String>,
    /// SHA-256 del JSON di `values` (chiavi ordinate), primi 16 caratteri esadecimali.
    pub fingerprint: String,
}

impl Evidence {
    fn new(values: BTreeMap<String, String>) -> Self {
        let canon = serde_json::to_vec(&values).unwrap_or_default();
        let fingerprint = Sha256::digest(&canon).iter().take(8).map(|b| format!("{b:02x}")).collect();
        Evidence { values, fingerprint }
    }
}

impl Finding {
    /// Alert del report salvato (formato che il vault e l'interfaccia già leggono).
    pub fn alert(&self) -> Alert {
        Alert {
            id: self.id.clone(),
            severity: self.severity,
            category: self.category,
            title: self.title.clone(),
            detail: self.detail.clone(),
            component: self.component.clone(),
            port: self.port,
            cve: Vec::new(),
            remediation: self.remediation.clone(),
            source: "rule".into(),
        }
    }
}

/// Esito della valutazione di tutte le regole.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Evaluation {
    /// Ordinati per priorità, gravità, id.
    pub findings: Vec<Finding>,
    /// Regole non valutabili per fatti sconosciuti, in ordine di id.
    pub not_evaluable: Vec<String>,
    /// Soggetti senza dati di regole che hanno altri riscontri (`<regola>:<soggetto>`, o
    /// `<regola>` per il soggetto vuoto, cioè l'OS): né rilevati né superati.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_subjects: Vec<String>,
}

impl Evaluation {
    /// Ambiti senza dati per la riconciliazione del registro (`register::reconcile`).
    pub fn unevaluable_scopes(&self) -> std::collections::BTreeSet<String> {
        self.not_evaluable.iter().chain(&self.unknown_subjects).cloned().collect()
    }
}

/// Regole incluse sull'inventario, alla data `now` (secondi Unix).
pub fn scan(inv: &ServerInventory, now: u64) -> Evaluation {
    evaluate(rules::builtin(), inv, now)
}

/// Riscontri delle regole incluse come alert del report salvato.
pub fn rule_alerts(inv: &ServerInventory, now: u64) -> Vec<Alert> {
    scan(inv, now).findings.iter().map(Finding::alert).collect()
}

pub fn evaluate(rules: &[Rule], inv: &ServerInventory, now: u64) -> Evaluation {
    let mut out = Evaluation::default();
    for r in rules {
        let (outcome, findings, unknown) = evaluate_rule_full(r, inv, now);
        if outcome == Outcome::Unknown {
            out.not_evaluable.push(r.id.clone());
        }
        out.findings.extend(findings);
        out.unknown_subjects.extend(unknown);
    }
    out.findings.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.severity.cmp(&b.severity)).then_with(|| a.id.cmp(&b.id)));
    out.findings.dedup_by(|a, b| a.id == b.id);
    out.not_evaluable.sort();
    out.unknown_subjects.sort();
    out.unknown_subjects.dedup();
    out
}

pub fn evaluate_rule(rule: &Rule, inv: &ServerInventory, now: u64) -> (Outcome, Vec<Finding>) {
    let (outcome, findings, _) = evaluate_rule_full(rule, inv, now);
    (outcome, findings)
}

fn finding_id(rule: &str, subject: &str) -> String {
    if subject.is_empty() { rule.to_string() } else { format!("{rule}:{subject}") }
}

/// Come [`evaluate_rule`], più gli id dei soggetti senza dati quando la regola ha riscontri.
fn evaluate_rule_full(rule: &Rule, inv: &ServerInventory, now: u64) -> (Outcome, Vec<Finding>, Vec<String>) {
    let ev = eval(&rule.when, inv, now);
    if ev.hits.is_empty() {
        return (if ev.unknown { Outcome::Unknown } else { Outcome::Pass }, Vec::new(), Vec::new());
    }
    let unknown: Vec<String> = ev.unknown_subjects.iter().map(|s| finding_id(&rule.id, s)).collect();
    let mut findings: Vec<Finding> = ev
        .hits
        .into_iter()
        .map(|h| Finding {
            id: finding_id(&rule.id, &h.subject),
            rule: rule.id.clone(),
            severity: rule.severity,
            category: rule.category,
            title: fill(&rule.title, &h.vars),
            detail: fill(&rule.detail, &h.vars),
            remediation: rule.remediation.clone(),
            evidence: Evidence::new(h.evidence),
            priority: 0,
            subject: h.subject,
            component: h.component,
            port: h.port,
        })
        .collect();
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings.dedup_by(|a, b| a.id == b.id);
    (Outcome::Fail, findings, unknown)
}

/// Soggetto che viola la condizione, con i valori per i testi e l'evidenza.
#[derive(Debug, Default, Clone)]
struct Hit {
    subject: String,
    vars: BTreeMap<String, String>,
    evidence: BTreeMap<String, String>,
    component: Option<String>,
    port: Option<u16>,
}

/// `hits` vuoto e `unknown` falso = superata.
#[derive(Debug, Default)]
struct Eval {
    hits: Vec<Hit>,
    unknown: bool,
    /// Soggetti senza dati: con altri `hits` la regola è valutata, ma questi no.
    unknown_subjects: Vec<String>,
}

impl Eval {
    fn unknown() -> Self {
        Eval { unknown: true, ..Default::default() }
    }
}

fn eval(w: &When, inv: &ServerInventory, now: u64) -> Eval {
    match w {
        When::Fact(c) => eval_fact(c, inv, now),
        When::Port { port } => eval_port(port, inv),
        When::Container { container } => eval_container(container, inv),
        When::Eol { eol } => eval_eol(eol, inv, now),
        When::Resource { resource } => eval_resource(resource, inv),
        When::Any { any } => {
            let parts: Vec<Eval> = any.iter().map(|c| eval(c, inv, now)).collect();
            let unknown = parts.iter().any(|p| p.unknown);
            let unknown_subjects = parts.iter().flat_map(|p| p.unknown_subjects.clone()).collect();
            let hits: Vec<Hit> = parts.into_iter().flat_map(|p| p.hits).collect();
            Eval { unknown: hits.is_empty() && unknown, hits, unknown_subjects }
        }
        When::All { all } => {
            let parts: Vec<Eval> = all.iter().map(|c| eval(c, inv, now)).collect();
            if parts.iter().any(|p| p.hits.is_empty() && !p.unknown) {
                return Eval::default();
            }
            if parts.iter().any(|p| p.hits.is_empty()) {
                return Eval::unknown();
            }
            // soggetti del primo figlio, con valori ed evidenza degli altri
            let mut parts = parts.into_iter();
            let first = parts.next().unwrap_or_default();
            let (mut hits, unknown_subjects) = (first.hits, first.unknown_subjects);
            for p in parts {
                let extra = &p.hits[0];
                for h in &mut hits {
                    h.vars.extend(extra.vars.clone());
                    h.evidence.extend(extra.evidence.clone());
                }
            }
            Eval { hits, unknown: false, unknown_subjects }
        }
    }
}

/// Il fatto `key`; `kernel.reboot_required` la raccolta lo sposta in `kernel_info`.
fn fact(inv: &ServerInventory, key: &str) -> Fact {
    match (key, &inv.kernel_info.reboot_required) {
        ("kernel.reboot_required", f) if *f != Fact::Unknown => f.clone(),
        _ => inv.fact(key),
    }
}

fn eval_fact(c: &FactCond, inv: &ServerInventory, now: u64) -> Eval {
    let fact = fact(inv, &c.fact);
    let (value, raw) = match (&fact, &c.default) {
        (Fact::Unknown, _) => return Eval::unknown(),
        (Fact::Value(v), _) => (Some(v.clone()), v.clone()),
        (Fact::Absent, Some(d)) => (Some(d.clone()), "<assente>".into()),
        (Fact::Absent, None) => (None, "<assente>".into()),
    };
    let list = || -> Vec<String> { c.value.as_array().into_iter().flatten().map(text).collect() };
    let hit = match (c.op, &value) {
        (Op::Absent, v) => Some(v.is_none()),
        (Op::Ne, None) => Some(true),
        (_, None) => Some(false),
        (Op::Eq, Some(v)) => Some(v.eq_ignore_ascii_case(&text(&c.value))),
        (Op::Ne, Some(v)) => Some(!v.eq_ignore_ascii_case(&text(&c.value))),
        (Op::In, Some(v)) => Some(list().iter().any(|x| x.eq_ignore_ascii_case(v))),
        (Op::AnyIn, Some(v)) => Some(v.split(',').map(str::trim).any(|e| list().iter().any(|x| x.eq_ignore_ascii_case(e)))),
        (Op::Gt | Op::Lt, Some(v)) => v.trim().parse::<f64>().ok().zip(c.value.as_f64()).map(|(v, t)| if c.op == Op::Gt { v > t } else { v < t }),
        (Op::AgeGt, Some(v)) => v.trim().parse::<u64>().ok().zip(c.value.as_u64()).map(|(t, days)| now > t.saturating_add(days * 86_400)),
    };
    match hit {
        None => Eval::unknown(),
        Some(false) => Eval::default(),
        Some(true) => {
            let shown = match (&value, c.op) {
                (Some(v), Op::AgeGt) => v.trim().parse().map(date).unwrap_or_else(|_| v.clone()),
                (Some(v), _) if matches!(fact, Fact::Absent) => format!("{v} (predefinito)"),
                (Some(v), _) => v.clone(),
                (None, _) => "assente".into(),
            };
            let hit = Hit { vars: [(c.fact.clone(), shown)].into(), evidence: [(c.fact.clone(), raw)].into(), ..Default::default() };
            Eval { hits: vec![hit], ..Default::default() }
        }
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(crate) fn wildcard(addr: &str) -> bool {
    matches!(addr, "0.0.0.0" | "::" | "[::]" | "*" | "")
}

/// Componente che possiede la porta: servizio dell'host o container che la pubblica (id minimo).
fn owner(inv: &ServerInventory, port: u16) -> Option<String> {
    let comp = inv.components.iter().filter(|c| c.ports.contains(&port)).map(|c| &c.id).min();
    let ct = || inv.containers.iter().filter(|c| c.ports.contains(&format!(":{port}->"))).map(|c| &c.id).min();
    comp.or_else(ct).cloned()
}

fn eval_port(c: &PortCond, inv: &ServerInventory) -> Eval {
    let (list, fact) = match c.proto {
        Proto::Tcp => (&inv.ports, "ports"),
        Proto::Udp => (&inv.udp_ports, "udp"),
    };
    // inventari precedenti alla raccolta dei fatti: le porte elencate valgono come lette
    let unknown = list.is_empty() && inv.fact(fact) == Fact::Unknown;
    let mut hits = Vec::new();
    for (port, service) in &c.ports {
        let Ok(port) = port.parse::<u16>() else { continue }; // escluso dalla validazione
        let Some(p) = list.iter().filter(|p| p.port == port && wildcard(&p.addr)).min_by(|a, b| (&a.addr, &a.process).cmp(&(&b.addr, &b.process))) else { continue };
        let bind = if p.addr.is_empty() { "*".to_string() } else { p.addr.clone() };
        let (subject, proto) = match c.proto {
            Proto::Tcp => (port.to_string(), "tcp"),
            Proto::Udp => (format!("{port}/udp"), "udp"),
        };
        let mut evidence: BTreeMap<String, String> = [("addr".into(), bind.clone()), ("port".into(), port.to_string()), ("proto".into(), proto.into())].into();
        if !p.process.is_empty() {
            evidence.insert("process".into(), p.process.clone());
        }
        let vars = [("service".into(), service.clone()), ("bind".into(), bind), ("port".into(), port.to_string()), ("process".into(), p.process.clone())].into();
        hits.push(Hit { subject, vars, evidence, component: owner(inv, port), port: Some(port) });
    }
    Eval { unknown: hits.is_empty() && unknown, hits, ..Default::default() }
}

fn is_root_user(u: &str) -> bool {
    let name = u.split(':').next().unwrap_or("").trim();
    name.is_empty() || name == "root" || name == "0"
}

fn norm_mount(m: &str) -> &str {
    let t = m.trim_end_matches('/');
    if t.is_empty() { "/" } else { t }
}

fn eval_container(c: &ContainerCond, inv: &ServerInventory) -> Eval {
    if inv.containers.is_empty() {
        // nessun container: superata solo se entrambi i motori sono stati letti (o non ci sono)
        let read = |k: &str| inv.fact(k) != Fact::Unknown;
        return if read("docker") && read("podman") { Eval::default() } else { Eval::unknown() };
    }
    let mut out = Eval::default();
    for ct in &inv.containers {
        let Some(s) = &ct.security else {
            out.unknown = true;
            out.unknown_subjects.push(ct.id.clone());
            continue;
        };
        if let Some(hit) = container_hit(c, ct, s) {
            out.hits.push(hit);
        }
    }
    out.unknown &= out.hits.is_empty();
    out
}

fn container_hit(c: &ContainerCond, ct: &Container, s: &opskey_vault::ContainerSecurity) -> Option<Hit> {
    let mut evidence = BTreeMap::new();
    if let Some(p) = c.privileged {
        (s.privileged == p).then_some(())?;
        evidence.insert("privileged".to_string(), s.privileged.to_string());
    }
    let mut mounts: Vec<&str> = Vec::new();
    if let Some(want) = &c.mount {
        mounts = s.mounts.iter().map(|m| norm_mount(m)).filter(|m| want.iter().any(|w| norm_mount(w) == *m)).collect();
        mounts.sort_unstable();
        mounts.dedup();
        (!mounts.is_empty()).then_some(())?;
        evidence.insert("mounts".into(), mounts.join(","));
    }
    if let Some(n) = &c.network {
        s.network_mode.eq_ignore_ascii_case(n).then_some(())?;
        evidence.insert("network_mode".into(), s.network_mode.clone());
    }
    if let Some(r) = c.user_root {
        (is_root_user(&s.user) == r).then_some(())?;
        evidence.insert("user".into(), s.user.clone());
    }
    let name = if ct.name.is_empty() { ct.id.clone() } else { ct.name.clone() };
    let vars = [("container".into(), name), ("mount".into(), mounts.join(", ")), ("user".into(), if s.user.is_empty() { "predefinito dell'immagine (di norma root)".into() } else { format!("«{}»", s.user) }), ("network".into(), s.network_mode.clone())].into();
    Some(Hit { subject: ct.id.clone(), vars, evidence, component: Some(ct.id.clone()), port: None })
}

/// Prodotto `os:<id>` della distribuzione, dall'os-release o dal nome per gli inventari vecchi.
fn os_product(inv: &ServerInventory) -> Option<String> {
    let id = inv.os_release.id.trim().to_lowercase();
    if !id.is_empty() {
        return Some(format!("os:{id}"));
    }
    let os = inv.os.to_lowercase();
    let known = [("ubuntu", "ubuntu"), ("debian", "debian"), ("centos", "centos"), ("almalinux", "almalinux"), ("rocky", "rocky"), ("alpine", "alpine")];
    known.iter().find(|(k, _)| os.contains(k)).map(|(_, id)| format!("os:{id}"))
}

/// Cicli candidati dal primo numero del testo: `"18.04.6 LTS"` → `["18.04", "18"]`.
fn cycles(version: &str) -> Vec<String> {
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

/// `Ok(Some((nome, ciclo, data)))` fuori supporto, `Ok(None)` supportato, `Err(())` ciclo sconosciuto.
fn eol_check(product: &str, version: &str, today: &str) -> Result<Option<(String, String, String)>, ()> {
    let entry = rules::eol_table().iter().find(|e| e.product == product).ok_or(())?;
    let (cycle, end) = cycles(version).into_iter().find_map(|c| entry.cycles.get(&c).map(|d| (c, d.clone()))).ok_or(())?;
    Ok((end.as_str() < today).then(|| (entry.name.clone(), cycle, end)))
}

fn eval_eol(c: &EolCond, inv: &ServerInventory, now: u64) -> Eval {
    let today = date(now);
    let mut out = Eval::default();
    // (prodotto, versione, nome mostrato, soggetto)
    let mut todo: Vec<(String, &str, Option<&str>, &str)> = Vec::new();
    if c.products.iter().any(|p| p.starts_with("os:")) {
        match os_product(inv).filter(|p| c.products.contains(p)) {
            Some(p) => todo.push((p, if inv.os_release.version_id.is_empty() { &inv.os } else { &inv.os_release.version_id }, None, "")),
            // distribuzione non riconosciuta o fuori tabella: soggetto vuoto, come il riscontro dell'OS
            None => (out.unknown, out.unknown_subjects) = (true, vec![String::new()]),
        }
    }
    for comp in inv.components.iter().filter(|x| c.products.contains(&x.id)) {
        todo.push((comp.id.clone(), &comp.version, Some(&comp.name), &comp.id));
    }
    for (product, version, name, subject) in todo {
        match eol_check(&product, version, &today) {
            Err(()) => {
                out.unknown = true;
                out.unknown_subjects.push(subject.to_string());
            }
            Ok(None) => {}
            Ok(Some((table_name, cycle, end))) => {
                let evidence = [("product".into(), product.clone()), ("version".into(), version.to_string()), ("cycle".into(), cycle.clone()), ("eol".into(), end.clone())].into();
                let vars = [("name".into(), name.unwrap_or(&table_name).to_string()), ("cycle".into(), cycle), ("version".into(), version.to_string()), ("eol".into(), end)].into();
                let component = (!subject.is_empty()).then(|| subject.to_string());
                out.hits.push(Hit { subject: subject.to_string(), vars, evidence, component, port: None });
            }
        }
    }
    out.unknown &= out.hits.is_empty();
    out
}

fn eval_resource(c: &ResourceCond, inv: &ServerInventory) -> Eval {
    let mut out = Eval::default();
    if let Some(th) = c.disk_pct {
        if inv.disks.is_empty() {
            return Eval::unknown();
        }
        for d in &inv.disks {
            match d.use_pct.trim().trim_end_matches('%').trim().parse::<u32>() {
                Err(_) => {
                    out.unknown = true;
                    out.unknown_subjects.push(d.mount.clone());
                }
                Ok(p) if p >= th => {
                    let vars = [("mount".into(), d.mount.clone()), ("use_pct".into(), d.use_pct.clone()), ("used".into(), d.used.clone()), ("size".into(), d.size.clone())].into();
                    let evidence = [("mount".into(), d.mount.clone()), ("use_pct".into(), format!("{p}%"))].into();
                    out.hits.push(Hit { subject: d.mount.clone(), vars, evidence, ..Default::default() });
                }
                Ok(_) => {}
            }
        }
    }
    if let Some(th) = c.mem_pct {
        if inv.mem_total_mb == 0 {
            return Eval::unknown();
        }
        let pct = inv.mem_used_mb * 100 / inv.mem_total_mb;
        if pct >= th as u64 {
            let vars = [("pct".into(), pct.to_string()), ("used_mb".into(), inv.mem_used_mb.to_string()), ("total_mb".into(), inv.mem_total_mb.to_string())].into();
            // l'impronta non cambia a ogni scansione: conta solo la soglia superata
            let evidence = [("mem_pct".into(), format!(">={th}"))].into();
            out.hits.push(Hit { vars, evidence, ..Default::default() });
        }
    }
    out.unknown &= out.hits.is_empty();
    out
}

/// Sostituisce `{nome}` con i valori; un segnaposto sconosciuto resta com'è (lo segnala un test).
fn fill(template: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        match tail.find('}').and_then(|j| vars.get(&tail[1..j]).map(|v| (j, v))) {
            Some((j, v)) => {
                out.push_str(v);
                rest = &tail[j + 1..];
            }
            None => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `AAAA-MM-GG` (UTC) di un istante Unix: algoritmo dei giorni civili di H. Hinnant.
pub fn date(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
