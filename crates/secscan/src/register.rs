//! Registro dei riscontri (`docs/SECURITY-ANALYSIS-DESIGN.md`, sezione 4): riconciliazione
//! a ogni scansione (tabella 4.3) ed eventi dell'utente. Funzioni pure: l'ora e il
//! dispositivo sono parametri.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use opskey_vault::{CveFinding, CveRef, EventKind, FindingState, FindingStatus, RegisterEvent, SecurityRegister, Severity, Verification, VerifyMethod, Waiver};

use sha2::{Digest, Sha256};

use crate::cve::{CveMatch, CveReport, REBOOT_FIXES_CVES, Scheme};
use crate::engine::Finding;

/// Scadenza predefinita e massima di un rischio accettato.
pub const ACCEPT_DEFAULT_SECS: u64 = 90 * 86_400;
pub const ACCEPT_MAX_SECS: u64 = 365 * 86_400;
/// Limite di note ed evidenze salvate nel registro (caratteri).
pub const TEXT_MAX: usize = 2000;
/// Eventi tenuti per riscontro: il primo più gli ultimi `EVENTS_PER_FINDING` (vedi [`compact`]).
pub const EVENTS_PER_FINDING: usize = 50;

/// Un riscontro rilevato dalla scansione, nella forma che serve al registro.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Observed {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub fingerprint: String,
    /// Evidenza sintetica e leggibile (es. `sshd.permitrootlogin=yes`).
    pub evidence: String,
    pub kev: bool,
    pub cve: Option<CveFinding>,
}

/// CVE elencate in un riscontro di pacchetto; il conteggio resta quello totale.
pub const CVE_LIST_MAX: usize = 10;

const EXTERNAL_REASON: &str = "pacchetto da repository esterno: CVE non coperte dai dati della distribuzione";

fn package_id(package: &str) -> String {
    format!("cve-pkg:{package}")
}

fn severity_of(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" | "important" => Severity::High,
        "medium" | "moderate" => Severity::Warning,
        _ => Severity::Info,
    }
}

/// Un riscontro per tutte le CVE di un pacchetto.
fn observed_package(scheme: Scheme, package: &str, mut list: Vec<&CveMatch>) -> Observed {
    list.sort_by(|a, b| (!a.kev, severity_of(&a.severity), Reverse(a.epss), &a.id).cmp(&(!b.kev, severity_of(&b.severity), Reverse(b.epss), &b.id)));
    let older = |a: &&str, b: &&str| scheme.cmp(a, b);
    let installed = list.iter().map(|m| m.installed.as_str()).min_by(older).unwrap_or_default().to_string();
    let fixed = list.iter().filter_map(|m| m.fixed.as_deref()).max_by(older).map(str::to_string);
    let kev = list.iter().any(|m| m.kev);
    // L'impronta cambia, e un'accettazione o un falso positivo decadono (§4.3), se cambia la
    // versione installata, l'insieme delle CVE o quali sono in KEV: la decisione non le copriva.
    let mut keys: Vec<String> = list.iter().map(|m| format!("{} {} {}", m.id, m.installed, m.kev)).collect();
    keys.sort();
    let fingerprint = crate::pack::hex(&Sha256::digest(keys.join("\n"))[..8]);
    let named: Vec<&str> = list.iter().take(3).map(|m| m.id.as_str()).collect();
    let more = if list.len() > named.len() { ", …" } else { "" };
    let target = fixed.as_ref().map(|f| format!(" → {f}")).unwrap_or_else(|| ", nessuna correzione pubblicata".into());
    Observed {
        id: package_id(package),
        severity: list.iter().map(|m| severity_of(&m.severity)).min().unwrap_or_default(),
        title: format!("{} CVE in {package}", list.len()),
        fingerprint,
        evidence: clip(&format!("{package} {installed}{target}: {} CVE ({}{more})", list.len(), named.join(", "))),
        kev,
        cve: Some(CveFinding {
            package: package.to_string(),
            installed,
            fixed,
            epss: list.iter().map(|m| m.epss).max().unwrap_or(0),
            kernel: list.iter().any(|m| m.kernel),
            total: list.len() as u32,
            cves: list.iter().take(CVE_LIST_MAX).map(|m| CveRef { id: m.id.clone(), severity: severity_of(&m.severity), kev: m.kev, epss: m.epss, fixed: m.fixed.clone() }).collect(),
        }),
    }
}

/// Riscontri CVE e ambiti non valutabili da passare a [`reconcile`]. `None` = nessun dato
/// (pacchetto assente o rifiutato, elenco dei pacchetti incompleto): nessuna CVE si chiude.
pub fn cve_findings(reg: &SecurityRegister, report: Option<&CveReport>) -> (Vec<Observed>, BTreeSet<String>) {
    let Some(report) = report else {
        return (Vec::new(), ["cve-pkg".to_string(), REBOOT_FIXES_CVES.to_string()].into());
    };
    // Solo con una correzione o in KEV: quelle senza correzione sono centinaia o più e il registro
    // non si sincronizzerebbe. Quelle già elencate nel riscontro restano, per non chiuderlo.
    // shortcut: niente gruppo «senza correzione», quando il registro potrà tenerlo fuori dalla sync
    let listed = |m: &CveMatch| m.fixed.is_some() || m.kev || reg.findings.get(&package_id(&m.package)).and_then(|s| s.cve.as_ref()).is_some_and(|c| c.cves.iter().any(|r| r.id == m.id));
    // corretto ma non riavviato: il riscontro del pacchetto resta aperto finché non si riavvia
    let pending_open = |m: &CveMatch| reg.findings.get(&package_id(&m.package)).is_some_and(|s| s.status != FindingStatus::Fixed);
    let mut packages: BTreeMap<&str, Vec<&CveMatch>> = BTreeMap::new();
    for m in report.matches.iter().filter(|m| listed(m)).chain(report.reboot_pending.iter().filter(|m| pending_open(m))) {
        packages.entry(&m.package).or_default().push(m);
    }
    let mut found: Vec<Observed> = packages.into_iter().map(|(p, list)| observed_package(report.scheme, p, list)).collect();
    let mut unknown = BTreeSet::new();
    if report.kernel_running_unknown {
        // si è confrontato il kernel più recente installato: quello in esecuzione può essere più vecchio
        unknown.insert(REBOOT_FIXES_CVES.to_string());
        unknown.extend(reg.findings.iter().filter(|(_, s)| s.cve.as_ref().is_some_and(|c| c.kernel)).map(|(id, _)| id.clone()));
    }
    let pending = &report.reboot_pending;
    if !pending.is_empty() {
        let running = pending[0].installed.clone();
        let ids: Vec<&str> = pending.iter().map(|m| m.id.as_str()).collect();
        found.push(Observed {
            id: REBOOT_FIXES_CVES.to_string(),
            severity: pending.iter().map(|m| severity_of(&m.severity)).min().unwrap_or_default(),
            title: "Riavvio necessario per chiudere CVE del kernel".into(),
            evidence: clip(&format!("in esecuzione {running}; il riavvio chiude {} CVE: {}", ids.len(), ids.join(", "))),
            fingerprint: running,
            kev: pending.iter().any(|m| m.kev),
            cve: None,
        });
    }
    unknown.extend(external_ids(reg, Some(report)));
    (found, unknown)
}

/// Riscontri non valutabili perché il pacchetto viene da un repository esterno: da mettere in
/// [`ScanContext::external`], che ne porta il motivo nella storia.
pub fn external_ids(reg: &SecurityRegister, report: Option<&CveReport>) -> BTreeSet<String> {
    let Some(report) = report else { return BTreeSet::new() };
    let mut ids: BTreeSet<String> = report.external.iter().map(|p| package_id(p)).collect();
    if report.kernel_external {
        ids.insert(REBOOT_FIXES_CVES.to_string());
        ids.extend(reg.findings.iter().filter(|(_, s)| s.cve.as_ref().is_some_and(|c| c.kernel)).map(|(id, _)| id.clone()));
    }
    ids
}

impl ScanContext {
    fn seen_at(&self) -> u64 {
        if self.scanned_at > 0 { self.scanned_at } else { self.now }
    }
}

impl From<&Finding> for Observed {
    fn from(f: &Finding) -> Self {
        let evidence = f.evidence.values.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
        Observed { id: f.id.clone(), severity: f.severity, title: f.title.clone(), fingerprint: f.evidence.fingerprint.clone(), evidence: clip(&evidence), kev: false, cve: None }
    }
}

/// Contesto della scansione riportato su ogni evento.
#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    pub now: u64,
    /// Quando è stata raccolta la scansione (`ServerScan::scanned_at`): è il `last_seen`.
    /// 0 = `now`.
    pub scanned_at: u64,
    pub device: String,
    pub pack_seq: u64,
    pub rules_version: String,
    /// Riscontri CVE il cui pacchetto non è più installato: la chiusura lo dice.
    pub removed: BTreeSet<String>,
    /// Vedi [`external_ids`].
    pub external: BTreeSet<String>,
}

/// `not_evaluable`: ambiti senza dati in questa scansione (id di regola, o prefisso come
/// `cve-pkg` se mancano i pacchetti). Un riscontro `<ambito>` o `<ambito>:<soggetto>` non si
/// chiude mai per mancanza di dati.
pub fn reconcile(reg: &mut SecurityRegister, found: &[Observed], not_evaluable: &BTreeSet<String>, ctx: &ScanContext) {
    let found: BTreeMap<&str, &Observed> = found.iter().map(|o| (o.id.as_str(), o)).collect();
    let ids: BTreeSet<String> = reg.findings.keys().cloned().chain(found.keys().map(|k| k.to_string())).collect();
    for id in ids {
        let obs = found.get(id.as_str()).copied();
        let evaluable = !is_not_evaluable(&id, not_evaluable);
        let Some(st) = reg.findings.get_mut(&id) else {
            let Some(o) = obs else { continue };
            let st = FindingState { status: FindingStatus::Open, first_seen: ctx.seen_at(), ..Default::default() };
            reg.findings.insert(id.clone(), st);
            let st = reg.findings.get_mut(&id).expect("appena inserito");
            seen(st, o, ctx.seen_at());
            push(&mut reg.events, event(ctx, &id, EventKind::Detected, None, Some(FindingStatus::Open), String::new(), o.evidence.clone()));
            continue;
        };
        let before = st.status;
        let ev = match (before, obs) {
            // non rilevato e soggetto valutabile: chiuso, qualunque fosse la decisione dell'utente
            (FindingStatus::Open | FindingStatus::Accepted | FindingStatus::FalsePositive, None) if evaluable => {
                let (note, after) = if ctx.removed.contains(&id) { ("pacchetto non più installato", "non più installato") } else { ("", "non rilevato") };
                let ev = Some((EventKind::FixVerified, FindingStatus::Fixed, note.to_string(), format!("prima: {} → dopo: {after}", st.evidence)));
                (st.status, st.waiver, st.fix_declared, st.fix_not_confirmed, st.not_verifiable) = (FindingStatus::Fixed, None, false, false, false);
                ev
            }
            (FindingStatus::Open, None) => {
                // un evento solo al passaggio: le scansioni successive senza dati non allungano la storia
                (!st.not_verifiable).then(|| {
                    st.not_verifiable = true;
                    let note = if ctx.external.contains(&id) { EXTERNAL_REASON } else { "dati mancanti per valutarlo: resta aperto" };
                    (EventKind::NotVerifiable, FindingStatus::Open, note.to_string(), String::new())
                })
            }
            (FindingStatus::Open, Some(o)) => {
                seen(st, o, ctx.seen_at());
                st.fix_declared.then(|| {
                    (st.fix_declared, st.fix_not_confirmed) = (false, true);
                    (EventKind::FixNotConfirmed, FindingStatus::Open, "correzione dichiarata ma ancora rilevato".to_string(), o.evidence.clone())
                })
            }
            (FindingStatus::Fixed, Some(o)) => {
                seen(st, o, ctx.seen_at());
                st.status = FindingStatus::Open;
                Some((EventKind::Regressed, FindingStatus::Open, String::new(), o.evidence.clone()))
            }
            (FindingStatus::Fixed, None) => None,
            (FindingStatus::Accepted | FindingStatus::FalsePositive, obs) => {
                let w = st.waiver.clone().unwrap_or_default();
                let void = if before == FindingStatus::Accepted && w.expires > 0 && ctx.now >= w.expires {
                    Some((EventKind::WaiverExpired, "scadenza dell'accettazione superata".to_string(), String::new()))
                } else {
                    match obs {
                        Some(o) if o.fingerprint != w.fingerprint => {
                            Some((EventKind::WaiverVoid, format!("evidenza cambiata da «{}» a «{}»", w.evidence, o.evidence), o.evidence.clone()))
                        }
                        Some(o) if before == FindingStatus::Accepted && o.kev && !w.kev => {
                            Some((EventKind::WaiverVoid, "ora sfruttata attivamente (KEV)".to_string(), o.evidence.clone()))
                        }
                        // `Severity` va da critica a informativa: minore = più grave
                        Some(o) if before == FindingStatus::Accepted && o.severity < w.severity => {
                            Some((EventKind::WaiverVoid, format!("gravità salita da {:?} a {:?}", w.severity, o.severity), o.evidence.clone()))
                        }
                        _ => None,
                    }
                };
                if let Some(o) = obs {
                    seen(st, o, ctx.seen_at());
                }
                void.map(|(kind, note, evidence)| {
                    (st.status, st.waiver) = (FindingStatus::Open, None);
                    (kind, FindingStatus::Open, note, evidence)
                })
            }
        };
        if let Some((kind, after, note, evidence)) = ev {
            push(&mut reg.events, event(ctx, &id, kind, Some(before), Some(after), note, evidence));
        }
    }
    prune_closed_cves(reg, ctx.now);
    compact(reg);
}

/// Azione dell'utente su un riscontro. In JSON: `{"action": "accept", "reason": …, "expires": …}`.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UserAction {
    /// "Ho corretto": la prossima scansione lo conferma o lo smentisce.
    DeclareFix { note: String },
    /// Rischio accettato; `expires` 0 = predefinita (90 giorni), massimo 12 mesi.
    Accept { reason: String, expires: u64 },
    FalsePositive { reason: String },
    Reopen { note: String },
    /// Verifica puntuale: resta nella storia, non cambia lo stato (lo chiude solo la scansione).
    Verify { verification: Verification, evidence: String, note: String },
}

/// Applica un'azione dell'utente e ritorna l'evento aggiunto. Errore (testo per l'utente)
/// se il riscontro non c'è o l'azione non vale nel suo stato.
pub fn apply_user(reg: &mut SecurityRegister, finding: &str, action: UserAction, device: &str, now: u64) -> Result<RegisterEvent, String> {
    let kind = match &action {
        UserAction::DeclareFix { .. } => EventKind::FixDeclared,
        UserAction::Accept { .. } => EventKind::Accepted,
        UserAction::FalsePositive { .. } => EventKind::FalsePositive,
        UserAction::Reopen { .. } => EventKind::Reopened,
        UserAction::Verify { .. } => EventKind::Verified,
    };
    // prima di toccare lo stato: un errore non lascia modifiche a metà
    let id = RegisterEvent::make_id(finding, now, device, kind);
    if reg.events.iter().any(|e| e.id == id) {
        return Err("evento uguale già registrato in questo istante: riprova".into());
    }
    let st = reg.findings.get_mut(finding).ok_or_else(|| format!("riscontro {finding} non presente nel registro"))?;
    let before = st.status;
    let need = |s: &str, what: &str| if s.trim().is_empty() { Err(format!("{what} obbligatoria")) } else { Ok(clip(s)) };
    let (after, note, evidence, expires, verification) = match action {
        UserAction::DeclareFix { note } => {
            if before != FindingStatus::Open {
                return Err("si può dichiarare corretto solo un riscontro aperto".into());
            }
            (st.fix_declared, st.fix_not_confirmed) = (true, false);
            (before, clip(&note), String::new(), 0, None)
        }
        UserAction::Accept { reason, expires } => {
            let reason = need(&reason, "motivazione")?;
            let expires = if expires == 0 { now + ACCEPT_DEFAULT_SECS } else { expires };
            if expires <= now || expires > now + ACCEPT_MAX_SECS {
                return Err("la scadenza deve essere nel futuro ed entro 12 mesi".into());
            }
            if before == FindingStatus::Fixed {
                return Err("il riscontro è già corretto".into());
            }
            waive(st, FindingStatus::Accepted, expires);
            (FindingStatus::Accepted, reason, st.evidence.clone(), expires, None)
        }
        UserAction::FalsePositive { reason } => {
            let reason = need(&reason, "motivazione")?;
            if before == FindingStatus::Fixed {
                return Err("il riscontro è già corretto".into());
            }
            waive(st, FindingStatus::FalsePositive, 0);
            (FindingStatus::FalsePositive, reason, st.evidence.clone(), 0, None)
        }
        UserAction::Reopen { note } => {
            if before == FindingStatus::Open {
                return Err("il riscontro è già aperto".into());
            }
            (st.status, st.waiver) = (FindingStatus::Open, None);
            (FindingStatus::Open, clip(&note), String::new(), 0, None)
        }
        UserAction::Verify { verification, evidence, note } => {
            if let VerifyMethod::Manual { reason } = &verification.method {
                need(reason, "motivazione della verifica manuale")?;
            }
            let verification = match verification.method {
                VerifyMethod::Check { check } => Verification { method: VerifyMethod::Check { check: clip(&check) }, ..verification },
                VerifyMethod::Manual { reason } => Verification { method: VerifyMethod::Manual { reason: clip(&reason) }, ..verification },
            };
            (before, clip(&note), clip(&evidence), 0, Some(verification))
        }
    };
    let ev = RegisterEvent {
        id,
        finding: finding.to_string(),
        at: now,
        device: device.to_string(),
        kind,
        before: Some(before),
        after: Some(after),
        note,
        evidence,
        expires,
        verification,
        ..Default::default()
    };
    reg.events.push(ev.clone());
    compact(reg);
    Ok(ev)
}

fn waive(st: &mut FindingState, status: FindingStatus, expires: u64) {
    st.waiver = Some(Waiver { fingerprint: st.fingerprint.clone(), evidence: st.evidence.clone(), severity: st.severity, kev: st.kev, expires });
    (st.status, st.fix_declared, st.fix_not_confirmed) = (status, false, false);
}

fn is_not_evaluable(id: &str, scopes: &BTreeSet<String>) -> bool {
    scopes.iter().any(|s| id == s || id.strip_prefix(s.as_str()).is_some_and(|r| r.starts_with(':')))
}

fn seen(st: &mut FindingState, o: &Observed, now: u64) {
    st.severity = o.severity;
    st.title = o.title.clone();
    st.fingerprint = o.fingerprint.clone();
    st.evidence = o.evidence.clone();
    st.kev = o.kev;
    st.cve = o.cve.clone();
    st.last_seen = now;
    st.not_verifiable = false;
}

fn event(ctx: &ScanContext, finding: &str, kind: EventKind, before: Option<FindingStatus>, after: Option<FindingStatus>, note: String, evidence: String) -> RegisterEvent {
    RegisterEvent {
        id: RegisterEvent::make_id(finding, ctx.now, &ctx.device, kind),
        finding: finding.to_string(),
        at: ctx.now,
        device: ctx.device.clone(),
        kind,
        before,
        after,
        note: clip(&note),
        evidence: clip(&evidence),
        pack_seq: ctx.pack_seq,
        rules_version: ctx.rules_version.clone(),
        ..Default::default()
    }
}

/// Un evento con lo stesso id c'è già (stessa scansione ripetuta nello stesso secondo): non si duplica.
fn push(events: &mut Vec<RegisterEvent>, ev: RegisterEvent) {
    if !events.iter().any(|e| e.id == ev.id) {
        events.push(ev);
    }
}

/// Giorni per cui una CVE chiusa resta nel registro.
pub const CVE_CLOSED_KEEP_SECS: u64 = 30 * 86_400;

/// Toglie, con la loro storia, le CVE chiuse da più di [`CVE_CLOSED_KEEP_SECS`] su cui
/// l'utente non è mai intervenuto: senza, il registro cresce a ogni aggiornamento del server.
/// Dipende solo da registro e ora, quindi dopo un'unione fra repliche (S13) le ritoglie.
fn prune_closed_cves(reg: &mut SecurityRegister, now: u64) {
    use EventKind::{Accepted, FalsePositive, FixDeclared, FixVerified, Reopened, Verified};
    let mut closed: BTreeMap<&str, u64> = BTreeMap::new();
    let mut touched: BTreeSet<&str> = BTreeSet::new();
    for e in &reg.events {
        match e.kind {
            FixVerified => {
                let at = closed.entry(&e.finding).or_default();
                *at = (*at).max(e.at);
            }
            FixDeclared | Accepted | FalsePositive | Reopened | Verified => {
                touched.insert(&e.finding);
            }
            _ => {}
        }
    }
    let old: BTreeSet<String> = closed
        .into_iter()
        .filter(|(id, at)| {
            (id.starts_with("cve-pkg:") || *id == REBOOT_FIXES_CVES)
                && !touched.contains(id)
                && at.saturating_add(CVE_CLOSED_KEEP_SECS) < now
                && reg.findings.get(*id).is_some_and(|s| s.status == FindingStatus::Fixed)
        })
        .map(|(id, _)| id.to_string())
        .collect();
    reg.findings.retain(|id, _| !old.contains(id));
    reg.events.retain(|e| !old.contains(&e.finding));
}

/// `seq` più alto del pacchetto dati già usato per questo server, anche da un altro dispositivo.
pub fn pack_floor(reg: &SecurityRegister) -> u64 {
    let events = reg.events.iter().map(|e| e.pack_seq).max().unwrap_or(0);
    events.max(reg.cve.as_ref().map_or(0, |c| c.max_seq))
}

/// Limita la storia: per ogni riscontro il primo evento più gli ultimi
/// [`EVENTS_PER_FINDING`], in ordine `(at, id)`; l'ordine della lista resta. Dipende solo
/// dall'insieme degli eventi, quindi è compatibile con l'unione per id del sync (S13):
/// compattare l'unione o unire le compattate e ricompattare dà lo stesso risultato.
pub fn compact(reg: &mut SecurityRegister) {
    let mut by: BTreeMap<&str, Vec<(u64, &str)>> = BTreeMap::new();
    for e in &reg.events {
        by.entry(e.finding.as_str()).or_default().push((e.at, e.id.as_str()));
    }
    let mut keep: BTreeSet<String> = BTreeSet::new();
    let mut over = false;
    for v in by.values_mut() {
        if v.len() <= EVENTS_PER_FINDING + 1 {
            keep.extend(v.iter().map(|x| x.1.to_string()));
            continue;
        }
        over = true;
        v.sort();
        keep.insert(v[0].1.to_string());
        keep.extend(v[v.len() - EVENTS_PER_FINDING..].iter().map(|x| x.1.to_string()));
    }
    if over {
        reg.events.retain(|e| keep.contains(&e.id));
    }
}

fn clip(s: &str) -> String {
    match s.char_indices().nth(TEXT_MAX) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

#[cfg(test)]
#[path = "register_tests.rs"]
mod tests;
