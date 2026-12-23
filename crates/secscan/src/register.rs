//! Registro dei riscontri (`docs/SECURITY-ANALYSIS-DESIGN.md`, sezione 4): riconciliazione
//! a ogni scansione (tabella 4.3) ed eventi dell'utente. Funzioni pure: l'ora e il
//! dispositivo sono parametri.

use std::collections::{BTreeMap, BTreeSet};

use opskey_vault::{EventKind, FindingState, FindingStatus, RegisterEvent, SecurityRegister, Severity, Verification, VerifyMethod, Waiver};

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
}

impl ScanContext {
    fn seen_at(&self) -> u64 {
        if self.scanned_at > 0 { self.scanned_at } else { self.now }
    }
}

impl From<&Finding> for Observed {
    fn from(f: &Finding) -> Self {
        let evidence = f.evidence.values.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
        Observed { id: f.id.clone(), severity: f.severity, title: f.title.clone(), fingerprint: f.evidence.fingerprint.clone(), evidence: clip(&evidence), kev: false }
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
}

/// `not_evaluable`: ambiti senza dati in questa scansione (id di regola, o prefisso come
/// `cve` se mancano i pacchetti). Un riscontro `<ambito>` o `<ambito>:<soggetto>` non si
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
                let ev = Some((EventKind::FixVerified, FindingStatus::Fixed, String::new(), format!("prima: {} → dopo: non rilevato", st.evidence)));
                (st.status, st.waiver, st.fix_declared, st.fix_not_confirmed, st.not_verifiable) = (FindingStatus::Fixed, None, false, false, false);
                ev
            }
            (FindingStatus::Open, None) => {
                // un evento solo al passaggio: le scansioni successive senza dati non allungano la storia
                (!st.not_verifiable).then(|| {
                    st.not_verifiable = true;
                    (EventKind::NotVerifiable, FindingStatus::Open, "dati mancanti per valutarlo: resta aperto".to_string(), String::new())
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
