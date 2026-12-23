//! Una prova per ogni riga della tabella 4.3, più le azioni dell'utente.

use super::*;
use opskey_vault::VerifyOutcome;

const T0: u64 = 1_800_000_000;

fn obs(id: &str, fp: &str) -> Observed {
    Observed { id: id.into(), severity: Severity::High, title: "titolo".into(), fingerprint: fp.into(), evidence: format!("valore={fp}"), kev: false }
}

fn ctx(now: u64) -> ScanContext {
    ScanContext { now, device: "dev-a".into(), pack_seq: 7, rules_version: "r1".into() }
}

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

/// Registro con `id` rilevato una volta a `T0`.
fn with_open(id: &str) -> SecurityRegister {
    let mut r = SecurityRegister::default();
    reconcile(&mut r, &[obs(id, "a")], &none(), &ctx(T0));
    r
}

fn status(r: &SecurityRegister, id: &str) -> FindingStatus {
    r.findings[id].status
}

fn last(r: &SecurityRegister) -> &RegisterEvent {
    r.events.last().unwrap()
}

#[test]
fn absent_detected_opens() {
    let r = with_open("ssh.root");
    assert_eq!(status(&r, "ssh.root"), FindingStatus::Open);
    let e = last(&r);
    assert_eq!((e.kind, e.before, e.after), (EventKind::Detected, None, Some(FindingStatus::Open)));
    assert_eq!((e.device.as_str(), e.pack_seq, e.rules_version.as_str(), e.at), ("dev-a", 7, "r1", T0));
    assert_eq!(r.findings["ssh.root"].first_seen, T0);
}

#[test]
fn open_detected_only_updates_last_seen() {
    let mut r = with_open("x");
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 10));
    assert_eq!(r.events.len(), 1);
    assert_eq!(r.findings["x"].last_seen, T0 + 10);
    assert_eq!(r.findings["x"].first_seen, T0);
}

#[test]
fn declared_fix_still_detected_is_not_confirmed() {
    let mut r = with_open("x");
    apply_user(&mut r, "x", UserAction::DeclareFix { note: "aggiornato".into() }, "dev-a", T0 + 1).unwrap();
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 10));
    let st = &r.findings["x"];
    assert_eq!((st.status, st.fix_declared, st.fix_not_confirmed), (FindingStatus::Open, false, true));
    assert_eq!(last(&r).kind, EventKind::FixNotConfirmed);
}

#[test]
fn open_not_detected_and_evaluable_is_fixed() {
    let mut r = with_open("x");
    reconcile(&mut r, &[], &none(), &ctx(T0 + 10));
    assert_eq!(status(&r, "x"), FindingStatus::Fixed);
    let e = last(&r);
    assert_eq!((e.kind, e.before, e.after), (EventKind::FixVerified, Some(FindingStatus::Open), Some(FindingStatus::Fixed)));
    assert!(e.evidence.contains("valore=a") && e.evidence.contains("non rilevato"), "{}", e.evidence);
}

#[test]
fn open_not_evaluable_stays_open() {
    let mut r = with_open("ssh.root:22");
    let scopes = BTreeSet::from(["ssh.root".to_string()]);
    reconcile(&mut r, &[], &scopes, &ctx(T0 + 10));
    assert_eq!(status(&r, "ssh.root:22"), FindingStatus::Open);
    assert!(r.findings["ssh.root:22"].not_verifiable);
    assert_eq!(last(&r).kind, EventKind::NotVerifiable);
    // una seconda scansione senza dati non allunga la storia
    reconcile(&mut r, &[], &scopes, &ctx(T0 + 20));
    assert_eq!(r.events.len(), 2);
    // un ambito che è solo prefisso del nome non basta: `ssh.rootx` è un'altra regola
    let mut r = with_open("ssh.rootx");
    reconcile(&mut r, &[], &scopes, &ctx(T0 + 10));
    assert_eq!(status(&r, "ssh.rootx"), FindingStatus::Fixed);
}

#[test]
fn fixed_detected_again_regresses() {
    let mut r = with_open("x");
    reconcile(&mut r, &[], &none(), &ctx(T0 + 10));
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 20));
    assert_eq!(status(&r, "x"), FindingStatus::Open);
    assert_eq!(last(&r).kind, EventKind::Regressed);
}

#[test]
fn waiver_same_fingerprint_unchanged() {
    for action in [UserAction::Accept { reason: "rete interna".into(), expires: 0 }, UserAction::FalsePositive { reason: "non è un db".into() }] {
        let mut r = with_open("x");
        apply_user(&mut r, "x", action, "dev-a", T0 + 1).unwrap();
        let before = (status(&r, "x"), r.events.len());
        reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 10));
        assert_eq!((status(&r, "x"), r.events.len()), before);
        assert_eq!(r.findings["x"].last_seen, T0 + 10);
    }
}

#[test]
fn waiver_different_fingerprint_is_void() {
    for action in [UserAction::Accept { reason: "r".into(), expires: 0 }, UserAction::FalsePositive { reason: "r".into() }] {
        let mut r = with_open("x");
        apply_user(&mut r, "x", action, "dev-a", T0 + 1).unwrap();
        reconcile(&mut r, &[obs("x", "b")], &none(), &ctx(T0 + 10));
        assert_eq!(status(&r, "x"), FindingStatus::Open);
        assert_eq!(r.findings["x"].waiver, None);
        let e = last(&r);
        assert_eq!(e.kind, EventKind::WaiverVoid);
        assert!(e.note.contains("valore=a") && e.note.contains("valore=b"), "{}", e.note);
    }
}

#[test]
fn accepted_expired_reopens() {
    let mut r = with_open("x");
    apply_user(&mut r, "x", UserAction::Accept { reason: "r".into(), expires: T0 + 100 }, "dev-a", T0 + 1).unwrap();
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 99));
    assert_eq!(status(&r, "x"), FindingStatus::Accepted);
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0 + 100));
    assert_eq!(status(&r, "x"), FindingStatus::Open);
    assert_eq!(last(&r).kind, EventKind::WaiverExpired);
}

#[test]
fn accepted_void_when_kev_or_severity_rises() {
    let mut r = with_open("x");
    apply_user(&mut r, "x", UserAction::Accept { reason: "r".into(), expires: 0 }, "dev-a", T0 + 1).unwrap();
    reconcile(&mut r, &[Observed { kev: true, ..obs("x", "a") }], &none(), &ctx(T0 + 10));
    assert_eq!((status(&r, "x"), last(&r).kind), (FindingStatus::Open, EventKind::WaiverVoid));
    assert!(last(&r).note.contains("KEV"));

    let mut r = with_open("x");
    apply_user(&mut r, "x", UserAction::Accept { reason: "r".into(), expires: 0 }, "dev-a", T0 + 1).unwrap();
    // più bassa: resta accettato
    reconcile(&mut r, &[Observed { severity: Severity::Warning, ..obs("x", "a") }], &none(), &ctx(T0 + 10));
    assert_eq!(status(&r, "x"), FindingStatus::Accepted);
    reconcile(&mut r, &[Observed { severity: Severity::Critical, ..obs("x", "a") }], &none(), &ctx(T0 + 20));
    assert_eq!((status(&r, "x"), last(&r).kind), (FindingStatus::Open, EventKind::WaiverVoid));
}

#[test]
fn waiver_not_detected_and_evaluable_is_fixed() {
    for action in [UserAction::Accept { reason: "r".into(), expires: 0 }, UserAction::FalsePositive { reason: "r".into() }] {
        let mut r = with_open("x");
        apply_user(&mut r, "x", action, "dev-a", T0 + 1).unwrap();
        // senza dati la decisione resta
        reconcile(&mut r, &[], &BTreeSet::from(["x".to_string()]), &ctx(T0 + 5));
        assert_ne!(status(&r, "x"), FindingStatus::Fixed);
        reconcile(&mut r, &[], &none(), &ctx(T0 + 10));
        assert_eq!(status(&r, "x"), FindingStatus::Fixed);
        assert_eq!(last(&r).kind, EventKind::FixVerified);
        assert_eq!(r.findings["x"].waiver, None);
    }
}

#[test]
fn reconcile_is_idempotent_within_the_same_second() {
    let mut r = with_open("x");
    reconcile(&mut r, &[obs("x", "a")], &none(), &ctx(T0));
    assert_eq!(r.events.len(), 1);
    let ids: BTreeSet<&str> = r.events.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids.len(), r.events.len());
}

#[test]
fn user_actions_validate_state_and_text() {
    let mut r = with_open("x");
    assert!(apply_user(&mut r, "nessuno", UserAction::Reopen { note: String::new() }, "d", T0).is_err());
    assert!(apply_user(&mut r, "x", UserAction::Reopen { note: String::new() }, "d", T0).is_err(), "già aperto");
    assert!(apply_user(&mut r, "x", UserAction::Accept { reason: " ".into(), expires: 0 }, "d", T0).is_err(), "motivazione");
    assert!(apply_user(&mut r, "x", UserAction::Accept { reason: "r".into(), expires: T0 + ACCEPT_MAX_SECS + 10 }, "d", T0 + 1).is_err(), "oltre 12 mesi");
    assert!(apply_user(&mut r, "x", UserAction::FalsePositive { reason: String::new() }, "d", T0).is_err());
    let e = apply_user(&mut r, "x", UserAction::Accept { reason: "r".into(), expires: 0 }, "d", T0 + 1).unwrap();
    assert_eq!(e.expires, T0 + 1 + ACCEPT_DEFAULT_SECS);
    let e = apply_user(&mut r, "x", UserAction::Reopen { note: "ci ripenso".into() }, "d", T0 + 2).unwrap();
    assert_eq!((e.before, e.after), (Some(FindingStatus::Accepted), Some(FindingStatus::Open)));
    assert_eq!(r.findings["x"].waiver, None);
    // stesso evento nello stesso istante dallo stesso dispositivo: rifiutato, non duplicato
    apply_user(&mut r, "x", UserAction::DeclareFix { note: String::new() }, "d", T0 + 3).unwrap();
    assert!(apply_user(&mut r, "x", UserAction::DeclareFix { note: String::new() }, "d", T0 + 3).is_err());
}

#[test]
fn verification_is_recorded_without_changing_state() {
    let mut r = with_open("net.db-exposed:3306");
    let long = "x".repeat(TEXT_MAX + 50);
    let v = Verification { method: VerifyMethod::Check { check: "port-filtered:3306".into() }, outcome: VerifyOutcome::Resolved };
    let e = apply_user(&mut r, "net.db-exposed:3306", UserAction::Verify { verification: v.clone(), evidence: long, note: String::new() }, "dev-b", T0 + 5).unwrap();
    assert_eq!((e.kind, e.before, e.after), (EventKind::Verified, Some(FindingStatus::Open), Some(FindingStatus::Open)));
    assert_eq!(e.verification, Some(v));
    assert_eq!(e.evidence.chars().count(), TEXT_MAX + 1, "accorciata con …");
    assert_eq!(e.device, "dev-b");
    assert_eq!(status(&r, "net.db-exposed:3306"), FindingStatus::Open);
    // manuale: serve la motivazione
    let manual = |reason: &str| Verification { method: VerifyMethod::Manual { reason: reason.into() }, outcome: VerifyOutcome::StillPresent };
    assert!(apply_user(&mut r, "net.db-exposed:3306", UserAction::Verify { verification: manual(""), evidence: String::new(), note: String::new() }, "d", T0 + 6).is_err());
    apply_user(&mut r, "net.db-exposed:3306", UserAction::Verify { verification: manual("controllato da console"), evidence: String::new(), note: String::new() }, "d", T0 + 6).unwrap();
    // il formato salvato si rilegge uguale
    let back: SecurityRegister = serde_json::from_value(serde_json::to_value(&r).unwrap()).unwrap();
    assert_eq!(back, r);
}

#[test]
fn engine_findings_convert_with_fingerprint() {
    let inv = opskey_vault::ServerInventory::default();
    for f in crate::engine::scan(&inv, T0).findings {
        let o = Observed::from(&f);
        assert_eq!((o.id, o.fingerprint), (f.id.clone(), f.evidence.fingerprint.clone()));
    }
}
