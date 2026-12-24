//! Una prova per ogni riga della tabella 4.3, più le azioni dell'utente.

use super::*;
use opskey_vault::VerifyOutcome;

const T0: u64 = 1_800_000_000;

fn obs(id: &str, fp: &str) -> Observed {
    Observed { id: id.into(), severity: Severity::High, title: "titolo".into(), fingerprint: fp.into(), evidence: format!("valore={fp}"), kev: false, cve: None }
}

fn ctx(now: u64) -> ScanContext {
    ScanContext { now, scanned_at: 0, device: "dev-a".into(), pack_seq: 7, rules_version: "r1".into(), removed: BTreeSet::new(), external: BTreeSet::new() }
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

#[test]
fn last_seen_is_the_scan_time() {
    let mut r = SecurityRegister::default();
    let c = ScanContext { scanned_at: T0 - 50, ..ctx(T0) };
    reconcile(&mut r, &[obs("x", "a")], &none(), &c);
    assert_eq!((r.findings["x"].first_seen, r.findings["x"].last_seen), (T0 - 50, T0 - 50));
    assert_eq!(last(&r).at, T0, "l'evento porta l'ora della riconciliazione");
}

#[test]
fn history_is_compacted_per_finding() {
    let mut r = with_open("x");
    reconcile(&mut r, &[obs("y", "a")], &none(), &ctx(T0));
    // oscillazione: rilevato / non rilevato per molte scansioni
    for k in 1..=200u64 {
        let found = if k % 2 == 0 { vec![obs("x", "a"), obs("y", "a")] } else { vec![obs("y", "a")] };
        reconcile(&mut r, &found, &none(), &ctx(T0 + k));
    }
    let xs: Vec<&RegisterEvent> = r.events.iter().filter(|e| e.finding == "x").collect();
    assert_eq!(xs.len(), EVENTS_PER_FINDING + 1);
    assert_eq!(xs[0].kind, EventKind::Detected, "il primo resta");
    assert_eq!(xs.last().unwrap().at, T0 + 200);
    assert_eq!(r.events.iter().filter(|e| e.finding == "y").count(), 1, "gli altri riscontri non si toccano");
    // l'unione di due storie compattate, ricompattata, è la compattazione dell'unione
    let mut full = r.clone();
    full.events.extend((0..30).map(|k| RegisterEvent { id: format!("extra{k}"), finding: "x".into(), at: T0 + 100 + k, ..Default::default() }));
    let mut a = full.clone();
    compact(&mut a);
    let mut b = r.clone();
    b.events.extend(full.events.iter().filter(|e| e.id.starts_with("extra")).cloned());
    compact(&mut b);
    let ids = |r: &SecurityRegister| r.events.iter().map(|e| e.id.clone()).collect::<BTreeSet<_>>();
    assert_eq!(ids(&a), ids(&b));
}

/// Dalla raccolta al registro: un soggetto senza dati non si chiude mai, anche quando
/// la stessa regola ha un riscontro su un altro soggetto.
fn e2e(before: serde_json::Value, after: serde_json::Value, kept: &str, closed: &[&str]) {
    let run = |r: &mut SecurityRegister, inv: serde_json::Value, now: u64| {
        let inv: opskey_vault::ServerInventory = serde_json::from_value(inv).unwrap();
        let ev = crate::engine::scan(&inv, now);
        let found: Vec<Observed> = ev.findings.iter().map(Observed::from).collect();
        reconcile(r, &found, &ev.unevaluable_scopes(), &ctx(now));
    };
    let mut r = SecurityRegister::default();
    run(&mut r, before, T0);
    assert_eq!(status(&r, kept), FindingStatus::Open, "{kept} rilevato all'inizio");
    run(&mut r, after, T0 + 10);
    assert_eq!(status(&r, kept), FindingStatus::Open, "{kept} senza dati: resta aperto");
    assert!(r.findings[kept].not_verifiable);
    for c in closed {
        assert_eq!(status(&r, c), FindingStatus::Fixed, "{c}");
    }
}

#[test]
fn e2e_container_without_inspection_stays_open() {
    let ct = |id: &str, sec: serde_json::Value| serde_json::json!({ "id": id, "name": id, "security": sec });
    e2e(
        serde_json::json!({ "containers": [ct("ct:a", serde_json::json!({ "privileged": true, "user": "1000" })), ct("ct:b", serde_json::json!({ "privileged": false, "user": "1000" }))] }),
        serde_json::json!({ "containers": [ct("ct:a", serde_json::Value::Null), ct("ct:b", serde_json::json!({ "privileged": true, "user": "1000" }))] }),
        "container.privileged:ct:a",
        &[],
    );
}

#[test]
fn e2e_disk_with_unreadable_usage_stays_open() {
    e2e(
        serde_json::json!({ "disks": [{ "mount": "/", "use_pct": "95%" }, { "mount": "/srv", "use_pct": "10%" }] }),
        serde_json::json!({ "disks": [{ "mount": "/", "use_pct": "?" }, { "mount": "/srv", "use_pct": "97%" }] }),
        "res.disk-full:/",
        &[],
    );
}

#[test]
fn e2e_eol_component_without_known_version_stays_open() {
    let c = |id: &str, v: &str| serde_json::json!({ "id": id, "name": id, "version": v });
    e2e(
        serde_json::json!({ "components": [c("mysql", "5.7.44"), c("postgres", "16.4")] }),
        serde_json::json!({ "components": [c("mysql", "n/d"), c("postgres", "9.6.24")] }),
        "eol.database:mysql",
        &[],
    );
}

/// Nella stessa scansione: un soggetto sparito si chiude, quello senza dati no.
#[test]
fn e2e_only_evaluated_subjects_close() {
    let ct = |id: &str, sec: serde_json::Value| serde_json::json!({ "id": id, "name": id, "security": sec });
    let p = |on: bool| serde_json::json!({ "privileged": on, "user": "1000" });
    e2e(
        serde_json::json!({ "containers": [ct("ct:a", p(true)), ct("ct:b", p(true)), ct("ct:c", p(true))] }),
        serde_json::json!({ "containers": [ct("ct:a", serde_json::Value::Null), ct("ct:b", p(false)), ct("ct:c", p(true))] }),
        "container.privileged:ct:a",
        &["container.privileged:ct:b"],
    );
}

#[test]
fn e2e_unrecognized_os_keeps_os_eol_open() {
    e2e(
        serde_json::json!({ "os_release": { "id": "ubuntu", "version_id": "18.04" } }),
        serde_json::json!({ "os_release": { "id": "sconosciuto", "version_id": "1" } }),
        "eol.os",
        &[],
    );
}

fn cve_match(id: &str, package: &str, fixed: &str) -> crate::cve::CveMatch {
    crate::cve::CveMatch {
        id: id.into(),
        package: package.into(),
        binaries: vec![],
        installed: "6.1.0-1".into(),
        fixed: Some(fixed.into()),
        severity: "high".into(),
        advisory: None,
        note: None,
        summary: String::new(),
        kev: false,
        epss: 0,
        priority: 3,
        kernel: package == "linux",
        origin_unverified: false,
    }
}

fn run_cve(reg: &mut SecurityRegister, report: &crate::cve::CveReport, now: u64) {
    let (found, unknown) = cve_findings(reg, Some(report));
    reconcile(reg, &found, &unknown, &ScanContext { now, ..Default::default() });
}

#[test]
fn cve_del_kernel_riavvio_e_kernel_non_identificato() {
    use crate::cve::{CveReport, REBOOT_FIXES_CVES};
    let k = "cve-pkg:linux";
    let mut reg = SecurityRegister::default();
    let mut report = CveReport { matches: vec![cve_match("CVE-1", "linux", "6.1.0-9")], ..Default::default() };
    run_cve(&mut reg, &report, 100);

    // kernel in esecuzione non identificato: la CVE del kernel non si chiude
    report = CveReport { kernel_running_unknown: true, ..Default::default() };
    run_cve(&mut reg, &report, 200);
    assert!(reg.findings[k].status == FindingStatus::Open && reg.findings[k].not_verifiable);

    // corretto ma non riavviato: resta aperta, e compare il riscontro unico del riavvio
    report = CveReport { reboot_pending: vec![cve_match("CVE-1", "linux", "6.1.0-9"), cve_match("CVE-2", "linux", "6.1.0-9")], ..Default::default() };
    run_cve(&mut reg, &report, 300);
    assert_eq!(reg.findings.keys().map(String::as_str).collect::<Vec<_>>(), [k, REBOOT_FIXES_CVES]);
    assert_eq!(reg.findings[k].status, FindingStatus::Open);
    assert!(reg.findings[REBOOT_FIXES_CVES].evidence.contains("2 CVE: CVE-1, CVE-2"));

    run_cve(&mut reg, &CveReport::default(), 400);
    assert!(reg.findings.values().all(|s| s.status == FindingStatus::Fixed));
}

#[test]
fn cve_chiuse_da_tempo_tolte_salvo_interventi_dell_utente() {
    use crate::cve::CveReport;
    let report = CveReport { matches: vec![cve_match("CVE-1", "a", "2"), cve_match("CVE-2", "b", "2")], ..Default::default() };
    let mut reg = SecurityRegister::default();
    run_cve(&mut reg, &report, 100);
    apply_user(&mut reg, "cve-pkg:b", UserAction::DeclareFix { note: "fatto".into() }, "d", 150).unwrap();
    run_cve(&mut reg, &CveReport::default(), 200);

    run_cve(&mut reg, &CveReport::default(), 200 + CVE_CLOSED_KEEP_SECS);
    assert_eq!(reg.findings.len(), 2);
    let mut again = reg.clone();
    run_cve(&mut reg, &CveReport::default(), 201 + CVE_CLOSED_KEEP_SECS);
    run_cve(&mut again, &CveReport::default(), 201 + CVE_CLOSED_KEEP_SECS);
    assert_eq!(reg, again, "deterministico");
    assert_eq!(reg.findings.keys().map(String::as_str).collect::<Vec<_>>(), ["cve-pkg:b"]);
    assert!(reg.events.iter().all(|e| e.finding == "cve-pkg:b"));
}

#[test]
fn cve_raggruppate_per_pacchetto() {
    use crate::cve::CveReport;
    let id = "cve-pkg:openssl";
    let mut low = cve_match("CVE-1", "openssl", "3.0.9-1");
    low.severity = "low".into();
    let mut high = cve_match("CVE-2", "openssl", "3.0.11-1");
    (high.severity, high.epss) = ("critical".into(), 500);
    let mut reg = SecurityRegister::default();
    let report = |list: &[&crate::cve::CveMatch]| CveReport { matches: list.iter().map(|m| (*m).clone()).collect(), ..Default::default() };
    run_cve(&mut reg, &report(&[&low, &high]), 100);
    let st = reg.findings[id].clone();
    let c = st.cve.unwrap();
    assert_eq!((st.severity, st.kev, c.epss, c.total, c.fixed.as_deref()), (Severity::Critical, false, 500, 2, Some("3.0.11-1")));
    assert_eq!(c.cves.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["CVE-2", "CVE-1"]);

    // stesso insieme: l'accettazione resta; una CVE nuova la fa decadere
    apply_user(&mut reg, id, UserAction::Accept { reason: "ok".into(), expires: 0 }, "d", 150).unwrap();
    run_cve(&mut reg, &report(&[&high, &low]), 200);
    assert_eq!(reg.findings[id].status, FindingStatus::Accepted);
    let new = cve_match("CVE-3", "openssl", "3.0.9-1");
    run_cve(&mut reg, &report(&[&low, &high, &new]), 300);
    assert_eq!(reg.findings[id].status, FindingStatus::Open);
    assert_eq!(reg.events.last().unwrap().kind, EventKind::WaiverVoid);

    // ne resta una: aperto; nessuna: chiuso
    run_cve(&mut reg, &report(&[&low]), 400);
    assert_eq!((reg.findings[id].status, reg.findings[id].severity), (FindingStatus::Open, Severity::Info));
    run_cve(&mut reg, &report(&[]), 500);
    assert_eq!(reg.findings[id].status, FindingStatus::Fixed);

    // l'elenco è limitato, il totale no
    let many: Vec<_> = (0..25).map(|i| cve_match(&format!("CVE-{i}"), "openssl", "4")).collect();
    run_cve(&mut reg, &CveReport { matches: many, ..Default::default() }, 600);
    let c = reg.findings[id].cve.clone().unwrap();
    assert_eq!((c.total, c.cves.len()), (25, CVE_LIST_MAX));
}

/// Misura, a mano: `cargo test -p opskey-secscan misura_registro -- --ignored --nocapture`.
#[test]
#[ignore = "misura della dimensione del registro"]
fn misura_registro() {
    use crate::cve::CveReport;
    use opskey_vault::{Package, ServerScan};
    let packages = (0..600).map(|i| Package { name: format!("libesempio{i}"), source: format!("esempio{i}"), version: "1.2.3-4+deb12u1".into(), ..Default::default() }).collect();
    let mut scan = ServerScan::default();
    scan.inventory.packages = packages;
    // (CVE, pacchetti oltre al kernel): al kernel vanno i due terzi
    for (n, others) in [(100, 10), (300, 30), (1000, 60), (1000, 150), (1000, 333)] {
        let matches = (0..n)
            .map(|i| {
                let package = if i < n * 2 / 3 { "linux".to_string() } else { format!("esempio{}", i % others) };
                let mut m = cve_match(&format!("CVE-2024-{:05}", 10000 + i), &package, "6.1.128-1");
                (m.installed, m.epss) = ("6.1.55-1".into(), 12);
                m
            })
            .collect();
        let mut reg = SecurityRegister { scan: Some(scan.clone()), ..Default::default() };
        let base = serde_json::to_vec(&reg).unwrap().len();
        let report = CveReport { matches, ..Default::default() };
        let ctx = ScanContext { now: 1_797_900_000, device: "0123456789abcdef".into(), pack_seq: 1_797_800_000, rules_version: "0.1.0".into(), ..Default::default() };
        let (found, unknown) = cve_findings(&reg, Some(&report));
        reconcile(&mut reg, &found, &unknown, &ctx);
        let open = serde_json::to_vec(&reg).unwrap().len();
        // dopo l'aggiornamento del server: ogni riscontro ha anche la chiusura
        let (found, unknown) = cve_findings(&reg, Some(&CveReport::default()));
        reconcile(&mut reg, &found, &unknown, &ctx);
        let closed = serde_json::to_vec(&reg).unwrap().len();
        println!("{n} CVE in {} pacchetti: {open} byte aperti, {closed} dopo la chiusura (scansione {base}), limite {}", reg.findings.len(), opskey_vault::MAX_REMOTE_CT);
    }
}

#[test]
fn cve_di_pacchetto_diventato_esterno_non_si_chiude() {
    use crate::cve::CveReport;
    let id = "cve-pkg:php8.2";
    let mut reg = SecurityRegister::default();
    run_cve(&mut reg, &CveReport { matches: vec![cve_match("CVE-1", "php8.2", "2")], ..Default::default() }, 100);

    let report = CveReport { external: ["php8.2".to_string()].into(), ..Default::default() };
    let (found, unknown) = cve_findings(&reg, Some(&report));
    let ctx = ScanContext { now: 200, external: external_ids(&reg, Some(&report)), ..Default::default() };
    reconcile(&mut reg, &found, &unknown, &ctx);
    assert_eq!(reg.findings[id].status, FindingStatus::Open);
    assert!(reg.findings[id].not_verifiable);
    assert!(reg.events.last().unwrap().note.starts_with("pacchetto da repository esterno"));
}
