use super::*;

const PW: &str = "correct horse battery";

fn item(kind: ItemKind, title: &str) -> Item {
    Item {
        id: String::new(),
        node_id: None,
        kind,
        title: title.into(),
        description: String::new(),
        tags: vec![],
        folder: String::new(),
        url: String::new(),
        fields: vec![],
        key: None,
        server: None,
        content: Secret::default(),
        file: None,
        updated_at: 0,
        secret_changed_at: 0,
        kube: None,
        totp: None,
    }
}

fn node(parent: Option<&str>, kind: NodeKind, name: &str) -> Node {
    Node { id: String::new(), parent_id: parent.map(Into::into), kind, name: name.into(), description: String::new(), folders: vec![] }
}

#[test]
fn create_unlock_roundtrip_and_wrong_password() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut it = item(ItemKind::Credential, "netbird");
    it.fields.push(Field { name: "password".into(), value: "s3cr3t".into(), secret: true });
    it.tags = vec![" VPN ".into(), "vpn".into(), "".into()];
    let saved = v.save_item(it).unwrap();
    assert_eq!(saved.tags, vec!["vpn"]);
    drop(v);

    // né il segreto né il titolo compaiono in chiaro su disco
    assert!(!disk_contains(dir.path(), b"s3cr3t"));
    assert!(!disk_contains(dir.path(), b"netbird"));

    assert!(matches!(Vault::unlock(dir.path(), "wrong password!"), Err(Error::WrongPassword)));
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.item(&saved.id).unwrap().fields[0].value, "s3cr3t");
    assert!(matches!(Vault::create(dir.path(), PW), Err(Error::AlreadyExists)));
}

#[test]
fn weak_password_and_tampered_data_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(Vault::create(dir.path(), "short"), Err(Error::WeakPassword)));
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let doc = v.save_item(item(ItemKind::Document, "doc")).unwrap();
    tamper_entry(dir.path(), &doc.id, |env| {
        let mut ct = unb64(&env.ct).unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 1;
        env.ct = b64(&ct);
    });
    assert_unreadable(dir.path(), &doc.id);
}

/// La voce alterata non si carica, si segnala e il suo file resta identico
/// anche dopo un salvataggio.
fn assert_unreadable(dir: &Path, id: &str) {
    let path = dir.join("entries").join(format!("{id}.json"));
    let raw = fs::read(&path).unwrap();
    let mut v = Vault::unlock(dir, PW).unwrap();
    assert!(v.item(id).is_err() && !v.data.nodes.iter().any(|n| n.id == id), "{id} caricata");
    assert!(v.open_warnings().iter().any(|w| w.contains(id)), "{:?}", v.open_warnings());
    // l'avviso dice il tipo di errore, mai il messaggio di serde
    assert!(v.open_warnings().iter().all(|w| !w.contains("line") && !w.contains("column")), "{:?}", v.open_warnings());
    v.save_item(item(ItemKind::Document, "altro")).unwrap();
    v.data.settings.auto_lock_minutes += 1;
    if id == SETTINGS_ID {
        // impostazioni illeggibili: salvarle è un errore esplicito, non un Ok muto
        assert!(v.check_settings_writable().is_err());
        assert!(matches!(v.save(), Err(Error::Invalid(m)) if m.contains("illeggibili")));
        v.data.settings.auto_lock_minutes -= 1;
        v.save().unwrap();
    } else {
        v.check_settings_writable().unwrap();
        v.save().unwrap();
    }
    assert_eq!(fs::read(&path).unwrap(), raw);
}

#[test]
fn change_password_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    v.save_item(item(ItemKind::Document, "doc")).unwrap();
    assert!(matches!(v.change_password("nope nope nope", "another long one"), Err(Error::WrongPassword)));
    v.change_password(PW, "another long one").unwrap();
    assert!(Vault::unlock(dir.path(), PW).is_err());
    assert_eq!(Vault::unlock(dir.path(), "another long one").unwrap().data.items.len(), 1);
}

#[test]
fn tree_rules() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Group, "dylog")).unwrap();
    let c = v.save_node(node(Some(&g.id), NodeKind::Client, "sender")).unwrap();
    let p = v.save_node(node(Some(&c.id), NodeKind::Project, "scontrini")).unwrap();
    assert!(v.save_node(node(Some(&p.id), NodeKind::Client, "x")).is_err());
    // livelli liberi: cliente alla radice, brand dentro cliente, gruppo dentro brand
    let c2 = v.save_node(node(None, NodeKind::Client, "solo")).unwrap();
    let b = v.save_node(node(Some(&c2.id), NodeKind::Brand, "marca")).unwrap();
    v.save_node(node(Some(&b.id), NodeKind::Group, "sotto")).unwrap();
    // niente cicli e niente progetto con figli
    let mut moved = g.clone();
    moved.parent_id = Some(c.id.clone());
    assert!(v.save_node(moved).is_err());
    let mut leaf = c.clone();
    leaf.kind = NodeKind::Project;
    assert!(v.save_node(leaf).is_err());

    let mut it = item(ItemKind::Credential, "netbird");
    it.node_id = Some(p.id.clone());
    let it = v.save_item(it).unwrap();
    assert!(v.delete_node(&p.id).is_err());
    v.delete_item(&it.id).unwrap();
    v.delete_node(&p.id).unwrap();
}

#[test]
fn files_are_encrypted_and_bound_to_their_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let a = v.import_file(None, "a.txt".into(), b"hello file").unwrap();
    let b = v.import_file(None, "b.txt".into(), b"other").unwrap();
    assert_eq!(v.read_file(&a.id).unwrap().as_slice(), b"hello file");
    // un blob spostato sotto un altro id non si decifra
    fs::copy(v.blob_path(&a.id), v.blob_path(&b.id)).unwrap();
    assert!(v.read_file(&b.id).is_err());
    // il salvataggio dall'interfaccia non tocca i metadati del file
    let mut edit = v.item(&a.id).unwrap().clone();
    edit.file = None;
    v.save_item(edit).unwrap();
    assert!(v.item(&a.id).unwrap().file.is_some());
    let c = v.duplicate_item(&a.id).unwrap();
    assert_eq!(c.title, "a.txt (copia)");
    assert_eq!(v.read_file(&c.id).unwrap().as_slice(), b"hello file");
    let a_blob = v.blob_path(&a.id);
    v.delete_item(&a.id).unwrap();
    assert!(!a_blob.exists());
    assert!(!dir.path().join("entries").join(format!("{}.json", a.id)).exists());
    assert_eq!(v.read_file(&c.id).unwrap().as_slice(), b"hello file");
}

#[test]
fn duplicate_copies_secrets_with_new_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut it = item(ItemKind::Credential, "netbird");
    it.fields.push(Field { name: "pwd".into(), value: "s3cret".into(), secret: true, ..Default::default() });
    let a = v.save_item(it).unwrap();
    let c = v.duplicate_item(&a.id).unwrap();
    assert_ne!(c.id, a.id);
    assert_eq!(v.item(&c.id).unwrap().fields[0].value, "s3cret");
    assert!(v.duplicate_item("nope").is_err());
}

#[test]
fn redacted_hides_secrets_and_delete_unlinks_keys() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut k = item(ItemKind::SshKey, "gitea");
    k.key = Some(SshKey { private_key: "PRIV".into(), passphrase: "pp".into(), public_key: "PUB".into(), ..Default::default() });
    let k = v.save_item(k).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "188.15.15.10".into(), password: "pw".into(), key_item_id: Some(k.id.clone()), ..Default::default() });
    s.fields.push(Field { name: "user".into(), value: "root".into(), secret: false });
    let s = v.save_item(s).unwrap();

    let r = v.item(&k.id).unwrap().redacted();
    let key = r.key.unwrap();
    assert_eq!((key.private_key.as_str(), key.passphrase.as_str(), key.public_key.as_str()), ("", "", "PUB"));
    let r = v.item(&s.id).unwrap().redacted();
    assert_eq!(r.server.as_ref().unwrap().password, "");
    assert_eq!(r.fields[0].value, "root");

    v.delete_item(&k.id).unwrap();
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().key_item_id, None);
}

#[test]
fn ai_keys_are_persisted_but_never_in_settings() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    v.data.settings.ai = AiSettings { provider: "anthropic".into(), cloud_consent: "anthropic".into(), ..Default::default() };
    v.data.ai_keys.anthropic = "sk-ant-SEGRETA".into();
    v.save().unwrap();

    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.data.ai_keys.anthropic, "sk-ant-SEGRETA");
    assert_eq!(v.data.settings.ai.provider, "anthropic");
    // le Settings sono ciò che va all'interfaccia (snapshot)
    let json = serde_json::to_string(&v.data.settings).unwrap();
    assert!(!json.contains("SEGRETA"), "{json}");
    assert!(!format!("{:?}", v.data).contains("SEGRETA"));
}

#[test]
fn settings_without_ai_fields_still_load() {
    let old: VaultData = serde_json::from_str(r#"{"nodes":[],"items":[],"settings":{"auto_lock_minutes":5,"clipboard_clear_seconds":20}}"#).unwrap();
    assert_eq!(old.settings.auto_lock_minutes, 5);
    assert_eq!(old.settings.ai, AiSettings::default());
    assert_eq!(old.settings.secret_max_age_days, 180);
    assert!(old.ai_keys.anthropic.is_empty());
}

#[test]
fn ai_settings_without_effort_and_suggest_model_still_load() {
    let old: AiSettings = serde_json::from_str(r#"{"provider":"claude_cli","model":"opus","base_url":"","cloud_consent":"claude_cli"}"#).unwrap();
    assert_eq!(old, AiSettings { provider: "claude_cli".into(), model: "opus".into(), cloud_consent: "claude_cli".into(), ..Default::default() });
    assert!(old.effort.is_empty() && old.suggest_model.is_empty() && old.suggest_effort.is_empty());
    assert!(!serde_json::to_string(&old).unwrap().contains("effort"), "campi vuoti: le impostazioni non cambiano");
}

#[test]
fn folder_defaults_for_old_items_and_is_trimmed() {
    let old: Item = serde_json::from_str(r#"{"id":"a","node_id":null,"kind":"document","title":"x"}"#).unwrap();
    assert_eq!(old.folder, "");
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut it = item(ItemKind::Document, "doc");
    it.folder = "  fatture  ".into();
    assert_eq!(v.save_item(it).unwrap().folder, "fatture");
}

#[test]
fn nodes_without_folders_still_load() {
    let n: Node = serde_json::from_str(r#"{"id":"a","parent_id":null,"kind":"project","name":"p"}"#).unwrap();
    assert!(n.folders.is_empty());
}

#[test]
fn folders_create_rename_delete() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let p = v.save_node(node(None, NodeKind::Project, "p")).unwrap().id;
    let q = v.save_node(node(None, NodeKind::Project, "q")).unwrap().id;
    let folders = |v: &Vault, id: &str| v.node(id).unwrap().folders.clone();

    v.folder_create(&p, "  vpn ").unwrap();
    assert!(v.folder_create(&p, "vpn").is_err());
    assert!(v.folder_create(&p, "   ").is_err());
    v.folder_create(&q, "vpn").unwrap(); // stesso nome, altro nodo
    assert_eq!(folders(&v, &p), ["vpn"]);

    // una cartella scritta nella voce diventa esplicita
    let mut a = item(ItemKind::Credential, "a");
    a.node_id = Some(p.clone());
    a.folder = "server".into();
    let a = v.save_item(a).unwrap().id;
    let mut b = item(ItemKind::Credential, "b");
    b.node_id = Some(q.clone());
    b.folder = "vpn".into();
    let b = v.save_item(b).unwrap().id;
    assert_eq!(folders(&v, &p), ["vpn", "server"]);

    // save_node non tocca le cartelle
    let mut n = v.node(&p).unwrap().clone();
    n.folders.clear();
    v.save_node(n).unwrap();
    assert_eq!(folders(&v, &p), ["vpn", "server"]);

    // rinomina su un nome esistente: le cartelle si fondono
    v.folder_rename(&p, "server", "vpn").unwrap();
    assert_eq!(folders(&v, &p), ["vpn"]);
    assert_eq!(v.item(&a).unwrap().folder, "vpn");
    v.folder_rename(&p, "vpn", " rete ").unwrap();
    assert_eq!(v.item(&a).unwrap().folder, "rete");
    assert_eq!(v.item(&b).unwrap().folder, "vpn"); // altro nodo, invariata

    // elimina: la voce resta, senza cartella; persistito su disco
    v.folder_delete(&p, "rete").unwrap();
    drop(v);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(folders(&v, &p).is_empty());
    assert_eq!(v.item(&a).unwrap().folder, "");
    assert_eq!(folders(&v, &q), ["vpn"]);
}

#[test]
fn secret_changed_at_follows_secret_material_only() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let doc = v.save_item(item(ItemKind::Document, "doc")).unwrap();
    assert_eq!(doc.secret_changed_at, 0, "niente segreti, niente età");

    let mut it = item(ItemKind::Credential, "db");
    it.fields.push(Field { name: "password".into(), value: "one".into(), secret: true });
    it.secret_changed_at = 42; // l'interfaccia non può imporla
    let mut it = v.save_item(it).unwrap();
    assert!(it.secret_changed_at > 42);

    // modifiche non segrete: resta quella salvata, anche se il form manda altro
    let t0 = 1_000;
    v.data.items[1].secret_changed_at = t0;
    it.title = "db prod".into();
    it.fields.push(Field { name: "user".into(), value: "root".into(), secret: false });
    it.secret_changed_at = 5;
    let mut it = v.save_item(it).unwrap();
    assert_eq!(it.secret_changed_at, t0);

    // cambia il segreto: si aggiorna
    it.fields[0].value = "two".into();
    let mut it = v.save_item(it).unwrap();
    assert!(it.secret_changed_at > t0);

    // anche password del server e chiave contano
    v.data.items[1].secret_changed_at = t0;
    it.server = Some(Server { password: "pw".into(), ..Default::default() });
    let mut it = v.save_item(it).unwrap();
    assert!(it.secret_changed_at > t0);
    v.data.items[1].secret_changed_at = t0;
    it.key = Some(SshKey { passphrase: "pp".into(), ..Default::default() });
    let it = v.save_item(it).unwrap();
    assert!(it.secret_changed_at > t0);
}

#[test]
fn old_items_get_secret_age_from_updated_at_on_unlock() {
    let old: Item = serde_json::from_str(r#"{"id":"a","node_id":null,"kind":"credential","title":"x","updated_at":7}"#).unwrap();
    assert_eq!(old.secret_changed_at, 0);
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut it = item(ItemKind::Credential, "x");
    it.fields.push(Field { name: "password".into(), value: "s".into(), secret: true });
    let x = v.save_item(it).unwrap();
    let doc = v.save_item(item(ItemKind::Document, "doc")).unwrap();
    v.data.items[0].secret_changed_at = 0;
    v.data.items[0].updated_at = 7;
    v.save().unwrap();
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.item(&x.id).unwrap().secret_changed_at, 7);
    assert_eq!(v.item(&doc.id).unwrap().secret_changed_at, 0);
}

#[test]
fn server_os_is_set_by_vault_and_kept_by_save_item() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), os: Some(ServerOs { pretty_name: "finto".into(), ..Default::default() }), ..Default::default() });
    let s = v.save_item(s).unwrap();
    assert_eq!(s.server.as_ref().unwrap().os, None, "il form non può inventarlo");

    v.set_server_os(&s.id, ServerOs { pretty_name: "Debian 12".into(), kernel: "Linux 6.1".into(), checked_at: 0 }).unwrap();
    let mut stale = s.clone(); // form aperto prima del rilevamento
    stale.title = "srv1".into();
    let saved = v.save_item(stale).unwrap();
    let os = saved.server.unwrap().os.unwrap();
    assert_eq!(os.pretty_name, "Debian 12");
    assert!(os.checked_at > 0);

    let old: Server = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
    assert_eq!(old.os, None);
    assert!(v.set_server_os("nope", ServerOs::default()).is_err());
}

#[test]
fn server_scan_is_set_by_vault_and_kept_by_save_item() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), scan: Some(ServerScan { notes: "finto".into(), ..Default::default() }), ..Default::default() });
    let s = v.save_item(s).unwrap();
    assert_eq!(s.server.as_ref().unwrap().scan, None, "il form non può inventarla");
    assert!(v.set_server_scan_graph(&s.id, serde_json::json!({}), String::new()).is_err(), "serve prima una scansione");

    let inv = ServerInventory { hostname: "web1".into(), components: vec![Component { id: "nginx".into(), name: "nginx".into(), version: "1.22.1".into(), kind: "web".into(), ..Default::default() }], ..Default::default() };
    v.set_server_scan(&s.id, inv.clone()).unwrap();
    v.set_server_scan_graph(&s.id, serde_json::json!({"nodes": []}), "nota".into()).unwrap();
    let mut stale = s.clone(); // form aperto prima della scansione
    stale.title = "srv1".into();
    stale.server.as_mut().unwrap().scan = Some(ServerScan::default());
    assert_eq!(v.save_item(stale).unwrap().server.unwrap().scan, None, "la scansione sta nel registro, non nella voce");
    let scan = v.register(&s.id).unwrap().scan.clone().unwrap();
    assert_eq!(scan.inventory, inv);
    assert_eq!(scan.notes, "nota");
    assert!(scan.scanned_at > 0 && scan.graph.is_some());

    v.set_server_scan(&s.id, inv).unwrap();
    assert_eq!(v.register(&s.id).unwrap().scan.as_ref().unwrap().graph, None, "nuova scansione: la mappa AI vecchia decade");

    let old: Server = serde_json::from_str(r#"{"host":"h","os":null}"#).unwrap();
    assert_eq!(old.scan, None);
    assert!(v.set_server_scan("nope", ServerInventory::default()).is_err());
}

#[test]
fn server_security_is_backend_owned_and_survives_rescan() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), security: Some(SecurityReport { provider_model: "finto".into(), ..Default::default() }), ..Default::default() });
    let s = v.save_item(s).unwrap();
    assert_eq!(s.server.as_ref().unwrap().security, None, "il form non può inventarla");

    v.set_server_scan(&s.id, ServerInventory::default()).unwrap();
    let alert = Alert { id: "rule:exposed:6379".into(), severity: Severity::Critical, category: AlertCategory::Exposure, port: Some(6379), ..Default::default() };
    v.set_server_security(&s.id, SecurityReport { analyzed_at: 1, provider_model: String::new(), alerts: vec![alert.clone()] }).unwrap();
    let mut stale = s.clone();
    stale.title = "srv1".into();
    assert_eq!(v.save_item(stale).unwrap().server.unwrap().security, None);
    let rep = v.register(&s.id).unwrap().security.clone().unwrap();
    assert_eq!(rep.alerts, vec![alert]);
    assert!(rep.analyzed_at > 1, "la data la mette il vault");

    v.set_server_scan(&s.id, ServerInventory::default()).unwrap();
    assert!(v.register(&s.id).unwrap().security.is_some(), "una nuova scansione non cancella l'analisi");

    let old: Server = serde_json::from_str(r#"{"host":"h","scan":null}"#).unwrap();
    assert_eq!(old.security, None);
    let a: Alert = serde_json::from_str(r#"{"severity":"high","category":"cve","cve":["CVE-2024-1234"]}"#).unwrap();
    assert_eq!((a.severity, a.category, a.component), (Severity::High, AlertCategory::Cve, None));
    assert!(v.set_server_security("nope", SecurityReport::default()).is_err());
}

#[test]
fn host_key_is_kept_by_save_item_and_cleared_only_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), host_key: "SHA256:dal-form".into(), ..Default::default() });
    let s = v.save_item(s).unwrap();
    assert_eq!(s.server.as_ref().unwrap().host_key, "", "una voce nuova non porta impronte dal modulo");
    let stale = s.clone(); // modulo aperto prima del primo collegamento
    v.data.items.iter_mut().find(|i| i.id == s.id).unwrap().server.as_mut().unwrap().host_key = "SHA256:tofu".into();
    v.save().unwrap();
    v.save_item(stale).unwrap();
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().host_key, "SHA256:tofu");
    v.forget_host_key(&s.id).unwrap();
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().host_key, "");
}

#[test]
fn create_interrupted_before_header_can_be_retried() {
    let dir = tempfile::tempdir().unwrap();
    // crash simulato: dati scritti, header mai arrivato su disco
    fs::create_dir_all(dir.path().join("blobs")).unwrap();
    fs::write(dir.path().join("data.enc"), b"resto di un create interrotto").unwrap();
    assert!(!exists(dir.path()));
    let mut v = Vault::create(dir.path(), PW).unwrap();
    v.save_item(item(ItemKind::Document, "doc")).unwrap();
    assert_eq!(Vault::unlock(dir.path(), PW).unwrap().data.items.len(), 1);
    // la scrittura atomica non lascia temporanei
    assert!(fs::read_dir(dir.path()).unwrap().all(|e| e.unwrap().path().extension().is_none_or(|x| x != "tmp")));
}

// --- formato v2 ---

/// Cerca `needle` in tutti i file sotto `dir`.
fn disk_contains(dir: &Path, needle: &[u8]) -> bool {
    fs::read_dir(dir).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() { disk_contains(&p, needle) } else { fs::read(&p).unwrap().windows(needle.len()).any(|w| w == needle) }
    })
}

fn tamper_entry(dir: &Path, id: &str, f: impl FnOnce(&mut Envelope)) {
    let p = dir.join("entries").join(format!("{id}.json"));
    let mut env: Envelope = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    f(&mut env);
    fs::write(&p, serde_json::to_vec(&env).unwrap()).unwrap();
}

/// Tutti i file della cartella (percorso relativo → contenuto).
fn snapshot(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.strip_prefix(dir).unwrap().to_path_buf(), fs::read(&p).unwrap());
            }
        }
    }
    out
}

fn same_data(a: &VaultData, b: &VaultData) {
    let norm = |d: &VaultData| {
        let mut d = d.clone();
        d.nodes.sort_by(|x, y| x.id.cmp(&y.id));
        d.items.sort_by(|x, y| x.id.cmp(&y.id));
        serde_json::to_value(&d).unwrap()
    };
    assert_eq!(norm(a), norm(b));
}

#[test]
fn v2_roundtrip_one_file_per_entry() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Group, "gruppo-segreto")).unwrap();
    let mut it = item(ItemKind::Credential, "db");
    it.node_id = Some(g.id.clone());
    it.fields.push(Field { name: "password".into(), value: "pw-del-db".into(), secret: true });
    let it = v.save_item(it).unwrap();
    let f = v.import_file(Some(g.id.clone()), "nota.txt".into(), b"contenuto riservato").unwrap();
    v.data.ai_keys.openai = "sk-openai-SEGRETA".into();
    v.save().unwrap();
    let before = v.data.clone();
    drop(v);

    let header: serde_json::Value = serde_json::from_slice(&fs::read(dir.path().join("vault.json")).unwrap()).unwrap();
    assert_eq!(header["version"], HEADER_VERSION);
    // una voce per file: due voci, un nodo, le impostazioni
    assert_eq!(fs::read_dir(dir.path().join("entries")).unwrap().count(), 4);
    for needle in [&b"gruppo-segreto"[..], b"pw-del-db", b"nota.txt", b"contenuto riservato", b"SEGRETA"] {
        assert!(!disk_contains(dir.path(), needle), "{}", String::from_utf8_lossy(needle));
    }

    let v = Vault::unlock(dir.path(), PW).unwrap();
    same_data(&v.data, &before);
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"contenuto riservato");

    // solo la voce cambiata si riscrive, con revisione nuova
    let snap = snapshot(dir.path());
    let mut v = v;
    let mut edit = v.item(&it.id).unwrap().clone();
    edit.title = "db prod".into();
    v.save_item(edit).unwrap();
    let after = snapshot(dir.path());
    let changed: Vec<_> = after.keys().filter(|k| snap.get(*k) != after.get(*k)).collect();
    assert_eq!(changed, vec![&Path::new("entries").join(format!("{}.json", it.id))]);
    let env: Envelope = serde_json::from_slice(&after[changed[0]]).unwrap();
    assert_eq!(env.rev, 2);
}

#[test]
fn tampered_or_swapped_blocks_fail() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let a = v.save_item(item(ItemKind::Document, "a")).unwrap();
    let b = v.save_item(item(ItemKind::Document, "b")).unwrap();
    let f = v.import_file(None, "f".into(), b"bytes").unwrap();
    drop(v);
    let base = snapshot(dir.path());
    let restore = || {
        for (p, bytes) in &base {
            fs::write(dir.path().join(p), bytes).unwrap();
        }
    };

    // metadati in chiaro alterati: la revisione è nell'AAD
    tamper_entry(dir.path(), &a.id, |env| env.rev += 1);
    assert_unreadable(dir.path(), &a.id);
    restore();

    // il contenuto di una voce copiato sotto un'altra
    let ea = dir.path().join("entries").join(format!("{}.json", a.id));
    let eb = dir.path().join("entries").join(format!("{}.json", b.id));
    let ct_a: Envelope = serde_json::from_slice(&fs::read(&ea).unwrap()).unwrap();
    tamper_entry(dir.path(), &b.id, |env| env.ct = ct_a.ct.clone());
    assert_unreadable(dir.path(), &b.id);
    restore();
    fs::copy(&ea, &eb).unwrap(); // file intero: l'id nel file non coincide col nome
    assert_unreadable(dir.path(), &b.id);
    restore();

    // blob alterato: la voce si apre, il file no
    let v = Vault::unlock(dir.path(), PW).unwrap();
    let blob = v.blob_path(&f.id);
    let mut raw = fs::read(&blob).unwrap();
    raw[30] ^= 1;
    fs::write(&blob, raw).unwrap();
    assert!(matches!(v.read_file(&f.id), Err(Error::Decrypt)));
    restore();

    // concessione della chiave di collezione alterata
    let coll = fs::read_dir(dir.path().join("collections")).unwrap().next().unwrap().unwrap().path();
    let mut file: CollectionFile = serde_json::from_slice(&fs::read(&coll).unwrap()).unwrap();
    let mut ct = unb64(&file.grants[0].ct).unwrap();
    ct[0] ^= 1;
    file.grants[0].ct = b64(&ct);
    fs::write(&coll, serde_json::to_vec(&file).unwrap()).unwrap();
    assert!(matches!(Vault::unlock(dir.path(), PW), Err(Error::Decrypt)));
    restore();

    assert!(Vault::unlock(dir.path(), PW).is_ok());
}

#[test]
fn change_password_rewrites_only_the_header() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    v.save_item(item(ItemKind::Document, "doc")).unwrap();
    v.import_file(None, "f".into(), b"bytes").unwrap();
    let before = snapshot(dir.path());
    v.change_password(PW, "another long one").unwrap();
    let after = snapshot(dir.path());
    let changed: Vec<_> = after.keys().filter(|k| before.get(*k) != after.get(*k)).collect();
    assert_eq!(changed, vec![&PathBuf::from("vault.json")]);
}

#[test]
fn collection_key_wrap_and_unwrap() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let c = v.save_node(node(None, NodeKind::Client, "cliente")).unwrap();
    let cid = v.create_collection(&c.id).unwrap();
    let me = v.public_keys();
    let other = Keyring::generate();

    let w = v.wrap_collection_key_for(&cid, &other.public().x25519).unwrap();
    let key = other.unwrap_collection_key(&cid, &w, &me.ed25519).unwrap();
    assert_eq!(*key, *v.collections[&cid].key);

    // solo il destinatario, solo per quella collezione, solo dal firmatario atteso
    assert!(matches!(v.keyring.unwrap_collection_key(&cid, &w, &me.ed25519), Err(Error::Decrypt)));
    assert!(matches!(other.unwrap_collection_key("altra", &w, &me.ed25519), Err(Error::Decrypt)));
    assert!(matches!(other.unwrap_collection_key(&cid, &w, &other.public().ed25519), Err(Error::Decrypt)));
    let mut bad = w.clone();
    let mut ct = unb64(&bad.ct).unwrap();
    ct[0] ^= 1;
    bad.ct = b64(&ct);
    assert!(matches!(other.unwrap_collection_key(&cid, &bad, &me.ed25519), Err(Error::Decrypt)));
    // un terzo che avvolge una chiave sua per l'utente non viene creduto
    let forged = other.wrap_collection_key_for(&cid, &crypto::random_key(), &me.x25519).unwrap();
    assert!(matches!(v.keyring.unwrap_collection_key(&cid, &forged, &me.ed25519), Err(Error::Decrypt)));
    assert!(v.wrap_collection_key_for("inesistente", &other.public().x25519).is_err());
}

#[test]
fn subtree_moves_into_new_collection() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Group, "g")).unwrap();
    let c = v.save_node(node(Some(&g.id), NodeKind::Client, "c")).unwrap();
    let p = v.save_node(node(Some(&c.id), NodeKind::Project, "p")).unwrap();
    let mut it = item(ItemKind::Credential, "cred");
    it.node_id = Some(p.id.clone());
    let it = v.save_item(it).unwrap();
    let f = v.import_file(Some(c.id.clone()), "f".into(), b"file del cliente").unwrap();
    let loose = v.save_item(item(ItemKind::Document, "fuori")).unwrap();
    let personal = v.collection_of(&g.id).unwrap().to_string();
    let old_blob = v.blob_path(&f.id);

    let cid = v.create_collection(&c.id).unwrap();
    assert_ne!(cid, personal);
    for id in [&c.id, &p.id, &it.id, &f.id] {
        assert_eq!(v.collection_of(id), Some(cid.as_str()), "{id}");
    }
    for id in [&g.id, &loose.id, SETTINGS_ID] {
        assert_eq!(v.collection_of(id), Some(personal.as_str()));
    }
    assert!(!old_blob.exists(), "il blob si ricifra nella nuova collezione");
    assert!(v.create_collection(&c.id).is_err());
    // anche su disco: busta e chiave della nuova collezione
    let env: Envelope = serde_json::from_slice(&fs::read(dir.path().join("entries").join(format!("{}.json", p.id))).unwrap()).unwrap();
    assert_eq!(env.collection, cid);
    drop(v);

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.collection_of(&it.id), Some(cid.as_str()));
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"file del cliente");
    // un nodo spostato fuori dal sottoalbero torna nella collezione del nuovo genitore
    let mut moved = v.data.nodes.iter().find(|n| n.id == p.id).unwrap().clone();
    moved.parent_id = Some(g.id.clone());
    v.save_node(moved).unwrap();
    assert_eq!(v.collection_of(&p.id), Some(personal.as_str()));
    assert_eq!(v.collection_of(&it.id), Some(personal.as_str()));
    let mut fi = v.item(&f.id).unwrap().clone();
    fi.node_id = None;
    v.save_item(fi).unwrap();
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"file del cliente");
    drop(v);
    assert!(Vault::unlock(dir.path(), PW).is_ok());
}

// --- migrazione dal v1 ---

/// Scrittura v1 com'era prima del formato v2 (`create` + `save` + `import_file`).
fn write_v1(dir: &Path, password: &str, data: &VaultData, files: &[(&str, &[u8])]) {
    fs::create_dir_all(dir.join("blobs")).unwrap();
    let dek = crypto::random_key();
    for (id, bytes) in files {
        fs::write(dir.join("blobs").join(format!("{id}.enc")), crypto::seal(&dek, id.as_bytes(), bytes).unwrap()).unwrap();
    }
    fs::write(dir.join("data.enc"), crypto::seal(&dek, b"termadv/data/v1", &serde_json::to_vec(data).unwrap()).unwrap()).unwrap();
    let kdf = KdfParams::new_random();
    let kek = crypto::derive_key(password, &kdf).unwrap();
    let header = serde_json::json!({ "version": 1, "kdf": kdf, "wrapped_dek": b64(&crypto::seal(&kek, b"termadv/dek/v1", dek.as_ref()).unwrap()) });
    fs::write(dir.join("vault.json"), serde_json::to_vec_pretty(&header).unwrap()).unwrap();
}

fn v1_fixture(dir: &Path) -> VaultData {
    let mut g = node(None, NodeKind::Group, "dylog");
    g.id = "n-g".into();
    let mut p = node(Some("n-g"), NodeKind::Project, "scontrini");
    p.id = "n-p".into();
    p.folders = vec!["docs".into()];
    let mut cred = item(ItemKind::Credential, "netbird");
    cred.id = "i-cred".into();
    cred.node_id = Some("n-p".into());
    cred.folder = "docs".into();
    cred.fields.push(Field { name: "password".into(), value: "s3cr3t-v1".into(), secret: true });
    cred.secret_changed_at = 5;
    let mut file = item(ItemKind::File, "a.bin");
    file.id = "i-file".into();
    file.file = Some(FileMeta { name: "a.bin".into(), size: 4 });
    let mut data = VaultData { nodes: vec![p, g], items: vec![file, cred], ..Default::default() };
    data.settings.auto_lock_minutes = 3;
    data.ai_keys.anthropic = "sk-ant-v1".into();
    write_v1(dir, PW, &data, &[("i-file", b"\x00\x01v1")]);
    data
}

#[test]
fn v1_vault_is_migrated_on_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let data = v1_fixture(dir.path());

    // password errata: nessun file toccato
    let before = snapshot(dir.path());
    assert!(matches!(Vault::unlock(dir.path(), "wrong password!"), Err(Error::WrongPassword)));
    assert_eq!(snapshot(dir.path()), before);

    let v = Vault::unlock(dir.path(), PW).unwrap();
    same_data(&v.data, &data);
    assert_eq!(v.read_file("i-file").unwrap().as_slice(), b"\x00\x01v1");
    drop(v);

    let header: serde_json::Value = serde_json::from_slice(&fs::read(dir.path().join("vault.json")).unwrap()).unwrap();
    assert_eq!(header["version"], HEADER_VERSION);
    // v1 archiviato, non più in uso; niente cartella di appoggio
    assert!(!dir.path().join("data.enc").exists());
    assert!(!dir.path().join("blobs").join("i-file.enc").exists());
    assert!(!dir.path().join("v2-staging").exists());
    for f in ["vault.json", "data.enc", "blobs/i-file.enc"] {
        assert!(dir.path().join("v1-backup").join(f).is_file(), "{f}");
    }

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    same_data(&v.data, &data);
    v.change_password(PW, "another long one").unwrap();
    v.save_item(item(ItemKind::Document, "dopo")).unwrap();
    assert_eq!(Vault::unlock(dir.path(), "another long one").unwrap().data.items.len(), 3);
}

#[test]
fn interrupted_migration_loses_nothing() {
    for step in 1..=6 {
        let dir = tempfile::tempdir().unwrap();
        let data = v1_fixture(dir.path());
        migrate::FAIL_AT.with(|f| f.set(step));
        assert!(Vault::unlock(dir.path(), PW).is_err(), "passo {step}");
        migrate::FAIL_AT.with(|f| f.set(0));
        let header: serde_json::Value = serde_json::from_slice(&fs::read(dir.path().join("vault.json")).unwrap()).unwrap();
        assert_eq!(header["version"], if step < 6 { 1 } else { HEADER_VERSION }, "passo {step}");

        let v = Vault::unlock(dir.path(), PW).unwrap();
        same_data(&v.data, &data);
        assert_eq!(v.read_file("i-file").unwrap().as_slice(), b"\x00\x01v1", "passo {step}");
        assert!(!dir.path().join("data.enc").exists() && !dir.path().join("v2-staging").exists(), "passo {step}");
        // una sola collezione: i resti del tentativo interrotto non sopravvivono
        assert_eq!(fs::read_dir(dir.path().join("collections")).unwrap().count(), 1, "passo {step}");
        assert_eq!(fs::read_dir(dir.path().join("blobs")).unwrap().count(), 1, "passo {step}");
    }
}

#[test]
fn create_after_interrupted_v2_create() {
    let dir = tempfile::tempdir().unwrap();
    {
        let _v = Vault::create(dir.path(), PW).unwrap();
    }
    fs::remove_file(dir.path().join("vault.json")).unwrap(); // header mai arrivato
    let mut v = Vault::create(dir.path(), PW).unwrap();
    v.save_item(item(ItemKind::Document, "doc")).unwrap();
    drop(v);
    let r = Vault::unlock(dir.path(), PW);
    assert!(r.is_ok(), "unlock dopo create ripetuto: {:?}", r.err());
}

#[test]
fn migration_with_missing_or_broken_v1_blob() {
    for broken in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let data = v1_fixture(dir.path());
        let blob = dir.path().join("blobs").join("i-file.enc");
        if broken {
            fs::write(&blob, b"non e' un blocco cifrato valido, ma abbastanza lungo").unwrap();
        } else {
            fs::remove_file(&blob).unwrap();
        }
        let mut v = Vault::unlock(dir.path(), PW).unwrap();
        same_data(&v.data, &data);
        assert_eq!(v.migration_skipped_files(), ["i-file".to_string()]);
        assert!(v.read_file("i-file").is_err());
        assert_eq!(dir.path().join("v1-backup/blobs/i-file.enc").exists(), broken);
        // la voce senza blob si sposta di collezione senza errori
        let g = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
        let mut f = v.item("i-file").unwrap().clone();
        f.node_id = Some(g.id.clone());
        v.save_item(f).unwrap();
        v.create_collection(&g.id).unwrap();
        drop(v);
        assert!(Vault::unlock(dir.path(), PW).unwrap().migration_skipped_files().is_empty());
    }
}

#[test]
fn failed_v1_archiving_does_not_block_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let data = v1_fixture(dir.path());
    // interruzione subito dopo il punto di non ritorno: header v2, data.enc ancora lì
    migrate::FAIL_AT.with(|f| f.set(6));
    assert!(Vault::unlock(dir.path(), PW).is_err());
    migrate::FAIL_AT.with(|f| f.set(0));
    // una cartella al posto della destinazione: l'archiviazione fallisce
    fs::create_dir_all(dir.path().join("v1-backup/data.enc/x")).unwrap();
    same_data(&Vault::unlock(dir.path(), PW).unwrap().data, &data);
    assert!(dir.path().join("data.enc").exists(), "resta da archiviare");
    fs::remove_dir_all(dir.path().join("v1-backup/data.enc")).unwrap();
    Vault::unlock(dir.path(), PW).unwrap();
    assert!(!dir.path().join("data.enc").exists());
    assert!(dir.path().join("v1-backup/data.enc").exists());
}

#[test]
fn v1_backup_is_deleted_by_change_password_or_on_request() {
    let dir = tempfile::tempdir().unwrap();
    v1_fixture(dir.path());
    let v = Vault::unlock(dir.path(), PW).unwrap();
    let backup = dir.path().join("v1-backup");
    assert!(backup.join("data.enc").is_file());
    v.change_password(PW, "another long one").unwrap();
    assert!(!backup.exists());
    v.delete_v1_backup().unwrap(); // già assente: nessun errore

    let dir = tempfile::tempdir().unwrap();
    v1_fixture(dir.path());
    let v = Vault::unlock(dir.path(), PW).unwrap();
    v.delete_v1_backup().unwrap();
    assert!(!dir.path().join("v1-backup").exists());
    assert_eq!(Vault::unlock(dir.path(), PW).unwrap().data.items.len(), 2);
}

#[test]
fn migration_lock_blocks_a_second_instance_until_stale() {
    let dir = tempfile::tempdir().unwrap();
    let data = v1_fixture(dir.path());
    let lock = dir.path().join("migrate.lock");
    fs::write(&lock, b"").unwrap(); // un'altra istanza sta migrando
    assert!(matches!(Vault::unlock(dir.path(), PW), Err(Error::Invalid(_))));
    assert!(!dir.path().join("entries").exists(), "niente toccato");

    // lock di un processo morto da tempo: si ignora
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    fs::File::options().write(true).open(&lock).unwrap().set_modified(old).unwrap();
    same_data(&Vault::unlock(dir.path(), PW).unwrap().data, &data);
    assert!(!lock.exists(), "rimosso a fine migrazione");

    // rimosso anche quando la migrazione si interrompe
    let dir = tempfile::tempdir().unwrap();
    v1_fixture(dir.path());
    migrate::FAIL_AT.with(|f| f.set(3));
    assert!(Vault::unlock(dir.path(), PW).is_err());
    migrate::FAIL_AT.with(|f| f.set(0));
    assert!(!dir.path().join("migrate.lock").exists());
}

#[test]
fn redacted_drops_document_content_and_search_finds_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut d = item(ItemKind::Document, "runbook");
    d.content = "Riavvio del Servizio NGINX".into();
    let d = v.save_item(d).unwrap();
    assert_eq!(v.item(&d.id).unwrap().redacted().content, "");
    assert_eq!(v.search_content("nginx servizio"), vec![d.id.clone()]);
    assert!(v.search_content("nginx apache").is_empty());
    assert!(v.search_content("  ").is_empty());
    assert!(v.search_content("#nginx").is_empty());
    assert_eq!(v.duplicate_item(&d.id).unwrap().content, "Riavvio del Servizio NGINX");
}

#[test]
fn saving_with_empty_content_from_snapshot_keeps_stored_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut d = item(ItemKind::Document, "runbook");
    d.content = "testo prezioso".into();
    let d = v.save_item(d).unwrap();
    // il form parte dallo snapshot (content vuoto) e salva: il testo non si perde
    let mut from_snapshot = v.item(&d.id).unwrap().redacted();
    from_snapshot.title = "runbook 2".into();
    let saved = v.save_item(from_snapshot).unwrap();
    assert_eq!(saved.content, "testo prezioso");
    assert_eq!(v.item(&d.id).unwrap().content, "testo prezioso");
    assert_eq!(v.item(&d.id).unwrap().title, "runbook 2");
}

#[test]
fn kubeconfig_is_redacted_and_old_items_still_load() {
    let mut it = item(ItemKind::Kubeconfig, "k8s");
    it.kube = Some(Kubeconfig { config: "token: x".into(), contexts: vec!["prod".into()], ..Default::default() });
    let r = it.redacted();
    let k = r.kube.unwrap();
    assert_eq!((k.config.as_str(), k.contexts.as_slice()), ("", ["prod".to_string()].as_slice()));
    // voce salvata prima dell'introduzione del kubeconfig: niente campo `kube`
    let old: Item = serde_json::from_str(r#"{"id":"a","node_id":null,"kind":"credential","title":"t"}"#).unwrap();
    assert!(old.kube.is_none());
}

// --- robustezza su input non fidati (vedi `fuzzing.rs` e `fuzz/`) ---

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.push(p);
        }
    }
}

/// Versioni alterate di `orig`: troncamenti e byte invertiti in punti sparsi.
fn mutations(orig: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![vec![], orig[..orig.len() / 2].to_vec(), orig[..orig.len() - 1].to_vec()];
    for k in 0..5 {
        let mut m = orig.to_vec();
        let i = orig.len() * k / 5 + k;
        m[i.min(orig.len() - 1)] ^= 0x55;
        out.push(m);
    }
    out
}

#[test]
fn corrupted_v2_files_give_errors_not_panics() {
    let base = tempfile::tempdir().unwrap();
    let mut v = Vault::create(base.path(), PW).unwrap();
    let mut it = item(ItemKind::Credential, "x");
    it.fields.push(Field { name: "p".into(), value: "s".into(), secret: true });
    v.save_item(it).unwrap();
    v.import_file(None, "a.bin".into(), b"contenuto").unwrap();
    drop(v);

    let mut files = vec![];
    for sub in ["collections", "entries", "blobs"] {
        files_under(&base.path().join(sub), &mut files);
    }
    assert!(files.len() >= 4);
    for f in files {
        let rel = f.strip_prefix(base.path()).unwrap().to_path_buf();
        let orig = fs::read(&f).unwrap();
        for (n, m) in mutations(&orig).into_iter().enumerate() {
            let work = tempfile::tempdir().unwrap();
            copy_dir(base.path(), work.path());
            fs::write(work.path().join(&rel), &m).unwrap();
            let opened = Vault::unlock(work.path(), PW);
            if rel.starts_with("blobs") {
                let v = opened.unwrap();
                let id = v.data.items.iter().find(|i| i.file.is_some()).unwrap().id.clone();
                assert!(v.read_file(&id).is_err(), "{rel:?} mutazione {n}");
            } else if rel.starts_with("entries") {
                // voce rovinata: il vault si apre, la voce si segnala
                assert!(!opened.unwrap().open_warnings().is_empty(), "{rel:?} mutazione {n}");
            } else if n < 3 {
                // collezione troncata: errore, mai Ok
                assert!(opened.is_err(), "{rel:?} mutazione {n}");
            }
        }
    }
}

#[test]
fn corrupted_v1_files_give_errors_not_panics() {
    let base = tempfile::tempdir().unwrap();
    v1_fixture(base.path());
    for name in ["data.enc", "blobs/i-file.enc"] {
        let orig = fs::read(base.path().join(name)).unwrap();
        for m in mutations(&orig) {
            let work = tempfile::tempdir().unwrap();
            copy_dir(base.path(), work.path());
            fs::write(work.path().join(name), &m).unwrap();
            let r = Vault::unlock(work.path(), PW);
            if name == "data.enc" {
                assert!(r.is_err());
            }
        }
    }
}

/// Header alterati: solo parsing e validazione, mai Argon2 (un `m_kib` enorme
/// userebbe GB anche entro i limiti di `derive_key`).
#[test]
fn malformed_headers_and_records_do_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    Vault::create(dir.path(), PW).unwrap();
    let real = fs::read(dir.path().join("vault.json")).unwrap();
    for m in mutations(&real) {
        fuzzing::header(&m);
        fuzzing::records(&m);
        fuzzing::remote(&m);
        fuzzing::manifest(&m);
    }
    let cases: &[&[u8]] = &[
        b"", b"{", b"null", b"[]", b"\xff\xfe", b"{\"version\":2}", b"{\"version\":99999999999999999999}",
        br#"{"version":2,"kdf":{"salt":"!!","m_kib":4294967295,"t":4294967295,"p":0},"keyring":{"x25519":"","ed25519":"","sealed":"="}}"#,
        br#"{"version":1,"kdf":{"salt":"","m_kib":0,"t":0,"p":0},"wrapped_dek":"AAAA"}"#,
        br#"{"id":"../x","grants":[{"recipient":"","enc":"","ct":"","signer":"","sig":""}],"meta":"AA=="}"#,
        br#"{"id":"a","collection":"b","rev":18446744073709551615,"modified":1,"ct":"/////w=="}"#,
        br#"{"t":"item","v":{}}"#, br#"{"t":"zzz"}"#, br#"{"t":"deleted"}"#, br#"{"t":"settings","v":{}}"#,
        br#"{"t":"node","v":{"id":"b","parent_id":null,"kind":"group","name":"x"}}"#,
    ];
    for c in cases {
        fuzzing::header(c);
        fuzzing::grant(c);
        fuzzing::records(c);
        fuzzing::keyring_bytes(c);
        fuzzing::sealed_block(c);
        fuzzing::remote(c);
        fuzzing::manifest(c);
    }
    // lunghezze assurde: nessun blocco cifrato lungo quanto dichiarato
    fuzzing::sealed_block(&[255; 8]);
    fuzzing::keyring_bytes(&[0; 63]);
    fuzzing::keyring_bytes(&[0; 65]);
    // un header con salt non base64 non arriva a derivare chiavi
    let bad = KdfParams { salt: "***".into(), m_kib: 8, t: 1, p: 1 };
    assert!(crypto::derive_key("x", &bad).is_err());
    // lunghezza dei campi cifrati inferiore al nonce
    assert!(crypto::open(&crypto::random_key(), b"", &[0; 23]).is_err());
}

// --- limiti Argon2id e segreti in memoria ---

/// Riscrive i parametri Argon2id di `vault.json` come farebbe un file alterato.
fn tamper_kdf(dir: &Path, m_kib: u32, t: u32, p: u32) {
    let path = dir.join("vault.json");
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    h["kdf"]["m_kib"] = m_kib.into();
    h["kdf"]["t"] = t.into();
    h["kdf"]["p"] = p.into();
    fs::write(&path, serde_json::to_vec(&h).unwrap()).unwrap();
}

#[test]
fn tampered_kdf_params_are_rejected_before_deriving() {
    let dir = tempfile::tempdir().unwrap();
    Vault::create(dir.path(), PW).unwrap();
    // eccessivi: con u32::MAX KiB Argon2 proverebbe ad allocare ~4 TiB, quindi
    // se il test finisce in fretta la validazione è avvenuta prima
    for (m, t, p) in [(u32::MAX, 3, 1), (64 * 1024, u32::MAX, 1), (64 * 1024, 3, 1 << 20), (8, 1, 1), (64 * 1024, 1, 1)] {
        tamper_kdf(dir.path(), m, t, p);
        let e = Vault::unlock(dir.path(), PW).err().expect("parametri fuori dai limiti accettati");
        assert!(matches!(&e, Error::Invalid(msg) if msg.contains("Argon2id")), "{m} {t} {p}: {e}");
    }
    // i valori scritti dall'app restano validi
    tamper_kdf(dir.path(), 64 * 1024, 3, 1);
    assert!(Vault::unlock(dir.path(), PW).is_ok());
}

#[test]
fn tampered_kdf_params_are_rejected_in_v1_migration() {
    let dir = tempfile::tempdir().unwrap();
    write_v1(dir.path(), PW, &VaultData::default(), &[]);
    tamper_kdf(dir.path(), u32::MAX, 3, 1);
    assert!(matches!(Vault::unlock(dir.path(), PW), Err(Error::Invalid(_))));
    assert!(!dir.path().join("v2-staging").exists() || fs::read_dir(dir.path().join("v2-staging")).unwrap().next().is_none());
}

#[test]
fn secrets_keep_plain_json_and_hide_in_debug() {
    let mut it = item(ItemKind::Credential, "c");
    it.fields.push(Field { name: "password".into(), value: "s3cr3t".into(), secret: true });
    it.content = "nota".into();
    let json = serde_json::to_value(&it).unwrap();
    assert_eq!((json["fields"][0]["value"].as_str(), json["content"].as_str()), (Some("s3cr3t"), Some("nota")));
    let back: Item = serde_json::from_value(json).unwrap();
    assert_eq!(back.fields[0].value, "s3cr3t");
    assert!(!format!("{it:?}").contains("s3cr3t"));
}

// --- v3: lapidi, migrazione v2→v3, lettura tollerante ---

fn header_version(dir: &Path) -> serde_json::Value {
    serde_json::from_slice::<serde_json::Value>(&fs::read(dir.join("vault.json")).unwrap()).unwrap()["version"].clone()
}

/// Vault v2: stessa struttura del v3 senza `tombstones/` e con `version: 2`.
fn v2_fixture(dir: &Path) -> VaultData {
    let mut v = Vault::create(dir, PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Client, "cliente")).unwrap();
    let mut it = item(ItemKind::Credential, "db");
    it.node_id = Some(g.id.clone());
    it.fields.push(Field { name: "password".into(), value: "pw".into(), secret: true });
    v.save_item(it).unwrap();
    v.import_file(Some(g.id.clone()), "a.txt".into(), b"allegato").unwrap();
    v.create_collection(&g.id).unwrap();
    let data = v.data.clone();
    drop(v);
    fs::remove_dir_all(dir.join("tombstones")).unwrap();
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("vault.json")).unwrap()).unwrap();
    h["version"] = 2.into();
    fs::write(dir.join("vault.json"), serde_json::to_vec_pretty(&h).unwrap()).unwrap();
    data
}

/// Lapide decifrata dal disco: `(rev, contenuto)`.
fn read_tomb(v: &Vault, collection: &str, id: &str) -> (u64, serde_json::Value) {
    let raw = fs::read(v.tombstone_file(collection, id)).unwrap();
    let (env, plain, body) = open_envelope(&v.collections, id, &raw).unwrap();
    assert!(matches!(body, Body::Deleted));
    assert_eq!(env.collection, collection);
    (env.rev, serde_json::from_slice(&plain).unwrap())
}

#[test]
fn v2_vault_becomes_v3_without_touching_entries() {
    let dir = tempfile::tempdir().unwrap();
    let data = v2_fixture(dir.path());
    let before = snapshot(dir.path());

    // password errata: nessun file toccato
    assert!(matches!(Vault::unlock(dir.path(), "wrong password!"), Err(Error::WrongPassword)));
    assert_eq!(snapshot(dir.path()), before);

    let v = Vault::unlock(dir.path(), PW).unwrap();
    same_data(&v.data, &data);
    let f = data.items.iter().find(|i| i.file.is_some()).unwrap();
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"allegato");
    drop(v);
    assert_eq!(header_version(dir.path()), HEADER_VERSION);
    // tombstones/ nasce con la prima lapide
    // cambia solo la versione nell'header: voci, collezioni e blob identici
    let after = snapshot(dir.path());
    for (p, bytes) in &before {
        if p != Path::new("vault.json") {
            assert_eq!(after.get(p), Some(bytes), "{p:?}");
        }
    }
    let (mut hb, mut ha): (serde_json::Value, serde_json::Value) =
        (serde_json::from_slice(&before[Path::new("vault.json")]).unwrap(), serde_json::from_slice(&after[Path::new("vault.json")]).unwrap());
    hb["version"] = HEADER_VERSION.into();
    ha["version"] = HEADER_VERSION.into();
    assert_eq!(ha, hb);
    // idempotente: il secondo sblocco non cambia nulla
    let again = snapshot(dir.path());
    same_data(&Vault::unlock(dir.path(), PW).unwrap().data, &data);
    assert_eq!(snapshot(dir.path()), again);
}

#[test]
fn interrupted_v2_migration_loses_nothing() {
    for step in [11, 12] {
        let dir = tempfile::tempdir().unwrap();
        let data = v2_fixture(dir.path());
        migrate::FAIL_AT.with(|f| f.set(step));
        assert!(Vault::unlock(dir.path(), PW).is_err(), "passo {step}");
        migrate::FAIL_AT.with(|f| f.set(0));
        assert_eq!(header_version(dir.path()), if step == 11 { 2 } else { HEADER_VERSION }, "passo {step}");
        let v = Vault::unlock(dir.path(), PW).unwrap();
        same_data(&v.data, &data);
        assert!(v.open_warnings().is_empty(), "passo {step}");
        assert_eq!(header_version(dir.path()), HEADER_VERSION, "passo {step}");
        assert!(!dir.path().join("migrate.lock").exists(), "passo {step}");
    }
}

#[test]
fn unknown_newer_version_is_refused_clearly() {
    let dir = tempfile::tempdir().unwrap();
    drop(Vault::create(dir.path(), PW).unwrap());
    let before = snapshot(dir.path());
    let mut h: serde_json::Value = serde_json::from_slice(&fs::read(dir.path().join("vault.json")).unwrap()).unwrap();
    // è anche ciò che fa un client v3 davanti a un vault v4: stesso ramo, versione diversa
    h["version"] = (HEADER_VERSION + 1).into();
    fs::write(dir.path().join("vault.json"), serde_json::to_vec_pretty(&h).unwrap()).unwrap();
    match Vault::unlock(dir.path(), PW) {
        Err(Error::Invalid(m)) => assert!(m.contains(&format!("non supportata: {}", HEADER_VERSION + 1)) && m.contains("aggiorna"), "{m}"),
        other => panic!("{:?}", other.err()),
    }
    // nessun file toccato oltre all'header alterato dal test
    let after = snapshot(dir.path());
    assert_eq!(after.len(), before.len());
}

#[test]
fn delete_leaves_a_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let g = v.save_node(node(None, NodeKind::Group, "gruppo-eliminato")).unwrap();
    let it = v.save_item(item(ItemKind::Document, "voce-eliminata")).unwrap();
    let f = v.import_file(None, "f.bin".into(), b"x").unwrap();
    let rev_it = v.written[&it.id].rev;
    v.delete_item(&it.id).unwrap();
    v.delete_item(&f.id).unwrap();
    v.delete_node(&g.id).unwrap();

    for id in [&it.id, &f.id, &g.id] {
        assert!(!dir.path().join("entries").join(format!("{id}.json")).exists());
        let (_, body) = read_tomb(&v, &personal, id);
        assert_eq!(body, serde_json::json!({ "t": "deleted" }));
    }
    assert_eq!(read_tomb(&v, &personal, &it.id).0, rev_it + 1);
    assert!(!v.blob_file(&personal, &f.id).exists());
    // nulla in chiaro oltre a id e collezione
    assert!(!disk_contains(dir.path(), b"voce-eliminata") && !disk_contains(dir.path(), b"gruppo-eliminato"));
    drop(v);

    // la lapide si rilegge allo sblocco
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_eq!(v.tombs[&it.id][&personal], rev_it + 1);
    assert!(v.item(&it.id).is_err());
}

#[test]
fn move_between_collections_leaves_tombstone_and_rev_grows() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let g = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    let mut it = item(ItemKind::Document, "d");
    it.node_id = Some(g.id.clone());
    let it = v.save_item(it).unwrap();
    let f = v.import_file(Some(g.id.clone()), "f.bin".into(), b"bytes").unwrap();
    assert_eq!(v.written[&it.id].rev, 1);

    // il nodo diventa radice di una collezione: voce e file si spostano
    let c = v.create_collection(&g.id).unwrap();
    assert_eq!(v.written[&it.id].collection, c);
    assert_eq!(v.written[&it.id].rev, 2);
    assert_eq!(read_tomb(&v, &personal, &it.id).0, 2);
    assert_eq!(read_tomb(&v, &personal, &f.id).0, 2);
    assert_eq!(read_tomb(&v, &personal, &g.id).0, 2);
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"bytes");

    // di nuovo nella collezione personale: rev oltre la lapide, la lapide lì sparisce
    let mut back = v.item(&it.id).unwrap().clone();
    back.node_id = None;
    v.save_item(back).unwrap();
    assert_eq!(v.written[&it.id].collection, personal);
    assert_eq!(v.written[&it.id].rev, 3);
    assert!(!v.tombstone_file(&personal, &it.id).exists());
    assert_eq!(read_tomb(&v, &c, &it.id).0, 3);

    // eliminazione: rev oltre ogni lapide nota
    v.delete_item(&it.id).unwrap();
    assert_eq!(read_tomb(&v, &personal, &it.id).0, 4);
    drop(v);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.tombs[&it.id], HashMap::from([(personal, 4), (c, 3)]));
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"bytes");
}

#[test]
fn interrupted_delete_keeps_the_entry() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    let entry = dir.path().join("entries").join(format!("{}.json", it.id));
    let raw = fs::read(&entry).unwrap();
    v.delete_item(&it.id).unwrap();
    drop(v);
    // interruzione fra la lapide e la rimozione della voce
    fs::write(&entry, raw).unwrap();

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.item(&it.id).is_ok());
    v.save().unwrap();
    // riscritta oltre la lapide, che non serve più
    assert_eq!(v.written[&it.id].rev, 3);
    assert!(!v.tombstone_file(&personal, &it.id).exists());
    drop(v);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.item(&it.id).is_ok() && v.tombs.get(&it.id).is_none_or(|t| t.is_empty()));
}

#[test]
fn conflict_copies_are_ignored_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    let data = v.data.clone();
    drop(v);
    let entries = dir.path().join("entries");
    let src = entries.join(format!("{}.json", it.id));
    let copies = [format!("{} (copia in conflitto di pc 2026-12-17).json", it.id), format!("{}.sync-conflict-20261217-120000-ABCDEFG.json", it.id)];
    for c in &copies {
        fs::copy(&src, entries.join(c)).unwrap();
    }
    let before = snapshot(dir.path());

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    same_data(&v.data, &data);
    assert_eq!(v.open_warnings().len(), 2, "{:?}", v.open_warnings());
    for c in &copies {
        assert!(v.open_warnings().iter().any(|w| w.contains(c.as_str())), "{c}");
    }
    // i file estranei non si toccano
    v.save_item(item(ItemKind::Document, "altro")).unwrap();
    let after = snapshot(dir.path());
    for c in &copies {
        let p = Path::new("entries").join(c);
        assert_eq!(after.get(&p), before.get(&p));
    }
}

#[test]
fn trailing_padding_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    let e = v.save_item(item(ItemKind::Document, "e")).unwrap();
    v.delete_item(&e.id).unwrap();
    let data = v.data.clone();
    drop(v);
    let mut files = vec![];
    for sub in ["entries", "collections", "tombstones"] {
        files_under(&dir.path().join(sub), &mut files);
    }
    files.push(dir.path().join("vault.json"));
    for f in files {
        let mut raw = fs::read(&f).unwrap();
        raw.extend_from_slice(b"   \n\t  \r\n        ");
        fs::write(&f, raw).unwrap();
    }
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    same_data(&v.data, &data);
    assert!(v.item(&it.id).is_ok());
}

#[test]
fn truncated_entries_and_tombstones_are_reported_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    let gone = v.save_item(item(ItemKind::Document, "e")).unwrap();
    v.delete_item(&gone.id).unwrap();
    drop(v);
    for p in [dir.path().join("entries").join(format!("{}.json", it.id)), dir.path().join("tombstones").join(&personal).join(format!("{}.json", gone.id))] {
        let raw = fs::read(&p).unwrap();
        fs::write(&p, &raw[..raw.len() / 2]).unwrap();
    }
    assert_unreadable(dir.path(), &it.id);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.open_warnings().len(), 2, "{:?}", v.open_warnings());
    assert!(v.open_warnings().iter().any(|w| w.contains(&gone.id)));

    // impostazioni illeggibili: il file non si sovrascrive
    let settings = dir.path().join("entries").join(format!("{SETTINGS_ID}.json"));
    fs::write(&settings, b"{").unwrap();
    assert_unreadable(dir.path(), SETTINGS_ID);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().iter().any(|w| w.starts_with("Impostazioni illeggibili")), "{:?}", v.open_warnings());
}

#[test]
fn unreadable_node_does_not_move_its_children() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    let mut it = item(ItemKind::Document, "d");
    it.node_id = Some(g.id.clone());
    let it = v.save_item(it).unwrap();
    let c = v.create_collection(&g.id).unwrap();
    drop(v);
    fs::write(dir.path().join("entries").join(format!("{}.json", g.id)), b"").unwrap();

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.item(&it.id).is_ok());
    // il figlio non trova più la radice: senza il blocco andrebbe nella collezione personale
    v.written.get_mut(&it.id).unwrap().plain = Zeroizing::new(vec![]);
    v.save().unwrap();
    assert_eq!(v.written[&it.id].collection, c);
    assert!(!v.tombstone_file(&c, &it.id).exists());
}

#[test]
fn moves_are_refused_while_entries_are_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let a = v.save_node(node(None, NodeKind::Client, "a")).unwrap();
    let b = v.save_node(node(None, NodeKind::Client, "b")).unwrap();
    let sub = v.save_node(node(Some(&a.id), NodeKind::Group, "sub")).unwrap();
    let mut it = item(ItemKind::Document, "d");
    it.node_id = Some(a.id.clone());
    let it = v.save_item(it).unwrap();
    v.create_collection(&b.id).unwrap();
    let broken = v.save_item(item(ItemKind::Document, "rotta")).unwrap();
    drop(v);
    fs::write(dir.path().join("entries").join(format!("{}.json", broken.id)), b"").unwrap();

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    let refused = |r: Result<()>| matches!(r, Err(Error::Invalid(m)) if m.contains("spostare"));
    assert!(refused(v.create_collection(&a.id).map(|_| ())));
    let mut n = v.data.nodes.iter().find(|n| n.id == sub.id).unwrap().clone();
    n.parent_id = Some(b.id.clone());
    assert!(refused(v.save_node(n.clone()).map(|_| ())));
    let mut i = v.item(&it.id).unwrap().clone();
    i.node_id = Some(b.id.clone());
    assert!(refused(v.save_item(i.clone()).map(|_| ())));
    // modifiche senza cambio di collezione: permesse
    n.parent_id = Some(a.id.clone());
    n.name = "sub2".into();
    v.save_node(n).unwrap();
    i.node_id = None;
    v.save_item(i).unwrap();
}

#[test]
fn onedrive_conflict_copy_is_ignored_not_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let g = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    drop(v);
    let e = dir.path().join("entries");
    let copy = format!("{}-PORTATILE", g.id);
    fs::copy(e.join(format!("{}.json", g.id)), e.join(format!("{copy}.json"))).unwrap();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.open_warnings().len(), 1);
    assert!(v.open_warnings()[0].starts_with("File estraneo") && v.open_warnings()[0].contains(&copy));
    // non blocca gli spostamenti
    v.create_collection(&g.id).unwrap();
    assert!(e.join(format!("{copy}.json")).exists());
}

#[test]
fn superseded_tombstone_is_removed_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    let entry = dir.path().join("entries").join(format!("{}.json", it.id));
    let raw = fs::read(&entry).unwrap();
    v.delete_item(&it.id).unwrap();
    let tomb = v.tombstone_file(&personal, &it.id);
    let tomb_raw = fs::read(&tomb).unwrap();
    drop(v);
    fs::write(&entry, raw).unwrap();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.save().unwrap(); // voce riscritta con rev 3, lapide (rev 2) tolta
    drop(v);
    // interruzione fra la scrittura della voce e la rimozione della lapide
    fs::write(&tomb, tomb_raw).unwrap();

    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(!tomb.exists());
    assert!(v.tombs.get(&it.id).is_none_or(|t| t.is_empty()));
    assert_eq!(v.written[&it.id].rev, 3);
    assert!(v.open_warnings().is_empty());
}

#[test]
fn hidden_and_non_json_files_in_tombstones_are_silent() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let it = v.save_item(item(ItemKind::Document, "d")).unwrap();
    v.delete_item(&it.id).unwrap();
    drop(v);
    let t = dir.path().join("tombstones");
    fs::write(t.join(".DS_Store"), b"x").unwrap();
    fs::write(t.join("desktop.ini"), b"x").unwrap();
    fs::create_dir(t.join(".stfolder")).unwrap();
    fs::write(t.join(&personal).join(".DS_Store"), b"x").unwrap();
    fs::write(dir.path().join("entries").join("desktop.ini"), b"x").unwrap();
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_eq!(v.tombs[&it.id][&personal], 2);
}

#[test]
fn read_only_v2_opens_without_migrating() {
    let dir = tempfile::tempdir().unwrap();
    let data = v2_fixture(dir.path());
    migrate::FAIL_AT.with(|f| f.set(13));
    let v = Vault::unlock(dir.path(), PW);
    migrate::FAIL_AT.with(|f| f.set(0));
    let v = v.unwrap();
    same_data(&v.data, &data);
    assert!(v.open_warnings().iter().any(|w| w.contains("non è scrivibile")));
    drop(v);
    assert_eq!(header_version(dir.path()), 2);
    assert!(!dir.path().join("migrate.lock").exists());
    Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(header_version(dir.path()), HEADER_VERSION);
}

/// Vault v2 scritto dal codice di `master` prima del v3 (dati finti, password
/// nota): non da `v2_fixture`, che usa il codice corrente.
#[test]
fn real_v2_fixture_migrates_to_v3() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/v2");
    let dir = tempfile::tempdir().unwrap();
    copy_dir(&src, dir.path());
    let before = snapshot(dir.path());
    assert_eq!(header_version(dir.path()), 2);

    let mut v = Vault::unlock(dir.path(), "fixture-v2-password").unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_eq!(header_version(dir.path()), HEADER_VERSION);
    let after = snapshot(dir.path());
    for (p, bytes) in &before {
        if p != Path::new("vault.json") {
            assert_eq!(after.get(p), Some(bytes), "{p:?}");
        }
    }
    let names: Vec<&str> = v.data.nodes.iter().map(|n| n.name.as_str()).collect();
    assert!(names.contains(&"Cliente finto") && names.contains(&"Produzione"), "{names:?}");
    let cred = v.data.items.iter().find(|i| i.title == "Database finto").unwrap();
    assert_eq!(cred.fields[0].value.as_str(), "segreto-finto-123");
    assert!(v.data.items.iter().any(|i| i.title == "Nota personale"));
    assert!(!v.data.items.iter().any(|i| i.title == "Da eliminare"));
    let f = v.data.items.iter().find(|i| i.file.is_some()).unwrap().clone();
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"contenuto del file finto");
    assert_eq!(v.data.ai_keys.anthropic.as_str(), "chiave-api-finta");
    assert_eq!(v.collections.len(), 2);

    // dopo la migrazione si scrive ed elimina come in un v3 nato tale
    let id = cred.id.clone();
    let rev = v.written[&id].rev;
    v.delete_item(&id).unwrap();
    assert_eq!(read_tomb(&v, &v.written[&f.id].collection.clone(), &id).0, rev + 1);
    drop(v);
    let v = Vault::unlock(dir.path(), "fixture-v2-password").unwrap();
    assert!(v.open_warnings().is_empty() && v.item(&id).is_err());
}

// --- accesso per il sync (remote.rs) ---

const PW_B: &str = "another device password";

/// Porta su `b` tutto ciò che `a` ha di diverso, come farebbe il sync senza
/// conflitti: collezioni, blob prima delle voci, poi buste e lapidi.
fn push_all(a: &Vault, b: &mut Vault) {
    for cid in a.collection_ids() {
        b.apply_remote_collection(&a.read_collection_raw(&cid).unwrap()).unwrap();
        let theirs: HashMap<String, [u8; 32]> = b.sync_records(&cid).unwrap().into_iter().map(|r| (r.id, r.h)).collect();
        for r in a.sync_records(&cid).unwrap() {
            if theirs.get(&r.id) == Some(&r.h) {
                continue;
            }
            if !r.deleted && a.item(&r.id).is_ok_and(|i| i.file.is_some()) {
                b.apply_remote_blob(&cid, &r.id, &a.read_blob_raw(&cid, &r.id).unwrap()).unwrap();
            }
            // spostamento fatto su `a`: la versione viva in un'altra collezione che `b` ha
            let elsewhere = b.collection_ids().into_iter().filter(|c| *c != cid).find_map(|c| {
                b.sync_records(&c).unwrap().into_iter().find(|x| x.id == r.id && !x.deleted).map(|x| x.h)
            });
            let elsewhere = elsewhere.filter(|_| !r.deleted);
            b.apply_remote(&cid, &a.read_record_raw(&cid, &r.id).unwrap(), theirs.get(&r.id), elsewhere.as_ref()).unwrap();
        }
    }
}

fn all_records(v: &Vault) -> Vec<(String, Vec<SyncRecord>)> {
    v.collection_ids().into_iter().map(|c| (c.clone(), v.sync_records(&c).unwrap())).collect()
}

fn assert_same(a: &Vault, b: &Vault) {
    // in memoria l'ordine dipende dalla storia, su disco no: si confronta per id
    let by_id = |v: serde_json::Value| -> Vec<serde_json::Value> {
        let mut x = v.as_array().unwrap().clone();
        x.sort_by_key(|e| e["id"].as_str().unwrap().to_string());
        x
    };
    assert_eq!(by_id(serde_json::to_value(&a.data.nodes).unwrap()), by_id(serde_json::to_value(&b.data.nodes).unwrap()));
    assert_eq!(by_id(serde_json::to_value(&a.data.items).unwrap()), by_id(serde_json::to_value(&b.data.items).unwrap()));
    assert_eq!(serde_json::to_value(&a.data.settings).unwrap(), serde_json::to_value(&b.data.settings).unwrap());
    assert_eq!(a.data.ai_keys.anthropic, b.data.ai_keys.anthropic);
    assert_eq!(all_records(a), all_records(b));
}

/// Nuovo dispositivo: portachiavi sigillato con una chiave casuale e collezioni di `a`.
fn new_device(a: &Vault, dir: &Path) -> Vault {
    let k = random_key();
    let cols: Vec<Vec<u8>> = a.collection_ids().iter().map(|c| a.read_collection_raw(c).unwrap()).collect();
    Vault::create_with_keyring(dir, PW_B, &a.seal_keyring(&k).unwrap(), &k, &a.public_keys(), &cols).unwrap()
}

#[test]
fn sync_roundtrip_between_two_folders() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let srv = a.save_node(node(None, NodeKind::Project, "web")).unwrap();
    let shared = a.save_node(node(None, NodeKind::Project, "team")).unwrap();
    let mut cred = item(ItemKind::Credential, "db");
    cred.node_id = Some(srv.id.clone());
    cred.fields.push(Field { name: "password".into(), value: "s3cr3t".into(), secret: true });
    let cred = a.save_item(cred).unwrap();
    let gone = a.save_item(item(ItemKind::Document, "da eliminare")).unwrap();
    let file = a.import_file(None, "a.txt".into(), b"contenuto del file").unwrap();
    let col = a.create_collection(&shared.id).unwrap();
    let mut in_col = item(ItemKind::Document, "nella collezione");
    in_col.node_id = Some(shared.id.clone());
    a.save_item(in_col).unwrap();
    a.data.settings.auto_lock_minutes = 3;
    a.data.ai_keys.anthropic = "sk-test".into();
    a.save().unwrap();

    // B nasce dal portachiavi di A, con una sua password
    let mut b = new_device(&a, db.path());
    assert_eq!(b.collection_ids(), a.collection_ids());
    assert!(b.collection_ids().contains(&col));
    push_all(&a, &mut b);
    assert_same(&a, &b);
    assert_eq!(&*b.read_file(&file.id).unwrap(), b"contenuto del file");

    // A modifica, elimina (anche un file) e sposta
    let mut c = a.item(&cred.id).unwrap().clone();
    c.fields[0].value = "nuovo".into();
    a.save_item(c).unwrap();
    a.delete_item(&gone.id).unwrap();
    a.delete_item(&file.id).unwrap();
    let mut moved = a.item(&cred.id).unwrap().clone();
    moved.node_id = Some(shared.id.clone());
    a.save_item(moved).unwrap();
    push_all(&a, &mut b);
    assert_same(&a, &b);
    assert!(!b.blob_file(&b.personal(), &file.id).exists());

    // su disco B è un vault normale, con la sua password, e un save non riscrive nulla
    drop(b);
    assert!(matches!(Vault::unlock(db.path(), PW), Err(Error::WrongPassword)));
    let mut b = Vault::unlock(db.path(), PW_B).unwrap();
    assert!(b.open_warnings().is_empty(), "{:?}", b.open_warnings());
    b.save().unwrap();
    assert_same(&a, &b);
    assert!(!disk_contains(db.path(), b"s3cr3t") && !disk_contains(db.path(), b"nuovo"));

    // e al ritorno
    let mut n = b.item(&cred.id).unwrap().clone();
    n.title = "modificata su B".into();
    b.save_item(n).unwrap();
    push_all(&b, &mut a);
    assert_eq!(a.item(&cred.id).unwrap().title, "modificata su B");
    assert_same(&a, &b);
}

#[test]
fn remote_envelopes_are_verified() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    let p = a.personal();
    let old = a.read_record_raw(&p, &it.id).unwrap();
    let ok = |raw: &[u8], f: &dyn Fn(&mut Envelope)| -> Vec<u8> {
        let mut env: Envelope = serde_json::from_slice(raw).unwrap();
        f(&mut env);
        serde_json::to_vec(&env).unwrap()
    };

    // testo cifrato, rev, id o collezione alterati: l'AAD non torna
    let flip = ok(&old, &|e| {
        let mut ct = unb64(&e.ct).unwrap();
        ct[30] ^= 1;
        e.ct = b64(&ct);
    });
    assert!(b.apply_remote(&p, &flip, None, None).is_err());
    assert!(b.apply_remote(&p, &ok(&old, &|e| e.rev += 1), None, None).is_err());
    assert!(b.apply_remote(&p, &ok(&old, &|e| e.id = new_id()), None, None).is_err());
    // collezione sconosciuta o diversa da quella dichiarata
    assert!(b.apply_remote("ignota", &old, None, None).is_err());
    assert!(b.apply_remote(&p, &ok(&old, &|e| e.collection = "ignota".into()), None, None).is_err());
    assert!(b.apply_remote(&p, b"{}", None, None).is_err());
    assert!(b.item(&it.id).is_err());

    // versione vista diversa da quella su disco: rifiuto
    assert!(b.apply_remote(&p, &old, Some(&[0; 32]), None).is_err());
    b.apply_remote(&p, &old, None, None).unwrap();
    // la stessa versione di nuovo non fa nulla
    b.apply_remote(&p, &old, None, None).unwrap();

    // revisione più vecchia di quella locale: rifiuto, nulla cambia
    let mut x = a.item(&it.id).unwrap().clone();
    x.title = "due".into();
    a.save_item(x).unwrap();
    let new = a.read_record_raw(&p, &it.id).unwrap();
    let seen = b.sync_records(&p).unwrap().into_iter().find(|r| r.id == it.id).unwrap().h;
    b.apply_remote(&p, &new, Some(&seen), None).unwrap();
    let seen = b.sync_records(&p).unwrap().into_iter().find(|r| r.id == it.id).unwrap().h;
    assert!(b.apply_remote(&p, &old, Some(&seen), None).is_err());
    assert_eq!(b.item(&it.id).unwrap().title, "due");

    // modifiche non salvate su B non si perdono
    b.data.items.iter_mut().find(|i| i.id == it.id).unwrap().title = "in corso".into();
    a.delete_item(&it.id).unwrap();
    let tomb = a.read_record_raw(&p, &it.id).unwrap();
    assert!(b.apply_remote(&p, &tomb, Some(&seen), None).is_err());
    assert_eq!(b.item(&it.id).unwrap().title, "in corso");

    // un blob alterato o con un altro id non entra
    let f = a.import_file(None, "f".into(), b"dati").unwrap();
    let blob = a.read_blob_raw(&p, &f.id).unwrap();
    assert!(b.apply_remote_blob(&p, &new_id(), &blob).is_err());
    let mut bad = blob.clone();
    bad[40] ^= 1;
    assert!(b.apply_remote_blob(&p, &f.id, &bad).is_err());
}

#[test]
fn unreadable_local_entry_is_never_overwritten() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    push_all(&a, &mut b);
    drop(b);
    tamper_entry(db.path(), &it.id, |env| env.rev += 1);
    let path = db.path().join("entries").join(format!("{}.json", it.id));
    let raw = fs::read(&path).unwrap();
    let mut b = Vault::unlock(db.path(), PW_B).unwrap();

    let mut x = a.item(&it.id).unwrap().clone();
    x.title = "due".into();
    a.save_item(x).unwrap();
    let p = a.personal();
    let new = a.read_record_raw(&p, &it.id).unwrap();
    assert!(b.apply_remote(&p, &new, None, None).is_err());
    a.delete_item(&it.id).unwrap();
    assert!(b.apply_remote(&p, &a.read_record_raw(&p, &it.id).unwrap(), None, None).is_err());
    // l'elenco di quella collezione non si dà finché la voce non è ripristinata
    assert!(b.sync_records(&p).is_err());
    assert_eq!(fs::read(&path).unwrap(), raw);
    assert!(!b.tombstone_file(&p, &it.id).exists());
}

#[test]
fn sealed_keyring_needs_the_right_key() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = Vault::create(da.path(), PW).unwrap();
    let k = random_key();
    let sealed = a.seal_keyring(&k).unwrap();
    let cols: Vec<Vec<u8>> = a.collection_ids().iter().map(|c| a.read_collection_raw(c).unwrap()).collect();
    assert!(Vault::create_with_keyring(db.path(), PW_B, &sealed, &random_key(), &a.public_keys(), &cols).is_err());
    let mut bad = sealed.clone();
    bad[30] ^= 1;
    assert!(Vault::create_with_keyring(db.path(), PW_B, &bad, &k, &a.public_keys(), &cols).is_err());
    // senza la collezione personale, o con una password debole: niente vault
    assert!(Vault::create_with_keyring(db.path(), PW_B, &sealed, &k, &a.public_keys(), &[]).is_err());
    assert!(matches!(Vault::create_with_keyring(db.path(), "short", &sealed, &k, &a.public_keys(), &cols), Err(Error::WeakPassword)));
    assert!(!exists(db.path()));
    // la stessa chiave nell'AAD del portachiavi dell'header non apre questo sigillo
    assert!(crypto::open(&k, AAD_KEYRING, &sealed).is_err());
    let b = Vault::create_with_keyring(db.path(), PW_B, &sealed, &k, &a.public_keys(), &cols).unwrap();
    assert_eq!(b.public_keys().x25519, a.public_keys().x25519);
    // un altro portachiavi non riceve le collezioni di A
    let dc = tempfile::tempdir().unwrap();
    let mut c = Vault::create(dc.path(), PW).unwrap();
    let foreign = c.read_collection_raw(&c.personal()).unwrap();
    // un sigillo si apre solo per le chiavi pubbliche attese
    assert!(Vault::create_with_keyring(tempfile::tempdir().unwrap().path(), PW_B, &sealed, &k, &c.public_keys(), &cols).is_err());
    assert!(Vault::create_with_keyring(tempfile::tempdir().unwrap().path(), PW_B, &sealed, &k, &a.public_keys(), &[foreign]).is_err());
    assert!(c.apply_remote_collection(&cols[0]).is_err());
}

#[test]
fn next_rev_counts_unreadable_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let it = v.save_item(item(ItemKind::Document, "uno")).unwrap();
    let p = v.personal();
    v.delete_item(&it.id).unwrap();
    let tomb = v.tombstone_file(&p, &it.id);
    let mut env: Envelope = serde_json::from_slice(&fs::read(&tomb).unwrap()).unwrap();
    env.rev = 40; // la lapide non si decifra più, ma la sua rev c'è
    fs::write(&tomb, serde_json::to_vec(&env).unwrap()).unwrap();
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    // il sync non elenca una collezione con una lapide illeggibile
    assert!(v.sync_records(&p).is_err());
    let mut back = it.clone();
    back.title = "di nuovo".into();
    v.data.items.push(back);
    v.save().unwrap();
    let env: Envelope = serde_json::from_slice(&fs::read(dir.path().join("entries").join(format!("{}.json", it.id))).unwrap()).unwrap();
    assert!(env.rev > 40, "{}", env.rev);

    // una rev remota nota fa vincere la versione locale al prossimo save
    v.note_remote_rev(&it.id, 100);
    v.save().unwrap();
    let env: Envelope = serde_json::from_slice(&fs::read(dir.path().join("entries").join(format!("{}.json", it.id))).unwrap()).unwrap();
    assert_eq!(env.rev, 101);
}

#[test]
fn remote_file_needs_its_blob_first() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let f = a.import_file(None, "f".into(), b"dati").unwrap();
    let mut b = new_device(&a, db.path());
    let p = a.personal();
    let raw = a.read_record_raw(&p, &f.id).unwrap();
    assert!(b.apply_remote(&p, &raw, None, None).is_err());
    b.apply_remote_blob(&p, &f.id, &a.read_blob_raw(&p, &f.id).unwrap()).unwrap();
    b.apply_remote(&p, &raw, None, None).unwrap();
    assert_eq!(&*b.read_file(&f.id).unwrap(), b"dati");
}

fn record(v: &Vault, cid: &str, id: &str) -> SyncRecord {
    v.sync_records(cid).unwrap().into_iter().find(|r| r.id == id).unwrap()
}

/// dev1 modifica offline la voce in A; dev2, dalla versione precedente, la
/// modifica e la sposta in B: al pull dev1 non deve perdere la sua modifica.
#[test]
fn remote_move_never_overwrites_a_local_change() {
    let (d2, d1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut dev2 = Vault::create(d2.path(), PW).unwrap();
    let team = dev2.save_node(node(None, NodeKind::Project, "team")).unwrap();
    let shared = dev2.create_collection(&team.id).unwrap();
    let f = dev2.import_file(None, "f".into(), b"dati").unwrap();
    let mut dev1 = new_device(&dev2, d1.path());
    push_all(&dev2, &mut dev1);
    let p = dev2.personal();
    let seen = record(&dev1, &p, &f.id).h; // stato del sync di dev1 dopo l'ultimo pull

    let mut mine = dev1.item(&f.id).unwrap().clone();
    mine.title = "modifica di dev1".into();
    dev1.save_item(mine).unwrap();
    let mut theirs = dev2.item(&f.id).unwrap().clone();
    theirs.title = "modifica di dev2".into();
    let mut theirs = dev2.save_item(theirs).unwrap();
    theirs.node_id = Some(team.id.clone());
    dev2.save_item(theirs).unwrap();
    assert!(record(&dev2, &shared, &f.id).rev > record(&dev1, &p, &f.id).rev);

    dev1.apply_remote_blob(&shared, &f.id, &dev2.read_blob_raw(&shared, &f.id).unwrap()).unwrap();
    let moved = dev2.read_record_raw(&shared, &f.id).unwrap();
    let entry = d1.path().join("entries").join(format!("{}.json", f.id));
    let before = fs::read(&entry).unwrap();
    assert!(dev1.apply_remote(&shared, &moved, None, Some(&seen)).is_err());
    assert!(dev1.apply_remote(&shared, &moved, None, None).is_err());
    assert_eq!(fs::read(&entry).unwrap(), before);
    assert_eq!(dev1.item(&f.id).unwrap().title, "modifica di dev1");
    assert!(dev1.blob_file(&p, &f.id).exists());

    // anche con la versione giusta, un file cambiato dall'apertura si rifiuta
    let now = record(&dev1, &p, &f.id).h;
    fs::write(&entry, b"{}").unwrap();
    assert!(dev1.apply_remote(&shared, &moved, None, Some(&now)).is_err());
    fs::write(&entry, &before).unwrap();

    // quando il motore di fusione ha considerato la versione locale, lo spostamento passa
    dev1.apply_remote(&shared, &moved, None, Some(&now)).unwrap();
    assert_eq!(dev1.item(&f.id).unwrap().title, "modifica di dev2");
    assert!(!dev1.blob_file(&p, &f.id).exists());
    assert_eq!(&*dev1.read_file(&f.id).unwrap(), b"dati");
}

#[test]
fn unauthenticated_revs_cannot_exhaust_the_rev_space() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let it = v.save_item(item(ItemKind::Document, "uno")).unwrap();
    let p = v.personal();
    v.delete_item(&it.id).unwrap();
    let tomb = v.tombstone_file(&p, &it.id);
    let mut env: Envelope = serde_json::from_slice(&fs::read(&tomb).unwrap()).unwrap();
    let known = env.rev;
    env.rev = MAX_REV; // lapide finta: non si decifra
    fs::write(&tomb, serde_json::to_vec(&env).unwrap()).unwrap();
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.data.items.push(it.clone());
    v.save().unwrap();
    // la lapide autentica (rev `known`) non si legge più: il margine parte da 0
    assert!(known < UNAUTH_REV_MARGIN);
    assert_eq!(v.written[&it.id].rev, UNAUTH_REV_MARGIN + 1);

    v.note_remote_rev(&it.id, u64::MAX);
    v.save().unwrap();
    let rev = v.written[&it.id].rev;
    assert_eq!(rev, 2 * UNAUTH_REV_MARGIN + 2);

    // una rev autenticata già al limite: `save` rifiuta invece di scrivere oltre
    v.written.get_mut(&it.id).unwrap().rev = MAX_REV;
    v.data.items.iter_mut().find(|i| i.id == it.id).unwrap().title = "due".into();
    assert!(matches!(v.save(), Err(Error::Invalid(m)) if m.contains("fuori limite")));
}

/// Eliminazione remota interrotta prima della lapide: la voce è già via e il
/// sync, rivedendo la lapide remota, la riapplica; nessun `save` la resuscita.
#[test]
fn interrupted_remote_delete_is_completed_not_undone() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    push_all(&a, &mut b);
    let p = a.personal();
    a.delete_item(&it.id).unwrap();
    let tomb = a.read_record_raw(&p, &it.id).unwrap();
    drop(b);
    // ciò che resta su disco se l'applicazione si ferma fra voce e lapide
    fs::remove_file(db.path().join("entries").join(format!("{}.json", it.id))).unwrap();
    let mut b = Vault::unlock(db.path(), PW_B).unwrap();
    assert!(b.open_warnings().is_empty(), "{:?}", b.open_warnings());
    assert!(b.item(&it.id).is_err());
    b.save().unwrap();
    assert!(!db.path().join("entries").join(format!("{}.json", it.id)).exists());
    b.apply_remote(&p, &tomb, None, None).unwrap();
    assert!(record(&b, &p, &it.id).deleted);
    assert_same(&a, &b);
}

// --- P6: adozione, rev della base, manifest, stato del sync ---

#[test]
fn remote_envelope_is_stored_byte_for_byte() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    let p = a.personal();
    // spazi e ordine dei campi diversi: identità della busta uguale, byte diversi
    let env: serde_json::Value = serde_json::from_slice(&a.read_record_raw(&p, &it.id).unwrap()).unwrap();
    let raw = format!("{}\n", serde_json::to_string_pretty(&env).unwrap()).into_bytes();
    b.apply_remote(&p, &raw, None, None).unwrap();
    assert_eq!(fs::read(db.path().join("entries").join(format!("{}.json", it.id))).unwrap(), raw);
    assert_eq!(b.read_record_raw(&p, &it.id).unwrap(), raw);
    drop(b);
    let b = Vault::unlock(db.path(), PW_B).unwrap();
    assert_eq!(b.item(&it.id).unwrap().title, "uno");
}

#[test]
fn adopt_remote_rewrites_the_remote_content_with_a_new_rev() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "base")).unwrap();
    let mut b = new_device(&a, db.path());
    push_all(&a, &mut b);
    let p = a.personal();
    // A modifica due volte, B una: la remota di B vince ma ha `rev` minore
    for t in ["a1", "a2"] {
        let mut x = a.item(&it.id).unwrap().clone();
        x.title = t.into();
        a.save_item(x).unwrap();
    }
    let mut x = b.item(&it.id).unwrap().clone();
    x.title = "da B".into();
    b.save_item(x).unwrap();
    let (local, remote) = (record(&a, &p, &it.id), record(&b, &p, &it.id));
    assert!(remote.rev < local.rev);
    let raw = b.read_record_raw(&p, &it.id).unwrap();
    assert!(a.apply_remote(&p, &raw, Some(&local.h), None).is_err());
    // `expected` sbagliato: rifiutata come `apply_remote`
    assert!(a.adopt_remote(&p, &raw, Some(&remote.h), None).is_err());
    a.adopt_remote(&p, &raw, Some(&local.h), None).unwrap();
    let now = record(&a, &p, &it.id);
    assert!(now.rev > local.rev && now.rev > remote.rev && now.h != remote.h);
    assert_eq!(a.item(&it.id).unwrap().title, "da B");
    // su disco, dopo una riapertura, e il save dopo non la riscrive
    drop(a);
    let mut a = Vault::unlock(da.path(), PW).unwrap();
    a.save().unwrap();
    assert_eq!(record(&a, &p, &it.id), now);
    assert_eq!(a.item(&it.id).unwrap().title, "da B");

    // anche una lapide remota: la voce locale sparisce, resta una lapide più nuova
    b.delete_item(&it.id).unwrap();
    for t in ["a3", "a4", "a5"] {
        let mut x = a.item(&it.id).unwrap().clone();
        x.title = t.into();
        a.save_item(x).unwrap();
    }
    let (local, tomb) = (record(&a, &p, &it.id), record(&b, &p, &it.id));
    assert!(tomb.deleted && tomb.rev < local.rev);
    a.adopt_remote(&p, &b.read_record_raw(&p, &it.id).unwrap(), Some(&local.h), None).unwrap();
    let now = record(&a, &p, &it.id);
    assert!(now.deleted && now.rev > local.rev);
    assert!(a.item(&it.id).is_err());
}

#[test]
fn base_rev_keeps_an_edit_after_a_restore_newer_than_the_base() {
    let (da, backup) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "v1")).unwrap();
    let p = a.personal();
    drop(a);
    copy_dir(da.path(), &backup.path().join("v"));
    let mut a = Vault::unlock(da.path(), PW).unwrap();
    for t in ["v2", "v3", "v4"] {
        let mut x = a.item(&it.id).unwrap().clone();
        x.title = t.into();
        a.save_item(x).unwrap();
    }
    let base = record(&a, &p, &it.id); // sincronizzata
    drop(a);
    // ripristino della copia vecchia, poi una modifica prima del sync
    fs::remove_dir_all(da.path()).unwrap();
    copy_dir(&backup.path().join("v"), da.path());
    let mut a = Vault::unlock(da.path(), PW).unwrap();
    a.note_base_rev(&it.id, base.rev);
    a.save().unwrap();
    // dichiarare la base non riscrive nulla
    assert!(record(&a, &p, &it.id).rev < base.rev);
    let mut x = a.item(&it.id).unwrap().clone();
    x.title = "dopo il ripristino".into();
    a.save_item(x).unwrap();
    assert!(record(&a, &p, &it.id).rev > base.rev);
}

#[test]
fn manifest_signature_and_checks() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let p = a.personal();
    let recs = a.sync_records(&p).unwrap();
    let (digest, count) = records_digest(recs.iter().map(|r| (r.id.as_str(), &r.h)));
    let m = a.sign_manifest(&p, 3, digest, count, 1_765_000_000).unwrap();
    let col = a.read_collection_raw(&p).unwrap();
    a.verify_manifest(&p, &col, &m, &digest, count).unwrap();
    // JSON di andata e ritorno
    let back: Manifest = serde_json::from_slice(&serde_json::to_vec(&m).unwrap()).unwrap();
    assert_eq!(back, m);
    // un altro dispositivo dello stesso account lo accetta
    let b = new_device(&a, db.path());
    b.verify_manifest(&p, &col, &m, &digest, count).unwrap();

    let other = tempfile::tempdir().unwrap();
    let stranger = Vault::create(other.path(), PW).unwrap();
    let mut bad = vec![];
    let mut x = m.clone();
    x.seq += 1;
    bad.push((x, digest, count, col.clone()));
    let mut x = m.clone();
    x.sig[0] ^= 1;
    bad.push((x, digest, count, col.clone()));
    let mut x = stranger.sign_manifest(&stranger.personal(), 3, digest, count, 1_765_000_000).unwrap();
    x.signer = m.signer; // firma di un'altra chiave presentata come nostra
    bad.push((x, digest, count, col.clone()));
    bad.push((stranger.sign_manifest(&stranger.personal(), 3, digest, count, 1).unwrap(), digest, count, col.clone()));
    bad.push((m.clone(), [0; 32], count, col.clone()));
    bad.push((m.clone(), digest, count + 1, col.clone()));
    // meta di un'altra collezione
    let team = a.save_node(node(None, NodeKind::Project, "t")).unwrap();
    let c2 = a.create_collection(&team.id).unwrap();
    bad.push((m.clone(), digest, count, a.read_collection_raw(&c2).unwrap()));
    for (i, (m, d, n, c)) in bad.iter().enumerate() {
        assert!(a.verify_manifest(&p, c, m, d, *n).is_err(), "caso {i}");
    }
    // la firma vale solo per la collezione richiesta
    assert!(a.verify_manifest(&c2, &col, &m, &digest, count).is_err());
    // manifest malformati: errori, non panic
    for raw in [&b"{}"[..], br#"{"seq":1,"count":0,"signed_at":0,"digest":"AA==","signer":"AA==","sig":"AA=="}"#] {
        assert!(serde_json::from_slice::<Manifest>(raw).is_err());
    }
}

#[test]
fn sync_state_is_signed_by_the_keyring_and_the_device() {
    let (da, db, dc, st) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = Vault::create(da.path(), PW).unwrap();
    let path = st.path().join("sync").join("state.json");
    assert_eq!(a.read_sync_state(&path, "dev-a").unwrap(), None);
    a.write_sync_state(&path, "dev-a", b"{\"x\":1}").unwrap();
    assert_eq!(a.read_sync_state(&path, "dev-a").unwrap().as_deref(), Some(&b"{\"x\":1}"[..]));
    // stesso portachiavi, stesso id di dispositivo: valido
    let b = new_device(&a, db.path());
    assert!(b.read_sync_state(&path, "dev-a").unwrap().is_some());
    // lo stato di un altro dispositivo (stessa chiave, altro id) si rifiuta
    assert!(b.read_sync_state(&path, "dev-b").is_err());
    assert!(a.read_sync_state(&path, "dev/../x").is_err());
    // limite: una copia più vecchia dello stesso dispositivo ha una firma valida
    let old = fs::read(&path).unwrap();
    a.write_sync_state(&path, "dev-a", b"{\"x\":2}").unwrap();
    fs::write(&path, &old).unwrap();
    assert_eq!(a.read_sync_state(&path, "dev-a").unwrap().as_deref(), Some(&b"{\"x\":1}"[..]));
    // un altro portachiavi o un file alterato: errore
    let c = Vault::create(dc.path(), PW).unwrap();
    assert!(c.read_sync_state(&path, "dev-a").is_err());
    let mut f: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    f["body"] = serde_json::json!(b64(b"{\"x\":2}"));
    fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
    assert!(a.read_sync_state(&path, "dev-a").is_err());
    f["version"] = serde_json::json!(2);
    fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
    assert!(a.read_sync_state(&path, "dev-a").is_err());
    fs::write(&path, b"garbage").unwrap();
    assert!(a.read_sync_state(&path, "dev-a").is_err());
}

#[test]
fn remote_envelopes_with_unknown_fields_or_too_big_are_refused() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    let p = a.personal();
    let raw = a.read_record_raw(&p, &it.id).unwrap();
    let mut env: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    env["extra"] = serde_json::json!("x");
    assert!(b.apply_remote(&p, &serde_json::to_vec(&env).unwrap(), None, None).is_err());
    // spazio di riempimento oltre il limite
    let mut padded = raw.clone();
    padded.extend(std::iter::repeat_n(b' ', remote::MAX_REMOTE_ENVELOPE));
    assert!(b.apply_remote(&p, &padded, None, None).is_err());
    // `ct` oltre 256 KiB, cifrato correttamente
    let mut big = a.item(&it.id).unwrap().clone();
    big.content = "x".repeat(remote::MAX_REMOTE_CT).into();
    a.save_item(big).unwrap();
    assert!(b.apply_remote(&p, &a.read_record_raw(&p, &it.id).unwrap(), None, None).is_err());
    assert!(b.item(&it.id).is_err());
    b.apply_remote(&p, &raw, None, None).unwrap();
}

#[test]
fn adopt_at_max_rev_is_refused_explicitly() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let it = a.save_item(item(ItemKind::Document, "uno")).unwrap();
    let mut b = new_device(&a, db.path());
    push_all(&a, &mut b);
    let p = a.personal();
    let plain = serde_json::to_vec(&BodyRef::Item(a.item(&it.id).unwrap())).unwrap();
    let raw = a.seal_envelope(&it.id, &p, MAX_REV, &plain).unwrap();
    let local = record(&b, &p, &it.id);
    let err = b.adopt_remote(&p, &raw, Some(&local.h), None).unwrap_err();
    assert!(err.to_string().contains("revisione massima"), "{err}");
    assert_eq!(record(&b, &p, &it.id), local);
}

const V3_PW: &str = "fixture-v3-password";

/// Copia in una cartella temporanea del vault v3 scritto dal codice prima del v4 (dati
/// finti, password nota): un server con scansione, mappa e report, uno senza.
fn real_v3(dir: &Path) {
    copy_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/v3"), dir);
    assert_eq!(header_version(dir), 3);
}

fn web_server(v: &Vault) -> Item {
    v.data.items.iter().find(|i| i.title == "Web finto").unwrap().clone()
}

/// Ciò che il v3 aveva nella voce del server ora sta nel registro, identico.
fn assert_lifted(v: &Vault) {
    let s = web_server(v);
    let srv = s.server.as_ref().unwrap();
    assert_eq!((&srv.scan, &srv.security), (&None, &None));
    assert_eq!(srv.password.as_str(), "password-server-finta");
    let r = v.register(&s.id).unwrap();
    assert_eq!((r.id.as_str(), r.server_id.as_str()), (SecurityRegister::id_for(&s.id).as_str(), s.id.as_str()));
    let scan = r.scan.as_ref().unwrap();
    assert_eq!(scan.inventory.hostname, "web-finto");
    assert_eq!(scan.inventory.ports[0].port, 3306);
    assert_eq!(scan.inventory.fact("sshd.permitrootlogin"), Fact::Value("yes".into()));
    assert_eq!(scan.graph, Some(serde_json::json!({"nodes": [{"id": "mariadb"}], "edges": []})));
    assert_eq!(scan.notes, "nota della mappa");
    let rep = r.security.as_ref().unwrap();
    assert_eq!(rep.provider_model, "anthropic claude-finto");
    assert_eq!(rep.alerts.len(), 2);
    // gli alert diventano la storia iniziale, senza stato
    assert!(r.findings.is_empty());
    let ev: Vec<(&str, EventKind)> = r.events.iter().map(|e| (e.finding.as_str(), e.kind)).collect();
    assert_eq!(ev, vec![("net.db-exposed:3306", EventKind::Legacy), ("ai-1", EventKind::Legacy)]);
    assert!(r.events[1].note.contains("CVE-2023-0001"));
    assert!(r.events.iter().all(|e| e.at == rep.analyzed_at && e.before.is_none() && e.after.is_none()));
    // il server senza scansione non ha registro
    let other = v.data.items.iter().find(|i| i.title == "Server senza scansione").unwrap();
    assert!(v.register(&other.id).is_none());
}

#[test]
fn real_v3_fixture_migrates_to_v4_without_losses() {
    let dir = tempfile::tempdir().unwrap();
    real_v3(dir.path());
    let before = snapshot(dir.path());
    assert!(matches!(Vault::unlock(dir.path(), "wrong password!"), Err(Error::WrongPassword)));
    assert_eq!(snapshot(dir.path()), before, "password errata: nessun file toccato");

    let v = Vault::unlock(dir.path(), V3_PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_eq!(header_version(dir.path()), HEADER_VERSION);
    assert_lifted(&v);
    // il resto del vault è com'era
    let cred = v.data.items.iter().find(|i| i.title == "Database finto").unwrap();
    assert_eq!(cred.fields[0].value.as_str(), "segreto-finto-123");
    let f = v.data.items.iter().find(|i| i.file.is_some()).unwrap();
    assert_eq!(v.read_file(&f.id).unwrap().as_slice(), b"contenuto del file finto");
    assert!(!v.data.items.iter().any(|i| i.title == "Da eliminare"));
    assert_eq!(v.data.ai_keys.anthropic.as_str(), "chiave-api-finta");
    // il registro sta nella collezione del server (condivisa col cliente), non nella personale
    let s = web_server(&v);
    let rid = SecurityRegister::id_for(&s.id);
    assert_eq!(v.written[&rid].collection, v.written[&s.id].collection);
    assert_ne!(v.written[&rid].collection, v.personal());
    // solo la voce del server e il registro nuovo cambiano
    let after = snapshot(dir.path());
    for (p, bytes) in &before {
        if p != Path::new("vault.json") && *p != Path::new("entries").join(format!("{}.json", s.id)) {
            assert_eq!(after.get(p), Some(bytes), "{p:?}");
        }
    }
    assert_eq!(after.len(), before.len() + 1);
    drop(v);

    // riaperto: stesso contenuto, nessuna riscrittura
    let again = snapshot(dir.path());
    let v = Vault::unlock(dir.path(), V3_PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_lifted(&v);
    assert_eq!(snapshot(dir.path()), again);
}

/// Interruzione fra la scrittura del registro e quella della voce del server: allo
/// sblocco dopo la scansione è in entrambi, e la migrazione riprende senza duplicare.
#[test]
fn interrupted_v3_lift_resumes() {
    let dir = tempfile::tempdir().unwrap();
    real_v3(dir.path());
    let v = Vault::unlock(dir.path(), V3_PW).unwrap();
    let server_entry = Path::new("entries").join(format!("{}.json", web_server(&v).id));
    drop(v);
    fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/v3").join(&server_entry), dir.path().join(&server_entry)).unwrap();
    let v = Vault::unlock(dir.path(), V3_PW).unwrap();
    assert_lifted(&v);
    drop(v);
    let v = Vault::unlock(dir.path(), V3_PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert_lifted(&v);
}

/// Header non aggiornabile: le voci restano v3 sul disco (un client v3 le apre ancora),
/// l'app vede comunque il registro in memoria.
#[test]
fn read_only_v3_lifts_only_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    real_v3(dir.path());
    let before = snapshot(dir.path());
    migrate::FAIL_AT.with(|f| f.set(13));
    let v = Vault::unlock(dir.path(), V3_PW);
    migrate::FAIL_AT.with(|f| f.set(0));
    let v = v.unwrap();
    assert!(v.open_warnings().iter().any(|w| w.contains("non è scrivibile")));
    assert_lifted(&v);
    drop(v);
    assert_eq!(snapshot(dir.path()), before);
    assert_lifted(&Vault::unlock(dir.path(), V3_PW).unwrap());
}

#[test]
fn register_is_backend_owned_follows_server_and_skips_unreadable() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), ..Default::default() });
    let s = v.save_item(s).unwrap();
    let doc = v.save_item(item(ItemKind::Document, "d")).unwrap();
    assert!(v.set_server_scan(&doc.id, ServerInventory::default()).is_err(), "solo per i server");
    assert!(v.update_register(&doc.id, |_| Ok(())).is_err());
    v.set_server_scan(&s.id, ServerInventory { hostname: "h1".into(), ..Default::default() }).unwrap();
    // id e server non li cambia chi aggiorna
    v.update_register(&s.id, |r| {
        r.id = "altro".into();
        r.server_id = "altro".into();
        r.events.push(RegisterEvent { id: "e1".into(), finding: "f".into(), kind: EventKind::Verified, ..Default::default() });
        Ok(())
    })
    .unwrap();
    let rid = SecurityRegister::id_for(&s.id);
    assert_eq!(v.register(&s.id).unwrap().id, rid);
    // l'interfaccia vede scansione e report nella voce, come nel v3
    assert_eq!(v.with_register(v.item(&s.id).unwrap().clone()).server.unwrap().scan.unwrap().inventory.hostname, "h1");
    drop(v);

    // registro illeggibile: si salta, si segnala e non si sovrascrive
    let path = dir.path().join("entries").join(format!("{rid}.json"));
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    raw["rev"] = 999.into();
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let damaged = fs::read(&path).unwrap();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().iter().any(|w| w.contains(&rid)), "{:?}", v.open_warnings());
    assert!(v.register(&s.id).is_none());
    assert!(v.set_server_scan(&s.id, ServerInventory::default()).is_err());
    v.save().unwrap();
    assert_eq!(fs::read(&path).unwrap(), damaged);
    drop(v);

    // eliminare il server elimina il registro (con la sua lapide)
    fs::remove_file(&path).unwrap();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.set_server_scan(&s.id, ServerInventory::default()).unwrap();
    assert!(path.exists());
    v.delete_item(&s.id).unwrap();
    assert!(!path.exists() && v.register(&s.id).is_none());
}

/// Il registro segue il server quando questo cambia collezione.
#[test]
fn register_moves_with_its_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let cli = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    let shared = v.create_collection(&cli.id).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), ..Default::default() });
    let s = v.save_item(s).unwrap();
    v.set_server_scan(&s.id, ServerInventory::default()).unwrap();
    let rid = SecurityRegister::id_for(&s.id);
    assert_eq!(v.written[&rid].collection, v.personal());
    let mut moved = v.item(&s.id).unwrap().clone();
    moved.node_id = Some(cli.id.clone());
    v.save_item(moved).unwrap();
    assert_eq!(v.written[&rid].collection, shared);
    drop(v);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().is_empty(), "{:?}", v.open_warnings());
    assert!(v.register(&s.id).unwrap().scan.is_some());
}

fn server_with_scan(v: &mut Vault, at: u64) -> Item {
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server { host: "h".into(), ..Default::default() });
    let s = v.save_item(s).unwrap();
    v.update_register(&s.id, |r| {
        r.scan = Some(ServerScan { scanned_at: at, notes: format!("registro {at}"), ..Default::default() });
        r.security = Some(SecurityReport { analyzed_at: at, ..Default::default() });
        Ok(())
    })
    .unwrap();
    s
}

/// Come la scriverebbe un'app v3: la voce del server con scansione e report dentro.
fn write_as_v3(v: &mut Vault, id: &str, at: u64) {
    let srv = v.data.items.iter_mut().find(|i| i.id == id).unwrap().server.as_mut().unwrap();
    srv.scan = Some(ServerScan { scanned_at: at, notes: format!("voce {at}"), ..Default::default() });
    srv.security = Some(SecurityReport { analyzed_at: at, alerts: vec![Alert { id: "x".into(), ..Default::default() }], ..Default::default() });
    v.save().unwrap();
}

#[test]
fn lift_keeps_the_newer_scan() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let s = server_with_scan(&mut v, 200);
    // un'app v3 riscrive la voce con una scansione più vecchia: il registro non arretra
    write_as_v3(&mut v, &s.id, 100);
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    let r = v.register(&s.id).unwrap();
    assert_eq!((r.scan.as_ref().unwrap().scanned_at, r.security.as_ref().unwrap().analyzed_at), (200, 200));
    assert!(r.events.is_empty(), "un report più vecchio non entra nella storia");
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().scan, None, "tolta dalla voce");
    // una più recente invece vince, anche rilevata da `reload` (sync a cartella)
    write_as_v3(&mut v, &s.id, 300);
    v.reload().unwrap();
    let r = v.register(&s.id).unwrap();
    assert_eq!((r.scan.as_ref().unwrap().notes.as_str(), r.security.as_ref().unwrap().analyzed_at), ("voce 300", 300));
    assert_eq!(r.events.len(), 1);
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().scan, None);
}

/// `save_item` non butta mai l'unica copia di una scansione rimasta nella voce del server.
#[test]
fn save_item_keeps_a_scan_not_yet_in_the_register() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let s = server_with_scan(&mut v, 200);
    let rid = SecurityRegister::id_for(&s.id);
    write_as_v3(&mut v, &s.id, 300);
    drop(v);
    // registro illeggibile: la scansione resta nella voce
    let path = dir.path().join("entries").join(format!("{rid}.json"));
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    raw["rev"] = 999.into();
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.register(&s.id).is_none());
    let mut form = v.with_register(v.item(&s.id).unwrap().clone());
    assert_eq!(form.server.as_ref().unwrap().scan.as_ref().unwrap().scanned_at, 300, "l'interfaccia la vede");
    form.title = "rinominato".into();
    form.server.as_mut().unwrap().scan = None;
    let saved = v.save_item(form).unwrap();
    assert_eq!(saved.server.as_ref().unwrap().scan.as_ref().unwrap().scanned_at, 300);
    drop(v);
    assert_eq!(Vault::unlock(dir.path(), PW).unwrap().item(&s.id).unwrap().server.as_ref().unwrap().scan.as_ref().unwrap().scanned_at, 300);
}

#[test]
fn failed_register_update_leaves_no_empty_register() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let mut s = item(ItemKind::Server, "srv");
    s.server = Some(Server::default());
    let s = v.save_item(s).unwrap();
    assert!(v.update_register(&s.id, |_| Err::<(), _>(Error::Invalid("no".into()))).is_err());
    assert!(v.register(&s.id).is_none());
    // registro esistente: l'errore non lo cambia
    let s2 = server_with_scan(&mut v, 5);
    let before = v.register(&s2.id).cloned();
    assert!(v.update_register(&s2.id, |r| { r.scan = None; Err::<(), _>(Error::Invalid("no".into())) }).is_err());
    assert_eq!(v.register(&s2.id).cloned(), before);
}

/// Registro scritto in una collezione diversa da quella del suo server: estraneo.
#[test]
fn register_outside_its_server_collection_is_ignored() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut v = Vault::create(da.path(), PW).unwrap();
    let cli = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    let other = v.create_collection(&cli.id).unwrap();
    let s = server_with_scan(&mut v, 7);
    let rid = SecurityRegister::id_for(&s.id);
    let mut b = new_device(&v, db.path());
    let plain = v.written[&rid].plain.clone();
    v.write_entry(&rid, &other, 99, &plain).unwrap();
    let raw = fs::read(da.path().join("entries").join(format!("{rid}.json"))).unwrap();
    // nel sync si rifiuta
    let srv_raw = v.read_record_raw(&v.personal(), &s.id).unwrap();
    b.apply_remote(&b.personal(), &srv_raw, None, None).unwrap();
    assert!(b.apply_remote(&other, &raw, None, None).is_err());
    drop(v);
    // all'apertura si salta, si segnala e non si tocca
    let path = da.path().join("entries").join(format!("{rid}.json"));
    let bytes = fs::read(&path).unwrap();
    let mut v = Vault::unlock(da.path(), PW).unwrap();
    assert!(v.open_warnings().iter().any(|w| w.contains(&rid)), "{:?}", v.open_warnings());
    assert!(v.register(&s.id).is_none());
    v.save().unwrap();
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

/// Gli id `sr-…` sono dei registri: un nodo o una voce con quell'id si rifiuta.
#[test]
fn register_ids_are_reserved() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = Vault::create(da.path(), PW).unwrap();
    let mut b = new_device(&a, db.path());
    let mut fake = item(ItemKind::Document, "finto");
    fake.id = "sr-abc".into();
    a.data.items.push(fake);
    a.save().unwrap();
    let p = a.personal();
    assert!(b.apply_remote(&p, &a.read_record_raw(&p, "sr-abc").unwrap(), None, None).is_err());
    drop(a);
    let a = Vault::unlock(da.path(), PW).unwrap();
    assert!(a.item("sr-abc").is_err());
    assert!(a.open_warnings().iter().any(|w| w.contains("sr-abc")));
}

/// Server spostato (lapide nella vecchia collezione) e poi illeggibile: il registro non è
/// orfano, non si elimina e non nasce nessuna lapide `sr-…`.
#[test]
fn register_of_an_unreadable_moved_server_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let cli = v.save_node(node(None, NodeKind::Client, "c")).unwrap();
    let c = v.create_collection(&cli.id).unwrap();
    let s = server_with_scan(&mut v, 5);
    let mut moved = v.item(&s.id).unwrap().clone();
    moved.node_id = Some(cli.id.clone());
    v.save_item(moved).unwrap();
    let rid = SecurityRegister::id_for(&s.id);
    assert_eq!(v.written[&rid].collection, c);
    assert!(v.tombs[&s.id].contains_key(&v.personal()), "lapide dello spostamento");
    drop(v);
    let path = dir.path().join("entries").join(format!("{}.json", s.id));
    let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    raw["rev"] = 999.into();
    fs::write(&path, serde_json::to_vec(&raw).unwrap()).unwrap();
    // la lapide `sr-…` nella vecchia collezione è dello spostamento; nessuna nuova
    let tombs = || -> Vec<(String, Vec<u8>)> {
        let mut t: Vec<_> = fs::read_dir(dir.path().join("tombstones")).unwrap().flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap()).map(|f| f.unwrap().path()).filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("sr-")).map(|p| (p.display().to_string(), fs::read(&p).unwrap())).collect();
        t.sort();
        t
    };
    let before = tombs();
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.item(&s.id).is_err());
    v.save_item(item(ItemKind::Document, "altra")).unwrap();
    assert!(v.register(&s.id).is_some());
    assert_eq!(v.written[&rid].collection, c);
    assert!(dir.path().join("entries").join(format!("{rid}.json")).exists());
    assert_eq!(tombs(), before);
}

/// Una voce di un tipo che questa versione non conosce, scritta da una più recente (JSON
/// come lo scriverebbe, busta autentica).
const FUTURE_KIND: &str = "tipo_futuro";

fn write_future_item(dir: &Path, v: &Vault, id: &str, node_id: Option<&str>, rev: u64) -> Vec<u8> {
    let node = serde_json::to_string(&node_id).unwrap();
    let plain = format!(
        r#"{{"t":"item","v":{{"id":"{id}","node_id":{node},"kind":"{FUTURE_KIND}","title":"dal futuro","{FUTURE_KIND}":{{"secret":"JBSWY3DPEHPK3PXP"}}}}}}"#
    );
    let raw = v.seal_envelope(id, &v.collection_for(node_id), rev, plain.as_bytes()).unwrap();
    fs::write(dir.join("entries").join(format!("{id}.json")), &raw).unwrap();
    raw
}

/// Prova che un tipo di voce nuovo non richiede una versione nuova dell'header: chi non lo
/// conosce non perde, non riscrive e non elimina la voce, qualunque cosa faccia nel vault.
#[test]
fn unknown_item_kind_is_never_lost() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let n = v.save_node(node(None, NodeKind::Client, "Acme")).unwrap();
    let doc = v.save_item(item(ItemKind::Document, "doc")).unwrap();
    let path = dir.path().join("entries").join("futura.json");
    let raw = write_future_item(dir.path(), &v, "futura", None, 3);
    let team = v.save_node(node(None, NodeKind::Client, "Team")).unwrap();
    let shared = v.create_collection(&team.id).unwrap();
    let inside = v.save_node(node(Some(&team.id), NodeKind::Project, "sembra vuoto")).unwrap();
    let raw2 = write_future_item(dir.path(), &v, "futura-2", Some(&inside.id), 1);
    let intact = || {
        assert_eq!(fs::read(&path).unwrap(), raw);
        assert_eq!(fs::read(path.with_file_name("futura-2.json")).unwrap(), raw2);
    };

    // arrivata nella cartella a vault aperto: `save` non la conosce e non la tocca
    v.save_item(item(ItemKind::Document, "altro")).unwrap();
    intact();
    v.reload().unwrap();
    intact();
    drop(v);

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.item("futura").is_err());
    let warnings = v.open_warnings().join("\n");
    assert!(warnings.contains("futura.json") && !warnings.contains("JBSWY3DPEHPK3PXP"), "{warnings}");
    // modifica, eliminazione, nodo eliminato, collezione nuova, cambio password
    v.save_item(Item { title: "doc 2".into(), ..doc.clone() }).unwrap();
    v.delete_item(&doc.id).unwrap();
    assert!(v.create_collection(&n.id).is_err());
    // i nodi sembrano vuoti ma possono contenere la voce che non si legge
    for id in [&n.id, &inside.id] {
        assert!(v.delete_node(id).unwrap_err().to_string().contains("illeggibile"));
    }
    assert!(v.save_node(Node { parent_id: None, ..inside.clone() }).is_err());
    assert_eq!((v.data.nodes.len(), v.collection_of(&inside.id)), (3, Some(shared.as_str())));
    v.change_password(PW, "un'altra password lunga").unwrap();
    intact();
    let personal = v.personal();
    assert!(!v.tombstone_file(&personal, "futura").exists());
    // sync: niente elenco parziale (la voce sembrerebbe sparita), niente applicazioni sopra
    assert!(v.sync_records(&personal).is_err());
    let tomb = v.seal_envelope("futura", &personal, 9, &serde_json::to_vec(&BodyRef::Deleted).unwrap()).unwrap();
    assert!(v.apply_remote(&personal, &tomb, None, None).is_err());
    intact();
}

/// Dal sync o da una copia in conflitto il tipo sconosciuto si rifiuta prima di scrivere.
#[test]
fn unknown_item_kind_from_outside_is_refused_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let personal = v.personal();
    let raw = write_future_item(dir.path(), &v, "futura", None, 1);
    let copy = dir.path().join("entries").join("futura (copia in conflitto).json");
    fs::rename(dir.path().join("entries").join("futura.json"), &copy).unwrap();

    assert!(v.check_remote(&personal, &raw).is_err());
    assert!(v.apply_remote(&personal, &raw, None, None).is_err());
    assert!(!dir.path().join("entries").join("futura.json").exists());
    let (found, refused) = v.folder_conflicts().unwrap();
    assert!(found.is_empty());
    assert_eq!(refused.len(), 1);
    assert_eq!(fs::read(&copy).unwrap(), raw);
}

// --- codici 2FA ---

const TOTP_KEY: &str = "JBSWY3DPEHPK3PXP";

fn totp(title: &str, credential: Option<&str>) -> Item {
    let mut it = item(ItemKind::Totp, title);
    it.totp = Some(Totp { secret: TOTP_KEY.into(), issuer: "Acme".into(), credential_id: credential.map(Into::into), ..Default::default() });
    it
}

#[test]
fn totp_secret_stays_in_the_backend_and_survives_edits() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    assert!(v.save_item(Item { totp: Some(Totp::default()), ..item(ItemKind::Totp, "senza chiave") }).is_err());
    let it = v.save_item(totp("mfa", None)).unwrap();
    assert!(it.secret_changed_at > 0);
    let shown = it.redacted();
    assert!(!serde_json::to_string(&shown).unwrap().contains(TOTP_KEY) && !format!("{it:?}").contains(TOTP_KEY));
    assert_eq!(shown.totp.as_ref().unwrap().issuer, "Acme");
    assert!(v.search_content("jbswy3dpehpk3pxp").is_empty());

    // il modulo rimanda la voce senza chiave: resta quella salvata, con la sua età
    v.data.items[0].secret_changed_at = 7;
    let edited = v.save_item(Item { title: "mfa 2".into(), ..shown.clone() }).unwrap();
    assert_eq!((edited.totp.as_ref().unwrap().secret.as_str(), edited.secret_changed_at), (TOTP_KEY, 7));
    let mut other = shown.clone();
    other.totp.as_mut().unwrap().secret = "GEZDGNBVGY3TQOJQ".into();
    assert!(v.save_item(other).unwrap().secret_changed_at > 7);
    let copy = v.duplicate_item(&it.id).unwrap();
    assert_eq!(copy.totp.unwrap().secret, "GEZDGNBVGY3TQOJQ");

    // i dati 2FA non cambiano tipo e non stanno su altri tipi (una versione vecchia li perderebbe)
    assert!(v.save_item(Item { kind: ItemKind::Credential, ..shown.clone() }).is_err());
    assert!(v.save_item(Item { kind: ItemKind::Credential, totp: None, ..shown.clone() }).is_err());
    assert!(v.save_item(Item { id: String::new(), kind: ItemKind::Credential, ..shown }).is_err());
    drop(v);
    assert!(!disk_contains(dir.path(), b"GEZDGNBVGY3TQOJQ"));
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.item(&it.id).unwrap().totp.as_ref().unwrap().secret, "GEZDGNBVGY3TQOJQ");
}

#[test]
fn totp_link_to_a_credential_can_dangle() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let cred = v.save_item(item(ItemKind::Credential, "db")).unwrap();
    let linked = v.save_item(totp("mfa", Some(&cred.id))).unwrap();
    let lost = v.save_item(totp("altrove", Some("credenziale-non-leggibile"))).unwrap();
    v.delete_item(&cred.id).unwrap();
    assert_eq!(v.item(&linked.id).unwrap().totp.as_ref().unwrap().credential_id, None);

    // cambia collezione come ogni voce, e il riferimento che non si risolve resta
    let n = v.save_node(node(None, NodeKind::Client, "Acme")).unwrap();
    let col = v.create_collection(&n.id).unwrap();
    v.save_item(Item { node_id: Some(n.id), ..lost.clone().redacted() }).unwrap();
    drop(v);
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert!(v.open_warnings().is_empty());
    assert_eq!(v.collection_of(&lost.id), Some(col.as_str()));
    let t = v.item(&lost.id).unwrap().totp.clone().unwrap();
    assert_eq!((t.secret.as_str(), t.credential_id.as_deref()), (TOTP_KEY, Some("credenziale-non-leggibile")));
}

/// Il campo nuovo non cambia il JSON delle voci esistenti: aprire e salvare un vault scritto
/// prima dei codici 2FA non ne riscrive nessuna (altrimenti ogni `rev` salirebbe da sola).
#[test]
fn totp_field_does_not_rewrite_existing_items() {
    assert!(!serde_json::to_string(&item(ItemKind::Credential, "c")).unwrap().contains("totp"));
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let c = v.save_item(item(ItemKind::Credential, "c")).unwrap();
    let path = dir.path().join("entries").join(format!("{}.json", c.id));
    let before = fs::read(&path).unwrap();
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.save_item(totp("mfa", Some(&c.id))).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    let header: serde_json::Value = serde_json::from_slice(&fs::read(dir.path().join("vault.json")).unwrap()).unwrap();
    assert_eq!(header["version"], 4);
}

/// Le voci illeggibili di un'altra collezione, le impostazioni e i registri non bloccano.
#[test]
fn delete_node_is_blocked_only_by_items_it_could_hide() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let team = v.save_node(node(None, NodeKind::Client, "Team")).unwrap();
    v.create_collection(&team.id).unwrap();
    let mine = v.save_node(node(None, NodeKind::Client, "Mio")).unwrap();
    write_future_item(dir.path(), &v, "futura", Some(&team.id), 1);
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.delete_node(&mine.id).unwrap();
    assert!(v.delete_node(&team.id).is_err());

    // busta rovinata: la collezione non si sa, quindi si rifiuta; tolto il file si può
    let mine = v.save_node(node(None, NodeKind::Client, "Mio")).unwrap();
    let broken = dir.path().join("entries").join("rotta.json");
    fs::write(&broken, b"{").unwrap();
    v.reload().unwrap();
    assert!(v.delete_node(&mine.id).is_err());
    fs::remove_file(&broken).unwrap();
    v.delete_node(&mine.id).unwrap();
}

/// Un'app che non legge la voce ha eliminato il suo nodo: chi la legge la lascia nella sua
/// collezione, senza lapidi, la segnala, e la si può modificare e rimettere a posto.
#[test]
fn item_whose_node_is_gone_stays_in_its_collection() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let team = v.save_node(node(None, NodeKind::Client, "Team")).unwrap();
    let col = v.create_collection(&team.id).unwrap();
    let p = v.save_node(node(Some(&team.id), NodeKind::Brand, "p")).unwrap();
    let q = v.save_node(node(Some(&p.id), NodeKind::Project, "q")).unwrap();
    let mut it = totp("mfa", None);
    (it.node_id, it.folder) = (Some(p.id.clone()), "x".into());
    let it = v.save_item(it).unwrap();
    let under = v.save_item(Item { node_id: Some(q.id.clone()), ..item(ItemKind::Document, "sotto") }).unwrap();
    let mut srv = item(ItemKind::Server, "srv");
    (srv.node_id, srv.server) = (Some(p.id.clone()), Some(Server { host: "h".into(), ..Default::default() }));
    let srv = v.save_item(srv).unwrap();
    v.update_register(&srv.id, |_| Ok(())).unwrap();
    // l'altra app: via il nodo, con la sua lapide
    v.data.nodes.retain(|n| n.id != p.id);
    v.save().unwrap();
    drop(v);

    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    let w = v.open_warnings().join("\n");
    assert!(w.contains("«mfa»") && w.contains("«srv»") && !w.contains("«sotto»"), "{w}");
    let file = dir.path().join("entries").join(format!("{}.json", it.id));
    let before = fs::read(&file).unwrap();
    v.save_item(item(ItemKind::Document, "altro")).unwrap();
    assert_eq!(fs::read(&file).unwrap(), before);
    let personal = v.personal();
    let stays = |v: &Vault| {
        for id in [&it.id, &under.id, &srv.id, &q.id, &SecurityRegister::id_for(&srv.id)] {
            assert_eq!(v.collection_of(id), Some(col.as_str()), "{id}");
            assert!(!v.tombstone_file(&col, id).exists() && !v.tombstone_file(&personal, id).exists());
        }
    };
    stays(&v);
    v.save_item(Item { title: "mfa 2".into(), ..it.clone().redacted() }).unwrap();
    // una voce nuova sotto un nodo staccato va con lui
    let new = v.save_item(Item { node_id: Some(q.id.clone()), ..item(ItemKind::Document, "nuova") }).unwrap();
    assert_eq!(v.collection_of(&new.id), Some(col.as_str()));
    stays(&v);
    assert!(v.sync_records(&col).is_ok() && v.sync_records(&personal).is_ok());

    v.save_item(Item { node_id: Some(team.id.clone()), ..it.clone().redacted() }).unwrap();
    v.save_node(Node { parent_id: Some(team.id.clone()), ..q.clone() }).unwrap();
    stays(&v);
    // scegliere «nessuna posizione» resta uno spostamento nella personale
    v.save_item(Item { node_id: None, ..it.clone().redacted() }).unwrap();
    assert_eq!(v.collection_of(&it.id), Some(personal.as_str()));
}

/// Eliminata la radice stessa della collezione: le sue voci non ne escono.
#[test]
fn items_stay_when_the_collection_root_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = Vault::create(dir.path(), PW).unwrap();
    let team = v.save_node(node(None, NodeKind::Client, "Team")).unwrap();
    let col = v.create_collection(&team.id).unwrap();
    let it = v.save_item(Item { node_id: Some(team.id.clone()), ..item(ItemKind::Document, "d") }).unwrap();
    v.data.nodes.clear();
    v.save().unwrap();
    drop(v);
    let mut v = Vault::unlock(dir.path(), PW).unwrap();
    v.save_item(Item { title: "d2".into(), ..it.clone() }).unwrap();
    assert_eq!(v.collection_of(&it.id), Some(col.as_str()));
}
