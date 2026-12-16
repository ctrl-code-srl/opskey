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
        content: String::new(),
        file: None,
        updated_at: 0,
        secret_changed_at: 0,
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

    // il segreto non compare in chiaro su disco
    let raw = fs::read(dir.path().join("data.enc")).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"s3cr3t"));

    assert!(matches!(Vault::unlock(dir.path(), "wrong password!"), Err(Error::WrongPassword)));
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.item(&saved.id).unwrap().fields[0].value, "s3cr3t");
    assert!(matches!(Vault::create(dir.path(), PW), Err(Error::AlreadyExists)));
}

#[test]
fn weak_password_and_tampered_data_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(Vault::create(dir.path(), "short"), Err(Error::WeakPassword)));
    Vault::create(dir.path(), PW).unwrap();
    let p = dir.path().join("data.enc");
    let mut raw = fs::read(&p).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 1;
    fs::write(&p, raw).unwrap();
    assert!(matches!(Vault::unlock(dir.path(), PW), Err(Error::Decrypt)));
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
    v.delete_item(&a.id).unwrap();
    assert!(!v.blob_path(&a.id).exists());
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
    v.save_item(it).unwrap();
    v.save_item(item(ItemKind::Document, "doc")).unwrap();
    v.data.items[0].secret_changed_at = 0;
    v.data.items[0].updated_at = 7;
    v.save().unwrap();
    let v = Vault::unlock(dir.path(), PW).unwrap();
    assert_eq!(v.data.items[0].secret_changed_at, 7);
    assert_eq!(v.data.items[1].secret_changed_at, 0);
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
    let scan = v.save_item(stale).unwrap().server.unwrap().scan.unwrap();
    assert_eq!(scan.inventory, inv);
    assert_eq!(scan.notes, "nota");
    assert!(scan.scanned_at > 0 && scan.graph.is_some());

    v.set_server_scan(&s.id, inv).unwrap();
    assert_eq!(v.item(&s.id).unwrap().server.as_ref().unwrap().scan.as_ref().unwrap().graph, None, "nuova scansione: la mappa AI vecchia decade");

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
    let rep = v.save_item(stale).unwrap().server.unwrap().security.unwrap();
    assert_eq!(rep.alerts, vec![alert]);
    assert!(rep.analyzed_at > 1, "la data la mette il vault");

    v.set_server_scan(&s.id, ServerInventory::default()).unwrap();
    assert!(v.item(&s.id).unwrap().server.as_ref().unwrap().security.is_some(), "una nuova scansione non cancella l'analisi");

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
