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
        url: String::new(),
        fields: vec![],
        key: None,
        server: None,
        content: String::new(),
        file: None,
        updated_at: 0,
    }
}

fn node(parent: Option<&str>, kind: NodeKind, name: &str) -> Node {
    Node { id: String::new(), parent_id: parent.map(Into::into), kind, name: name.into(), description: String::new() }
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
    v.delete_item(&a.id).unwrap();
    assert!(!v.blob_path(&a.id).exists());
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
    assert!(old.ai_keys.anthropic.is_empty());
}
