//! Giri di sync fra dispositivi (cartelle temporanee) e server in memoria,
//! onesto e malevolo (`docs/CLOUD-DESIGN.md`, sezione 2.6).

use std::fs;

use opskey_vault::{Item, Node, NodeKind, Vault, random_key};
use remote::{Attack, Changes, Malicious, MemoryServer};
use serde_json::json;
use tempfile::TempDir;

use super::*;

const PW: &str = "correct horse battery";

struct Dev {
    dir: TempDir,
    vault: Vault,
    sync: Syncer,
}

impl Dev {
    fn vault_dir(&self) -> PathBuf {
        self.dir.path().join("vault")
    }
    // fuori dalla cartella del vault, come nell'app
    fn state_path(&self) -> PathBuf {
        self.dir.path().join("sync").join("state.json")
    }
    fn round(&mut self, r: &mut dyn Remote) -> Result<Report, SyncError> {
        self.sync.round(&mut self.vault, r)
    }
    fn ok(&mut self, r: &mut dyn Remote) -> Report {
        self.round(r).unwrap()
    }
    fn reopen(&mut self) {
        self.vault = Vault::unlock(&self.vault_dir(), PW).unwrap();
        let path = self.state_path();
        self.sync = Syncer::open(&mut self.vault, &path).unwrap();
    }
    fn item(&self, id: &str) -> Option<&Item> {
        self.vault.data.items.iter().find(|i| i.id == id)
    }
    fn titles(&self) -> BTreeSet<String> {
        self.vault.data.items.iter().map(|i| i.title.clone()).collect()
    }
    fn add(&mut self, node: Option<&str>, title: &str) -> String {
        self.vault.save_item(item(node, title)).unwrap().id
    }
    fn edit(&mut self, id: &str, title: &str) {
        let mut x = self.vault.item(id).unwrap().clone();
        x.title = title.into();
        self.vault.save_item(x).unwrap();
    }
    fn add_node(&mut self, parent: Option<&str>, name: &str) -> String {
        self.vault.save_node(node(parent, name)).unwrap().id
    }
    fn personal(&self) -> String {
        self.vault.collection_ids().into_iter().find(|c| self.vault.collection_root(c).is_none()).unwrap()
    }
}

fn item(node: Option<&str>, title: &str) -> Item {
    serde_json::from_value(json!({ "id": "", "node_id": node, "kind": "document", "title": title })).unwrap()
}

fn node(parent: Option<&str>, name: &str) -> Node {
    Node { id: String::new(), parent_id: parent.map(Into::into), kind: NodeKind::Group, name: name.into(), description: String::new(), folders: vec![] }
}

fn open_dev(dir: TempDir, vault: Vault) -> Dev {
    let mut vault = vault;
    let sync = Syncer::open(&mut vault, &dir.path().join("sync").join("state.json")).unwrap();
    Dev { dir, vault, sync }
}

/// Primo dispositivo e server con la sua chiave registrata.
fn first() -> (Dev, MemoryServer) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::create(&dir.path().join("vault"), PW).unwrap();
    let server = MemoryServer::new(vault.public_keys().ed25519);
    (open_dev(dir, vault), server)
}

/// Un dispositivo nuovo dello stesso account: portachiavi sigillato e
/// collezioni presi dal server.
fn join(a: &Dev, server: &mut MemoryServer) -> Dev {
    let dir = tempfile::tempdir().unwrap();
    let cols: Vec<Vec<u8>> = server.collections.values().map(|c| c.raw.clone()).collect();
    let k = random_key();
    let sealed = a.vault.seal_keyring(&k).unwrap();
    let vault = Vault::create_with_keyring(&dir.path().join("vault"), PW, &sealed, &k, &a.vault.public_keys(), &cols).unwrap();
    open_dev(dir, vault)
}

/// Giri finché nessuno ha più nulla da fare.
fn settle(devs: &mut [&mut Dev], server: &mut MemoryServer) {
    for _ in 0..10 {
        let mut quiet = true;
        for d in devs.iter_mut() {
            let r = d.ok(server);
            quiet &= r.applied == 0 && r.pushed == 0 && !r.retry;
        }
        if quiet {
            return;
        }
    }
    panic!("i dispositivi non convergono");
}

fn data(d: &Dev) -> serde_json::Value {
    let mut v = serde_json::to_value(&d.vault.data).unwrap();
    for k in ["items", "nodes"] {
        let list = v[k].as_array_mut().unwrap();
        list.sort_by_key(|x| x["id"].as_str().unwrap().to_string());
        for x in list {
            x["updated_at"] = json!(0);
        }
    }
    v
}

fn assert_converged(devs: &[&Dev]) {
    for d in &devs[1..] {
        assert_eq!(data(devs[0]), data(d));
    }
    for d in devs {
        assert_eq!(d.vault.collection_ids(), devs[0].vault.collection_ids());
        assert_ne!(d.vault.data.nodes.iter().any(|n| n.parent_id.as_deref() == Some(&n.id)), true);
    }
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                out.insert(p.clone(), fs::read(&p).unwrap());
            }
        }
    }
    out
}

// --- dispositivi onesti ---

#[test]
fn due_dispositivi_convergono() {
    let (mut a, mut server) = first();
    let n = a.add_node(None, "clienti");
    let i1 = a.add(Some(&n), "uno");
    let f = a.vault.import_file(Some(n.clone()), "nota.txt".into(), b"contenuto del file").unwrap().id;
    a.vault.data.settings.auto_lock_minutes = 7;
    a.vault.save().unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(&b.vault.read_file(&f).unwrap()[..], b"contenuto del file");
    assert_eq!(b.vault.data.settings.auto_lock_minutes, 7);

    b.edit(&i1, "uno, da B");
    b.vault.delete_item(&f).unwrap();
    let i2 = a.add(None, "due");
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.item(&i1).unwrap().title, "uno, da B");
    assert!(a.item(&f).is_none() && b.item(&i2).is_some());

    // lo stato sopravvive alla riapertura e non fa rifare nulla
    a.reopen();
    b.reopen();
    let r = a.ok(&mut server);
    assert_eq!((r.applied, r.pushed), (0, 0));
    assert_converged(&[&a, &b]);
}

#[test]
fn modifiche_concorrenti_lasciano_una_copia_in_conflitto() {
    let (mut a, mut server) = first();
    let i = a.add(None, "base");
    let f = a.vault.import_file(None, "f.txt".into(), b"versione base").unwrap().id;
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    a.edit(&i, "da A");
    // B modifica più volte: la remota vince con `rev` minore (adozione)
    for t in ["B1", "B2", "da B"] {
        b.edit(&i, t);
    }
    a.ok(&mut server);
    let r = b.ok(&mut server);
    assert_eq!(r.conflict_copies, 1);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.item(&i).unwrap().title, "da A");
    assert!(a.titles().iter().any(|t| t.starts_with("da B (copia in conflitto, ")));

    // anche con un file: la copia ha il proprio blob
    let mut x = a.vault.item(&f).unwrap().clone();
    x.title = "file A".into();
    a.vault.save_item(x).unwrap();
    let mut x = b.vault.item(&f).unwrap().clone();
    x.title = "file B".into();
    b.vault.save_item(x).unwrap();
    a.ok(&mut server);
    b.ok(&mut server);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    let copy = a.vault.data.items.iter().find(|x| x.title.starts_with("file B (copia")).unwrap().id.clone();
    assert_eq!(&a.vault.read_file(&copy).unwrap()[..], b"versione base");
}

/// Registro dei riscontri (vault v4): viaggia nel sync come le altre voci; due modifiche
/// concorrenti per ora si risolvono con il più recente, senza copie in conflitto
/// (l'unione degli eventi è il passo S13).
#[test]
fn registro_dei_riscontri_si_sincronizza_senza_copie_in_conflitto() {
    let (mut a, mut server) = first();
    let mut s: Item = serde_json::from_value(json!({ "id": "", "node_id": null, "kind": "server", "title": "srv", "server": { "host": "h" } })).unwrap();
    s = a.vault.save_item(s).unwrap();
    a.vault.set_server_scan(&s.id, opskey_vault::ServerInventory { hostname: "da A".into(), ..Default::default() }).unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    assert_eq!(b.vault.register(&s.id).unwrap().scan.as_ref().unwrap().inventory.hostname, "da A");

    a.vault.set_server_scan(&s.id, opskey_vault::ServerInventory { hostname: "A2".into(), ..Default::default() }).unwrap();
    b.vault.set_server_scan(&s.id, opskey_vault::ServerInventory { hostname: "B2".into(), ..Default::default() }).unwrap();
    a.ok(&mut server);
    let r = b.ok(&mut server);
    assert_eq!(r.conflict_copies, 0);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.vault.data.registers, b.vault.data.registers);
    assert_eq!(a.vault.data.items.len(), 1, "nessuna copia del server");

    a.vault.delete_item(&s.id).unwrap();
    settle(&mut [&mut a, &mut b], &mut server);
    assert!(b.vault.register(&s.id).is_none());
}

/// Server eliminato su A mentre B ne aggiorna il registro: il registro non resta orfano.
#[test]
fn registro_di_un_server_eliminato_non_risorge() {
    let (mut a, mut server) = first();
    let mut s: Item = serde_json::from_value(json!({ "id": "", "node_id": null, "kind": "server", "title": "srv", "server": { "host": "h" } })).unwrap();
    s = a.vault.save_item(s).unwrap();
    a.vault.set_server_scan(&s.id, opskey_vault::ServerInventory::default()).unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    a.vault.delete_item(&s.id).unwrap();
    b.vault.set_server_scan(&s.id, opskey_vault::ServerInventory { hostname: "B".into(), ..Default::default() }).unwrap();
    a.ok(&mut server);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert!(a.vault.data.registers.is_empty() && b.vault.data.registers.is_empty());
    assert!(b.vault.item(&s.id).is_err());
}

/// Un registro che arriva fuori dalla collezione dove questo dispositivo ha il server si
/// salta con un avviso e il giro prosegue. Qui succede perché l'id del server è scelto
/// per essere elaborato dopo il suo registro (con gli uuid veri il server viene prima).
#[test]
fn registro_fuori_collezione_saltato_senza_fermare_il_giro() {
    let (mut a, mut server) = first();
    let t = a.add_node(None, "cliente");
    let c = a.vault.create_collection(&t).unwrap();
    let mut s: Item = serde_json::from_value(json!({ "id": "zz-server", "node_id": null, "kind": "server", "title": "srv", "server": { "host": "h" } })).unwrap();
    s.updated_at = 1;
    a.vault.data.items.push(s.clone());
    a.vault.save().unwrap();
    a.vault.set_server_scan(&s.id, opskey_vault::ServerInventory::default()).unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let mut moved = b.vault.item(&s.id).unwrap().clone();
    moved.node_id = Some(t.clone());
    b.vault.save_item(moved).unwrap();
    let x = b.add(None, "altra");
    b.ok(&mut server);
    let r = a.ok(&mut server);
    assert_eq!(r.misplaced, vec![opskey_vault::SecurityRegister::id_for(&s.id)]);
    // il giro è andato avanti: server spostato e voce nuova arrivati
    assert_eq!(a.vault.collection_of(&s.id), Some(c.as_str()));
    assert!(a.item(&x).is_some());
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.vault.data.registers, b.vault.data.registers);
    assert_eq!(a.vault.collection_of(&opskey_vault::SecurityRegister::id_for(&s.id)), Some(c.as_str()));
}

#[test]
fn una_modifica_vince_su_un_eliminazione() {
    let (mut a, mut server) = first();
    let i = a.add(None, "x");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    a.vault.delete_item(&i).unwrap();
    b.edit(&i, "x modificata");
    a.ok(&mut server);
    settle(&mut [&mut b, &mut a], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.item(&i).unwrap().title, "x modificata");

    // e al contrario: modifica prima sul server, eliminazione dopo
    b.edit(&i, "ancora");
    a.vault.delete_item(&i).unwrap();
    b.ok(&mut server);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(a.item(&i).unwrap().title, "ancora");
}

#[test]
fn figli_di_un_nodo_eliminato_restano_visibili() {
    let (mut a, mut server) = first();
    let p = a.add_node(None, "progetto");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    // A aggiunge contenuto sotto P, B (che lo vede vuoto) lo elimina
    let child = a.add_node(Some(&p), "figlio");
    let it = a.add(Some(&p), "voce orfana");
    b.vault.delete_node(&p).unwrap();
    b.ok(&mut server);
    let r = a.ok(&mut server);
    assert!(r.reattached >= 2);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert!(!a.vault.data.nodes.iter().any(|n| n.id == p));
    assert_eq!(a.vault.data.nodes.iter().find(|n| n.id == child).unwrap().parent_id, None);
    assert_eq!(a.item(&it).unwrap().node_id, None);
}

/// Eliminata la radice di una collezione (da un'app che non ne leggeva le voci, o mentre un
/// altro dispositivo ci aggiungeva qualcosa): il contenuto non passa nella personale.
#[test]
fn figli_di_una_radice_eliminata_restano_nella_loro_collezione() {
    let (mut a, mut server) = first();
    let team = a.add_node(None, "team");
    let c = a.vault.create_collection(&team).unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let child = a.add_node(Some(&team), "figlio");
    let it = a.add(Some(&team), "voce orfana");
    b.vault.delete_node(&team).unwrap();
    b.ok(&mut server);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    for d in [&a, &b] {
        assert!(!d.vault.data.nodes.iter().any(|n| n.id == team));
        assert_eq!((d.vault.collection_of(&it), d.vault.collection_of(&child)), (Some(c.as_str()), Some(c.as_str())));
    }
}

#[test]
fn due_spostamenti_che_fanno_un_ciclo() {
    let (mut a, mut server) = first();
    let x = a.add_node(None, "x");
    let y = a.add_node(None, "y");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let mut n = a.vault.data.nodes.iter().find(|n| n.id == x).unwrap().clone();
    n.parent_id = Some(y.clone());
    a.vault.save_node(n).unwrap();
    let mut n = b.vault.data.nodes.iter().find(|n| n.id == y).unwrap().clone();
    n.parent_id = Some(x.clone());
    b.vault.save_node(n).unwrap();
    a.ok(&mut server);
    let r = b.ok(&mut server);
    assert_eq!(r.reattached, 1);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    let parent = |id: &str| a.vault.data.nodes.iter().find(|n| n.id == id).unwrap().parent_id.clone();
    let (min, max) = if x < y { (&x, &y) } else { (&y, &x) };
    assert_eq!(parent(min), None);
    assert_eq!(parent(max).as_ref(), Some(min));
}

#[test]
fn spostamento_in_un_altra_collezione() {
    let (mut a, mut server) = first();
    let t = a.add_node(None, "team");
    let it = a.add(Some(&t), "voce");
    let f = a.vault.import_file(Some(t.clone()), "f.bin".into(), b"dati").unwrap().id;
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let c = a.vault.create_collection(&t).unwrap();
    assert_eq!(a.vault.collection_of(&it), Some(c.as_str()));
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(b.vault.collection_of(&it), Some(c.as_str()));
    assert_eq!(b.vault.collection_of(&f), Some(c.as_str()));
    assert_eq!(&b.vault.read_file(&f).unwrap()[..], b"dati");
    let p = a.personal();
    assert!(server.collections[&p].records.contains_key(&it), "la lapide nella vecchia collezione");
}

/// Tre dispositivi con operazioni pseudo-casuali e giri a caso: alla fine
/// convergono e nessuna voce creata e mai eliminata manca.
#[test]
fn tre_dispositivi_convergono() {
    for seed in 1..=6u64 {
        let (mut a, mut server) = first();
        a.ok(&mut server);
        let mut b = join(&a, &mut server);
        let mut c = join(&a, &mut server);
        let mut rng = seed;
        let mut next = |n: u64| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (rng >> 33) % n
        };
        let (mut created, mut deleted) = (BTreeSet::new(), BTreeSet::new());
        for step in 0..40 {
            let devs: [&mut Dev; 3] = [&mut a, &mut b, &mut c];
            let d = devs.into_iter().nth(next(3) as usize).unwrap();
            let ids: Vec<String> = d.vault.data.items.iter().map(|i| i.id.clone()).collect();
            let nodes: Vec<String> = d.vault.data.nodes.iter().map(|n| n.id.clone()).collect();
            match next(7) {
                0 | 1 => {
                    let node = (!nodes.is_empty() && next(2) == 0).then(|| nodes[next(nodes.len() as u64) as usize].clone());
                    created.insert(d.add(node.as_deref(), &format!("voce {seed}-{step}")));
                }
                2 | 3 if !ids.is_empty() => d.edit(&ids[next(ids.len() as u64) as usize], &format!("modifica {seed}-{step}")),
                4 if !ids.is_empty() => {
                    let id = ids[next(ids.len() as u64) as usize].clone();
                    d.vault.delete_item(&id).unwrap();
                    deleted.insert(id);
                }
                5 => {
                    d.add_node(None, &format!("nodo {step}"));
                }
                _ => {
                    d.ok(&mut server);
                }
            }
        }
        settle(&mut [&mut a, &mut b, &mut c], &mut server);
        assert_converged(&[&a, &b, &c]);
        for id in created.difference(&deleted) {
            assert!(a.item(id).is_some(), "seme {seed}: voce {id} persa");
        }
    }
}

#[test]
fn una_modifica_dopo_un_ripristino_non_si_perde() {
    let (mut a, mut server) = first();
    let i = a.add(None, "v1");
    a.ok(&mut server);
    let backup = tempfile::tempdir().unwrap();
    copy_dir(&a.vault_dir(), backup.path());
    for t in ["v2", "v3", "v4"] {
        a.edit(&i, t);
    }
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    // A ripristina la copia vecchia (rev minore della base) e poi modifica
    fs::remove_dir_all(a.vault_dir()).unwrap();
    copy_dir(backup.path(), &a.vault_dir());
    a.reopen();
    assert_eq!(a.item(&i).unwrap().title, "v1");
    a.edit(&i, "dopo il ripristino");
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(b.item(&i).unwrap().title, "dopo il ripristino");

    // senza modifiche, una copia vecchia ripristinata si riscarica
    copy_dir_replace(backup.path(), &a.vault_dir());
    a.reopen();
    settle(&mut [&mut a, &mut b], &mut server);
    assert_eq!(a.item(&i).unwrap().title, "dopo il ripristino");
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let dest = to.join(p.file_name().unwrap());
        if p.is_dir() { copy_dir(&p, &dest) } else { fs::copy(&p, &dest).map(|_| ()).unwrap() }
    }
}

fn copy_dir_replace(from: &Path, to: &Path) {
    fs::remove_dir_all(to).unwrap();
    copy_dir(from, to);
}

#[test]
fn lo_stato_del_sync_alterato_si_rifiuta() {
    let (mut a, mut server) = first();
    a.add(None, "x");
    a.ok(&mut server);
    let path = a.state_path();
    let mut f: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    f["body"] = json!("e30="); // "{}": un seq più basso farebbe passare un rollback
    fs::write(&path, serde_json::to_vec(&f).unwrap()).unwrap();
    assert!(Syncer::open(&mut a.vault, &path).is_err());
}

/// Rifiuta la prima push con 409, come se un altro dispositivo avesse scritto.
struct Busy<'a> {
    inner: &'a mut MemoryServer,
    busy: bool,
    pushes: Vec<(String, u64, Vec<Vec<u8>>, opskey_vault::Manifest)>,
}

impl Remote for Busy<'_> {
    fn collections(&mut self) -> Result<Vec<String>, RemoteError> {
        self.inner.collections()
    }
    fn create(&mut self, c: &str, raw: &[u8], m: &opskey_vault::Manifest) -> Result<(), RemoteError> {
        self.inner.create(c, raw, m)
    }
    fn changes(&mut self, c: &str, since: u64) -> Result<Changes, RemoteError> {
        self.inner.changes(c, since)
    }
    fn push(&mut self, c: &str, base: u64, e: &[Vec<u8>], m: &opskey_vault::Manifest) -> Result<(), RemoteError> {
        if std::mem::take(&mut self.busy) {
            return Err(RemoteError::Conflict);
        }
        self.pushes.push((c.into(), base, e.to_vec(), m.clone()));
        self.inner.push(c, base, e, m)
    }
    fn put_blob(&mut self, c: &str, id: &str, raw: &[u8]) -> Result<(), RemoteError> {
        self.inner.put_blob(c, id, raw)
    }
    fn get_blob(&mut self, c: &str, id: &str) -> Result<Vec<u8>, RemoteError> {
        self.inner.get_blob(c, id)
    }
}

#[test]
fn push_con_409_si_ripete_e_una_push_ripetuta_non_ha_effetto() {
    let (mut a, mut server) = first();
    a.ok(&mut server);
    a.add(None, "x");
    let mut busy = Busy { inner: &mut server, busy: true, pushes: vec![] };
    assert!(a.ok(&mut busy).retry);
    let r = a.ok(&mut busy);
    assert!(!r.retry && r.pushed > 0);
    // ripetere una push intercettata: condizionata a `seq`, 409
    let (c, base, e, m) = busy.pushes.pop().unwrap();
    let before = server.clone();
    assert_eq!(server.push(&c, base, &e, &m), Err(RemoteError::Conflict));
    assert_eq!(server.collections[&c].manifest, before.collections[&c].manifest);
    // una push con un manifest non firmato da noi si rifiuta
    let mut forged = m.clone();
    forged.seq += 1;
    assert!(matches!(server.push(&c, m.seq, &e, &forged), Err(RemoteError::Rejected(_))));
}

// --- server malevolo (sezione 2.6) ---

/// A e B sincronizzati, con una lapide, un file e una seconda collezione;
/// poi A fa altre modifiche che B non ha ancora visto.
struct Scene {
    a: Dev,
    b: Dev,
    server: MemoryServer,
    p: String,
    team: String,
    edited: String,
    deleted: String,
    file: String,
    seq_before: u64,
}

fn scene() -> Scene {
    let (mut a, mut server) = first();
    let edited = a.add(None, "segreto originale");
    let deleted = a.add(None, "da eliminare");
    let file = a.vault.import_file(None, "f.txt".into(), b"file").unwrap().id;
    let t = a.add_node(None, "team");
    a.add(Some(&t), "voce del team");
    let team = a.vault.create_collection(&t).unwrap();
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    settle(&mut [&mut a, &mut b], &mut server);
    let p = a.personal();
    let seq_before = server.collections[&p].manifest.seq;
    a.edit(&edited, "segreto nuovo");
    a.vault.delete_item(&deleted).unwrap();
    a.add(None, "nuova");
    a.ok(&mut server);
    assert!(server.collections[&p].manifest.seq > seq_before);
    Scene { a, b, server, p, team, edited, deleted, file, seq_before }
}

/// L'attacco su B fallisce senza toccare né il vault né lo stato del sync; poi
/// con il server onesto B si allinea.
fn refused_without_effect(mut s: Scene, attack: impl FnOnce(&Scene) -> Attack) {
    let attack = attack(&s);
    let before = (snapshot(&s.b.vault_dir()), fs::read(s.b.state_path()).unwrap());
    let res = s.b.round(&mut Malicious { inner: &mut s.server, attack: attack.clone() });
    assert!(res.is_err(), "{attack:?} non rilevato: {res:?}");
    assert!(before == (snapshot(&s.b.vault_dir()), fs::read(s.b.state_path()).unwrap()), "{attack:?} ha scritto");
    s.b.reopen();
    settle(&mut [&mut s.a, &mut s.b], &mut s.server);
    assert_converged(&[&s.a, &s.b]);
}

#[test]
fn il_server_non_legge_i_contenuti() {
    let s = scene();
    let all: Vec<u8> = s.server.collections.values().flat_map(|c| c.records.values().flat_map(|r| r.raw.clone())).collect();
    let blobs: Vec<u8> = s.server.blobs.values().flatten().copied().collect();
    for needle in [&b"segreto"[..], b"team", b"f.txt"] {
        assert!(!all.windows(needle.len()).any(|w| w == needle));
        assert!(!blobs.windows(needle.len()).any(|w| w == needle));
    }
}

#[test]
fn busta_alterata() {
    refused_without_effect(scene(), |s| Attack::Tamper { collection: s.p.clone(), id: s.edited.clone(), find: b"\"modified\":".to_vec(), replace: b"\"modified\":1".to_vec() });
}

#[test]
fn busta_con_un_altra_rev() {
    refused_without_effect(scene(), |s| Attack::Tamper { collection: s.p.clone(), id: s.edited.clone(), find: b"\"rev\":".to_vec(), replace: b"\"rev\":9".to_vec() });
}

#[test]
fn busta_con_un_altro_id() {
    refused_without_effect(scene(), |s| Attack::Tamper { collection: s.p.clone(), id: s.edited.clone(), find: s.edited.as_bytes().to_vec(), replace: s.deleted.as_bytes().to_vec() });
}

#[test]
fn busta_inventata_da_un_altro_account() {
    refused_without_effect(scene(), |s| {
        let dir = tempfile::tempdir().unwrap();
        let mut x = Vault::create(&dir.path().join("v"), PW).unwrap();
        let id = x.save_item(item(None, "falsa")).unwrap().id;
        let xp = x.collection_ids()[0].clone();
        let raw = String::from_utf8(x.read_record_raw(&xp, &id).unwrap()).unwrap().replace(&xp, &s.p);
        Attack::Inject { collection: s.p.clone(), raw: raw.into_bytes() }
    });
}

#[test]
fn busta_di_un_altra_collezione() {
    refused_without_effect(scene(), |s| {
        let id = s.a.vault.sync_records(&s.team).unwrap()[0].id.clone();
        Attack::Inject { collection: s.p.clone(), raw: s.a.vault.read_record_raw(&s.team, &id).unwrap() }
    });
}

#[test]
fn versione_vecchia_di_una_voce() {
    refused_without_effect(scene(), |s| Attack::OldVersion { collection: s.p.clone(), id: s.edited.clone(), seq: s.seq_before });
}

#[test]
fn voce_eliminata_resuscitata() {
    refused_without_effect(scene(), |s| Attack::OldVersion { collection: s.p.clone(), id: s.deleted.clone(), seq: s.seq_before });
}

#[test]
fn voce_omessa() {
    refused_without_effect(scene(), |s| Attack::Omit { collection: s.p.clone(), id: s.edited.clone() });
}

#[test]
fn rollback_a_uno_stato_coerente() {
    let mut s = scene();
    // B vede lo stato nuovo, poi il server gli ripropone quello vecchio
    s.b.ok(&mut s.server);
    refused_without_effect(s, |s| Attack::Rollback { collection: s.p.clone(), seq: s.seq_before });
}

#[test]
fn manifest_vecchio() {
    refused_without_effect(scene(), |s| Attack::OldManifest { collection: s.p.clone(), seq: s.seq_before });
}

#[test]
fn collezione_scambiata() {
    refused_without_effect(scene(), |s| Attack::SwapCollection { collection: s.p.clone(), raw: s.server.collections[&s.team].raw.clone() });
}

#[test]
fn chiave_di_collezione_che_il_server_conosce() {
    refused_without_effect(scene(), |s| {
        // collezione di un altro portachiavi, concessa alla nostra chiave pubblica
        let dir = tempfile::tempdir().unwrap();
        let mut x = Vault::create(&dir.path().join("v"), PW).unwrap();
        let n = x.save_node(node(None, "esca")).unwrap().id;
        let c = x.create_collection(&n).unwrap();
        let grant = x.wrap_collection_key_for(&c, &s.b.vault.public_keys().x25519).unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(&x.read_collection_raw(&c).unwrap()).unwrap();
        file["grants"] = json!([grant]);
        let (d, n) = records_digest(std::iter::empty());
        let manifest = x.sign_manifest(&c, 0, d, n, 0).unwrap();
        Attack::ExtraCollection { collection: c, raw: serde_json::to_vec(&file).unwrap(), manifest }
    });
}

#[test]
fn collezione_cancellata() {
    refused_without_effect(scene(), |s| Attack::Drop { collection: s.p.clone() });
}

#[test]
fn server_irraggiungibile() {
    refused_without_effect(scene(), |_| Attack::Down);
}

#[test]
fn blob_scambiato_non_perde_nulla() {
    let mut s = scene();
    let f2 = s.a.vault.import_file(None, "g.txt".into(), b"secondo file").unwrap().id;
    s.a.ok(&mut s.server);
    let before = data(&s.b);
    let attack = Attack::SwapBlob { collection: s.p.clone(), id: f2.clone(), raw: s.server.blobs[&(s.p.clone(), s.file.clone())].clone() };
    assert!(s.b.round(&mut Malicious { inner: &mut s.server, attack }).is_err());
    // le versioni già applicate sono autenticate; nessun contenuto locale manca
    s.b.reopen();
    let after = data(&s.b);
    for it in before["items"].as_array().unwrap() {
        let id = it["id"].as_str().unwrap();
        assert!(after["items"].as_array().unwrap().iter().any(|x| x["id"] == id), "{id} perso");
    }
    assert!(s.b.item(&f2).is_none());
    settle(&mut [&mut s.a, &mut s.b], &mut s.server);
    assert_converged(&[&s.a, &s.b]);
    assert_eq!(&s.b.vault.read_file(&f2).unwrap()[..], b"secondo file");
}

/// Storie diverse a dispositivi diversi: non si vede finché il server le
/// tiene separate (rischio residuo); quando un dispositivo torna sulla storia
/// dell'altro, stesso `seq` e digest diverso, si rifiuta. Nessuna perdita.
#[test]
fn fork_rilevato_quando_le_storie_si_incontrano() {
    let mut s = scene();
    s.b.ok(&mut s.server);
    let mut fork = s.server.clone();
    s.a.edit(&s.edited, "storia di A");
    s.a.ok(&mut s.server);
    let other = s.b.add(None, "storia di B");
    s.b.ok(&mut fork);
    assert_eq!(fork.collections[&s.p].manifest.seq, s.server.collections[&s.p].manifest.seq);
    let res = s.b.round(&mut s.server);
    assert!(matches!(res, Err(SyncError::Refused(ref m)) if m.contains("fork")), "{res:?}");
    assert!(s.b.item(&other).is_some());
    assert_eq!(s.a.item(&s.edited).unwrap().title, "storia di A");
}

/// Rischio residuo documentato (2.6): un dispositivo nuovo, senza `seq` di
/// riferimento, accetta uno stato vecchio ma coerente. Questo test lo fissa.
#[test]
fn rollback_verso_un_dispositivo_nuovo_non_si_rileva() {
    let mut s = scene();
    let mut c = join(&s.a, &mut s.server);
    let attack = Attack::Rollback { collection: s.p.clone(), seq: s.seq_before };
    assert!(c.round(&mut Malicious { inner: &mut s.server, attack }).is_ok());
    assert_eq!(c.item(&s.edited).unwrap().title, "segreto originale");
    // al giro onesto dopo si allinea
    settle(&mut [&mut s.a, &mut c], &mut s.server);
    assert_converged(&[&s.a, &c]);
}

#[test]
fn data_delle_copie_in_conflitto() {
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(date(951_782_400), "2000-02-29");
    assert_eq!(date(1_798_675_200), "2026-12-31");
}

/// Regressione: un `save` fra la ricezione di una collezione nuova e
/// l'applicazione delle voci spostava in locale ciò che il remoto stava per
/// spostare. Dipendeva dall'ordine degli id casuali: si ripete.
#[test]
fn spostamento_con_ogni_ordine_degli_id() {
    for _ in 0..10 {
        let (mut a, mut server) = first();
        let t = a.add_node(None, "team");
        a.add(Some(&t), "voce");
        a.vault.import_file(Some(t.clone()), "f.bin".into(), b"dati").unwrap();
        a.ok(&mut server);
        let mut b = join(&a, &mut server);
        b.ok(&mut server);
        a.vault.create_collection(&t).unwrap();
        a.ok(&mut server);
        b.ok(&mut server);
        settle(&mut [&mut a, &mut b], &mut server);
        assert_converged(&[&a, &b]);
    }
}

/// Un giro fermato da un blob rifiutato (prima di toccare le voci) non perde
/// la modifica locale in conflitto: al giro dopo diventa la copia.
#[test]
fn modifica_in_conflitto_sopravvive_a_un_giro_fermato() {
    let mut s = scene();
    s.b.edit(&s.edited, "modifica di B");
    // il blob di una voce nuova di A arriva scambiato: il giro di B si ferma
    let f2 = s.a.vault.import_file(None, "g.txt".into(), b"secondo file").unwrap().id;
    s.a.ok(&mut s.server);
    let attack = Attack::SwapBlob { collection: s.p.clone(), id: f2, raw: s.server.blobs[&(s.p.clone(), s.file.clone())].clone() };
    assert!(s.b.round(&mut Malicious { inner: &mut s.server, attack }).is_err());
    s.b.reopen();
    settle(&mut [&mut s.a, &mut s.b], &mut s.server);
    assert_converged(&[&s.a, &s.b]);
    assert!(s.b.titles().iter().any(|t| t.starts_with("modifica di B")));
}

#[test]
fn lo_stato_di_un_altro_dispositivo_si_rifiuta_e_quello_mancante_avvisa() {
    let (mut a, mut server) = first();
    a.add(None, "x");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let (pa, pb) = (a.state_path(), b.state_path());
    // stessa chiave, altro dispositivo: lo stato di B messo al posto di quello di A
    let mine = fs::read(&pa).unwrap();
    fs::copy(&pb, &pa).unwrap();
    assert!(Syncer::open(&mut a.vault, &pa).is_err());
    // senza il file dell'id: rifiutato anche così
    fs::write(&pa, &mine).unwrap();
    let id = fs::read(state::device_path(&pa)).unwrap();
    fs::remove_file(state::device_path(&pa)).unwrap();
    assert!(Syncer::open(&mut a.vault, &pa).is_err());
    fs::write(state::device_path(&pa), &id).unwrap();
    let s = Syncer::open(&mut a.vault, &pa).unwrap();
    assert!(s.warning().is_none());
    // stato sparito, id presente: si riparte con un avviso
    fs::remove_file(&pa).unwrap();
    let s = Syncer::open(&mut a.vault, &pa).unwrap();
    assert!(s.warning().is_some() && s.state().collections.is_empty());
    // entrambi spariti: dispositivo nuovo, in silenzio (rischio residuo)
    fs::remove_file(state::device_path(&pa)).unwrap();
    assert!(Syncer::open(&mut a.vault, &pa).unwrap().warning().is_none());
}

/// Limite documentato: una copia più vecchia dello stato dello stesso
/// dispositivo ha una firma valida. Riportata indietro, un rollback del server
/// a quel punto passa. Questo test fissa il limite.
#[test]
fn stato_vecchio_dello_stesso_dispositivo_si_accetta() {
    let mut s = scene();
    s.b.ok(&mut s.server);
    let old = fs::read(s.b.state_path()).unwrap();
    s.a.add(None, "dopo");
    s.a.ok(&mut s.server);
    s.b.ok(&mut s.server);
    let n = s.server.collections[&s.p].manifest.seq;
    fs::write(s.b.state_path(), &old).unwrap();
    s.b.reopen();
    let old_seq = s.b.sync.state().highest(&s.p).unwrap().0;
    assert!(old_seq < n);
    let attack = Attack::Rollback { collection: s.p.clone(), seq: old_seq };
    assert!(s.b.round(&mut Malicious { inner: &mut s.server, attack }).is_ok());
}

/// Il `seq` verificato si ricorda anche se il giro si ferma dopo il pull:
/// il server serve N con un blob scambiato, poi N-1.
#[test]
fn rollback_dopo_un_giro_fermato_si_rifiuta() {
    let mut s = scene();
    let f2 = s.a.vault.import_file(None, "g.txt".into(), b"secondo file").unwrap().id;
    s.a.ok(&mut s.server);
    let n = s.server.collections[&s.p].manifest.seq;
    assert!(n - 1 >= s.seq_before);
    let attack = Attack::SwapBlob { collection: s.p.clone(), id: f2, raw: s.server.blobs[&(s.p.clone(), s.file.clone())].clone() };
    assert!(s.b.round(&mut Malicious { inner: &mut s.server, attack }).is_err());
    s.b.reopen();
    let attack = Attack::Rollback { collection: s.p.clone(), seq: n - 1 };
    let res = s.b.round(&mut Malicious { inner: &mut s.server, attack });
    assert!(matches!(res, Err(SyncError::Refused(ref m)) if m.contains("indietro")), "{res:?}");
    settle(&mut [&mut s.a, &mut s.b], &mut s.server);
    assert_converged(&[&s.a, &s.b]);
}

/// Due dispositivi fanno la stessa modifica (come la stessa riparazione
/// dell'albero, senza toccare `updated_at`): nessuna copia in conflitto.
#[test]
fn stesso_contenuto_da_due_dispositivi_non_fa_copie() {
    let (mut a, mut server) = first();
    let n = a.add_node(None, "n");
    let x = a.add(Some(&n), "x");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    let mut c = join(&a, &mut server);
    settle(&mut [&mut a, &mut b, &mut c], &mut server);
    for d in [&mut b, &mut c] {
        d.vault.data.items.iter_mut().find(|i| i.id == x).unwrap().node_id = None;
        d.vault.save().unwrap();
    }
    let rb = b.ok(&mut server);
    let rc = c.ok(&mut server);
    assert_eq!((rb.conflict_copies, rc.conflict_copies), (0, 0));
    settle(&mut [&mut a, &mut b, &mut c], &mut server);
    assert_converged(&[&a, &b, &c]);
    assert_eq!(a.vault.data.items.len(), 1);
    assert_eq!(a.item(&x).unwrap().node_id, None);
}

/// Un giro fermato dopo aver ricevuto una collezione nuova (prima delle sue
/// voci) non fa spostare nulla al `save` seguente: niente copie in conflitto.
#[test]
fn un_giro_fermato_non_fa_spostare_voci_al_save() {
    let (mut a, mut server) = first();
    let t = a.add_node(None, "team");
    let it = a.add(Some(&t), "voce");
    let f = a.vault.import_file(Some(t.clone()), "f.bin".into(), b"dati").unwrap().id;
    let other = a.vault.import_file(None, "o.bin".into(), b"altro").unwrap().id;
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let p = a.personal();
    let c = a.vault.create_collection(&t).unwrap();
    a.ok(&mut server);
    // il blob della voce spostata arriva scambiato: il giro si ferma dopo aver scritto la collezione
    let raw = server.blobs[&(p.clone(), other.clone())].clone();
    let attack = Attack::SwapBlob { collection: c.clone(), id: f.clone(), raw };
    assert!(b.round(&mut Malicious { inner: &mut server, attack }).is_err());
    b.vault.save().unwrap();
    assert_eq!(b.vault.collection_of(&it), Some(p.as_str()));
    let r = b.ok(&mut server);
    assert_eq!(r.conflict_copies, 0);
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(b.vault.collection_of(&it), Some(c.as_str()));
}

#[test]
fn una_voce_troppo_grande_resta_locale() {
    let (mut a, mut server) = first();
    let x = a.add(None, "grande");
    let mut it = a.item(&x).unwrap().clone();
    it.content = "x".repeat(opskey_vault::MAX_REMOTE_CT).into();
    a.vault.save_item(it).unwrap();
    let r = a.ok(&mut server);
    assert_eq!(r.too_large, vec![x.clone()]);
    let b = join(&a, &mut server);
    assert!(b.item(&x).is_none());
}

/// Tre dispositivi: B e C eliminano lo stesso nodo vuoto mentre A ci aggiunge
/// una voce; B e C riattaccano la voce orfana ognuno per conto suo (C prima di
/// vedere la push di B). Stessa riparazione, nessuna copia in conflitto.
#[test]
fn stessi_orfani_riattaccati_da_due_dispositivi_senza_copie() {
    let (mut a, mut server) = first();
    let p = a.add_node(None, "progetto");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    let mut c = join(&a, &mut server);
    settle(&mut [&mut a, &mut b, &mut c], &mut server);
    b.vault.delete_node(&p).unwrap();
    c.vault.delete_node(&p).unwrap();
    let x = a.add(Some(&p), "voce");
    a.ok(&mut server);
    // C ripara e salva, ma la sua push trova il server cambiato
    let mut busy = Busy { inner: &mut server, busy: true, pushes: vec![] };
    let r = c.sync.round(&mut c.vault, &mut busy).unwrap();
    assert!(r.retry && r.reattached >= 1);
    let rb = b.ok(&mut server);
    assert!(rb.reattached >= 1);
    let rc = c.ok(&mut server);
    assert_eq!((rb.conflict_copies, rc.conflict_copies, rc.overwritten), (0, 0, 0));
    settle(&mut [&mut a, &mut b, &mut c], &mut server);
    assert_converged(&[&a, &b, &c]);
    assert_eq!(a.vault.data.items.len(), 1);
    assert_eq!(a.item(&x).unwrap().node_id, None);
}

/// Uno spostamento si invia come unità: se la voce nella collezione nuova resta
/// locale (troppo grande), la lapide nella vecchia non parte, altrimenti gli
/// altri dispositivi cancellerebbero la voce.
#[test]
fn spostamento_di_una_voce_troppo_grande_non_la_cancella_altrove() {
    let (mut a, mut server) = first();
    let t = a.add_node(None, "team");
    let c = a.vault.create_collection(&t).unwrap();
    let x = a.add(None, "voce");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let p = a.personal();
    let rev0 = server.collections[&p].records[&x].rev;
    let mut it = a.item(&x).unwrap().clone();
    it.node_id = Some(t.clone());
    it.content = "x".repeat(opskey_vault::MAX_REMOTE_CT).into();
    a.vault.save_item(it).unwrap();
    assert_eq!(a.vault.collection_of(&x), Some(c.as_str()));
    let r = a.ok(&mut server);
    assert_eq!((r.too_large, r.held), (vec![x.clone()], vec![x.clone()]));
    assert_eq!(server.collections[&p].records[&x].rev, rev0, "la lapide è rimasta locale");
    b.ok(&mut server);
    assert!(b.item(&x).is_some(), "B non deve perdere la voce");
    // tornata sotto il limite, parte lo spostamento intero
    let mut it = a.item(&x).unwrap().clone();
    it.content = "piccola".into();
    a.vault.save_item(it).unwrap();
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(b.vault.collection_of(&x), Some(c.as_str()));
    assert!(server.collections[&p].records[&x].rev > rev0, "ora la lapide è partita");
}

/// Uno spostamento interrotto a metà: un giro fermato prima della push nella
/// collezione nuova non manda la lapide, e al giro dopo la voce nella
/// collezione nuova parte prima della lapide nella vecchia.
#[test]
fn spostamento_interrotto_non_manda_la_lapide_da_sola() {
    let (mut a, mut server) = first();
    let t = a.add_node(None, "team");
    let x = a.add(Some(&t), "voce");
    a.ok(&mut server);
    let mut b = join(&a, &mut server);
    b.ok(&mut server);
    let c = a.vault.create_collection(&t).unwrap();
    let p = a.personal();
    let rev0 = server.collections[&p].records[&x].rev;
    let mut busy = Busy { inner: &mut server, busy: true, pushes: vec![] };
    assert!(a.ok(&mut busy).retry);
    assert_eq!(busy.inner.collections[&p].records[&x].rev, rev0);
    assert!(!a.ok(&mut busy).retry);
    let order: Vec<&str> = busy.pushes.iter().map(|(c, ..)| c.as_str()).collect();
    assert_eq!(order, vec![c.as_str(), p.as_str()], "prima la collezione nuova, poi le lapidi");
    settle(&mut [&mut a, &mut b], &mut server);
    assert_converged(&[&a, &b]);
    assert_eq!(b.vault.collection_of(&x), Some(c.as_str()));
}
