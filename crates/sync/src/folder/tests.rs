//! Due copie della stessa cartella (due dispositivi) e i file in conflitto che
//! Dropbox, Syncthing e OneDrive lasciano dopo averle riunite.

use std::fs;
use std::path::{Path, PathBuf};

use opskey_vault::{Item, Node, NodeKind, Vault};
use serde_json::json;
use tempfile::TempDir;

use super::{reload, resolve};

const PW: &str = "password di prova lunga";

#[derive(Clone, Copy)]
enum Service {
    Dropbox,
    Syncthing,
    OneDrive,
}
use Service::*;

impl Service {
    fn name(self, id: &str) -> String {
        match self {
            Dropbox => format!("{id} (copia in conflitto di PC 2026-12-22).json"),
            Syncthing => format!("{id}.sync-conflict-20261222-101500-ABCDEFG.json"),
            OneDrive => format!("{id}-PORTATILE.json"),
        }
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        match e.path().is_dir() {
            true => copy_dir(&e.path(), &dest),
            false => drop(fs::copy(e.path(), dest).unwrap()),
        }
    }
}

fn item(title: &str) -> Item {
    serde_json::from_value(json!({ "id": "", "node_id": null, "kind": "document", "title": title })).unwrap()
}

fn node(name: &str) -> Node {
    Node { id: String::new(), parent_id: None, kind: NodeKind::Group, name: name.into(), description: String::new(), folders: vec![] }
}

/// La cartella sul primo dispositivo e, dopo `fork`, quella sul secondo.
struct Folders {
    dir: TempDir,
}

impl Folders {
    fn new() -> (Self, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let v = Vault::create(&dir.path().join("a"), PW).unwrap();
        (Folders { dir }, v)
    }
    fn a(&self) -> PathBuf {
        self.dir.path().join("a")
    }
    fn b(&self) -> PathBuf {
        self.dir.path().join("b")
    }
    fn fork(&self) -> Vault {
        copy_dir(&self.a(), &self.b());
        Vault::unlock(&self.b(), PW).unwrap()
    }
    fn open(&self) -> Vault {
        Vault::unlock(&self.a(), PW).unwrap()
    }
    /// Il file di B per `id` arriva in A come copia in conflitto.
    fn conflict(&self, service: Service, id: &str) -> PathBuf {
        let to = self.a().join("entries").join(service.name(id));
        fs::copy(self.b().join("entries").join(format!("{id}.json")), &to).unwrap();
        to
    }
}

fn titles(v: &Vault) -> Vec<String> {
    let mut t: Vec<String> = v.data.items.iter().map(|i| i.title.clone()).collect();
    t.sort();
    t
}

fn edit(v: &mut Vault, id: &str, title: &str) {
    let mut i = v.item(id).unwrap().clone();
    i.title = title.into();
    v.save_item(i).unwrap();
}

#[test]
fn voce_modificata_in_due_posti_per_ogni_servizio() {
    for service in [Dropbox, Syncthing, OneDrive] {
        let (f, mut a) = Folders::new();
        let id = a.save_item(item("uno")).unwrap().id;
        let mut b = f.fork();
        edit(&mut a, &id, "di A");
        edit(&mut b, &id, "di B");
        let copy = f.conflict(service, &id);
        let original = fs::read(&copy).unwrap();

        let mut a = f.open();
        assert!(!resolve(&mut a).unwrap().is_empty());
        let t = titles(&a);
        assert_eq!(t.len(), 2, "{t:?}");
        assert!(t.iter().any(|x| x.starts_with("di A")) && t.iter().any(|x| x.starts_with("di B")), "{t:?}");
        assert!(t.iter().any(|x| x.contains("copia in conflitto")));
        assert!(!copy.exists());
        assert_eq!(fs::read(f.a().join("conflicts-resolved/entries").join(service.name(&id))).unwrap(), original);

        // la stessa copia che ricompare non moltiplica le voci, anche se la copia è stata eliminata
        fs::write(&copy, &original).unwrap();
        resolve(&mut a).unwrap();
        assert_eq!(titles(&a), t);
        let reopened = f.open();
        assert_eq!(titles(&reopened), t);
        assert!(reopened.open_warnings().is_empty(), "{:?}", reopened.open_warnings());
    }
}

#[test]
fn nodo_e_impostazioni_vince_la_rev_maggiore_e_l_altra_resta() {
    let (f, mut a) = Folders::new();
    let n = a.save_node(node("base")).unwrap();
    a.save().unwrap();
    let mut b = f.fork();
    // A: una modifica; B: due, quindi `rev` maggiore
    a.save_node(Node { name: "di A".into(), ..n.clone() }).unwrap();
    a.data.settings.auto_lock_minutes = 7;
    a.save().unwrap();
    for name in ["x", "di B"] {
        b.save_node(Node { name: name.into(), ..n.clone() }).unwrap();
    }
    for m in [3, 9] {
        b.data.settings.auto_lock_minutes = m;
        b.save().unwrap();
    }
    f.conflict(Syncthing, &n.id);
    f.conflict(Dropbox, "settings");

    let mut a = f.open();
    let notes = resolve(&mut a).unwrap().join(" ");
    assert!(notes.contains("nodo") && notes.contains("Impostazioni"), "{notes}");
    assert_eq!(a.data.nodes[0].name, "di B");
    assert_eq!(a.data.settings.auto_lock_minutes, 9);
    // le versioni di A sostituite sono conservate
    let kept = fs::read_dir(f.a().join("conflicts-resolved/entries")).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".prima-")).count();
    assert_eq!(kept, 2);
}

#[test]
fn una_copia_piu_vecchia_non_sostituisce_il_nodo() {
    let (f, mut a) = Folders::new();
    let n = a.save_node(node("base")).unwrap();
    let _b = f.fork();
    a.save_node(Node { name: "nuovo".into(), ..n.clone() }).unwrap();
    f.conflict(OneDrive, &n.id);
    let mut a = f.open();
    resolve(&mut a).unwrap();
    assert_eq!(a.data.nodes[0].name, "nuovo");
}

#[test]
fn una_modifica_vince_sull_eliminazione() {
    for service in [Dropbox, Syncthing, OneDrive] {
        let (f, mut a) = Folders::new();
        let id = a.save_item(item("uno")).unwrap().id;
        let mut b = f.fork();
        a.delete_item(&id).unwrap();
        edit(&mut b, &id, "modificata");
        f.conflict(service, &id);
        let mut a = f.open();
        resolve(&mut a).unwrap();
        assert_eq!(titles(&a), ["modificata"]);
        assert_eq!(titles(&f.open()), ["modificata"]);
    }
}

#[test]
fn lapide_in_conflitto_non_cancella_la_voce_viva() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let mut b = f.fork();
    b.delete_item(&id).unwrap();
    let c = a.collection_of(&id).unwrap().to_string();
    let tombs = f.a().join("tombstones").join(&c);
    fs::create_dir_all(&tombs).unwrap();
    let copy = tombs.join(Syncthing.name(&id));
    fs::copy(f.b().join("tombstones").join(&c).join(format!("{id}.json")), &copy).unwrap();
    let mut a = f.open();
    resolve(&mut a).unwrap();
    assert_eq!(titles(&a), ["uno"]);
    assert!(!copy.exists());
}

#[test]
fn file_manomesso_o_di_un_altro_vault_resta_com_e() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "di B");

    // testo cifrato alterato
    let tampered = f.conflict(Dropbox, &id);
    let mut env: serde_json::Value = serde_json::from_slice(&fs::read(&tampered).unwrap()).unwrap();
    env["rev"] = json!(99);
    fs::write(&tampered, serde_json::to_vec(&env).unwrap()).unwrap();
    // voce di un altro vault, con lo stesso id
    env["collection"] = json!("altra");
    let foreign = f.a().join("entries").join(Syncthing.name(&id));
    fs::write(&foreign, serde_json::to_vec(&env).unwrap()).unwrap();
    let before = [fs::read(&tampered).unwrap(), fs::read(&foreign).unwrap()];

    let mut a = f.open();
    let notes = resolve(&mut a).unwrap();
    assert_eq!(notes.len(), 2, "{notes:?}");
    assert_eq!(titles(&a), ["uno"]);
    assert_eq!([fs::read(&tampered).unwrap(), fs::read(&foreign).unwrap()], before);
}

#[test]
fn voce_illeggibile_non_si_tocca() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "di B");
    let copy = f.conflict(Syncthing, &id);
    let main = f.a().join("entries").join(format!("{id}.json"));
    fs::write(&main, b"troncato").unwrap();
    let mut a = f.open();
    resolve(&mut a).unwrap();
    assert_eq!(fs::read(&main).unwrap(), b"troncato");
    assert!(copy.exists());
}

#[test]
fn ricarica_a_vault_aperto() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let other = a.save_item(item("altra")).unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "da fuori");
    // la cartella cambia sotto il vault aperto
    fs::copy(f.b().join("entries").join(format!("{id}.json")), f.a().join("entries").join(format!("{id}.json"))).unwrap();
    edit(&mut a, &other, "di A");
    reload(&mut a).unwrap();
    assert_eq!(titles(&a), ["da fuori", "di A"]);
}

#[test]
fn salvare_sopra_una_versione_arrivata_da_fuori_non_la_perde() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let gone = a.save_item(item("due")).unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "da fuori");
    edit(&mut b, &gone, "due, da fuori");
    for i in [&id, &gone] {
        fs::copy(f.b().join("entries").join(format!("{i}.json")), f.a().join("entries").join(format!("{i}.json"))).unwrap();
    }
    // A non le ha viste: ne modifica una ed elimina l'altra
    edit(&mut a, &id, "di A");
    a.delete_item(&gone).unwrap();

    reload(&mut a).unwrap();
    let t = titles(&a);
    for want in ["da fuori", "di A", "due, da fuori"] {
        assert!(t.iter().any(|x| x.starts_with(want)), "manca {want}: {t:?}");
    }
}

#[test]
fn eliminare_un_allegato_modificato_da_fuori_non_perde_il_blob() {
    let (f, mut a) = Folders::new();
    let id = a.import_file(None, "note.txt".into(), b"contenuto").unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "rinominato da fuori");
    fs::copy(f.b().join("entries").join(format!("{id}.json")), f.a().join("entries").join(format!("{id}.json"))).unwrap();
    a.delete_item(&id).unwrap();
    reload(&mut a).unwrap();
    assert_eq!(titles(&a), ["rinominato da fuori"]);
    assert_eq!(&**a.read_file(&id).unwrap(), b"contenuto");
}

/// Nessuna copia "esterna" creata e nulla spostato.
fn assert_clean(dir: &Path) {
    let extra: Vec<String> = fs::read_dir(dir.join("entries")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.contains("sync-conflict")).collect();
    assert!(extra.is_empty(), "{extra:?}");
    assert!(!dir.join("conflicts-resolved").exists());
}

#[test]
fn salvare_senza_modifiche_esterne_non_crea_copie() {
    let (f, mut a) = Folders::new();
    let n = a.save_node(node("progetto")).unwrap();
    let id = a.save_item(item("uno")).unwrap().id;
    let mut a = f.open();
    edit(&mut a, &id, "due");
    edit(&mut a, &id, "tre");
    // spostamento in un'altra collezione e ritorno
    a.create_collection(&n.id).unwrap();
    a.save().unwrap();
    for node_id in [Some(n.id.clone()), None] {
        let mut i = a.item(&id).unwrap().clone();
        i.node_id = node_id;
        a.save_item(i).unwrap();
    }
    a.note_remote_rev(&id, 40);
    a.save().unwrap();
    assert_clean(&f.a());

    // apertura con una lapide di `rev` non minore della voce viva
    let kept = fs::read(f.a().join("entries").join(format!("{id}.json"))).unwrap();
    a.delete_item(&id).unwrap();
    assert_clean(&f.a());
    fs::write(f.a().join("entries").join(format!("{id}.json")), kept).unwrap();
    let mut a = f.open();
    a.save().unwrap();
    assert_clean(&f.a());
    a.delete_item(&id).unwrap();
    assert_clean(&f.a());
}

#[test]
fn una_voce_eliminata_due_volte_non_ricompare() {
    for save_first in [false, true] {
        let (f, mut a) = Folders::new();
        let id = a.save_item(item("uno")).unwrap().id;
        let mut b = f.fork();
        a.delete_item(&id).unwrap();
        edit(&mut b, &id, "di B");
        // Dropbox porta in A il file di B con il suo nome
        fs::copy(f.b().join("entries").join(format!("{id}.json")), f.a().join("entries").join(format!("{id}.json"))).unwrap();
        let mut a = f.open();
        if save_first {
            a.save().unwrap();
        }
        a.delete_item(&id).unwrap();
        assert_clean(&f.a());
        reload(&mut a).unwrap();
        assert!(titles(&a).is_empty(), "{:?}", titles(&a));
    }
}

#[test]
fn fusa_ma_non_spostata_si_salva_e_si_sposta_al_giro_dopo() {
    let (f, mut a) = Folders::new();
    let id = a.save_item(item("uno")).unwrap().id;
    let mut b = f.fork();
    edit(&mut b, &id, "di B");
    edit(&mut a, &id, "x");
    edit(&mut a, &id, "di A"); // `rev` maggiore: la copia di B perde
    let copy = f.conflict(Syncthing, &id);
    // un file al posto della cartella: lo spostamento fallisce
    let blocker = f.a().join("conflicts-resolved");
    fs::write(&blocker, b"").unwrap();

    let notes = resolve(&mut a).unwrap().join(" ");
    assert!(notes.contains("fusa ma non spostata"), "{notes}");
    assert_eq!(titles(&f.open()).len(), 2);
    assert!(copy.exists());

    fs::remove_file(blocker).unwrap();
    resolve(&mut a).unwrap();
    assert!(!copy.exists());
    assert_eq!(titles(&a).len(), 2);
}
