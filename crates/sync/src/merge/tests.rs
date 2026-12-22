use super::*;
use proptest::prelude::*;
use std::collections::BTreeSet;

fn v(rev: u64, n: u8) -> Version {
    Version { rev, h: [n; 32], deleted: false }
}

fn t(rev: u64, n: u8) -> Version {
    Version { rev, h: [n; 32], deleted: true }
}

fn slots(list: &[(&str, Option<Version>, Option<Version>, Option<Version>)]) -> BTreeMap<String, Slot> {
    list.iter().map(|&(c, base, local, remote)| (c.to_string(), Slot { base, local, remote })).collect()
}

fn one(base: Option<Version>, local: Option<Version>, remote: Option<Version>) -> BTreeMap<String, Slot> {
    slots(&[("a", base, local, remote)])
}

fn apply(c: &str, expected: Option<Version>, moved_from: Option<Version>) -> Action {
    Action::Apply { collection: c.into(), expected: expected.map(|x| x.h), moved_from: moved_from.map(|x| x.h) }
}

fn adopt(c: &str, expected: Option<Version>, moved_from: Option<Version>) -> Action {
    Action::Adopt { collection: c.into(), expected: expected.map(|x| x.h), moved_from: moved_from.map(|x| x.h) }
}

fn push(c: &str) -> Action {
    Action::Push { collection: c.into() }
}

// --- una riga della tabella 2.5 per test ---

#[test]
fn riga_locale_uguale_remoto_cambiato() {
    let (b, r) = (v(3, 1), v(4, 2));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(b), Some(r))), [apply("a", Some(b), None)]);
}

#[test]
fn riga_locale_cambiato_remoto_uguale() {
    let (b, l) = (v(3, 1), v(4, 2));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(b))), [push("a")]);
}

#[test]
fn riga_entrambi_cambiati_voce_copia_in_conflitto() {
    let (b, l, r) = (v(3, 1), v(4, 2), v(4, 3));
    assert_eq!(
        plan(Kind::Item, &one(Some(b), Some(l), Some(r))),
        [Action::ConflictCopy { collection: "a".into() }, apply("a", Some(l), None)]
    );
}

#[test]
fn riga_entrambi_cambiati_nodo_e_impostazioni_vince_il_remoto() {
    let (b, l, r) = (v(3, 1), v(4, 2), v(5, 3));
    for kind in [Kind::Node, Kind::Settings] {
        assert_eq!(
            plan(kind, &one(Some(b), Some(l), Some(r))),
            [Action::Overwritten { collection: "a".into() }, apply("a", Some(l), None)]
        );
    }
}

#[test]
fn riga_eliminato_in_locale_cambiato_remoto_la_voce_torna() {
    let (b, l, r) = (v(3, 1), t(4, 2), v(4, 3));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(r))), [apply("a", Some(l), None)]);
}

#[test]
fn riga_cambiato_in_locale_eliminato_remoto_si_riscrive() {
    let b = v(3, 1);
    // rev della lapide non minore: si riscrive sopra di lei
    let (l, r) = (v(4, 2), t(4, 3));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(r))), [Action::Rewrite { collection: "a".into(), remote_rev: 4 }]);
    // già maggiore: si invia e basta
    let (l, r) = (v(6, 2), t(4, 3));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(r))), [push("a")]);
}

#[test]
fn riga_rev_locale_minore_della_base_si_riscarica() {
    // copia vecchia ripristinata: non è una modifica, nemmeno se il remoto è fermo
    let (old, b) = (v(2, 1), v(5, 2));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(old), Some(b))), [apply("a", Some(old), None)]);
    let r = v(6, 3);
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(old), Some(r))), [apply("a", Some(old), None)]);
    // voce eliminata dopo la copia: la lapide torna, la copia vecchia non resuscita
    let tb = t(5, 4);
    assert_eq!(plan(Kind::Item, &one(Some(tb), Some(old), Some(tb))), [apply("a", Some(old), None)]);
}

#[test]
fn riga_file_mancante_senza_lapide_si_riscarica() {
    let b = v(3, 1);
    assert_eq!(plan(Kind::Item, &one(Some(b), None, Some(b))), [apply("a", None, None)]);
    let r = v(4, 2);
    assert_eq!(plan(Kind::Item, &one(Some(b), None, Some(r))), [apply("a", None, None)]);
}

// --- casi fuori dalla tabella ---

#[test]
fn uguali_o_assenti_niente_da_fare() {
    let b = v(3, 1);
    assert!(plan(Kind::Item, &one(Some(b), Some(b), Some(b))).is_empty());
    assert!(plan(Kind::Item, &one(None, None, None)).is_empty());
    // stessa versione arrivata da tutti e due i lati senza base
    assert!(plan(Kind::Item, &one(None, Some(b), Some(b))).is_empty());
}

#[test]
fn voce_nuova_locale_o_remota() {
    let x = v(1, 1);
    assert_eq!(plan(Kind::Item, &one(None, Some(x), None)), [push("a")]);
    assert_eq!(plan(Kind::Item, &one(None, None, Some(x))), [apply("a", None, None)]);
}

#[test]
fn eliminazione_da_un_lato_solo() {
    let (b, d) = (v(3, 1), t(4, 2));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(d), Some(b))), [push("a")]);
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(b), Some(d))), [apply("a", Some(b), None)]);
}

#[test]
fn due_lapidi_vince_la_maggiore() {
    let (b, l, r) = (v(3, 1), t(4, 2), t(5, 3));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(r))), [apply("a", Some(l), None)]);
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(r), Some(l))), [push("a")]);
}

#[test]
fn remoto_piu_vecchio_della_base_si_reinvia() {
    let (old, b) = (v(2, 1), v(5, 2));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(b), Some(old))), [push("a")]);
}

#[test]
fn remoto_vince_con_rev_minore_adozione() {
    // tre modifiche locali contro una remota: apply_remote rifiuterebbe la rev 4
    let (b, l, r) = (v(3, 1), v(6, 2), v(4, 3));
    assert_eq!(
        plan(Kind::Item, &one(Some(b), Some(l), Some(r))),
        [Action::ConflictCopy { collection: "a".into() }, adopt("a", Some(l), None)]
    );
    // eliminazione locale con rev maggiore della modifica remota
    let (l, r) = (t(6, 2), v(4, 3));
    assert_eq!(plan(Kind::Item, &one(Some(b), Some(l), Some(r))), [adopt("a", Some(l), None)]);
}

#[test]
fn spostamento_fatto_altrove() {
    // a -> b con rev 4: voce viva in b, lapide in a
    let (b0, rl, rt) = (v(3, 1), v(4, 2), t(4, 3));
    let s = slots(&[("a", Some(b0), Some(b0), Some(rt)), ("b", None, None, Some(rl))]);
    assert_eq!(plan(Kind::Item, &s), [apply("b", None, Some(b0)), apply("a", None, None)]);
}

#[test]
fn spostamento_fatto_qui() {
    let (b0, ll, lt) = (v(3, 1), v(4, 2), t(4, 3));
    let s = slots(&[("a", Some(b0), Some(lt), Some(b0)), ("b", None, Some(ll), None)]);
    assert_eq!(plan(Kind::Item, &s), [push("b"), push("a")]);
}

#[test]
fn spostamento_altrove_e_modifica_qui() {
    // la lapide dello spostamento non è un'eliminazione: vince la voce spostata
    // e la modifica locale diventa una copia
    let (b0, l, rl, rt) = (v(3, 1), v(4, 9), v(4, 2), t(4, 3));
    let s = slots(&[("a", Some(b0), Some(l), Some(rt)), ("b", None, None, Some(rl))]);
    assert_eq!(
        plan(Kind::Item, &s),
        [Action::ConflictCopy { collection: "a".into() }, adopt("b", None, Some(l)), apply("a", None, None)]
    );
}

#[test]
fn due_spostamenti_concorrenti() {
    let b0 = v(3, 1);
    let s = slots(&[
        ("a", Some(b0), Some(t(4, 2)), Some(t(4, 3))),
        ("b", None, None, Some(v(4, 4))),
        ("c", None, Some(v(4, 5)), None),
    ]);
    assert_eq!(
        plan(Kind::Item, &s),
        [Action::ConflictCopy { collection: "c".into() }, adopt("b", None, Some(v(4, 5))), apply("a", Some(t(4, 2)), None)]
    );
}

#[test]
fn copia_vecchia_prima_di_uno_spostamento() {
    // il disco ripristinato ha la voce in a; la base la vede già in b
    let (old, bt, bl) = (v(2, 1), t(5, 2), v(5, 3));
    let s = slots(&[("a", Some(bt), Some(old), Some(bt)), ("b", Some(bl), None, Some(bl))]);
    assert_eq!(plan(Kind::Item, &s), [apply("b", None, Some(old)), apply("a", None, None)]);
}

// --- simulazione: repliche, server e operazioni casuali ---

type Id = u64;
type Key = (Id, String);

/// Versione nel modello: `content` identifica il testo in chiaro (0 per le lapidi).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MVer {
    v: Version,
    content: u64,
}

#[derive(Default, Clone, PartialEq)]
struct Replica {
    slots: BTreeMap<Key, MVer>,
    base: BTreeMap<Key, Version>,
    /// `rev` remote note (`note_remote_rev`), conservate dallo stato del sync
    floor: BTreeMap<Id, u64>,
}

impl Replica {
    fn live(&self, id: Id) -> Option<(String, MVer)> {
        self.slots.iter().find(|((i, _), m)| *i == id && !m.v.deleted).map(|((_, c), m)| (c.clone(), *m))
    }

    /// Come `Vault::next_rev`: oltre ogni versione locale e ogni `rev` remota nota.
    fn next_rev(&self, id: Id) -> u64 {
        let known = self.slots.iter().filter(|((i, _), _)| *i == id).map(|(_, m)| m.v.rev).max().unwrap_or(0);
        known.max(self.floor.get(&id).copied().unwrap_or(0)) + 1
    }

    fn live_ids(&self) -> Vec<Id> {
        self.slots.iter().filter(|(_, m)| !m.v.deleted).map(|((i, _), _)| *i).collect()
    }
}

#[derive(Default)]
struct Sim {
    reps: Vec<Replica>,
    server: BTreeMap<Key, MVer>,
    kinds: BTreeMap<Id, Kind>,
    counter: u64,
    /// contenuti di voci creati da un utente
    created: BTreeSet<u64>,
    /// contenuti che un utente ha modificato o eliminato sapendolo
    superseded: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
enum Op {
    Create { r: usize, node: bool, coll: u8 },
    Edit { r: usize, pick: usize },
    Delete { r: usize, pick: usize },
    Move { r: usize, pick: usize, coll: u8 },
    Sync { r: usize },
}

fn coll(c: u8) -> String {
    ["a", "b", "c"][c as usize % 3].into()
}

impl Sim {
    fn new(n: usize) -> Self {
        Sim { reps: vec![Replica::default(); n], ..Default::default() }
    }

    fn fresh(&mut self) -> u64 {
        self.counter += 1;
        self.counter
    }

    fn hash(&mut self) -> Hash {
        let mut h = [0; 32];
        h[..8].copy_from_slice(&self.fresh().to_le_bytes());
        h
    }

    fn write(&mut self, r: usize, id: Id, c: String, deleted: bool, content: u64) {
        let rev = self.reps[r].next_rev(id);
        let h = self.hash();
        self.reps[r].slots.insert((id, c), MVer { v: Version { rev, h, deleted }, content });
    }

    fn pick(&self, r: usize, pick: usize) -> Option<(Id, String, MVer)> {
        let ids = self.reps[r].live_ids();
        let id = *ids.get(pick % ids.len().max(1))?;
        let (c, m) = self.reps[r].live(id)?;
        Some((id, c, m))
    }

    fn run(&mut self, op: &Op) {
        let n = self.reps.len();
        match *op {
            Op::Create { r, node, coll: c } => {
                let id = self.fresh();
                let content = self.fresh();
                self.kinds.insert(id, if node { Kind::Node } else { Kind::Item });
                if !node {
                    self.created.insert(content);
                }
                self.write(r % n, id, coll(c), false, content);
            }
            Op::Edit { r, pick } => {
                if let Some((id, c, m)) = self.pick(r % n, pick) {
                    let content = self.fresh();
                    if self.kinds[&id] == Kind::Item {
                        self.created.insert(content);
                    }
                    self.superseded.insert(m.content);
                    self.write(r % n, id, c, false, content);
                }
            }
            Op::Delete { r, pick } => {
                if let Some((id, c, m)) = self.pick(r % n, pick) {
                    self.superseded.insert(m.content);
                    self.write(r % n, id, c, true, 0);
                }
            }
            Op::Move { r, pick, coll: to } => {
                let to = coll(to);
                if let Some((id, c, m)) = self.pick(r % n, pick).filter(|(_, c, _)| *c != to) {
                    // come `save`: lapide nella vecchia e voce nella nuova, stessa rev
                    let rev = self.reps[r % n].next_rev(id);
                    let (ht, hl) = (self.hash(), self.hash());
                    let slots = &mut self.reps[r % n].slots;
                    slots.insert((id, c), MVer { v: Version { rev, h: ht, deleted: true }, content: 0 });
                    slots.insert((id, to), MVer { v: Version { rev, h: hl, deleted: false }, content: m.content });
                }
            }
            Op::Sync { r } => self.sync(r % n),
        }
    }

    /// Come `Vault::apply_remote` (`adopt`: l'operazione che manca, con una `rev`
    /// nuova). Ogni rifiuto del vault qui è un errore del motore.
    fn apply(&mut self, r: usize, id: Id, c: &str, rv: MVer, expected: Option<Hash>, moved_from: Option<Hash>, adopt: bool) {
        let key = (id, c.to_string());
        let l = self.reps[r].slots.get(&key).copied();
        if let Some(l) = l {
            if !adopt {
                assert!(rv.v.rev >= l.v.rev, "apply_remote rifiuta una rev minore: {id} {c}");
            }
            if l.v.h == rv.v.h {
                return;
            }
        }
        assert_eq!(l.map(|l| l.v.h), expected, "expected sbagliato per {id} {c}");
        let old = if rv.v.deleted { None } else { self.reps[r].live(id).filter(|(x, _)| x != c) };
        match (&old, moved_from) {
            (Some((_, o)), Some(seen)) => {
                assert_eq!(o.v.h, seen, "moved_from sbagliato per {id}");
                assert!(adopt || rv.v.rev > o.v.rev, "spostamento con rev non maggiore per {id}");
            }
            (None, None) => {}
            _ => panic!("moved_from incoerente per {id} {c}: {old:?} {moved_from:?}"),
        }
        let mut nv = rv;
        if adopt {
            nv.v.rev = self.reps[r].next_rev(id);
            nv.v.h = self.hash();
        }
        self.reps[r].slots.insert(key, nv);
        if let Some((x, _)) = old {
            self.reps[r].slots.remove(&(id, x));
        }
    }

    fn sync(&mut self, r: usize) {
        let mut ids: BTreeSet<Id> = self.reps[r].slots.keys().map(|k| k.0).collect();
        ids.extend(self.server.keys().map(|k| k.0));
        ids.extend(self.reps[r].base.keys().map(|k| k.0));
        // P6: le rev remote viste restano note al vault
        for ((id, _), m) in &self.server {
            let f = self.reps[r].floor.entry(*id).or_default();
            *f = (*f).max(m.v.rev);
        }
        let mut pushes = vec![];
        for id in ids {
            let rep = &self.reps[r];
            let mut colls: BTreeSet<String> = BTreeSet::new();
            for k in rep.slots.keys().chain(self.server.keys()).chain(rep.base.keys()).filter(|k| k.0 == id) {
                colls.insert(k.1.clone());
            }
            let slots: BTreeMap<String, Slot> = colls
                .into_iter()
                .map(|c| {
                    let k = (id, c.clone());
                    let s = Slot {
                        base: rep.base.get(&k).copied(),
                        local: rep.slots.get(&k).map(|m| m.v),
                        remote: self.server.get(&k).map(|m| m.v),
                    };
                    (c, s)
                })
                .collect();
            let kind = self.kinds[&id];
            for a in plan(kind, &slots) {
                let adopt = matches!(a, Action::Adopt { .. });
                match a {
                    Action::ConflictCopy { collection } => {
                        let m = self.reps[r].slots[&(id, collection.clone())];
                        assert!(!m.v.deleted);
                        let copy = self.fresh();
                        self.kinds.insert(copy, Kind::Item);
                        self.write(r, copy, collection, false, m.content);
                    }
                    Action::Overwritten { .. } => assert_ne!(kind, Kind::Item),
                    Action::Apply { collection, expected, moved_from } | Action::Adopt { collection, expected, moved_from } => {
                        let rv = self.server[&(id, collection.clone())];
                        self.apply(r, id, &collection, rv, expected, moved_from, adopt);
                    }
                    Action::Rewrite { collection, remote_rev } => {
                        let rep = &mut self.reps[r];
                        let f = rep.floor.entry(id).or_default();
                        *f = (*f).max(remote_rev);
                        let m = rep.slots[&(id, collection.clone())];
                        assert!(!m.v.deleted && m.v.rev <= remote_rev);
                        self.write(r, id, collection, false, m.content);
                    }
                    Action::Push { collection } => pushes.push((id, collection)),
                }
            }
            // P6: la base diventa la versione remota vista...
            for (c, s) in slots {
                if let Some(rv) = s.remote {
                    self.reps[r].base.insert((id, c), rv);
                }
            }
        }
        // ...e poi quella inviata
        for k in pushes {
            let m = self.reps[r].slots[&k];
            self.server.insert(k.clone(), m);
            self.reps[r].base.insert(k, m.v);
        }
    }

    fn snapshot(&self) -> (Vec<BTreeMap<Key, MVer>>, BTreeMap<Key, MVer>) {
        (self.reps.iter().map(|r| r.slots.clone()).collect(), self.server.clone())
    }

    /// Giri di sync finché nulla cambia; poi tutti uguali al server, una sola
    /// voce viva per id, e ogni contenuto di voce non sostituito dall'utente è vivo.
    fn settle(&mut self) -> Result<(), TestCaseError> {
        let mut stable = false;
        for _ in 0..12 {
            let before = self.snapshot();
            for r in 0..self.reps.len() {
                self.sync(r);
            }
            if self.snapshot() == before {
                stable = true;
                break;
            }
        }
        prop_assert!(stable, "nessun punto fisso dopo 12 giri");
        for rep in &self.reps {
            prop_assert_eq!(&rep.slots, &self.server);
        }
        let mut live_ids = BTreeSet::new();
        for ((id, _), m) in &self.server {
            prop_assert!(m.v.deleted || live_ids.insert(*id), "due voci vive per {}", id);
        }
        let live: BTreeSet<u64> = self.server.values().filter(|m| !m.v.deleted).map(|m| m.content).collect();
        for c in &self.created {
            prop_assert!(live.contains(c) || self.superseded.contains(c), "contenuto perso: {}", c);
        }
        Ok(())
    }
}

fn op(n: usize) -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (0..n, any::<bool>(), 0u8..3).prop_map(|(r, node, coll)| Op::Create { r, node, coll }),
        3 => (0..n, 0usize..8).prop_map(|(r, pick)| Op::Edit { r, pick }),
        1 => (0..n, 0usize..8).prop_map(|(r, pick)| Op::Delete { r, pick }),
        2 => (0..n, 0usize..8, 0u8..3).prop_map(|(r, pick, coll)| Op::Move { r, pick, coll }),
        3 => (0..n).prop_map(|r| Op::Sync { r }),
    ]
}

fn scenario() -> impl Strategy<Value = (usize, Vec<Op>)> {
    (2usize..=3).prop_flat_map(|n| (Just(n), prop::collection::vec(op(n), 0..40)))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn repliche_convergono_senza_perdite((n, ops) in scenario()) {
        let mut sim = Sim::new(n);
        for o in &ops {
            sim.run(o);
        }
        sim.settle()?;
    }

    /// Dopo un punto fisso, altre modifiche concorrenti convergono ancora.
    #[test]
    fn convergono_anche_in_piu_fasi((n, a) in scenario(), b in prop::collection::vec(op(3), 0..30)) {
        let mut sim = Sim::new(n);
        for o in &a {
            sim.run(o);
        }
        sim.settle()?;
        for o in &b {
            sim.run(o);
        }
        sim.settle()?;
    }
}
