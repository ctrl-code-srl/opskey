//! Motore di fusione (`docs/CLOUD-DESIGN.md`, sezioni 2.5 e 11): puro, senza
//! I/O, rete né crittografia.
//!
//! Per ogni id il chiamante passa, collezione per collezione, tre versioni:
//! **base** (ultima sincronizzata, dallo stato locale del sync), **locale**
//! (`Vault::sync_records`) e **remota** (appena scaricata e verificata). Una
//! versione è `(rev, h, eliminata)`; `h` è lo SHA-256 del testo cifrato.
//! [`plan`] restituisce le azioni, nell'ordine in cui vanno eseguite.
//!
//! Si ragiona per id e non per `(collezione, id)`: uno spostamento è una voce
//! viva nella collezione nuova più una lapide con la stessa `rev` nella
//! vecchia, e la lapide di uno spostamento non è un'eliminazione da battere.
//!
//! Regole (tabella 2.5):
//! - cambiato solo da un lato: vince quel lato;
//! - cambiato da tutti e due: una modifica vince su un'eliminazione; fra due
//!   versioni vive vince la remota e la locale diventa una copia in conflitto
//!   (voci) o si perde con un avviso (nodi e impostazioni); fra due lapidi
//!   vince quella con `(rev, h)` maggiore;
//! - una versione locale con `rev` minore della base (copia vecchia
//!   ripristinata) e un file mancante senza lapide non sono modifiche: si
//!   riscarica. Allo stesso modo una versione remota con `rev` minore della
//!   base non è una modifica: si reinvia la locale.
//!
//! Precondizioni, a carico del chiamante (P6):
//! - prima di ogni `save` il vault conosce tutte le `rev` della base e quelle
//!   remote viste (`Vault::note_remote_rev`, anche fra un'apertura e l'altra):
//!   così ogni scrittura locale ha `rev` maggiore della base, e una `rev`
//!   minore vuol dire solo "copia vecchia";
//! - dopo un giro la base di ogni `(collezione, id)` diventa la versione remota
//!   vista, poi quella inviata: senza, `Adopt` e `Rewrite` si ripeterebbero.

use std::collections::BTreeMap;

pub type Hash = [u8; 32];

/// Una versione di `(collezione, id)`: voce viva o lapide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version {
    pub rev: u64,
    pub h: Hash,
    pub deleted: bool,
}

impl Version {
    fn key(&self) -> (u64, Hash) {
        (self.rev, self.h)
    }
}

/// Le tre versioni di un id in una collezione. `None`: nessuna voce né lapide.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Slot {
    pub base: Option<Version>,
    pub local: Option<Version>,
    pub remote: Option<Version>,
}

/// Cosa è l'id: decide la sorte della versione locale in un conflitto fra due
/// versioni vive. Lo sa il chiamante dalla voce locale decifrata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Node,
    Item,
    Settings,
    /// Registro dei riscontri: per ora vince il più recente come un nodo; la fusione per
    /// unione degli eventi è il passo S13 (`docs/SECURITY-ANALYSIS-DESIGN.md` 4.1).
    Register,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// La voce locale viva in `collection` diventa una voce nuova (id nuovo)
    /// "(copia in conflitto, data)" nello stesso nodo. Prima di ogni altra azione.
    ConflictCopy { collection: String },
    /// Avviso per l'utente: la modifica locale del nodo o delle impostazioni
    /// in `collection` è sostituita da quella remota.
    Overwritten { collection: String },
    /// `Vault::apply_remote(collection, remota, expected, moved_from)`.
    Apply { collection: String, expected: Option<Hash>, moved_from: Option<Hash> },
    /// La remota vince ma `apply_remote` la rifiuterebbe: la sua `rev` non
    /// supera quella locale. Va scritta in locale con una `rev` nuova (stessi
    /// controlli di `Apply`) e inviata al giro dopo. Il vault non ha ancora
    /// questa operazione: vedi `docs/CLOUD-DESIGN.md`, sezione 11.
    Adopt { collection: String, expected: Option<Hash>, moved_from: Option<Hash> },
    /// La locale vince su una remota con `rev` non minore:
    /// `note_remote_rev(id, remote_rev)`, `save` (la riscrive con `rev`
    /// maggiore) e invio al giro dopo.
    Rewrite { collection: String, remote_rev: u64 },
    /// Si invia la versione locale (`Vault::read_record_raw`).
    Push { collection: String },
}

/// Una versione locale o remota è una modifica rispetto alla base? Un file
/// mancante no; una `rev` minore della base è una copia vecchia, non una modifica.
fn changed(v: Option<Version>, base: Option<Version>) -> bool {
    match (v, base) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(v), Some(b)) => v != b && v.rev >= b.rev,
    }
}

/// La versione viva di un lato, con la sua collezione. Il vault ne ha al più
/// una per id; se un lato ne avesse due si prende la maggiore.
fn live(slots: &BTreeMap<String, Slot>, side: fn(&Slot) -> Option<Version>) -> Option<(&str, Version)> {
    slots
        .iter()
        .filter_map(|(c, s)| side(s).filter(|v| !v.deleted).map(|v| (c.as_str(), v)))
        .max_by_key(|(_, v)| v.key())
}

fn max_tomb(a: Option<Version>, b: Option<Version>) -> Option<Version> {
    [a, b].into_iter().flatten().filter(|v| v.deleted).max_by_key(|v| v.key())
}

/// Le azioni per un id, nell'ordine di esecuzione: copia in conflitto o
/// avviso, poi le applicazioni locali, poi le riscritture e gli invii.
pub fn plan(kind: Kind, slots: &BTreeMap<String, Slot>) -> Vec<Action> {
    let lchg = |c: &str| changed(slots[c].local, slots[c].base);
    let rchg = |c: &str| changed(slots[c].remote, slots[c].base);
    let (ll, rl) = (live(slots, |s| s.local), live(slots, |s| s.remote));
    // un lato è cambiato se è cambiata la sua voce viva o, senza voce viva, una lapide
    let lc = ll.map_or_else(|| slots.keys().any(|c| lchg(c)), |(c, _)| lchg(c));
    let rc = rl.map_or_else(|| slots.keys().any(|c| rchg(c)), |(c, _)| rchg(c));

    let mut notes = vec![];
    // dove e quale sarà la versione viva dopo la fusione (None: eliminata)
    let fin = match (lc, rc) {
        (true, true) => match (ll, rl) {
            (Some(l), Some(r)) if l != r => {
                let collection = l.0.to_string();
                notes.push(match kind {
                    Kind::Item => Action::ConflictCopy { collection },
                    Kind::Node | Kind::Settings | Kind::Register => Action::Overwritten { collection },
                });
                Some(r)
            }
            // una modifica vince sempre su un'eliminazione
            (l, r) => l.or(r),
        },
        // la voce viva dell'altro lato resta, se questo lato non l'ha eliminata o spostata
        (true, false) => ll.or(rl.filter(|(c, _)| !lchg(c))),
        (false, true) => rl.or(ll.filter(|(c, _)| !rchg(c))),
        // niente di nuovo: copie vecchie o file mancanti, vince la versione più recente
        (false, false) => {
            let l = ll.filter(|(c, v)| slots[*c].remote.is_none_or(|o| v.key() >= o.key()));
            let r = rl.filter(|(c, v)| slots[*c].local.is_none_or(|o| v.key() >= o.key()));
            match (l, r) {
                (Some(a), Some(b)) => Some(if b.1.key() > a.1.key() { b } else { a }),
                (a, b) => a.or(b),
            }
        }
    };

    // la voce locale viva lascia la sua collezione: la porta via `apply_remote`
    let moved = ll.filter(|(c, _)| fin.is_some_and(|(fc, _)| fc != *c));
    let (mut local, mut remote) = (vec![], vec![]);
    if let Some((fc, v)) = fin {
        let s = slots[fc];
        if s.local != Some(v) {
            let ok = s.local.is_none_or(|l| v.rev >= l.rev) && moved.is_none_or(|(_, m)| v.rev > m.rev);
            let (collection, expected, moved_from) = (fc.to_string(), s.local.map(|l| l.h), moved.map(|(_, m)| m.h));
            local.push(match ok {
                true => Action::Apply { collection, expected, moved_from },
                false => Action::Adopt { collection, expected, moved_from },
            });
        }
        if s.remote != Some(v) {
            remote.push(match s.remote {
                Some(r) if r.rev >= v.rev => Action::Rewrite { collection: fc.to_string(), remote_rev: r.rev },
                _ => Action::Push { collection: fc.to_string() },
            });
        }
    }
    // nelle altre collezioni restano solo lapidi: la maggiore
    for (c, s) in slots.iter().filter(|(c, _)| fin.is_none_or(|(fc, _)| fc != c.as_str())) {
        let Some(t) = max_tomb(s.local, s.remote) else { continue };
        let now = if moved.is_some_and(|(m, _)| m == c) { None } else { s.local };
        if now != Some(t) {
            let (collection, expected) = (c.clone(), now.map(|l| l.h));
            local.push(match now.is_none_or(|l| t.rev >= l.rev) {
                true => Action::Apply { collection, expected, moved_from: None },
                false => Action::Adopt { collection, expected, moved_from: None },
            });
        }
        if s.remote != Some(t) {
            remote.push(Action::Push { collection: c.clone() });
        }
    }
    notes.extend(local);
    notes.extend(remote);
    notes
}

#[cfg(test)]
mod tests;
