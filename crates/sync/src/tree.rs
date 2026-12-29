//! Regole sull'albero dopo la fusione (`SYNC-PROTOCOL.md`, 9.3): nessun nodo
//! o voce resta appeso a un genitore che non c'è più, nessun ciclo. Niente si
//! cancella: ciò che resta orfano va alla radice della sua collezione, o in
//! cima all'albero se sta nella personale. Se è stata eliminata anche la radice
//! resta com'è: in cima all'albero passerebbe nella collezione personale.
//!
//! Per i cicli il documento chiede di annullare lo spostamento locale non
//! inviato, ma la base ha solo `(rev, h)` e non il genitore di prima: si
//! stacca invece il nodo del ciclo con l'id minore e lo si porta in cima.
//! È deterministico, quindi due dispositivi fanno la stessa scelta.

use std::collections::{BTreeMap, BTreeSet};

use opskey_vault::Vault;

/// Applica le regole a `vault.data` (senza salvare); restituisce quanti nodi
/// e voci ha spostato.
pub(crate) fn fix(vault: &mut Vault) -> usize {
    let mut moved = 0;
    let ids: BTreeSet<String> = vault.data.nodes.iter().map(|n| n.id.clone()).collect();
    // nuovo genitore: la radice della collezione in cui è scritto `id`, oppure `None` (in
    // cima) se non ne ha una o è `id` stesso; niente se la radice non c'è più
    let root_for = |vault: &Vault, id: &str| -> Option<Option<String>> {
        match vault.collection_of(id).and_then(|c| vault.collection_root(c)) {
            Some(root) if root != id => ids.contains(root).then(|| Some(root.to_string())),
            _ => Some(None),
        }
    };
    let orphans: Vec<(usize, Option<String>)> = vault
        .data
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.parent_id.as_ref().is_some_and(|p| !ids.contains(p)))
        .filter_map(|(i, n)| Some((i, root_for(vault, &n.id)?)))
        .collect();
    for (i, parent) in orphans {
        vault.data.nodes[i].parent_id = parent;
        moved += 1;
    }
    // cicli: si stacca il nodo con id minore fra quelli in un ciclo, finché ce ne sono
    loop {
        let parents: BTreeMap<&str, Option<&str>> = vault.data.nodes.iter().map(|n| (n.id.as_str(), n.parent_id.as_deref())).collect();
        let in_cycle = |start: &str| {
            let mut cur = parents.get(start).copied().flatten();
            for _ in 0..parents.len() {
                match cur {
                    Some(id) if id == start => return true,
                    Some(id) => cur = parents.get(id).copied().flatten(),
                    None => return false,
                }
            }
            false
        };
        let Some(first) = parents.keys().find(|id| in_cycle(id)).map(|id| id.to_string()) else { break };
        if let Some(n) = vault.data.nodes.iter_mut().find(|n| n.id == first) {
            n.parent_id = None;
            moved += 1;
        }
    }
    let orphans: Vec<(usize, Option<String>)> = vault
        .data
        .items
        .iter()
        .enumerate()
        .filter(|(_, it)| it.node_id.as_ref().is_some_and(|p| !ids.contains(p)))
        .filter_map(|(i, it)| Some((i, root_for(vault, &it.id)?)))
        .collect();
    for (i, node) in orphans {
        vault.data.items[i].node_id = node;
        moved += 1;
    }
    moved
}
