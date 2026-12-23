//! Sync a cartella del piano Free (`docs/CLOUD-DESIGN.md`, 2.8): il "remoto" è
//! la cartella stessa. Fonde le copie in conflitto di Dropbox, Syncthing e
//! OneDrive con le regole del motore (2.5). Senza manifest né stato: nessuna
//! protezione dal rollback.

use std::collections::BTreeMap;

use opskey_vault::{FolderConflict, SETTINGS_ID, Vault};

use crate::merge::{Action, Kind, Slot, Version, plan};
use crate::{SyncError, date, tree};

/// Fonde le copie in conflitto presenti nella cartella e restituisce gli avvisi
/// per l'utente. Se ne ha incorporata almeno una salva e rilegge il vault.
/// Quelle che non si possono fondere restano dove sono.
pub fn resolve(vault: &mut Vault) -> Result<Vec<String>, SyncError> {
    let (conflicts, mut notes) = vault.folder_conflicts()?;
    if conflicts.is_empty() {
        return Ok(notes);
    }
    // completa le riscritture in sospeso dall'apertura: `apply_remote` le esige
    vault.save()?;
    let mut merged = 0;
    for c in &conflicts {
        let name = c.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match merge(vault, c) {
            Ok(note) => {
                merged += 1;
                notes.extend(note.map(|n| format!("{n} (da {name}).")));
                // il contenuto è già nel vault: va salvato comunque
                if let Err(e) = vault.archive_conflict(c) {
                    notes.push(format!("Copia in conflitto fusa ma non spostata, verrà spostata al prossimo giro: {name} ({e})."));
                }
            }
            Err(e) => notes.push(format!("Copia in conflitto lasciata com'è: {name} ({e}).")),
        }
    }
    if merged > 0 {
        // con voci illeggibili l'albero può essere incompleto: non si ripara
        if !vault.has_unreadable() {
            tree::fix(vault);
        }
        vault.save()?;
        vault.reload()?;
        notes.push(format!("Copie in conflitto fuse: {merged}. Gli originali spostati sono nella cartella conflicts-resolved del vault."));
    }
    Ok(notes)
}

/// Rilegge la cartella del vault mentre è aperto e fonde le copie in conflitto.
/// Prima salva: una versione arrivata da fuori che `save` coprirebbe resta come
/// copia in conflitto. Se il salvataggio fallisce non si rilegge nulla.
pub fn reload(vault: &mut Vault) -> Result<Vec<String>, SyncError> {
    vault.save()?;
    vault.reload()?;
    let mut notes = resolve(vault)?;
    notes.extend(vault.open_warnings().iter().cloned());
    Ok(notes)
}

/// Incorpora una copia; `Ok` vuol dire che il file si può archiviare.
fn merge(vault: &mut Vault, c: &FolderConflict) -> Result<Option<String>, SyncError> {
    if vault.is_unreadable(&c.id) {
        return Err(SyncError::Refused(format!("la voce {} è illeggibile", c.id)));
    }
    let record = |vault: &Vault, col: &str| -> Result<_, SyncError> { Ok(vault.sync_records(col)?.into_iter().find(|r| r.id == c.id)) };
    let live = vault.collection_of(&c.id).map(str::to_string);

    let Some(live) = live else {
        // nessuna voce viva. Una modifica vince sull'eliminazione; un'eliminazione
        // si applica solo se non ce n'è già una
        let tomb = record(vault, &c.collection)?;
        return Ok(match (c.deleted, tomb) {
            (true, Some(_)) => None,
            (true, None) => {
                vault.apply_remote(&c.collection, &c.raw, None, None)?;
                None
            }
            (false, None) => {
                vault.apply_remote(&c.collection, &c.raw, None, None)?;
                Some(format!("Recuperata dalla copia in conflitto la voce {}", c.id))
            }
            (false, Some(t)) => {
                vault.adopt_remote(&c.collection, &c.raw, Some(&t.h), None)?;
                Some(format!("La voce {} era stata eliminata ma altrove è stata modificata: ripristinata", c.id))
            }
        });
    };
    // una modifica vince sull'eliminazione: la lapide in conflitto non fa nulla
    if c.deleted || vault.same_content(&c.collection, &c.raw)? {
        return Ok(None);
    }

    let cur = record(vault, &live)?.ok_or_else(|| SyncError::Refused(format!("voce {} non trovata", c.id)))?;
    let theirs = vault.conflict_item(c)?;
    let kind = match (&theirs, c.id.as_str()) {
        (Some(_), _) => Kind::Item,
        (None, SETTINGS_ID) => Kind::Settings,
        (None, id) if vault.data.registers.iter().any(|r| r.id == id) => Kind::Register,
        (None, _) => Kind::Node,
    };
    // vince la `rev` maggiore (a parità `h`), uguale su ogni dispositivo; fra
    // collezioni diverse (spostamento) resta quella dov'è
    let copy_wins = live == c.collection && (c.rev, c.h) > (cur.rev, cur.h);
    let mine = Version { rev: cur.rev, h: cur.h, deleted: false };
    let other = Version { rev: c.rev, h: c.h, deleted: false };
    let (winner, loser) = if copy_wins { (other, mine) } else { (mine, other) };
    let slot = Slot { base: None, local: Some(loser), remote: Some(winner) };
    let keep_copy = plan(kind, &BTreeMap::from([(live.clone(), slot)])).iter().any(|a| matches!(a, Action::ConflictCopy { .. }));

    if keep_copy {
        let mut item = match (copy_wins, theirs) {
            (false, Some(theirs)) => theirs,
            _ => vault.item(&c.id)?.clone(),
        };
        // il blob non cambia mai per un id: è quello della voce in uso
        let file = match item.file {
            Some(_) => Some(vault.read_file(&c.id)?),
            None => None,
        };
        item.title = format!("{} (copia in conflitto, {})", item.title, date(item.updated_at));
        vault.insert_conflict_copy(item, file.as_deref().map(|b| b.as_slice()), &loser.h)?;
    }
    if copy_wins {
        vault.keep_overwritten(&c.id)?;
        vault.apply_remote(&c.collection, &c.raw, Some(&cur.h), None)?;
    }
    Ok(Some(match kind {
        Kind::Item => "Due versioni della stessa voce: la seconda è salvata come \"copia in conflitto\"".to_string(),
        Kind::Node => "Un nodo è stato modificato in due posti: è rimasta la versione più recente, l'altra è in conflicts-resolved".to_string(),
        Kind::Register => "Registro dei riscontri modificato in due posti: è rimasta la versione più recente, l'altra è in conflicts-resolved".to_string(),
        Kind::Settings => "Impostazioni modificate in due posti: è rimasta la versione più recente, l'altra è in conflicts-resolved".to_string(),
    }))
}

#[cfg(test)]
mod tests;
