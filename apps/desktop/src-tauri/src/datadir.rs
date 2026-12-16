//! Migrazione della cartella dati dal vecchio identificatore `it.naccio.termadv`
//! (nome precedente del prodotto) a quello attuale.
//!
//! Si sposta il contenuto della vecchia cartella solo se lì c'è un vault e nella
//! nuova no; un vault già presente nella nuova cartella non viene mai toccato e
//! in quel caso la vecchia resta intatta.

use std::fs;
use std::io;
use std::path::Path;

/// Identificatore Tauri usato fino alla rinomina in OpsKey.
pub const OLD_IDENTIFIER: &str = "it.naccio.termadv";

/// Suffisso della copia in corso: finché la copia non è verificata i dati
/// stanno qui, così un'interruzione non lascia mai un vault a metà al suo posto.
const STAGING: &str = ".migrazione";

fn has_vault(dir: &Path) -> bool {
    opskey_vault::exists(&dir.join("vault"))
}

/// Sposta i dati da `old` a `new`. Ritorna `true` se ha migrato qualcosa.
pub fn migrate(old: &Path, new: &Path) -> io::Result<bool> {
    migrate_with(old, new, true)
}

/// `try_rename = false` forza la copia (caso di volumi diversi) nei test.
fn migrate_with(old: &Path, new: &Path, try_rename: bool) -> io::Result<bool> {
    if has_vault(new) || !has_vault(old) {
        return Ok(false);
    }
    fs::create_dir_all(new)?;
    for entry in fs::read_dir(old)? {
        let entry = entry?;
        let name = entry.file_name();
        let dst = new.join(&name);
        if name == "vault" {
            // senza vault.json è il resto di un create interrotto, che `Vault::create` scarterebbe comunque
            remove_path(&dst)?;
        } else if dst.exists() {
            continue; // mai sovrascrivere un file già presente nella nuova cartella
        }
        move_path(&entry.path(), &dst, try_rename)?;
    }
    let _ = fs::remove_dir(old); // solo se è rimasta vuota
    Ok(true)
}

/// Rinomina se possibile, altrimenti copia in una cartella di appoggio,
/// verifica, rinomina la copia al suo posto e solo allora rimuove l'originale.
fn move_path(src: &Path, dst: &Path, try_rename: bool) -> io::Result<()> {
    if try_rename && fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let mut staging = dst.as_os_str().to_owned();
    staging.push(STAGING);
    let staging = Path::new(&staging);
    remove_path(staging)?; // copia lasciata a metà da un avvio precedente
    copy_tree(src, staging)?;
    if !same_tree(src, staging)? {
        remove_path(staging)?;
        return Err(io::Error::other(format!("copia di {} non conforme all'originale", src.display())));
    }
    fs::rename(staging, dst)?;
    remove_path(src)
}

fn remove_path(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    if !src.is_dir() {
        return fs::copy(src, dst).map(|_| ());
    }
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        copy_tree(&e.path(), &dst.join(e.file_name()))?;
    }
    Ok(())
}

fn same_tree(a: &Path, b: &Path) -> io::Result<bool> {
    if !a.is_dir() {
        return Ok(b.is_file() && fs::read(a)? == fs::read(b)?);
    }
    if fs::read_dir(a)?.count() != fs::read_dir(b)?.count() {
        return Ok(false);
    }
    for e in fs::read_dir(a)? {
        let e = e?;
        if !same_tree(&e.path(), &b.join(e.file_name()))? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp(name: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("opskey-datadir-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }

    /// Un vault finto: `vault.json` più un file cifrato in una sottocartella.
    fn vault(root: &Path, tag: &str) {
        fs::create_dir_all(root.join("vault/entries")).unwrap();
        fs::write(root.join("vault/vault.json"), tag).unwrap();
        fs::write(root.join("vault/entries/a.enc"), format!("{tag}-a")).unwrap();
    }
    fn read(p: PathBuf) -> String {
        fs::read_to_string(p).unwrap()
    }

    #[test]
    fn only_old_is_moved() {
        for rename in [true, false] {
            let t = tmp(&format!("old-{rename}"));
            let (old, new) = (t.0.join("old"), t.0.join("new"));
            vault(&old, "vecchio");
            fs::write(old.join("altro.json"), "x").unwrap();
            assert!(migrate_with(&old, &new, rename).unwrap());
            assert_eq!(read(new.join("vault/vault.json")), "vecchio");
            assert_eq!(read(new.join("vault/entries/a.enc")), "vecchio-a");
            assert_eq!(read(new.join("altro.json")), "x");
            assert!(!old.exists());
            assert!(!new.join("vault.migrazione").exists());
        }
    }

    #[test]
    fn only_new_or_none_does_nothing() {
        let t = tmp("new");
        let (old, new) = (t.0.join("old"), t.0.join("new"));
        assert!(!migrate(&old, &new).unwrap());
        assert!(!new.exists());
        vault(&new, "nuovo");
        assert!(!migrate(&old, &new).unwrap());
        assert_eq!(read(new.join("vault/vault.json")), "nuovo");
    }

    #[test]
    fn both_keeps_new_and_leaves_old_intact() {
        let t = tmp("both");
        let (old, new) = (t.0.join("old"), t.0.join("new"));
        vault(&old, "vecchio");
        vault(&new, "nuovo");
        assert!(!migrate(&old, &new).unwrap());
        assert_eq!(read(new.join("vault/vault.json")), "nuovo");
        assert_eq!(read(old.join("vault/vault.json")), "vecchio");
    }

    #[test]
    fn interrupted_copy_is_redone() {
        let t = tmp("interrupted");
        let (old, new) = (t.0.join("old"), t.0.join("new"));
        vault(&old, "vecchio");
        // avvio precedente interrotto: copia parziale nella cartella di appoggio
        // e un `vault/` senza header (create interrotto)
        fs::create_dir_all(new.join("vault.migrazione/entries")).unwrap();
        fs::write(new.join("vault.migrazione/entries/a.enc"), "troncato").unwrap();
        fs::create_dir_all(new.join("vault/blobs")).unwrap();
        assert!(migrate_with(&old, &new, false).unwrap());
        assert_eq!(read(new.join("vault/vault.json")), "vecchio");
        assert_eq!(read(new.join("vault/entries/a.enc")), "vecchio-a");
        assert!(!new.join("vault/blobs").exists());
        assert!(!new.join("vault.migrazione").exists());
        assert!(!old.exists());
    }

    #[test]
    fn existing_files_in_new_are_not_overwritten() {
        let t = tmp("keep");
        let (old, new) = (t.0.join("old"), t.0.join("new"));
        vault(&old, "vecchio");
        fs::write(old.join("altro.json"), "vecchio").unwrap();
        fs::create_dir_all(&new).unwrap();
        fs::write(new.join("altro.json"), "nuovo").unwrap();
        assert!(migrate(&old, &new).unwrap());
        assert_eq!(read(new.join("altro.json")), "nuovo");
        assert_eq!(read(old.join("altro.json")), "vecchio");
    }
}
