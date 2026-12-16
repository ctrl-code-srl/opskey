//! Kubeconfig del vault: nomi dei contesti, `current-context` e file temporaneo
//! per `KUBECONFIG` nei terminali locali.
//!
//! Il file temporaneo sta in una cartella dedicata ([`dir`]) con prefisso
//! [`PREFIX`]: si cancella quando la sessione del terminale viene rilasciata
//! (chiusura scheda, blocco del vault, uscita) e all'avvio si tolgono gli orfani.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_yaml::{Mapping, Value};

/// Prefisso dei file temporanei: [`cleanup`] tocca solo questi.
pub const PREFIX: &str = "kubeconfig-";

fn parse(yaml: &str) -> Result<Mapping, String> {
    match serde_yaml::from_str::<Value>(yaml) {
        Ok(Value::Mapping(m)) => Ok(m),
        Ok(_) => Err("il kubeconfig non è una mappa YAML".into()),
        Err(e) => Err(format!("kubeconfig non valido: {e}")),
    }
}

/// Nomi dei contesti (`contexts[].name`), nell'ordine del file.
pub fn contexts(yaml: &str) -> Result<Vec<String>, String> {
    let m = parse(yaml)?;
    let list = match m.get("contexts") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Sequence(s)) => s,
        Some(_) => return Err("kubeconfig non valido: «contexts» non è un elenco".into()),
    };
    Ok(list.iter().filter_map(|c| c.get("name")?.as_str().map(str::to_string)).collect())
}

/// Kubeconfig con `current-context` impostato a `ctx`; senza contesto resta com'è.
pub fn with_context(yaml: &str, ctx: Option<&str>) -> Result<String, String> {
    let Some(ctx) = ctx else { return Ok(yaml.to_string()) };
    if !contexts(yaml)?.iter().any(|c| c == ctx) {
        return Err(format!("il contesto «{ctx}» non è nel kubeconfig"));
    }
    let mut m = parse(yaml)?;
    m.insert("current-context".into(), ctx.into());
    serde_yaml::to_string(&m).map_err(|e| e.to_string())
}

/// Cartella dei file temporanei. Su Linux si preferisce `XDG_RUNTIME_DIR`
/// (tmpfs per utente, 0700) a `/tmp` condivisa; su Windows e macOS la cartella
/// temporanea è già dell'utente (`%TEMP%` nel profilo, `$TMPDIR` per utente).
pub fn dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d).join("opskey-kube");
    }
    std::env::temp_dir().join("opskey-kube")
}

/// Crea la cartella se manca; su Unix la porta a 0700, cosa che riesce solo al
/// proprietario: una cartella con lo stesso nome creata da un altro utente fa fallire.
fn ensure_dir(dir: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    match b.create(dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other(format!("{} non è una cartella", dir.display())));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// File temporaneo con il kubeconfig: si cancella quando il valore viene rilasciato.
#[derive(Debug)]
pub struct KubeFile(PathBuf);

impl KubeFile {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for KubeFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Scrive `content` in un file nuovo dal nome casuale (0600 su Unix). `create_new`
/// non segue un file o un link già presente con quel nome.
pub fn write(dir: &Path, content: &str) -> io::Result<KubeFile> {
    ensure_dir(dir)?;
    let path = dir.join(format!("{PREFIX}{}.yaml", opskey_vault::new_id()));
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&path)?;
    let file = KubeFile(path); // da qui il file si cancella anche se la scrittura fallisce
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    Ok(file)
}

/// Cancella i file con [`PREFIX`] rimasti da una sessione precedente (o all'uscita).
pub fn cleanup(dir: &Path) -> io::Result<usize> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut n = 0;
    for e in entries.flatten() {
        if e.file_name().to_string_lossy().starts_with(PREFIX) && fs::remove_file(e.path()).is_ok() {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "apiVersion: v1
kind: Config
current-context: dev
clusters:
- name: c1
  cluster: { server: https://k8s.example:6443 }
contexts:
- name: dev
  context: { cluster: c1, user: u1 }
- name: prod
  context: { cluster: c1, user: u1, namespace: app }
users:
- name: u1
  user: { token: SEGRETO }
";

    #[test]
    fn lists_contexts_in_order() {
        assert_eq!(contexts(CFG).unwrap(), ["dev", "prod"]);
        assert_eq!(contexts("apiVersion: v1\n").unwrap(), Vec::<String>::new());
        assert!(contexts("- solo\n- un elenco\n").is_err());
        assert!(contexts("contexts: 3\n").is_err());
        assert!(contexts("a: [\n").is_err());
    }

    #[test]
    fn sets_current_context_only_if_it_exists() {
        let out = with_context(CFG, Some("prod")).unwrap();
        let m = parse(&out).unwrap();
        assert_eq!(m.get("current-context").and_then(Value::as_str), Some("prod"));
        assert!(out.contains("SEGRETO"), "il resto del file resta");
        assert_eq!(with_context(CFG, None).unwrap(), CFG);
        assert!(with_context(CFG, Some("staging")).is_err());
    }

    #[test]
    fn temp_file_is_private_and_removed_on_drop_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("kube");
        let f = write(&d, CFG).unwrap();
        let p = f.path().to_path_buf();
        assert!(p.file_name().unwrap().to_string_lossy().starts_with(PREFIX));
        assert_eq!(fs::read_to_string(&p).unwrap(), CFG);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let other = write(&d, CFG).unwrap();
        assert_ne!(other.path(), p, "nome casuale");
        drop(f);
        assert!(!p.exists());

        // orfano di una sessione precedente: il valore non viene rilasciato
        let orphan = other.path().to_path_buf();
        std::mem::forget(other);
        fs::write(d.join("altro.txt"), "x").unwrap();
        assert_eq!(cleanup(&d).unwrap(), 1);
        assert!(!orphan.exists());
        assert!(d.join("altro.txt").exists(), "tocca solo i file col prefisso");
        assert_eq!(cleanup(&tmp.path().join("manca")).unwrap(), 0);
    }
}
