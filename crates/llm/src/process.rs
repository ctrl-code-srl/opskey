//! Processo figlio terminato con tutti i suoi discendenti.
//!
//! La CLI `claude` avvia i comandi in gruppi di processi propri: uccidere solo lei, o il suo
//! gruppo, li lascerebbe in esecuzione. Si usano gli strumenti del sistema (`taskkill`, `ps`
//! e `kill`), senza dipendenze.

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use tokio::process::Child;

use crate::error::LlmError;

/// PID delle CLI in esecuzione, per [`kill_running`].
static RUNNING: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

fn running() -> std::sync::MutexGuard<'static, BTreeSet<u32>> {
    RUNNING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Termina le CLI ancora in esecuzione e aspetta che sia fatto: da chiamare all'uscita
/// dell'app, quando il runtime non rilascia più le future.
pub fn kill_running() {
    let pids = running().clone();
    pids.into_iter().for_each(kill_tree);
}

pub(crate) struct ChildTree {
    child: Option<Child>,
    pid: u32,
}

impl ChildTree {
    pub fn spawn(cmd: &mut tokio::process::Command) -> Result<Self, LlmError> {
        let child = cmd.spawn().map_err(|_| LlmError::CliNotFound)?;
        let pid = child.id().ok_or(LlmError::CliFailed)?;
        running().insert(pid);
        Ok(Self { child: Some(child), pid })
    }

    pub fn child(&mut self) -> &mut Child {
        self.child.as_mut().expect("il figlio c'è fino al drop")
    }
}

impl Drop for ChildTree {
    fn drop(&mut self) {
        let Some(child) = self.child.take() else { return };
        let pid = self.pid;
        // `id()` è `None` se il processo è già uscito ed è stato atteso
        if child.id().is_none() {
            running().remove(&pid);
            return;
        }
        // In un thread per non bloccare l'esecutore; `child` resta vivo fino alla fine, così
        // il PID non può passare a un altro processo.
        std::thread::spawn(move || {
            kill_tree(pid);
            drop(child);
            running().remove(&pid);
        });
    }
}

#[cfg(windows)]
fn kill_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    let _ = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status();
}

#[cfg(unix)]
fn kill_tree(pid: u32) {
    let kill = |signal: &str, pids: &[u32]| {
        let _ = Command::new("kill")
            .arg(signal)
            .args(pids.iter().map(u32::to_string))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    // ferma la CLI prima di leggere l'elenco: non deve avviare altro nel frattempo
    kill("-STOP", &[pid]);
    let table = Command::new("ps").args(["-A", "-o", "pid=", "-o", "ppid="]).stdin(Stdio::null()).stderr(Stdio::null()).output();
    let table = table.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    kill("-KILL", &descendants(&table, pid));
}

/// `root` e tutti i suoi discendenti, dalle righe `pid ppid` di `ps`.
#[cfg(any(unix, test))]
fn descendants(table: &str, root: u32) -> Vec<u32> {
    let rows: Vec<(u32, u32)> = table
        .lines()
        .filter_map(|l| {
            let mut n = l.split_whitespace().map(str::parse);
            Some((n.next()?.ok()?, n.next()?.ok()?))
        })
        .collect();
    let mut found = vec![root];
    let mut i = 0;
    while let Some(&parent) = found.get(i) {
        for &(pid, ppid) in &rows {
            if ppid == parent && !found.contains(&pid) {
                found.push(pid);
            }
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    #[test]
    fn descendants_at_every_level() {
        let table = "    1     0\n  10     1\n  11    10\n  12    11\n  20     1\n  13    10\n";
        assert_eq!(super::descendants(table, 10), [10, 11, 13, 12]);
        assert_eq!(super::descendants("", 10), [10]);
    }
}
