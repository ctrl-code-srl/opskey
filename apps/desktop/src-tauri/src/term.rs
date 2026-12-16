//! Sessioni di terminale: shell locali (PowerShell, cmd, Git Bash, WSL...) via PTY
//! e shell remote via SSH. L'output va al frontend su un `Channel` come byte grezzi.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tokio::sync::mpsc::UnboundedSender;

pub enum Session {
    /// `_kube`: file per `KUBECONFIG`, cancellato quando la sessione viene rilasciata.
    Local { writer: Box<dyn Write + Send>, master: Box<dyn MasterPty + Send>, child: Box<dyn Child + Send + Sync>, _kube: Option<crate::kube::KubeFile> },
    Ssh(UnboundedSender<SshInput>),
}

pub enum SshInput {
    Data(Vec<u8>),
    Resize(u32, u32),
    Close,
}

impl Session {
    pub fn write(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Session::Local { writer, .. } => writer.write_all(data).and_then(|_| writer.flush()).map_err(|e| e.to_string()),
            Session::Ssh(tx) => tx.send(SshInput::Data(data.to_vec())).map_err(|_| "sessione chiusa".into()),
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        match self {
            Session::Local { master, .. } => {
                let _ = master.resize(size(cols, rows));
            }
            Session::Ssh(tx) => {
                let _ = tx.send(SshInput::Resize(cols.into(), rows.into()));
            }
        }
    }

    pub fn close(self) {
        match self {
            Session::Local { mut child, .. } => {
                let _ = child.kill();
            }
            Session::Ssh(tx) => {
                let _ = tx.send(SshInput::Close);
            }
        }
    }
}

pub fn size(cols: u16, rows: u16) -> PtySize {
    PtySize { rows: rows.max(2), cols: cols.max(10), pixel_width: 0, pixel_height: 0 }
}

pub fn send(ch: &Channel<InvokeResponseBody>, bytes: Vec<u8>) -> bool {
    ch.send(InvokeResponseBody::Raw(bytes)).is_ok()
}

#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(skip)]
    program: PathBuf,
    #[serde(skip)]
    args: Vec<String>,
}

fn which(exe: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(exe)).find(|p| p.is_file())
}

fn profile(id: &str, name: &str, program: PathBuf, args: &[&str]) -> Profile {
    Profile { id: id.into(), name: name.into(), program, args: args.iter().map(|s| s.to_string()).collect() }
}

/// Shell disponibili su questa macchina, nell'ordine in cui le mostra VS Code.
pub fn profiles() -> Vec<Profile> {
    let mut out = Vec::new();
    if cfg!(windows) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let pwsh = which("pwsh.exe").or_else(|| Some(Path::new(&pf).join(r"PowerShell\7\pwsh.exe")).filter(|p| p.is_file()));
        if let Some(p) = pwsh {
            out.push(profile("pwsh", "PowerShell 7", p, &["-NoLogo"]));
        }
        if let Some(p) = which("powershell.exe") {
            out.push(profile("powershell", "Windows PowerShell", p, &["-NoLogo"]));
        }
        if let Some(p) = which("cmd.exe") {
            out.push(profile("cmd", "Prompt dei comandi", p, &[]));
        }
        let git = [Path::new(&pf).join(r"Git\bin\bash.exe"), PathBuf::from(r"C:\Program Files (x86)\Git\bin\bash.exe")]
            .into_iter()
            .find(|p| p.is_file());
        if let Some(p) = git {
            out.push(profile("gitbash", "Git Bash", p, &["--login", "-i"]));
        }
        if let Some(wsl) = which("wsl.exe") {
            for d in wsl_distros(&wsl) {
                out.push(profile(&format!("wsl:{d}"), &format!("WSL: {d}"), wsl.clone(), &["-d", &d, "--cd", "~"]));
            }
        }
    } else {
        let sh = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".into());
        out.push(profile("default", &sh, PathBuf::from(&sh), &["-l"]));
        for (id, exe) in [("bash", "bash"), ("zsh", "zsh"), ("fish", "fish")] {
            if let Some(p) = which(exe).filter(|p| p != Path::new(&sh)) {
                out.push(profile(id, exe, p, &["-l"]));
            }
        }
    }
    out
}

/// `wsl -l -q` scrive in UTF-16LE.
fn wsl_distros(wsl: &Path) -> Vec<String> {
    let mut cmd = std::process::Command::new(wsl);
    cmd.args(["-l", "-q"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let Ok(out) = cmd.output() else { return vec![] };
    parse_wsl_list(&out.stdout)
}

fn parse_wsl_list(raw: &[u8]) -> Vec<String> {
    let units: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
        .lines()
        .map(|l| l.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}' || c == '\0').to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Avvia una shell locale; il thread di lettura chiama `on_exit` quando il processo termina.
pub fn spawn_local(
    profile_id: &str,
    cols: u16,
    rows: u16,
    out: Channel<InvokeResponseBody>,
    on_exit: impl FnOnce() + Send + 'static,
    kube: Option<crate::kube::KubeFile>,
) -> Result<Session, String> {
    let p = profiles().into_iter().find(|p| p.id == profile_id).ok_or("shell non trovata")?;
    let pair = native_pty_system().openpty(size(cols, rows)).map_err(|e| e.to_string())?;
    let mut cmd = CommandBuilder::new(&p.program);
    cmd.args(&p.args);
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    if let Some(k) = &kube {
        cmd.env("KUBECONFIG", k.path());
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        cmd.cwd(home);
    }
    let child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
    drop(pair.slave);
    let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
    let writer = pair.master.take_writer().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if !send(&out, buf[..n].to_vec()) {
                        break;
                    }
                }
            }
        }
        send(&out, b"\r\n\x1b[2m[processo terminato]\x1b[0m\r\n".to_vec());
        on_exit();
    });
    Ok(Session::Local { writer, master: pair.master, child, _kube: kube })
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_utf16_wsl_list() {
        let raw: Vec<u8> = "\u{feff}Ubuntu\r\nDebian\r\n\r\n".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(super::parse_wsl_list(&raw), vec!["Ubuntu", "Debian"]);
    }
}
