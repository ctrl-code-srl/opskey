//! Sessioni di terminale: shell locali (PowerShell, cmd, Git Bash, WSL...) via PTY
//! e shell remote via SSH. L'output va al frontend su un `Channel` come byte grezzi.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tokio::sync::mpsc::UnboundedSender;
use zeroize::{Zeroize, Zeroizing};

pub enum Session {
    /// `_kube`: file per `KUBECONFIG`, cancellato quando la sessione viene rilasciata.
    Local { writer: Box<dyn Write + Send>, master: Box<dyn MasterPty + Send>, child: Box<dyn Child + Send + Sync>, out: Sink, _kube: Option<crate::kube::KubeFile> },
    Ssh(UnboundedSender<SshInput>, Sink),
}

/// Uscita di una sessione, condivisa fra chi la produce e `term_attach`.
pub type Sink = Arc<Mutex<Output>>;

/// Byte di uscita tenuti per ridisegnare lo schermo quando la scheda cambia finestra.
const TAIL_MAX: usize = 256 * 1024;

/// Coda delle ultime uscite di una sessione. Contiene quello che il terminale ha già mostrato
/// (come lo scrollback di xterm nella webview), mai input digitato che la shell non ha ripetuto.
/// Può contenere segreti stampati a schermo: è azzerata quando la sessione finisce (drop di
/// `Zeroizing`) e i byte tagliati via si azzerano subito. Non si svuota al blocco del vault:
/// le sessioni restano vive apposta e il riaggancio dopo lo sblocco perderebbe lo schermo.
#[derive(Default)]
pub struct Tail {
    buf: Zeroizing<Vec<u8>>,
    cut: bool,
}

impl Tail {
    pub fn push(&mut self, bytes: &[u8]) {
        // shortcut: una riallocazione di `extend` lascia la copia vecchia nella memoria liberata; se serve, capacità fissa
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > TAIL_MAX {
            let cut = self.buf.len() - TAIL_MAX;
            self.buf.copy_within(cut.., 0);
            self.buf[TAIL_MAX..].zeroize();
            self.buf.truncate(TAIL_MAX);
            self.cut = true;
        }
    }

    /// Da rimandare a un terminale nuovo. Se l'inizio è stato tagliato riparte dalla prima riga
    /// intera, per non cominciare a metà di una sequenza di escape o di un carattere UTF-8.
    // shortcut: le modalità impostate nella parte tagliata (schermo alternativo, colori, scroll region)
    // non si ripristinano; se diventa un problema, serializzare lo stato di xterm invece dei byte
    pub fn replay(&self) -> Vec<u8> {
        let skip = if self.cut { self.buf.iter().position(|&b| b == b'\n').map_or(self.buf.len(), |i| i + 1) } else { 0 };
        self.buf[skip..].to_vec()
    }
}

pub struct Output {
    ch: Option<Channel<InvokeResponseBody>>,
    tail: Tail,
}

impl Output {
    pub fn new(ch: Channel<InvokeResponseBody>) -> Sink {
        Arc::new(Mutex::new(Output { ch: Some(ch), tail: Tail::default() }))
    }

    /// Conserva e manda alla finestra collegata. Una finestra chiusa non ferma la sessione:
    /// l'uscita resta nella coda finché un'altra non si collega.
    pub fn push(&mut self, bytes: Vec<u8>) {
        self.tail.push(&bytes);
        if self.ch.as_ref().is_some_and(|ch| !send(ch, bytes)) {
            self.ch = None;
        }
    }

    /// Sposta l'uscita su `ch`: il primo messaggio è sempre la coda (anche vuota), poi i dati nuovi.
    /// Tutto sotto lo stesso lock di `push`, quindi niente byte persi o doppi nel passaggio.
    pub fn attach(&mut self, ch: Channel<InvokeResponseBody>) {
        self.ch = send(&ch, self.tail.replay()).then_some(ch);
    }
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
            Session::Ssh(tx, _) => tx.send(SshInput::Data(data.to_vec())).map_err(|_| "sessione chiusa".into()),
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        match self {
            Session::Local { master, .. } => {
                let _ = master.resize(size(cols, rows));
            }
            Session::Ssh(tx, _) => {
                let _ = tx.send(SshInput::Resize(cols.into(), rows.into()));
            }
        }
    }

    pub fn close(self) {
        match self {
            Session::Local { mut child, .. } => {
                let _ = child.kill();
            }
            Session::Ssh(tx, _) => {
                let _ = tx.send(SshInput::Close);
            }
        }
    }

    pub fn out(&self) -> &Sink {
        match self {
            Session::Local { out, .. } | Session::Ssh(_, out) => out,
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
    let out = Output::new(out);
    let sink = out.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            sink.lock().unwrap().push(buf[..n].to_vec());
        }
        sink.lock().unwrap().push(b"\r\n\x1b[2m[processo terminato]\x1b[0m\r\n".to_vec());
        on_exit();
    });
    Ok(Session::Local { writer, master: pair.master, child, out, _kube: kube })
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_utf16_wsl_list() {
        let raw: Vec<u8> = "\u{feff}Ubuntu\r\nDebian\r\n\r\n".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(super::parse_wsl_list(&raw), vec!["Ubuntu", "Debian"]);
    }

    #[test]
    fn tail_keeps_the_end_from_a_whole_line() {
        let mut t = super::Tail::default();
        t.push(b"uno\r\ndue");
        assert_eq!(t.replay(), b"uno\r\ndue");
        // oltre il limite si perde l'inizio e si riparte dopo il primo a capo rimasto
        t.push(&vec![b'x'; super::TAIL_MAX - 4]);
        t.push(b"\nfine");
        let r = t.replay();
        assert!(r.len() < super::TAIL_MAX && r.ends_with(b"fine"));
        assert_eq!(r, b"fine");
        // nessun a capo nella parte rimasta: meglio niente che una sequenza tagliata
        t.push(&vec![b'y'; super::TAIL_MAX]);
        assert!(t.replay().is_empty());
    }
}
