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

/// Solo percorsi assoluti su un disco: il testo arriva dal terminale, e controllare un
/// percorso di rete (`\\server\…`) manderebbe le credenziali Windows a quel server.
#[cfg(windows)]
fn disk_path(p: &str) -> Option<PathBuf> {
    use std::path::{Component, Prefix};
    let path = PathBuf::from(p);
    let disk = matches!(path.components().next(), Some(Component::Prefix(x)) if matches!(x.kind(), Prefix::Disk(_)));
    (disk && path.is_absolute()).then_some(path)
}

/// Ultima cartella annunciata in `bytes` dopo `marker` (vedi [`announce_cwd`]). Un annuncio
/// ancora a metà non conta: vale il precedente.
#[cfg(windows)]
fn announced_cwd<'a>(bytes: &'a [u8], marker: &str) -> Option<&'a str> {
    let marker = marker.as_bytes();
    let starts = bytes.windows(marker.len()).enumerate().rev().filter(|(_, w)| *w == marker);
    let last = starts.map(|(i, _)| &bytes[i + marker.len()..]).find_map(|rest| {
        let end = rest.iter().position(|&b| b == 0x07 || b == 0x1b)?;
        (rest[end] == 0x07 || rest.get(end + 1) == Some(&b'\\')).then_some(&rest[..end])
    })?;
    Some(std::str::from_utf8(last).unwrap_or_default().trim_matches('"'))
}

#[cfg(target_os = "linux")]
fn process_cwd(pid: u32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_cwd(pid: u32) -> Option<PathBuf> {
    let out = std::process::Command::new("lsof").args(["-a", "-d", "cwd", "-Fn", "-p", &pid.to_string()]).output().ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| l.strip_prefix('n')).map(PathBuf::from)
}

/// Da dove si ricava la cartella di un terminale locale: su Windows è quella annunciata dalla
/// shell, perché PowerShell non cambia la cartella del processo; altrove è quella del processo.
#[cfg(windows)]
pub type CwdSource = PathBuf;
#[cfg(unix)]
pub type CwdSource = u32;

/// Cartella esistente indicata da `source`. Può avviare un programma (`lsof`) o toccare un disco
/// lento: da chiamare senza lock.
pub async fn resolve_cwd(source: CwdSource) -> Option<PathBuf> {
    let find = move || {
        #[cfg(unix)]
        let source = process_cwd(source)?;
        Some(source).filter(|p| p.is_dir())
    };
    tokio::time::timeout(std::time::Duration::from_secs(3), tokio::task::spawn_blocking(find)).await.ok()?.ok()?
}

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
    /// Cartella annunciata dalla shell. Si legge qui e non nella webview: vale anche per un
    /// terminale staccato e la coda rimandata all'attach non la riporta indietro.
    #[cfg(windows)]
    cwd: Option<PathBuf>,
    /// Inizio degli annunci di questa sessione; vuoto se non ne fa (SSH).
    #[cfg(windows)]
    marker: String,
}

/// Byte finali in cui cercare l'annuncio, oltre a quelli appena arrivati: può essere spezzato fra due letture.
#[cfg(windows)]
const ANNOUNCE_MAX: usize = 4096;

impl Output {
    pub fn new(ch: Channel<InvokeResponseBody>) -> Sink {
        Arc::new(Mutex::new(Output { ch: Some(ch), tail: Tail::default(), #[cfg(windows)] cwd: None, #[cfg(windows)] marker: String::new() }))
    }

    /// Conserva e manda alla finestra collegata. Una finestra chiusa non ferma la sessione:
    /// l'uscita resta nella coda finché un'altra non si collega.
    pub fn push(&mut self, bytes: Vec<u8>) {
        self.tail.push(&bytes);
        #[cfg(windows)]
        if !self.marker.is_empty() {
            let buf = &self.tail.buf;
            if let Some(cwd) = announced_cwd(&buf[buf.len().saturating_sub(bytes.len() + ANNOUNCE_MAX)..], &self.marker) {
                // una cartella non ammessa (di rete) toglie la precedente, che non è più quella corrente
                self.cwd = disk_path(cwd);
            }
        }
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
    /// Per [`resolve_cwd`]. Mai per una sessione SSH: il suo percorso è remoto.
    pub fn cwd_source(&self) -> Option<CwdSource> {
        #[cfg(windows)]
        let Self::Local { out, .. } = self else { return None };
        #[cfg(windows)]
        return out.lock().unwrap().cwd.clone();
        #[cfg(not(windows))]
        match self {
            Self::Local { child, .. } => child.process_id(),
            Self::Ssh(..) => None,
        }
    }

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

/// Su Windows la cartella corrente della shell si sa solo dal prompt: lo si fa annunciare con
/// OSC 9;9 (la sequenza di Windows Terminal), senza toccare i profili né l'aspetto del prompt.
/// Serve come cartella di lavoro della chat con accesso completo. `nonce`, casuale per sessione,
/// distingue l'annuncio della shell da una sequenza uguale scritta da un file o da un server
/// raggiunto con `ssh`: ai programmi avviati arriva solo da cmd, dove il prompt è una variabile d'ambiente.
fn announce_cwd(shell: &str, nonce: &str, cmd: &mut CommandBuilder) {
    // senza risultato PowerShell mostra `PS>`: con l'annuncio davanti il risultato c'è sempre
    let powershell = "$global:__opskey_prompt = $function:prompt; function global:prompt { \
        $r = & $global:__opskey_prompt; if (\"$r\" -eq '') { $r = 'PS>' }; \
        $l = $ExecutionContext.SessionState.Path.CurrentLocation; \
        if ($l.Provider.Name -eq 'FileSystem') { $r = [string][char]27 + ']9;9;NONCE;' + $l.ProviderPath + [char]7 + $r }; $r }"
        .replace("NONCE", nonce);
    match shell {
        "pwsh" | "powershell" => cmd.args(["-NoExit", "-Command", &powershell]),
        "cmd" => cmd.env("PROMPT", format!(r"$E]9;9;{nonce};$P$E\{}", std::env::var("PROMPT").unwrap_or_else(|_| "$P$G".into()))),
        "gitbash" => {
            let own = format!(r#"printf '\033]9;9;{nonce};%s\007' "$(pwd -W)"; export -n PROMPT_COMMAND"#);
            let inherited = std::env::var("PROMPT_COMMAND").ok().filter(|p| !p.trim().is_empty());
            cmd.env("PROMPT_COMMAND", inherited.map_or(own.clone(), |p| format!("{p}\n{own}")));
        }
        _ => {}
    }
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
    let nonce = opskey_vault::new_id();
    announce_cwd(&p.id, &nonce, &mut cmd);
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
    #[cfg(windows)]
    {
        out.lock().unwrap().marker = format!("\x1b]9;9;{nonce};");
    }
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
    #[cfg(windows)]
    #[test]
    fn reported_cwd_only_on_a_local_disk() {
        assert_eq!(super::disk_path(r"C:\Progetti\a b"), Some(r"C:\Progetti\a b".into()));
        for bad in [r"\\server\share", r"\\?\C:\x", "//server/share", r"C:relativo", "/home/x", ""] {
            assert_eq!(super::disk_path(bad), None, "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn last_whole_announcement_wins() {
        let out = super::Output::new(tauri::ipc::Channel::new(|_| Ok(())));
        out.lock().unwrap().marker = "\x1b]9;9;N;".into();
        let after = |b: &[u8]| {
            let mut o = out.lock().unwrap();
            o.push(b.to_vec());
            o.cwd.clone().map(|p| p.to_string_lossy().into_owned())
        };
        assert_eq!(after(b"PS> "), None);
        assert_eq!(after(b"\x1b]9;9;N;C:\\a\x07x\x1b]9;9;N;\"C:\\b c\"\x1b\\PS> ").as_deref(), Some(r"C:\b c"));
        // senza il valore della sessione non è un annuncio della shell
        assert_eq!(after(b"\x1b]9;9;D:\\falsa\x07\x1b]9;9;M;D:\\falsa\x07").as_deref(), Some(r"C:\b c"));
        // annuncio spezzato fra due letture: fino alla fine vale il precedente
        assert_eq!(after(b"\x1b]9;9;N;D:\\nu").as_deref(), Some(r"C:\b c"));
        assert_eq!(after(b"ova\x07").as_deref(), Some(r"D:\nuova"));
        assert_eq!(after(b"\x1b]9;9;N;\\\\server\\share\x07"), None);
        assert_eq!(after(b"\x1b]9;9;N;D:\\nuova\x07").as_deref(), Some(r"D:\nuova"));
        // resta valido anche quando l'annuncio è uscito dalla coda e dopo il cambio di finestra
        assert_eq!(after(&vec![b'x'; super::TAIL_MAX + 1]).as_deref(), Some(r"D:\nuova"));
        out.lock().unwrap().attach(tauri::ipc::Channel::new(|_| Ok(())));
        assert_eq!(after(b"").as_deref(), Some(r"D:\nuova"));
    }

    /// Le shell installate annunciano la cartella attraverso lo pseudo-terminale.
    #[cfg(windows)]
    #[test]
    fn windows_shells_announce_the_cwd() {
        for p in super::profiles().iter().filter(|p| !p.id.starts_with("wsl:")) {
            let mut s = super::spawn_local(&p.id, 120, 30, tauri::ipc::Channel::new(|_| Ok(())), || {}, None).unwrap();
            // risposta alla posizione del cursore, che in app dà xterm.js
            s.write(b"\x1b[1;1R").unwrap();
            let start = std::time::Instant::now();
            while !s.cwd_source().is_some_and(|c| c.is_dir()) {
                assert!(start.elapsed().as_secs() < 30, "{}", p.id);
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if p.id == "gitbash" {
                // il valore della sessione non passa ai programmi avviati
                s.write(b"bash -c 'echo fine:${PROMPT_COMMAND:-pulito}:'\r").unwrap();
                while !String::from_utf8_lossy(&s.out().lock().unwrap().tail.replay()).contains("fine:pulito:") {
                    assert!(start.elapsed().as_secs() < 30, "PROMPT_COMMAND ereditata");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            s.close();
        }
    }

    #[test]
    fn ssh_sessions_never_give_a_local_cwd() {
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let out = super::Output::new(tauri::ipc::Channel::new(|_| Ok(())));
        out.lock().unwrap().push(b"\x1b]9;9;C:\\\x07".to_vec());
        assert_eq!(super::Session::Ssh(tx, out).cwd_source(), None);
    }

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
