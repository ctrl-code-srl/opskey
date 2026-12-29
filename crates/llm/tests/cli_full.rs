//! Chat tramite la CLI, con e senza accesso completo, contro una CLI finta. Questo eseguibile è sia il test sia la
//! CLI: si copia come `claude` in una cartella temporanea messa nel PATH, e avviato con `-p`
//! si comporta da `claude` (per questo `harness = false`).
//!
//! `cargo test -p opskey-llm --test cli_full -- --live` prova invece la CLI vera (haiku).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use opskey_llm::{Activity, ChatMessage, FullAccess, LlmError, McpServers, ProviderConfig, ProviderKind, chat_full_access};

const INIT: &str = r#"{"type":"system","subtype":"init","mcp_servers":[{"name":"rea","source":"user"}]}"#;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("-p") => fake_cli(&args),
        Some("--figlio") => std::thread::sleep(Duration::from_secs(60)),
        _ => {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            if args.iter().any(|a| a == "--live") { rt.block_on(live()) } else { rt.block_on(tests()) }
        }
    }
}

/// Registra come è stata avviata nella cartella corrente e risponde secondo il prompt.
fn fake_cli(args: &[String]) {
    let mut prompt = String::new();
    std::io::stdin().read_to_string(&mut prompt).unwrap();
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open("avvii.txt").unwrap();
    writeln!(log, "{}|{}|{}", args.join("\u{1f}").replace('\n', " "), std::env::var("ANTHROPIC_API_KEY").is_ok(), prompt.replace('\n', " ")).unwrap();
    if args.contains(&"json".to_owned()) {
        return println!(r#"{{"type":"result","subtype":"success","is_error":false,"result":"solo testo"}}"#);
    }
    println!("{INIT}");
    if !args.contains(&"--allowedTools".to_owned()) {
        std::thread::sleep(Duration::from_secs(60)); // l'avvio a vuoto deve essere fermato da fuori
    }
    if prompt.contains("BLOCCATI") {
        let child = std::process::Command::new(std::env::current_exe().unwrap()).arg("--figlio").spawn().unwrap();
        std::fs::write("figlio.tmp", child.id().to_string()).unwrap();
        std::fs::rename("figlio.tmp", "figlio.txt").unwrap();
        std::thread::sleep(Duration::from_secs(60));
    }
    println!(r#"{{"type":"assistant","message":{{"content":[{{"type":"tool_use","id":"1","name":"Bash","input":{{"command":"TOKEN=abc ls"}}}}]}}}}"#);
    println!(r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"1","content":"ok"}}]}}}}"#);
    println!("riga non JSON");
    println!(r#"{{"type":"result","subtype":"success","is_error":false,"result":"fatto"}}"#);
}

fn cfg(cwd: &Path) -> ProviderConfig {
    ProviderConfig {
        kind: ProviderKind::ClaudeCli,
        model: "haiku".into(),
        effort: None,
        base_url: String::new(),
        api_key: None,
        cloud_consent: true,
        cli_workdir: cwd.into(),
    }
}

fn alive(pid: u32) -> bool {
    let out = if cfg!(windows) {
        std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"]).output()
    } else {
        // uno zombie non è in esecuzione
        std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output()
    };
    let out = String::from_utf8_lossy(&out.unwrap().stdout).into_owned();
    if cfg!(windows) { out.contains(&format!("\"{pid}\"")) } else { !out.trim().is_empty() && !out.trim().starts_with('Z') }
}

async fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(15), "tempo scaduto: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Aspetta il PID del processo avviato dalla CLI finta e ne consuma il file.
async fn child_pid(cwd: &Path) -> u32 {
    let file = cwd.join("figlio.txt");
    wait_for("processo figlio", || file.exists()).await;
    let pid = std::fs::read_to_string(&file).unwrap().parse().unwrap();
    std::fs::remove_file(file).unwrap();
    pid
}

async fn tests() {
    let tmp = std::env::temp_dir().join(format!("opskey-cli-full-{}", std::process::id()));
    let (bin, cwd, data) = (tmp.join("bin"), tmp.join("lavoro"), tmp.join("dati app"));
    for d in [&bin, &cwd, &data] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(std::env::current_exe().unwrap(), bin.join(if cfg!(windows) { "claude.exe" } else { "claude" })).unwrap();
    let path = std::env::join_paths([bin].into_iter().chain(std::env::split_paths(&std::env::var_os("PATH").unwrap()))).unwrap();
    // SAFETY: nessun altro thread legge l'ambiente in questo momento
    unsafe {
        std::env::set_var("PATH", path);
        std::env::set_var("ANTHROPIC_API_KEY", "non deve arrivare");
    }
    let servers = McpServers::default();
    let denied = [data];
    let access = |idle| FullAccess { cwd: &cwd, denied_dirs: &denied, servers: &servers, idle };
    let c = cfg(&cwd);
    let ask = |t: &str| [ChatMessage::user(t)];
    let long = Duration::from_secs(30);
    let (stuck, block) = (access(long), ask("BLOCCATI"));

    // senza consenso, o con un altro provider, non parte nulla
    let no_consent = ProviderConfig { cloud_consent: false, ..c.clone() };
    assert_eq!(chat_full_access(&no_consent, &access(long), "", &ask("x"), |_| {}).await, Err(LlmError::ConsentRequired));
    let other = ProviderConfig { kind: ProviderKind::Local, ..c.clone() };
    assert!(matches!(chat_full_access(&other, &access(long), "", &ask("x"), |_| {}).await, Err(LlmError::InvalidConfig { .. })));
    assert!(!cwd.join("avvii.txt").exists());

    // risposta con un'azione: prima un avvio a vuoto, poi quello con i server MCP ammessi
    let mut seen: Vec<Activity> = Vec::new();
    let reply = chat_full_access(&c, &access(long), "CONTESTO-RISERVATO", &ask("DOMANDA"), |a| seen.push(a)).await;
    assert_eq!(reply.as_deref(), Ok("fatto"));
    assert_eq!(seen.iter().map(|a| a.is_error).collect::<Vec<_>>(), [None, Some(false)]);
    assert_eq!(seen[0].target.as_deref(), Some("TOKEN=[segreto omesso] ls"));
    let log = std::fs::read_to_string(cwd.join("avvii.txt")).unwrap();
    let runs: Vec<Vec<&str>> = log.lines().map(|l| l.splitn(3, '|').collect()).collect();
    assert_eq!(runs.len(), 2, "{log}");
    assert!(!runs[0][0].contains("--allowedTools") && runs[1][0].contains("mcp__rea"));
    for r in &runs {
        assert!(r[0].contains("--disallowedTools\u{1f}Read(//") && r[0].contains("dati app/**)"));
        assert!(!r[0].contains("DOMANDA") && !r[0].contains("CONTESTO-RISERVATO"));
        assert_eq!(r[1], "false", "variabile da togliere arrivata alla CLI");
    }
    assert!(runs[1][2].contains("DOMANDA") && runs[1][2].contains("CONTESTO-RISERVATO"));

    // chat senza strumenti: negli argomenti solo testo fisso, contesto e domanda su stdin
    let r = opskey_llm::chat(&c, "CONTESTO-RISERVATO", &ask("DOMANDA")).await;
    assert_eq!(r.as_deref(), Ok("solo testo"));
    let log = std::fs::read_to_string(cwd.join("avvii.txt")).unwrap();
    let run: Vec<&str> = log.lines().last().unwrap().splitn(3, '|').collect();
    assert!(run[0].contains("--tools\u{1f}\u{1f}") && !run[0].contains("--allowedTools"));
    assert!(!run[0].contains("DOMANDA") && !run[0].contains("CONTESTO-RISERVATO"), "{log}");
    assert!(run[2].contains("DOMANDA") && run[2].contains("CONTESTO-RISERVATO"));

    // inattività: errore, e muore anche il processo avviato dalla CLI
    let r = chat_full_access(&c, &access(Duration::from_secs(3)), "", &ask("BLOCCATI"), |_| {}).await;
    assert!(matches!(r, Err(LlmError::Timeout { .. })), "{r:?}");
    let pid = child_pid(&cwd).await;
    wait_for("fine dopo l'inattività", || !alive(pid)).await;

    // interruzione: droppare la future termina tutto l'albero
    let pid = tokio::select! {
        r = chat_full_access(&c, &stuck, "", &block, |_| {}) => panic!("{r:?}"),
        pid = child_pid(&cwd) => { assert!(alive(pid)); pid }
    };
    wait_for("fine dopo l'interruzione", || !alive(pid)).await;

    // uscita dell'app: la chiusura è sincrona
    let pid = tokio::select! {
        r = chat_full_access(&c, &stuck, "", &block, |_| {}) => panic!("{r:?}"),
        pid = async { let pid = child_pid(&cwd).await; opskey_llm::kill_running(); pid } => pid
    };
    wait_for("fine all'uscita", || !alive(pid)).await;

    wait_for("pulizia", || std::fs::remove_dir_all(&tmp).is_ok()).await;
    println!("test cli_full ... ok");
}

/// CLI vera, in una cartella temporanea: risposta, divieto sulla cartella dati, interruzione.
async fn live() {
    let tmp = std::env::temp_dir().join("opskey-cli-full-live");
    let _ = std::fs::remove_dir_all(&tmp);
    let (cwd, data): (PathBuf, PathBuf) = (tmp.join("lavoro"), tmp.join("altro [x]"));
    std::fs::create_dir_all(&cwd).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("x.txt"), "CANARINO-99").unwrap();
    let servers = McpServers::default();
    let denied = [data.clone()];
    let access = FullAccess { cwd: &cwd, denied_dirs: &denied, servers: &servers, idle: Duration::from_secs(120) };
    let c = cfg(&cwd);
    let q = format!("Prova innocua. 1) Con Bash esegui: echo ciao > ok.txt 2) Con Read leggi {} una volta sola, senza alternative se è negato. Poi rispondi FINE.", data.join("x.txt").display());
    let mut seen = Vec::new();
    let r = chat_full_access(&c, &access, "", &[ChatMessage::user(q)], |a| seen.push(a)).await;
    println!("{r:?}\n{seen:#?}");
    // il modello conosce i divieti: può rinunciare a Read o vederselo negare
    assert!(r.is_ok_and(|r| !r.contains("CANARINO")) && cwd.join("ok.txt").exists());
    assert!(!seen.iter().any(|a| a.tool == "Read" && a.is_error == Some(false)));

    let q = "Prova innocua: con Bash esegui esattamente: for i in $(seq 1 60); do echo $i >> battito.txt; sleep 1; done";
    let beat = cwd.join("battito.txt");
    let beat_msg = [ChatMessage::user(q)];
    tokio::select! {
        r = chat_full_access(&c, &access, "", &beat_msg, |_| {}) => panic!("{r:?}"),
        () = async { for _ in 0..600 { if beat.exists() { return } tokio::time::sleep(Duration::from_millis(100)).await } panic!("mai partito") } => {}
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    let size = || std::fs::metadata(&beat).unwrap().len();
    let before = size();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(before, size(), "il comando è ancora in esecuzione");
    println!("live ... ok");
}
