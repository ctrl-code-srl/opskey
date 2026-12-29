//! CLI `claude` finta per `tests/cli_full.rs`. È un eseguibile a parte, e non una copia del test
//! messa in una cartella temporanea, perché quella veniva presa per malware da Defender.

use std::io::{Read, Write};
use std::time::Duration;

const INIT: &str = r#"{"type":"system","subtype":"init","mcp_servers":[{"name":"rea","source":"user"}]}"#;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--figlio") {
        return std::thread::sleep(Duration::from_secs(60));
    }
    fake_cli(&args);
}

/// Registra come è stata avviata nella cartella corrente e risponde secondo il prompt.
fn fake_cli(args: &[String]) {
    let mut prompt = String::new();
    std::io::stdin().read_to_string(&mut prompt).unwrap();
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open("avvii.txt").unwrap();
    writeln!(log, "{}|{}|{}|{}", args.join("\u{1f}").replace('\n', " "), std::env::var("ANTHROPIC_API_KEY").is_ok(), std::env::var("CLAUDE_CODE_DISABLE_ATTACHMENTS").is_ok(), prompt.replace('\n', " ")).unwrap();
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
