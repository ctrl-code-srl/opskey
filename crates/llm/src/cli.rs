//! Claude con l'abbonamento dell'utente tramite la CLI ufficiale `claude`
//! (portato da aiProjectIdea `claude_cli.rs`, ADR 0064), senza streaming:
//! - argomenti fissi ([`cli_args`]): nessuno strumento, nessun server MCP,
//!   nessuna impostazione utente o di progetto, nessuna sessione salvata;
//! - il prompt va su stdin, mai negli argomenti; stderr non si legge;
//! - tolte le variabili che cambierebbero account o destinazione ([`REMOVED_ENV`]);
//! - cartella di lavoro neutra, perché la CLI non carichi `CLAUDE.md` di progetti.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::Effort;
use crate::error::LlmError;

pub const CLI_MODELS: [&str; 3] = ["haiku", "sonnet", "opus"];
pub const CLI_DEFAULT_MODEL: &str = "haiku";
const MAX_CLI_MODEL_LEN: usize = 100;
const MAX_STDOUT_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(windows)]
pub const CLI_EXECUTABLE: &str = "claude.exe";
#[cfg(not(windows))]
pub const CLI_EXECUTABLE: &str = "claude";

pub const REMOVED_ENV: [&str; 9] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_ENTRYPOINT",
    "CLAUDECODE",
];

/// Alias o id del modello accettabile come argomento.
pub fn valid_cli_model(model: &str) -> bool {
    let mut chars = model.chars();
    model.len() <= MAX_CLI_MODEL_LEN
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '[' | ']'))
}

/// Argomenti di `claude`. Il prompt non compare qui: va su stdin. `web` abilita il solo
/// `WebSearch` (mai `WebFetch` né strumenti che toccano la macchina).
pub fn cli_args(model: &str, effort: Option<Effort>, system: &str, web: bool) -> Vec<String> {
    let allowed: &[&str] = if web { &["--allowedTools", "WebSearch"] } else { &[] };
    let mut args: Vec<String> = [
        "-p",
        "--input-format",
        "text",
        "--output-format",
        "json",
        "--tools",
        if web { "WebSearch" } else { "" },
        "--strict-mcp-config",
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--permission-mode",
        "dontAsk",
        "--model",
        model,
        "--system-prompt",
        system,
    ]
    .into_iter()
    .chain(allowed.iter().copied())
    .map(str::to_owned)
    .collect();
    args.extend(effort_args(effort));
    args
}

pub(crate) fn effort_args(effort: Option<Effort>) -> impl Iterator<Item = String> {
    effort.into_iter().flat_map(|e| ["--effort".to_owned(), e.as_str().to_owned()])
}

/// `claude.exe` nel `PATH` (solo cartelle assolute) e poi in `<home>/.local/bin`.
/// Mai script `.cmd`/`.bat`, che passerebbero da `cmd.exe`.
pub fn resolve_cli_program(path_var: Option<&OsStr>, home: Option<&Path>) -> Option<PathBuf> {
    let from_path = path_var
        .into_iter()
        .flat_map(std::env::split_paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(CLI_EXECUTABLE));
    let from_home = home.map(|h| h.join(".local").join("bin").join(CLI_EXECUTABLE));
    from_path.chain(from_home).find(|p| p.is_file())
}

/// Comando per avviare la CLI con stdin e stdout collegati, senza shell né variabili che
/// cambierebbero account o endpoint.
pub(crate) fn command(program: &Path, workdir: &Path, args: Vec<String>) -> Result<tokio::process::Command, LlmError> {
    std::fs::create_dir_all(workdir).map_err(|_| LlmError::InvalidConfig { reason: "cartella di lavoro della CLI non creabile" })?;
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .current_dir(workdir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        // lo stderr può contenere l'eco della richiesta: non si legge
        .stderr(std::process::Stdio::null())
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
        .kill_on_drop(true);
    for key in REMOVED_ENV {
        cmd.env_remove(key);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    Ok(cmd)
}

/// La CLI allega i file citati nel prompt come `@percorso`, anche senza strumenti: un testo non
/// scritto dall'utente (uscita di un server, inventario) farebbe leggere file di questo computer.
/// Uno spazio dopo `@` toglie la citazione; `utente@host` non lo è e resta com'è.
pub(crate) fn defuse_mentions(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev = ' ';
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        let blank = chars.peek().is_none_or(|n| matches!(n, ' ' | '\t' | '\r' | '\n'));
        if matches!(c, '@' | '\u{ff20}') && !prev.is_ascii_alphanumeric() && !blank {
            out.push(' ');
        }
        prev = c;
    }
    out
}

/// Aggiunta al prompt di sistema: spiega l'effetto di [`defuse_mentions`].
pub(crate) const MENTIONS_NOTE: &str = "Lo spazio dopo una chiocciola isolata nei dati e nelle risposte precedenti è \
aggiunto dall'app: nei comandi e nei nomi che scrivi non riportarlo.";

/// Esegue la CLI e restituisce il testo della risposta. Il timeout lo applica
/// il chiamante: droppare la future termina il processo (`kill_on_drop`).
pub(crate) async fn run(program: &Path, workdir: &Path, model: &str, effort: Option<Effort>, system: &str, prompt: &str, web: bool) -> Result<(String, bool), LlmError> {
    let prompt = defuse_mentions(prompt);
    let args = cli_args(model, effort, &format!("{system}\n\n{MENTIONS_NOTE}"), web);
    let mut cmd = command(program, workdir, args)?;
    // seconda difesa: qui gli allegati non servono mai
    cmd.env("CLAUDE_CODE_DISABLE_ATTACHMENTS", "1");
    let mut child = cmd.spawn().map_err(|_| LlmError::CliNotFound)?;
    let mut stdin = child.stdin.take().ok_or(LlmError::CliNotFound)?;
    let stdout = child.stdout.take().ok_or(LlmError::CliNotFound)?;
    let write = async move {
        let _ = stdin.write_all(prompt.as_bytes()).await;
        // `stdin` esce di scope qui: la CLI vede la fine dell'input
    };
    let read = async {
        let mut buf = Vec::new();
        stdout.take(MAX_STDOUT_BYTES + 1).read_to_end(&mut buf).await.map(|_| buf)
    };
    let ((), out) = tokio::join!(write, read);
    let out = out.map_err(|_| LlmError::CliFailed)?;
    if out.len() as u64 > MAX_STDOUT_BYTES {
        return Err(LlmError::ResponseTooLarge { limit: MAX_STDOUT_BYTES as usize });
    }
    let status = child.wait().await.map_err(|_| LlmError::CliFailed)?;
    let text = parse_output(&out, status.success())?;
    Ok((text, searched(&out)))
}

/// La CLI dichiara nei consumi quante ricerche web ha fatto.
fn searched(stdout: &[u8]) -> bool {
    let v: Value = serde_json::from_slice(stdout).unwrap_or_default();
    let some = |n: &Value| n.as_u64().is_some_and(|n| n > 0);
    some(&v["usage"]["server_tool_use"]["web_search_requests"]) || v["modelUsage"].as_object().is_some_and(|m| m.values().any(|u| some(&u["webSearchRequests"])))
}

/// Interpreta l'uscita di `--output-format json`: `{"type":"result","is_error":..,"result":".."}`.
pub(crate) fn parse_output(stdout: &[u8], exit_ok: bool) -> Result<String, LlmError> {
    let v: Value = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(_) if exit_ok => return Err(LlmError::InvalidResponse { reason: "uscita della CLI non riconosciuta" }),
        Err(_) => return Err(LlmError::CliFailed),
    };
    parse_result(&v, exit_ok)
}

/// L'evento `result`, uguale in `json` e `stream-json`.
pub(crate) fn parse_result(v: &Value, exit_ok: bool) -> Result<String, LlmError> {
    let result = v["result"].as_str().unwrap_or_default();
    let is_error = v["is_error"].as_bool().unwrap_or(false) || v["subtype"].as_str().is_some_and(|s| s != "success");
    let lower = result.to_ascii_lowercase();
    if lower.contains("not logged in") || lower.contains("/login") || matches!(v["api_error_status"].as_u64(), Some(401 | 403)) {
        return Err(LlmError::CliNotLoggedIn);
    }
    if is_error || !exit_ok || result.is_empty() {
        return Err(LlmError::CliFailed);
    }
    Ok(result.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_in_data_are_defused() {
        for (t, want) in [
            ("errore in @D:/a/id_ed25519 fine", "errore in @ D:/a/id_ed25519 fine"),
            ("@~/.ssh/id_ed25519", "@ ~/.ssh/id_ed25519"),
            ("x\n@\"C:/a b\" [@./c] \u{ff20}\"d\"", "x\n@ \"C:/a b\" [@ ./c] \u{ff20} \"d\""),
            ("@@/etc/passwd", "@ @ /etc/passwd"),
            ("ssh root@10.0.0.1, nginx:1@sha256:ab, @ solo, fine @", "ssh root@10.0.0.1, nginx:1@sha256:ab, @ solo, fine @"),
        ] {
            assert_eq!(defuse_mentions(t), want);
            assert_eq!(defuse_mentions(want), want);
        }
    }

    #[test]
    fn args_keep_prompt_out_and_disable_tools() {
        assert!(!cli_args("haiku", None, "SYS", false).contains(&"--effort".to_owned()));
        let a = cli_args("haiku", Some(Effort::Low), "SYS", false);
        assert!(a.ends_with(&["--effort".to_owned(), "low".to_owned()]));
        let i = a.iter().position(|x| x == "--tools").unwrap();
        assert_eq!(a[i + 1], "");
        assert!(a.contains(&"--no-session-persistence".to_string()));
        assert!(a.windows(2).any(|w| w == ["--system-prompt", "SYS"]));
    }

    #[test]
    fn web_search_is_the_only_tool() {
        let a = cli_args("haiku", Some(Effort::High), "SYS", true);
        assert!(a.ends_with(&["--effort".to_owned(), "high".to_owned()]));
        let after = |f: &str| a[a.iter().position(|x| x == f).unwrap() + 1].as_str();
        assert_eq!((after("--tools"), after("--allowedTools")), ("WebSearch", "WebSearch"));
        assert!(!a.iter().any(|x| x.contains("WebFetch") || x.contains("Bash")));
        assert!(searched(br#"{"usage":{"server_tool_use":{"web_search_requests":2}}}"#));
        assert!(searched(br#"{"modelUsage":{"m":{"webSearchRequests":1}}}"#));
        assert!(!searched(br#"{"usage":{}}"#) && !searched(b"x"));
    }

    #[test]
    fn model_validation() {
        assert!(valid_cli_model("haiku"));
        assert!(valid_cli_model("claude-haiku-5-5"));
        assert!(!valid_cli_model("--dangerously-skip-permissions"));
        assert!(!valid_cli_model("a b"));
        assert!(!valid_cli_model(""));
    }

    #[test]
    fn output_parsing() {
        let ok = br#"{"type":"result","subtype":"success","is_error":false,"result":"{\"command\":\"ls\"}"}"#;
        assert_eq!(parse_output(ok, true).unwrap(), r#"{"command":"ls"}"#);
        let login = br#"{"type":"result","subtype":"success","is_error":true,"result":"Not logged in - Please run /login"}"#;
        assert_eq!(parse_output(login, false), Err(LlmError::CliNotLoggedIn));
        let failed = br#"{"type":"result","subtype":"error_during_execution","is_error":false,"result":""}"#;
        assert_eq!(parse_output(failed, true), Err(LlmError::CliFailed));
        assert_eq!(parse_output(b"garbage", false), Err(LlmError::CliFailed));
    }
}
