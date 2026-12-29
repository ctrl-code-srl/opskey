//! Provider LLM per l'assistente dei comandi di OpsKey: una richiesta, una
//! risposta. Portato in forma ridotta da aiProjectIdea `crates/llm`.
//!
//! - [`ProviderKind::Local`]: Ollama / LM Studio (API OpenAI-compatible), solo loopback;
//! - [`ProviderKind::Anthropic`]: API Messages con chiave dell'utente;
//! - [`ProviderKind::OpenAi`]: OpenAI o servizio compatibile, chiave e base URL;
//! - [`ProviderKind::ClaudeCli`]: abbonamento Claude tramite la CLI `claude`.
//!
//! Regole di sicurezza: timeout su ogni chiamata, nessun log di prompt o
//! risposte, errori senza segreti né body, provider cloud solo con consenso.

pub mod archmap;
pub mod assist;
pub mod chat;
mod cli;
mod cli_full;
mod error;
mod http;
pub mod ollama;
mod process;
mod redact;
mod research;
pub mod security;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

pub use assist::{Context, Suggestion, looks_dangerous};
pub use chat::{ChatMessage, Role};
pub use cli_full::{Activity, FullAccess, IDLE_TIMEOUT, McpServers, chat_full_access};
pub use cli::{CLI_DEFAULT_MODEL, CLI_MODELS, resolve_cli_program};
pub use error::LlmError;
pub use research::{Issue, MAX_CVE_IDS, Research, ResearchInput, Source, Update, web_url};
pub use http::is_loopback_base_url;
pub use process::kill_running;

pub const OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434/v1";
pub const ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com/v1";
pub const OPENAI_BASE_URL: &str = "https://api.openai.com/v1";
pub const ANTHROPIC_DEFAULT_MODEL: &str = "claude-haiku-5-5";

/// Timeout di una risposta via HTTP (i modelli locali su CPU possono essere lenti).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(90);
/// Timeout della CLI `claude`, che ha anche l'avvio del processo.
pub const CLI_TIMEOUT: Duration = Duration::from_secs(120);
/// La ricerca web richiede più giri.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(240);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Local,
    Anthropic,
    OpenAi,
    ClaudeCli,
}

impl ProviderKind {
    /// Id salvati nelle impostazioni del vault.
    pub fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "local" => Self::Local,
            "anthropic" => Self::Anthropic,
            "openai" => Self::OpenAi,
            "claude_cli" => Self::ClaudeCli,
            _ => return None,
        })
    }

    /// I dati lasciano il dispositivo: serve il consenso esplicito.
    pub fn is_cloud(self) -> bool {
        !matches!(self, Self::Local)
    }
}

/// Livello di precisione (ragionamento) chiesto al modello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effort {
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl Effort {
    pub fn from_id(id: &str) -> Option<Self> {
        [Self::Low, Self::Medium, Self::High, Self::XHigh, Self::Max].into_iter().find(|e| e.as_str() == id)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }

    /// Livelli con cui una risposta può richiedere minuti.
    pub(crate) fn is_slow(self) -> bool {
        matches!(self, Self::High | Self::XHigh | Self::Max)
    }

    /// Rifiuta i livelli che il provider ignorerebbe o cambierebbe senza dirlo: Ollama riporta
    /// quelli che non conosce al predefinito, la CLI `claude` non li applica ai modelli vecchi.
    fn check(self, kind: ProviderKind, model: &str) -> Result<(), LlmError> {
        let old = |names: &[&str]| names.iter().any(|n| model.contains(n));
        let high = matches!(self, Self::XHigh | Self::Max);
        let ok = match kind {
            ProviderKind::Local => !high,
            ProviderKind::OpenAi => true,
            ProviderKind::Anthropic | ProviderKind::ClaudeCli => {
                !(old(&["claude-3", "haiku-4-5", "sonnet-4-5", "sonnet-4-0", "sonnet-4-2", "opus-4-0", "opus-4-1", "opus-4-2"])
                    || high && old(&["opus-4-5"])
                    || self == Self::XHigh && old(&["opus-4-6", "sonnet-4-6"]))
            }
        };
        if ok { Ok(()) } else { Err(LlmError::InvalidConfig { reason: "il modello scelto non accetta questa precisione: cambiala nelle Impostazioni o lascia «Predefinita»" }) }
    }
}

/// Configurazione risolta di una chiamata. `Debug` non mostra la chiave.
#[derive(Clone)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    /// Vuoto: modello predefinito del provider (obbligatorio per OpenAI).
    pub model: String,
    /// `None`: non si invia nulla, vale il predefinito del modello.
    pub effort: Option<Effort>,
    /// Vuoto: base URL predefinita (Anthropic e CLI la ignorano).
    pub base_url: String,
    pub api_key: Option<String>,
    /// Consenso esplicito all'invio della richiesta a un provider cloud.
    pub cloud_consent: bool,
    /// Cartella neutra in cui avviare la CLI `claude`.
    pub cli_workdir: PathBuf,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("model", &self.model)
            .field("effort", &self.effort)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("cloud_consent", &self.cloud_consent)
            .finish()
    }
}

fn or_default<'a>(v: &'a str, d: &'a str) -> &'a str {
    if v.trim().is_empty() { d } else { v.trim() }
}

/// Invia prompt di sistema e messaggio utente, restituisce il testo del modello.
pub async fn complete(cfg: &ProviderConfig, system: &str, user: &str) -> Result<String, LlmError> {
    complete_messages(cfg, system, &[ChatMessage::user(user)]).await
}

/// Come [`complete`] ma con una conversazione (già limitata da [`chat::cap_history`]).
async fn complete_messages(cfg: &ProviderConfig, system: &str, messages: &[ChatMessage]) -> Result<String, LlmError> {
    if cfg.kind.is_cloud() && !cfg.cloud_consent {
        return Err(LlmError::ConsentRequired);
    }
    let key = || cfg.api_key.as_deref().filter(|k| !k.trim().is_empty()).ok_or(LlmError::SecretUnavailable);
    let timeout = if cfg.kind == ProviderKind::ClaudeCli { CLI_TIMEOUT } else { HTTP_TIMEOUT };
    let call = async {
        match cfg.kind {
            ProviderKind::Local => {
                let base = http::parse_local_base_url(or_default(&cfg.base_url, OLLAMA_BASE_URL))?;
                let model = or_default(&cfg.model, ollama::OLLAMA_SUGGESTED_MODEL);
                http::chat_completion(&http::build_client()?, &base, None, model, system, messages, cfg.effort).await
            }
            ProviderKind::OpenAi => {
                let base = http::parse_cloud_base_url(or_default(&cfg.base_url, OPENAI_BASE_URL))?;
                if cfg.model.trim().is_empty() {
                    return Err(LlmError::InvalidConfig { reason: "indica il modello" });
                }
                http::chat_completion(&http::build_client()?, &base, Some(key()?), cfg.model.trim(), system, messages, cfg.effort).await
            }
            ProviderKind::Anthropic => {
                let base = http::parse_cloud_base_url(ANTHROPIC_BASE_URL)?;
                let model = or_default(&cfg.model, ANTHROPIC_DEFAULT_MODEL);
                http::anthropic_message(&http::build_client()?, &base, key()?, model, system, messages, cfg.effort).await
            }
            ProviderKind::ClaudeCli => {
                let (program, model) = cli_program(cfg)?;
                cli::run(&program, &cfg.cli_workdir, model, cfg.effort, system, &chat::flatten(messages), false).await.map(|(text, _)| text)
            }
        }
    };
    bounded(cfg, timeout, call).await
}

/// Esegue la chiamata con il controllo della precisione scelta: valore accettato dal modello,
/// attesa tripla ai livelli lenti, rifiuto del provider spiegato.
async fn bounded<T>(cfg: &ProviderConfig, timeout: Duration, call: impl Future<Output = Result<T, LlmError>>) -> Result<T, LlmError> {
    if let Some(e) = cfg.effort {
        e.check(cfg.kind, &cfg.model)?;
    }
    let after = if cfg.effort.is_some_and(Effort::is_slow) { timeout * 3 } else { timeout };
    match tokio::time::timeout(after, call).await.map_err(|_| LlmError::Timeout { after })? {
        Err(LlmError::Http { status: status @ (400 | 422) }) if cfg.effort.is_some() => Err(LlmError::EffortRejected { status }),
        r => r,
    }
}

/// Mappa dell'architettura dall'inventario ripulito; tiene solo gli id in `known_ids`.
/// Restituisce `({groups, nodes, edges}, note)`.
pub async fn map_architecture(cfg: &ProviderConfig, inventory: &serde_json::Value, known_ids: &[String]) -> Result<(serde_json::Value, String), LlmError> {
    let text = complete(cfg, archmap::SYSTEM_PROMPT, &archmap::user_message(inventory)).await?;
    archmap::parse_map(&text, known_ids)
}

/// Alert di sicurezza dall'inventario ripulito (`found`: riscontri delle regole da non ripetere), già validati (vedi [`security::parse_alerts`]).
pub async fn security_review(cfg: &ProviderConfig, inventory: &serde_json::Value, found: &serde_json::Value, known_ids: &[String]) -> Result<Vec<serde_json::Value>, LlmError> {
    let text = complete(cfg, security::SYSTEM_PROMPT, &security::user_message(inventory, found)).await?;
    security::parse_alerts(&text, known_ids)
}

/// Approfondimento di un componente. Cerca sul web solo con Anthropic (strumento lato
/// server) e con la CLI di Claude (`WebSearch`); gli altri rispondono con `web: false`.
pub async fn research(cfg: &ProviderConfig, input: &ResearchInput, at: u64) -> Result<Research, LlmError> {
    let (text, web, model) = match cfg.kind {
        ProviderKind::Anthropic | ProviderKind::ClaudeCli => search(cfg, research::SYSTEM_PROMPT, &research::user_message(input, true)).await?,
        ProviderKind::Local | ProviderKind::OpenAi => {
            let default = if cfg.kind == ProviderKind::Local { ollama::OLLAMA_SUGGESTED_MODEL } else { "" };
            let text = complete(cfg, research::SYSTEM_PROMPT, &research::user_message(input, false)).await?;
            (text, false, or_default(&cfg.model, default).to_owned())
        }
    };
    research::parse(&text, web, &model, at)
}

/// Chiamata con ricerca web: testo, se ha cercato davvero, modello usato.
async fn search(cfg: &ProviderConfig, system: &str, user: &str) -> Result<(String, bool, String), LlmError> {
    if !cfg.cloud_consent {
        return Err(LlmError::ConsentRequired);
    }
    let call = async {
        if cfg.kind == ProviderKind::Anthropic {
            let key = cfg.api_key.as_deref().filter(|k| !k.trim().is_empty()).ok_or(LlmError::SecretUnavailable)?;
            let base = http::parse_cloud_base_url(ANTHROPIC_BASE_URL)?;
            let model = or_default(&cfg.model, ANTHROPIC_DEFAULT_MODEL);
            let (text, web) = http::anthropic_search(&http::build_client()?, &base, key, model, system, user, cfg.effort).await?;
            Ok((text, web, model.to_owned()))
        } else {
            let (program, model) = cli_program(cfg)?;
            let (text, web) = cli::run(&program, &cfg.cli_workdir, model, cfg.effort, system, user, true).await?;
            Ok((text, web, model.to_owned()))
        }
    };
    bounded(cfg, SEARCH_TIMEOUT, call).await
}

/// Eseguibile e modello della CLI di Claude.
fn cli_program(cfg: &ProviderConfig) -> Result<(PathBuf, &str), LlmError> {
    let model = or_default(&cfg.model, CLI_DEFAULT_MODEL);
    if !cli::valid_cli_model(model) {
        return Err(LlmError::InvalidConfig { reason: "nome del modello non valido" });
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from);
    let program = resolve_cli_program(std::env::var_os("PATH").as_deref(), home.as_deref()).ok_or(LlmError::CliNotFound)?;
    Ok((program, model))
}

/// Risposta Markdown alla conversazione; `context` viene da [`chat::context_block`].
pub async fn chat(cfg: &ProviderConfig, context: &str, messages: &[ChatMessage]) -> Result<String, LlmError> {
    let history = chat::cap_history(messages)?;
    if cfg.kind == ProviderKind::ClaudeCli {
        return complete(cfg, chat::SYSTEM_PROMPT, &chat::cli_prompt(context, &history)).await;
    }
    complete_messages(cfg, &chat::system_prompt(context), &history).await
}

/// Suggerisce un comando per la richiesta nel contesto dato.
pub async fn suggest(cfg: &ProviderConfig, ctx: &Context) -> Result<Suggestion, LlmError> {
    let user = assist::user_message(ctx)?;
    let text = complete(cfg, assist::SYSTEM_PROMPT, &user).await?;
    assist::parse_suggestion(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_without_search_answers_web_false() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0; 4096];
            while !String::from_utf8_lossy(&req).contains("Componente:") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0);
                req.extend_from_slice(&buf[..n]);
            }
            let body = serde_json::json!({"choices":[{"message":{"content":"{\"summary\":\"ok\",\"web\":true}"}}]}).to_string();
            write!(s, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let cfg = ProviderConfig { kind: ProviderKind::Local, model: "m".into(), effort: None, base_url: url, api_key: None, cloud_consent: false, cli_workdir: PathBuf::new() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let r = rt.block_on(research(&cfg, &ResearchInput::default(), 1)).unwrap();
        server.join().unwrap();
        assert_eq!((r.web, r.model.as_str(), r.summary.as_str()), (false, "m", "ok"));
    }

    fn cfg(kind: ProviderKind) -> ProviderConfig {
        ProviderConfig {
            kind,
            model: String::new(),
            effort: None,
            base_url: String::new(),
            api_key: Some("sk-segreta".into()),
            cloud_consent: false,
            cli_workdir: std::env::temp_dir(),
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    #[test]
    fn cloud_without_consent_is_refused_before_any_call() {
        for k in [ProviderKind::Anthropic, ProviderKind::OpenAi, ProviderKind::ClaudeCli] {
            assert_eq!(block_on(complete(&cfg(k), "s", "u")), Err(LlmError::ConsentRequired));
        }
    }

    #[test]
    fn local_rejects_non_loopback() {
        let mut c = cfg(ProviderKind::Local);
        c.base_url = "http://10.0.0.5:11434/v1".into();
        assert!(matches!(block_on(complete(&c, "s", "u")), Err(LlmError::InvalidConfig { .. })));
    }

    #[test]
    fn debug_hides_api_key() {
        assert!(!format!("{:?}", cfg(ProviderKind::OpenAi)).contains("sk-segreta"));
    }

    #[test]
    fn effort_is_a_closed_set_checked_against_provider_and_model() {
        assert_eq!(Effort::from_id("xhigh"), Some(Effort::XHigh));
        assert_eq!(Effort::from_id("max --dangerously-skip-permissions"), None);
        let ok = |e: Effort, k, m| e.check(k, m).is_ok();
        assert!(ok(Effort::High, ProviderKind::Local, "gpt-oss:20b") && !ok(Effort::Max, ProviderKind::Local, "gpt-oss:20b"));
        assert!(ok(Effort::Max, ProviderKind::ClaudeCli, "haiku") && ok(Effort::XHigh, ProviderKind::Anthropic, "claude-opus-5-5"));
        assert!(!ok(Effort::Low, ProviderKind::Anthropic, "claude-haiku-4-5") && !ok(Effort::XHigh, ProviderKind::ClaudeCli, "claude-sonnet-4-6"));
    }

    /// Un server che risponde 400: con la precisione impostata l'errore la nomina.
    #[test]
    fn rejected_effort_is_explained() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = cfg(ProviderKind::Local);
        c.base_url = format!("http://{}/v1", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in listener.incoming().take(2) {
                use std::io::{Read, Write};
                let mut s = s.unwrap();
                let _ = s.read(&mut [0; 4096]);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        assert_eq!(block_on(complete(&c, "s", "u")), Err(LlmError::Http { status: 400 }));
        c.effort = Some(Effort::Low);
        assert_eq!(block_on(complete(&c, "s", "u")), Err(LlmError::EffortRejected { status: 400 }));
    }

    #[test]
    fn provider_ids() {
        assert_eq!(ProviderKind::from_id("claude_cli"), Some(ProviderKind::ClaudeCli));
        assert_eq!(ProviderKind::from_id(""), None);
        assert!(!ProviderKind::Local.is_cloud());
    }
}
