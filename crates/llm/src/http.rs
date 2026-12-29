//! Trasporto HTTP comune, validazione delle base URL e i due protocolli usati:
//! OpenAI-compatible (`/chat/completions`) e Anthropic Messages (`/messages`).
//! Portato da aiProjectIdea `crates/llm` (`openai_compat.rs`, `anthropic.rs`).

use std::sync::Arc;
use std::time::Duration;

use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use url::Url;

use crate::chat::ChatMessage;
use crate::Effort;
use crate::error::LlmError;

/// Limite al body di risposta letto in memoria.
pub(crate) const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Massimo di token generati: basta per la mappa o per gli alert di un server grande
/// (con 4096 le risposte lunghe venivano troncate e il JSON non era più valido).
const MAX_TOKENS: u32 = 8192;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const ANTHROPIC_API_VERSION: &str = "2026-10-21";

/// rustls con provider `ring` e verifica dei certificati tramite l'archivio del
/// sistema operativo (su Windows, CryptoAPI). Nessun provider di processo.
fn tls_config() -> Result<rustls::ClientConfig, LlmError> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let invalid = |_| LlmError::InvalidConfig { reason: "configurazione TLS non inizializzabile" };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(invalid)?
        .with_platform_verifier()
        .map_err(invalid)?
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Client con difese di base: niente proxy di sistema (il traffico verso
/// localhost non deve passare da un proxy), niente redirect (un server non può
/// rimandare la richiesta, con le credenziali, altrove), connect timeout breve.
pub(crate) fn build_client() -> Result<reqwest::Client, LlmError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .tls_backend_preconfigured(tls_config()?)
        .build()
        .map_err(|_| LlmError::InvalidConfig { reason: "client HTTP non inizializzabile" })
}

/// `true` se `raw` è una base URL valida su loopback (`127.0.0.0/8`, `::1`, `localhost`).
pub fn is_loopback_base_url(raw: &str) -> bool {
    parse_base_url(raw).is_ok_and(|u| is_loopback(&u))
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Base URL comune: http/https, niente credenziali, query né frammento.
pub(crate) fn parse_base_url(raw: &str) -> Result<Url, LlmError> {
    let url = Url::parse(raw.trim()).map_err(|_| LlmError::InvalidConfig { reason: "base URL non valida" })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(LlmError::InvalidConfig { reason: "schema della base URL diverso da http/https" });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(LlmError::InvalidConfig { reason: "la base URL non deve contenere credenziali" });
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(LlmError::InvalidConfig { reason: "la base URL non deve contenere query o frammenti" });
    }
    Ok(url)
}

/// Base URL del server locale: solo loopback.
pub(crate) fn parse_local_base_url(raw: &str) -> Result<Url, LlmError> {
    let url = parse_base_url(raw)?;
    if !is_loopback(&url) {
        return Err(LlmError::InvalidConfig { reason: "il server locale deve essere su 127.0.0.1, ::1 o localhost" });
    }
    Ok(url)
}

/// Base URL di un provider cloud: `https`, oppure `http` solo su loopback.
pub(crate) fn parse_cloud_base_url(raw: &str) -> Result<Url, LlmError> {
    let url = parse_base_url(raw)?;
    if url.scheme() != "https" && !is_loopback(&url) {
        return Err(LlmError::InvalidConfig { reason: "un provider remoto richiede https" });
    }
    Ok(url)
}

pub(crate) fn endpoint(base: &Url, path: &str) -> Result<Url, LlmError> {
    let joined = format!("{}/{path}", base.as_str().trim_end_matches('/'));
    Url::parse(&joined).map_err(|_| LlmError::InvalidConfig { reason: "endpoint non valido" })
}

/// Header con un segreto, marcato sensibile (escluso dal `Debug` di reqwest).
fn sensitive_header(value: &str) -> Result<HeaderValue, LlmError> {
    let mut value = HeaderValue::from_str(value).map_err(|_| LlmError::SecretUnavailable)?;
    value.set_sensitive(true);
    Ok(value)
}

async fn read_capped(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, LlmError> {
    if response.content_length().is_some_and(|len| len > limit as u64) {
        return Err(LlmError::ResponseTooLarge { limit });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| LlmError::from_reqwest(&e))? {
        if buf.len() + chunk.len() > limit {
            return Err(LlmError::ResponseTooLarge { limit });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Invia e legge il body con limite. Su stato non 2xx il body non si legge
/// (potrebbe riecheggiare la richiesta).
pub(crate) async fn send(builder: reqwest::RequestBuilder) -> Result<Vec<u8>, LlmError> {
    send_up_to(builder, MAX_RESPONSE_BYTES).await
}

async fn send_up_to(builder: reqwest::RequestBuilder, limit: usize) -> Result<Vec<u8>, LlmError> {
    let response = builder.send().await.map_err(|e| LlmError::from_reqwest(&e))?;
    let status = response.status();
    if !status.is_success() {
        return Err(LlmError::from_status(status.as_u16()));
    }
    read_capped(response, limit).await
}

/// Senza questo controllo una risposta tagliata arriva come "JSON non valido" del modello.
const TRUNCATED: &str = "risposta troncata al limite di token: riprova o usa un modello con più contesto";

fn bad(reason: &'static str) -> LlmError {
    LlmError::InvalidResponse { reason }
}

/// Il ragionamento consuma lo stesso limite della risposta: ai livelli alti serve più spazio.
fn max_tokens(effort: Option<Effort>) -> u32 {
    if effort.is_some_and(Effort::is_slow) { MAX_TOKENS * 4 } else { MAX_TOKENS }
}

/// Body di `/chat/completions`: è esattamente ciò che lascia il dispositivo.
/// OpenAI vuole `max_completion_tokens` (i modelli di ragionamento rifiutano
/// `max_tokens`); i server compatibili conoscono solo `max_tokens`.
pub(crate) fn chat_body(model: &str, system: &str, messages: &[ChatMessage], effort: Option<Effort>, openai: bool) -> Value {
    let mut all = vec![json!({ "role": "system", "content": system })];
    all.extend(messages.iter().map(|m| json!(m)));
    let mut body = json!({
        "model": model,
        "messages": all,
        "stream": false,
    });
    body[if openai { "max_completion_tokens" } else { "max_tokens" }] = json!(max_tokens(effort));
    if let Some(e) = effort {
        body["reasoning_effort"] = json!(e.as_str());
    }
    body
}

/// Chat completion OpenAI-compatible; restituisce il testo dell'assistente.
pub(crate) async fn chat_completion(
    client: &reqwest::Client,
    base: &Url,
    api_key: Option<&str>,
    model: &str,
    system: &str,
    messages: &[ChatMessage],
    effort: Option<Effort>,
) -> Result<String, LlmError> {
    let body = chat_body(model, system, messages, effort, base.host_str() == Some("api.openai.com"));
    let mut req = client.post(endpoint(base, "chat/completions")?).json(&body);
    if let Some(key) = api_key {
        req = req.header(reqwest::header::AUTHORIZATION, sensitive_header(&format!("Bearer {key}"))?);
    }
    let v: Value = serde_json::from_slice(&send(req).await?).map_err(|_| bad("JSON non valido"))?;
    if v["choices"][0]["finish_reason"] == "length" {
        return Err(bad(TRUNCATED));
    }
    v["choices"][0]["message"]["content"].as_str().map(str::to_owned).ok_or(bad("testo mancante"))
}

/// Body di Anthropic `/messages`.
pub(crate) fn messages_body(model: &str, system: &str, messages: &[ChatMessage], effort: Option<Effort>) -> Value {
    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens(effort),
        "system": system,
        "messages": messages,
    });
    if let Some(e) = effort {
        body["output_config"] = json!({ "effort": e.as_str() });
    }
    body
}

/// API Messages di Anthropic; restituisce il testo concatenato dei blocchi `text`.
pub(crate) async fn anthropic_message(
    client: &reqwest::Client,
    base: &Url,
    api_key: &str,
    model: &str,
    system: &str,
    messages: &[ChatMessage],
    effort: Option<Effort>,
) -> Result<String, LlmError> {
    let req = client
        .post(endpoint(base, "messages")?)
        .header("x-api-key", sensitive_header(api_key)?)
        .header("anthropic-version", ANTHROPIC_API_VERSION)
        .json(&messages_body(model, system, messages, effort));
    let v: Value = serde_json::from_slice(&send(req).await?).map_err(|_| bad("JSON non valido"))?;
    if v["stop_reason"] == "max_tokens" {
        return Err(bad(TRUNCATED));
    }
    let text: String = v["content"]
        .as_array()
        .ok_or(bad("contenuto mancante"))?
        .iter()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    if text.is_empty() { Err(bad("testo mancante")) } else { Ok(text) }
}

/// Con la ricerca web i risultati tornano nella risposta (cifrati): serve un limite più alto.
const MAX_SEARCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Riprese di un turno messo in pausa dal server (`pause_turn`).
const MAX_PAUSES: usize = 4;

/// Body di `/messages` con lo strumento di ricerca web lato server. La variante base
/// (`web_search_20250305`) vale per ogni modello; quelle con filtro dinamico no.
pub(crate) fn search_body(model: &str, system: &str, messages: &[Value], effort: Option<Effort>) -> Value {
    let mut body = json!({
        "model": model,
        "max_tokens": max_tokens(effort),
        "system": system,
        "messages": messages,
        "tools": [{ "type": "web_search_20250305", "name": "web_search", "max_uses": 5 }],
    });
    if let Some(e) = effort {
        body["output_config"] = json!({ "effort": e.as_str() });
    }
    body
}

/// Aggiunge a `text` il testo di una risposta; `true` se contiene risultati di ricerca
/// (un errore dello strumento ha `content` a oggetto, non a elenco).
fn search_turn(v: &Value, text: &mut String) -> Result<bool, LlmError> {
    match v["stop_reason"].as_str() {
        Some("max_tokens") => return Err(bad(TRUNCATED)),
        Some("refusal") => return Err(bad("il modello ha rifiutato la richiesta")),
        _ => {}
    }
    let blocks = v["content"].as_array().ok_or(bad("contenuto mancante"))?;
    text.extend(blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()));
    Ok(blocks.iter().any(|b| b["type"] == "web_search_tool_result" && b["content"].is_array()))
}

/// Messaggio singolo con ricerca web; restituisce testo e se ha cercato davvero.
pub(crate) async fn anthropic_search(client: &reqwest::Client, base: &Url, api_key: &str, model: &str, system: &str, user: &str, effort: Option<Effort>) -> Result<(String, bool), LlmError> {
    let mut messages = vec![json!({ "role": "user", "content": user })];
    let (mut text, mut web) = (String::new(), false);
    for _ in 0..=MAX_PAUSES {
        let req = client
            .post(endpoint(base, "messages")?)
            .header("x-api-key", sensitive_header(api_key)?)
            .header("anthropic-version", ANTHROPIC_API_VERSION)
            .json(&search_body(model, system, &messages, effort));
        let v: Value = serde_json::from_slice(&send_up_to(req, MAX_SEARCH_RESPONSE_BYTES).await?).map_err(|_| bad("JSON non valido"))?;
        web |= search_turn(&v, &mut text)?;
        if v["stop_reason"] != "pause_turn" {
            return if text.is_empty() { Err(bad("testo mancante")) } else { Ok((text, web)) };
        }
        messages.push(json!({ "role": "assistant", "content": v["content"] }));
    }
    Err(bad("ricerca web non conclusa"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_request_and_response() {
        let b = search_body("m", "s", &[], None);
        assert!(b.get("output_config").is_none());
        let high = search_body("m", "s", &[], Some(Effort::High));
        assert_eq!((&high["output_config"]["effort"], &high["max_tokens"]), (&json!("high"), &json!(MAX_TOKENS * 4)));
        assert_eq!(b["tools"][0]["type"], "web_search_20250305");
        let mut t = String::new();
        let found = json!({"stop_reason":"end_turn","content":[{"type":"thinking","thinking":"x"},{"type":"web_search_tool_result","content":[]},{"type":"text","text":"a"},{"type":"text","text":"b"}]});
        assert!(search_turn(&found, &mut t).unwrap());
        assert_eq!(t, "ab");
        let failed = json!({"stop_reason":"end_turn","content":[{"type":"web_search_tool_result","content":{"type":"web_search_tool_result_error","error_code":"unavailable"}}]});
        assert!(!search_turn(&failed, &mut t).unwrap());
        assert!(search_turn(&json!({"stop_reason":"refusal","content":[]}), &mut t).is_err());
    }

    #[test]
    fn loopback_validation() {
        for ok in ["http://127.0.0.1:11434/v1", "http://localhost:1234/v1", "http://[::1]:8080", "http://127.5.0.1"] {
            assert!(is_loopback_base_url(ok), "{ok}");
            assert!(parse_local_base_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://192.168.1.10:11434/v1",
            "http://example.com/v1",
            "http://localhost.evil.com/v1",
            "http://127.0.0.1.nip.io/v1",
            "http://user:pw@127.0.0.1/v1",
            "file:///etc/passwd",
            "http://127.0.0.1/v1?x=1",
            "non un url",
        ] {
            assert!(!is_loopback_base_url(bad), "{bad}");
            assert!(parse_local_base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn cloud_requires_https_except_loopback() {
        assert!(parse_cloud_base_url("https://api.openai.com/v1").is_ok());
        assert!(parse_cloud_base_url("http://127.0.0.1:8080/v1").is_ok());
        assert!(parse_cloud_base_url("http://api.example.com/v1").is_err());
    }

    #[test]
    fn bodies_contain_only_prompt_and_model() {
        let usr = [ChatMessage::user("usr")];
        let b = chat_body("m", "sys", &usr, None, false);
        assert_eq!(b["max_tokens"], MAX_TOKENS);
        assert_eq!(b["messages"][1], json!({"role": "user", "content": "usr"}));
        let a = messages_body("m", "sys", &usr, None);
        assert_eq!(a["system"], "sys");
        assert_eq!(a["messages"].as_array().unwrap().len(), 1);
        assert!(b.get("reasoning_effort").is_none() && a.get("output_config").is_none());
    }

    #[test]
    fn effort_goes_in_the_field_of_each_protocol() {
        let usr = [ChatMessage::user("usr")];
        let b = chat_body("m", "sys", &usr, Some(Effort::Low), true);
        assert_eq!((&b["reasoning_effort"], &b["max_completion_tokens"]), (&json!("low"), &json!(MAX_TOKENS)));
        let a = messages_body("m", "sys", &usr, Some(Effort::Max));
        assert_eq!((&a["output_config"], &a["max_tokens"]), (&json!({ "effort": "max" }), &json!(MAX_TOKENS * 4)));
    }

    #[test]
    fn endpoint_joins_without_double_slash() {
        let base = Url::parse("http://127.0.0.1:11434/v1/").unwrap();
        assert_eq!(endpoint(&base, "models").unwrap().as_str(), "http://127.0.0.1:11434/v1/models");
    }
}
