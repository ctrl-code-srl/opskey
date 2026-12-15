//! Gestione dei modelli di Ollama sull'indirizzo fisso `127.0.0.1:11434`:
//! elenco (`GET /api/tags`) e download (`POST /api/pull`, NDJSON di avanzamento).

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::error::LlmError;
use crate::http;

pub const OLLAMA_API: &str = "http://127.0.0.1:11434/api";
/// Modello piccolo proposto per i comandi.
pub const OLLAMA_SUGGESTED_MODEL: &str = "qwen2.5-coder:1.5b";
/// Senza alcun avanzamento per questo tempo, il download si considera bloccato.
const PULL_IDLE: Duration = Duration::from_secs(120);
const MAX_LINE: usize = 64 * 1024;

/// Nome di modello accettabile per `/api/pull` (es. `qwen2.5-coder:1.5b`, `library/x:tag`).
pub fn valid_model_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-' | '/'))
}

/// Modelli installati. `Unreachable` se Ollama non è in esecuzione.
pub async fn list_models() -> Result<Vec<String>, LlmError> {
    let client = http::build_client()?;
    let req = client.get(format!("{OLLAMA_API}/tags")).timeout(Duration::from_secs(10));
    let v: Value = serde_json::from_slice(&http::send(req).await?)
        .map_err(|_| LlmError::InvalidResponse { reason: "JSON di /api/tags non valido" })?;
    Ok(v["models"]
        .as_array()
        .map(|a| a.iter().filter_map(|m| m["name"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct PullProgress {
    pub status: String,
    pub total: u64,
    pub completed: u64,
}

/// Scarica `model`, chiamando `on_progress` a ogni riga di stato di Ollama.
pub async fn pull(model: &str, mut on_progress: impl FnMut(PullProgress)) -> Result<(), LlmError> {
    if !valid_model_name(model) {
        return Err(LlmError::InvalidRequest { reason: "nome del modello non valido" });
    }
    let client = http::build_client()?;
    let req = client.post(format!("{OLLAMA_API}/pull")).json(&serde_json::json!({ "model": model, "stream": true }));
    let mut resp = req.send().await.map_err(|e| LlmError::from_reqwest(&e))?;
    if !resp.status().is_success() {
        return Err(LlmError::from_status(resp.status().as_u16()));
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let chunk = tokio::time::timeout(PULL_IDLE, resp.chunk())
            .await
            .map_err(|_| LlmError::Timeout { after: PULL_IDLE })?
            .map_err(|e| LlmError::from_reqwest(&e))?;
        let Some(chunk) = chunk else { break };
        buf.extend_from_slice(&chunk);
        while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl).collect();
            if let Some(p) = parse_pull_line(&line)? {
                on_progress(p);
            }
        }
        if buf.len() > MAX_LINE {
            return Err(LlmError::ResponseTooLarge { limit: MAX_LINE });
        }
    }
    if let Some(p) = parse_pull_line(&buf)? {
        on_progress(p);
    }
    Ok(())
}

/// Una riga NDJSON di `/api/pull`; `{"error": ..}` interrompe il download.
fn parse_pull_line(line: &[u8]) -> Result<Option<PullProgress>, LlmError> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let v: Value = serde_json::from_slice(line).map_err(|_| LlmError::InvalidResponse { reason: "avanzamento di /api/pull non valido" })?;
    if v.get("error").is_some() {
        // il testo di Ollama può essere arbitrario: si riporta un errore generico
        return Err(LlmError::InvalidResponse { reason: "Ollama ha rifiutato il download (nome del modello inesistente?)" });
    }
    Ok(Some(PullProgress {
        status: v["status"].as_str().unwrap_or_default().chars().take(200).collect(),
        total: v["total"].as_u64().unwrap_or(0),
        completed: v["completed"].as_u64().unwrap_or(0),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names() {
        assert!(valid_model_name(OLLAMA_SUGGESTED_MODEL));
        assert!(valid_model_name("hf.co/user/model:Q4_K_M"));
        assert!(!valid_model_name(""));
        assert!(!valid_model_name("../x"));
        assert!(!valid_model_name("a b"));
    }

    #[test]
    fn pull_lines() {
        let p = parse_pull_line(br#"{"status":"pulling abc","digest":"sha256:x","total":100,"completed":40}"#).unwrap().unwrap();
        assert_eq!((p.total, p.completed), (100, 40));
        assert!(parse_pull_line(b"\n").unwrap().is_none());
        assert!(parse_pull_line(br#"{"error":"pull model manifest: file does not exist"}"#).is_err());
    }
}
