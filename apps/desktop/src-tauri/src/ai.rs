//! Assistente AI per i comandi del terminale (`crates/llm`).
//!
//! Al provider va solo la richiesta, il tipo di shell, l'OS e la cartella
//! corrente: mai output del terminale né valori del vault. Le chiavi API stanno
//! cifrate in `VaultData::ai_keys` e non tornano mai all'interfaccia.

use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use termadv_llm::{Context, ProviderConfig, ProviderKind, Suggestion, ollama};

use crate::{AppState, Res, err, with_vault};

/// Configurazione della chiamata letta dal vault (che resta bloccato fuori
/// dall'`await`). Fallisce se il vault è bloccato o l'assistente è spento.
fn config(app: &AppHandle, state: &AppState) -> Res<ProviderConfig> {
    let workdir = app.path().app_local_data_dir().map_err(err)?.join("claude-cli");
    with_vault(state, |v| {
        let ai = &v.data.settings.ai;
        let kind = ProviderKind::from_id(&ai.provider)
            .ok_or_else(|| termadv_vault::Error::Invalid("assistente AI non configurato (Impostazioni)".into()))?;
        let api_key = match kind {
            ProviderKind::Anthropic => Some(v.data.ai_keys.anthropic.clone()),
            ProviderKind::OpenAi => Some(v.data.ai_keys.openai.clone()).filter(|k| !k.is_empty()),
            _ => None,
        };
        Ok(ProviderConfig {
            kind,
            model: ai.model.clone(),
            base_url: ai.base_url.clone(),
            api_key,
            cloud_consent: ai.cloud_consent == ai.provider,
            cli_workdir: workdir,
        })
    })
}

#[tauri::command]
pub async fn ai_suggest(app: AppHandle, state: State<'_, AppState>, shell: String, os: String, cwd: Option<String>, request: String) -> Res<Suggestion> {
    let cfg = config(&app, &state)?;
    // shell locale: l'OS è quello della macchina; per SSH lo dice il chiamante (o resta ignoto)
    let os = if os.trim().is_empty() && !shell.starts_with("ssh") { std::env::consts::OS.to_owned() } else { os };
    termadv_llm::suggest(&cfg, &Context { shell, os, cwd, request }).await.map_err(err)
}

/// Prova la configurazione salvata con una richiesta fissa e innocua.
#[tauri::command]
pub async fn ai_test(app: AppHandle, state: State<'_, AppState>) -> Res<Suggestion> {
    let cfg = config(&app, &state)?;
    let shell = if cfg!(windows) { "pwsh" } else { "default" };
    let ctx = Context { shell: shell.into(), os: std::env::consts::OS.into(), cwd: None, request: "elenca i file della cartella corrente".into() };
    termadv_llm::suggest(&cfg, &ctx).await.map_err(err)
}

#[derive(Serialize)]
pub struct AiKeysStatus {
    anthropic: bool,
    openai: bool,
}

/// Solo se le chiavi sono impostate, mai il loro valore.
#[tauri::command]
pub fn ai_keys_status(state: State<AppState>) -> Res<AiKeysStatus> {
    with_vault(&state, |v| Ok(AiKeysStatus { anthropic: !v.data.ai_keys.anthropic.is_empty(), openai: !v.data.ai_keys.openai.is_empty() }))
}

/// Salva (o con `key` vuota cancella) la chiave API di `provider`.
#[tauri::command]
pub fn ai_key_set(state: State<AppState>, provider: String, key: String) -> Res<()> {
    with_vault(&state, |v| {
        let slot = match provider.as_str() {
            "anthropic" => &mut v.data.ai_keys.anthropic,
            "openai" => &mut v.data.ai_keys.openai,
            _ => return Err(termadv_vault::Error::Invalid("provider senza chiave API".into())),
        };
        *slot = key.trim().to_owned();
        v.save()
    })
}

/// Modelli installati in Ollama su 127.0.0.1:11434; errore se Ollama non risponde.
#[tauri::command]
pub async fn ollama_models() -> Res<Vec<String>> {
    ollama::list_models().await.map_err(err)
}

/// Scarica un modello in Ollama riportando l'avanzamento su `on_progress`.
#[tauri::command]
pub async fn ollama_pull(model: String, on_progress: Channel<ollama::PullProgress>) -> Res<()> {
    ollama::pull(&model, |p| {
        let _ = on_progress.send(p);
    })
    .await
    .map_err(err)
}
