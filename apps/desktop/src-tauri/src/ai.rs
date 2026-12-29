//! Assistente AI per i comandi del terminale (`crates/llm`).
//!
//! Al provider va solo la richiesta, il tipo di shell, l'OS e la cartella
//! corrente: mai output del terminale né valori del vault. Le chiavi API stanno
//! cifrate in `VaultData::ai_keys` e non tornano mai all'interfaccia.
//!
//! Eccezione esplicita: [`ai_map`] e [`security_review`] inviano l'inventario ripulito di una scansione
//! (nomi, versioni, porte, immagini; host e indirizzi solo se richiesto),
//! dopo conferma dell'utente nell'interfaccia per i provider cloud. Lo stesso vale per
//! [`ai_chat`] con l'output del terminale o l'inventario: solo su opt-in per messaggio.
//! [`component_research`] manda i soli campi di [`ResearchInput`], mostrati prima della conferma.
//!
//! Con l'accesso completo ([`ai_full_access_set`], spento di norma, solo CLI `claude`) la chat
//! usa gli strumenti di Claude Code su questo computer; le altre funzioni restano senza.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};
use tauri::ipc::Channel;
use tauri::{AppHandle, Emitter, Manager, Runtime, State, WebviewWindow};
use opskey_llm::{ChatMessage, Context, Effort, ProviderConfig, ProviderKind, Research, ResearchInput, Suggestion, ollama};
use opskey_secscan::component::{Cves, sheet};
use opskey_secscan::lifecycle::Lifecycle;
use opskey_vault::{Alert, AlertCategory, SecurityRegister, ServerInventory};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tokio::sync::oneshot;

use crate::{AppState, Res, err, last_scan, secdata, with_vault};

/// A cosa serve la chiamata: modello e precisione sono distinti nelle impostazioni.
#[derive(Clone, Copy)]
enum Purpose {
    /// Chat, mappa, revisione di sicurezza.
    Agent,
    Suggest,
}

/// Modello e precisione per lo scopo dato. Una precisione sconosciuta è un errore, non si ignora.
fn model_and_effort(ai: &opskey_vault::AiSettings, purpose: Purpose) -> Result<(String, Option<Effort>), opskey_vault::Error> {
    let (model, effort) = match purpose {
        Purpose::Agent => (&ai.model, &ai.effort),
        Purpose::Suggest if ai.suggest_model.trim().is_empty() => (&ai.model, &ai.suggest_effort),
        Purpose::Suggest => (&ai.suggest_model, &ai.suggest_effort),
    };
    let effort = match effort.as_str() {
        "" => None,
        id => Some(Effort::from_id(id).ok_or_else(|| opskey_vault::Error::Invalid("precisione dell'assistente non valida (Impostazioni)".into()))?),
    };
    Ok((model.clone(), effort))
}

/// Controllo al salvataggio delle impostazioni.
pub fn check_settings(ai: &opskey_vault::AiSettings) -> Result<(), opskey_vault::Error> {
    [Purpose::Agent, Purpose::Suggest].into_iter().try_for_each(|p| model_and_effort(ai, p).map(drop))
}

/// Configurazione della chiamata letta dal vault (che resta bloccato fuori
/// dall'`await`). Fallisce se il vault è bloccato o l'assistente è spento.
fn config(app: &AppHandle, state: &AppState, purpose: Purpose) -> Res<ProviderConfig> {
    let workdir = app.path().app_local_data_dir().map_err(err)?.join("claude-cli");
    with_vault(state, |v| {
        let ai = &v.data.settings.ai;
        let kind = ProviderKind::from_id(&ai.provider)
            .ok_or_else(|| opskey_vault::Error::Invalid("assistente AI non configurato (Impostazioni)".into()))?;
        let api_key = match kind {
            ProviderKind::Anthropic => Some(v.data.ai_keys.anthropic.to_string()),
            ProviderKind::OpenAi => Some(v.data.ai_keys.openai.to_string()).filter(|k| !k.is_empty()),
            _ => None,
        };
        let (model, effort) = model_and_effort(ai, purpose)?;
        Ok(ProviderConfig {
            kind,
            model,
            effort,
            base_url: ai.base_url.clone(),
            api_key,
            cloud_consent: ai.cloud_consent == ai.provider,
            cli_workdir: workdir,
        })
    })
}

#[tauri::command]
pub async fn ai_suggest(app: AppHandle, state: State<'_, AppState>, shell: String, os: String, cwd: Option<String>, request: String) -> Res<Suggestion> {
    let cfg = config(&app, &state, Purpose::Suggest)?;
    // shell locale: l'OS è quello della macchina; per SSH lo dice il chiamante (o resta ignoto)
    let os = if os.trim().is_empty() && !shell.starts_with("ssh") { std::env::consts::OS.to_owned() } else { os };
    opskey_llm::suggest(&cfg, &Context { shell, os, cwd, request }).await.map_err(err)
}

/// Contesto opzionale di un messaggio della chat, scelto dall'utente.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct ChatContext {
    /// Id profilo, `ssh` o vuoto (scheda non terminale).
    shell: String,
    os: String,
    cwd: Option<String>,
    /// Id della sessione della scheda, per la cartella di lavoro dell'accesso completo.
    session: Option<String>,
    /// Cartella di lavoro mostrata all'utente ([`ai_chat_dir`]): se non è più quella non parte nulla.
    work_dir: Option<String>,
    /// Opt-in: ultime righe del terminale attivo.
    terminal_output: Option<String>,
    /// Opt-in: server della mappa attiva di cui includere inventario, alert e note.
    server_id: Option<String>,
    include_hosts: bool,
}

/// Inventario ripulito, alert (senza dettagli) e note della mappa di un server.
fn infra_context(v: &opskey_vault::Vault, item_id: &str, include_hosts: bool) -> Result<Value, opskey_vault::Error> {
    v.item(item_id)?.server.as_ref().ok_or(opskey_vault::Error::NotFound)?;
    let reg = v.register(item_id);
    let scan = reg.and_then(|r| r.scan.as_ref()).ok_or(opskey_vault::Error::Invalid("esegui prima una scansione".into()))?;
    // Titoli e note li scrive l'AI e possono contenere host e IP di precedenti elaborazioni con `include_hosts`.
    // Il resto del registro (motivazioni, verifiche) non va al modello.
    let alerts: Vec<Value> = reg.and_then(|r| r.security.as_ref()).iter().flat_map(|r| r.alerts.iter()).take(60)
        .map(|a| json!({ "severity": a.severity, "category": a.category, "title": include_hosts.then_some(&a.title), "component": a.component, "port": a.port, "cve": a.cve, "source": a.source }))
        .collect();
    Ok(json!({ "inventory": sanitized_inventory(&scan.inventory, include_hosts), "security_alerts": alerts, "map_notes": include_hosts.then_some(&scan.notes) }))
}

/// La chat e il suo accesso completo sono della finestra principale. Le capability non filtrano
/// i comandi dell'app: per le finestre dei terminali staccati (`term-*`) il rifiuto è qui.
pub(crate) fn main_only(label: &str) -> Res<()> {
    if label == "main" { Ok(()) } else { Err("funzione disponibile solo nella finestra principale".into()) }
}

const STOPPED: &str = "risposta interrotta";
/// Interruzioni in attesa della loro richiesta: ne basta una manciata, l'attesa è di un istante.
const MAX_EARLY_STOPS: usize = 32;

/// Risposte della chat in corso.
#[derive(Default)]
pub struct Chats {
    /// Rilasciare il mittente interrompe la risposta.
    running: HashMap<String, oneshot::Sender<()>>,
    /// Richieste interrotte prima di essere registrate: i comandi possono arrivare in altro ordine.
    early_stops: VecDeque<String>,
}

impl Chats {
    /// Registra una richiesta; `None` se è già stata interrotta.
    fn start(&mut self, id: &str) -> Option<oneshot::Receiver<()>> {
        if let Some(i) = self.early_stops.iter().position(|s| s == id) {
            self.early_stops.remove(i);
            return None;
        }
        let (stop, stopped) = oneshot::channel();
        self.running.insert(id.to_owned(), stop);
        Some(stopped)
    }

    fn end(&mut self, id: &str) {
        self.running.remove(id);
    }

    fn stop(&mut self, id: String) {
        if self.running.remove(&id).is_none() {
            self.early_stops.push_back(id);
            if self.early_stops.len() > MAX_EARLY_STOPS {
                self.early_stops.pop_front();
            }
        }
    }

    /// Interrompe tutte le risposte in corso.
    pub fn clear(&mut self) {
        self.running.clear();
    }
}

/// Risposta Markdown della chat. La storia vive solo nell'interfaccia (in memoria).
/// `request_id` serve a [`ai_chat_stop`]; `on_activity` riceve le azioni dell'accesso completo.
#[tauri::command]
pub async fn ai_chat(app: AppHandle, window: WebviewWindow, state: State<'_, AppState>, messages: Vec<ChatMessage>, context: ChatContext, request_id: String, on_activity: Channel<opskey_llm::Activity>) -> Res<String> {
    main_only(window.label())?;
    // registrata prima di leggere il vault: un blocco nel frattempo la interrompe comunque
    let stopped = state.chats.lock().unwrap().start(&request_id).ok_or(STOPPED)?;
    let reply = tokio::select! {
        biased;
        _ = stopped => Err(STOPPED.into()),
        r = chat_reply(&app, &state, messages, context, on_activity) => r,
    };
    state.chats.lock().unwrap().end(&request_id);
    reply
}

/// Interrompe una risposta: con l'accesso completo termina anche i processi avviati.
#[tauri::command]
pub fn ai_chat_stop(window: WebviewWindow, state: State<AppState>, request_id: String) -> Res<()> {
    main_only(window.label())?;
    state.chats.lock().unwrap().stop(request_id);
    Ok(())
}

/// Cartelle vietate all'agente: dati dell'app (vault, id del dispositivo) e kubeconfig temporanei.
fn denied_dirs<R: Runtime>(app: &AppHandle<R>) -> Res<[PathBuf; 2]> {
    Ok([app.path().app_data_dir().map_err(err)?, crate::kube::dir()])
}

/// Cartella dell'agente senza un terminale locale. Nella cache e non fra i dati: su Linux e macOS
/// `app_local_data_dir` è la cartella dati, che è vietata.
fn neutral_dir<R: Runtime>(app: &AppHandle<R>) -> Res<PathBuf> {
    Ok(app.path().app_cache_dir().map_err(err)?.join("claude-chat"))
}

fn is_denied(dir: &Path, denied: &[PathBuf]) -> bool {
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_owned());
    // il percorso reale di ciò che non esiste ancora non si conosce: si confronta anche com'è scritto
    denied.iter().any(|d| dir.starts_with(d) || real(dir).starts_with(real(d)))
}

/// Cartella di lavoro dell'accesso completo: quella del terminale locale `session`, o la neutra.
async fn work_dir(app: &AppHandle, state: &AppState, session: Option<&str>) -> Res<PathBuf> {
    let denied = denied_dirs(app)?;
    let source = session.and_then(|id| state.terms.lock().unwrap().get(id).and_then(|s| s.cwd_source()));
    if let Some(source) = source {
        if let Some(dir) = crate::term::resolve_cwd(source).await.filter(|d| !is_denied(d, &denied)) {
            return Ok(dir);
        }
    }
    let dir = neutral_dir(app)?;
    std::fs::create_dir_all(&dir).map_err(err)?;
    if is_denied(&dir, &denied) {
        return Err("la cartella di lavoro dell'assistente è dentro la cartella dati di OpsKey: apri un terminale locale altrove".into());
    }
    Ok(dir)
}

/// Cartella in cui lavorerebbe ora l'agente, da mostrare prima dell'invio.
#[tauri::command]
pub async fn ai_chat_dir(app: AppHandle, window: WebviewWindow, state: State<'_, AppState>, session: Option<String>) -> Res<String> {
    main_only(window.label())?;
    Ok(work_dir(&app, &state, session.as_deref()).await?.to_string_lossy().into_owned())
}

/// La cartella usata è quella che l'utente ha visto, o non parte nulla.
fn confirm_dir(shown: Option<&str>, dir: &Path) -> Res<()> {
    let now = dir.to_string_lossy();
    if shown == Some(&*now) { Ok(()) } else { Err(format!("la cartella di lavoro è cambiata: ora è «{now}». Controllala e riprova")) }
}

async fn chat_reply(app: &AppHandle, state: &AppState, messages: Vec<ChatMessage>, context: ChatContext, on_activity: Channel<opskey_llm::Activity>) -> Res<String> {
    let cfg = config(app, state, Purpose::Agent)?;
    let infra = match &context.server_id {
        Some(id) => Some(with_vault(state, |v| infra_context(v, id, context.include_hosts))?),
        None => None,
    };
    let os = if context.os.trim().is_empty() && !context.shell.is_empty() && !context.shell.starts_with("ssh") { std::env::consts::OS.to_owned() } else { context.os };
    let block = opskey_llm::chat::context_block(&context.shell, &os, context.cwd.as_deref(), context.terminal_output.as_deref(), infra.as_ref());
    if cfg.kind == ProviderKind::ClaudeCli && full_access_flag(app)?.exists() {
        let dir = work_dir(app, state, context.session.as_deref()).await?;
        confirm_dir(context.work_dir.as_deref(), &dir)?;
        let access = opskey_llm::FullAccess {
            cwd: &dir,
            denied_dirs: &denied_dirs(app)?,
            servers: &state.mcp_servers,
            idle: opskey_llm::IDLE_TIMEOUT,
        };
        return opskey_llm::chat_full_access(&cfg, &access, &block, &messages, |a| {
            let _ = on_activity.send(a);
        })
        .await
        .map_err(err);
    }
    opskey_llm::chat(&cfg, &block, &messages).await.map_err(err)
}

const FULL_ACCESS_RISKS: &str = "Nella chat Claude potrà usare, senza chiedere ogni volta, skill, sotto-agenti, comandi, file, web e i tuoi server MCP.\n\n\
• I comandi girano su questo computer con i tuoi permessi: possono leggere, modificare e cancellare i tuoi file.\n\
• Le azioni già fatte non si annullano: «Interrompi» ferma solo quelle successive.\n\
• Istruzioni nascoste in file, pagine web o output del terminale possono ingannare l'agente.\n\
• I server MCP agiscono sugli account collegati (posta, documenti, altri servizi).\n\
• Vault e kubeconfig temporanei sono vietati agli strumenti di file, ma uno script può aggirare il divieto.\n\n\
Le regole «deny» della tua configurazione di Claude restano valide. Vale solo per questo computer.";

/// L'attivazione è un file nella cartella dati *locale* e non nelle impostazioni del vault:
/// quelle seguono il vault (copia, sincronizzazione) e la attiverebbero su altri computer.
fn full_access_flag(app: &AppHandle) -> Res<PathBuf> {
    Ok(app.path().app_local_data_dir().map_err(err)?.join("ai-accesso-completo"))
}

fn set_flag(flag: &Path, on: bool) -> std::io::Result<()> {
    if on {
        flag.parent().map_or(Ok(()), std::fs::create_dir_all)?;
        return std::fs::write(flag, "");
    }
    match std::fs::remove_file(flag) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Accesso completo attivo su questo dispositivo (vale solo con il provider `claude_cli`).
#[tauri::command]
pub fn ai_full_access(app: AppHandle, window: WebviewWindow) -> Res<bool> {
    main_only(window.label())?;
    Ok(full_access_flag(&app)?.exists())
}

/// Attiva o spegne l'accesso completo; restituisce lo stato risultante. La conferma è qui e
/// non nell'interfaccia, che non ha un comando per saltarla. Spegnerlo interrompe le risposte in corso.
#[tauri::command]
pub async fn ai_full_access_set(app: AppHandle, window: WebviewWindow, state: State<'_, AppState>, on: bool) -> Res<bool> {
    main_only(window.label())?;
    let flag = full_access_flag(&app)?;
    if on {
        if config(&app, &state, Purpose::Agent)?.kind != ProviderKind::ClaudeCli {
            return Err("l'accesso completo richiede il provider «Claude con abbonamento»: salvalo e riprova".into());
        }
        let (tx, rx) = oneshot::channel();
        app.dialog()
            .message(FULL_ACCESS_RISKS)
            .title("Attivare l'accesso completo?")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom("Attiva".into(), "Annulla".into()))
            .parent(&window)
            .show(move |ok| {
                let _ = tx.send(ok);
            });
        if !rx.await.unwrap_or(false) {
            return Ok(flag.exists());
        }
        // il dialogo può restare aperto a lungo: non si attiva nulla a vault bloccato nel frattempo
        crate::require_unlocked(&state)?;
    }
    set_flag(&flag, on).map_err(err)?;
    if !on {
        state.chats.lock().unwrap().clear();
    }
    Ok(on)
}

/// Euristica locale dei comandi pericolosi (la stessa dell'assistente rapido).
#[tauri::command]
pub fn ai_command_dangerous(command: String) -> bool {
    opskey_llm::looks_dangerous(&command)
}

/// Inventario da inviare al modello: niente segreti (non ce ne sono
/// nell'inventario), hostname e indirizzi solo con `include_hosts`.
pub fn sanitized_inventory(inv: &opskey_vault::ServerInventory, include_hosts: bool) -> Value {
    let mut v = json!({
        "os": inv.os,
        "components": inv.components.iter().take(100).map(|c| json!({ "id": c.id, "name": c.name, "version": c.version, "kind": c.kind, "ports": c.ports })).collect::<Vec<_>>(),
        "containers": inv.containers.iter().take(100).map(|c| json!({ "id": c.id, "image": c.image, "ports": if include_hosts { c.ports.clone() } else { mask_ports(&c.ports) }, "compose_project": c.project })).collect::<Vec<_>>(),
        "listening_ports": inv.ports.iter().map(|p| json!({ "port": p.port, "process": p.process })).collect::<Vec<_>>(),
        "services": inv.services.iter().take(150).collect::<Vec<_>>(),
    });
    if include_hosts {
        v["hostname"] = json!(inv.hostname);
        v["addresses"] = json!(inv.addresses.iter().flat_map(|a| a.addrs.iter()).collect::<Vec<_>>());
    }
    v
}

/// Bind di una porta senza rivelare l'indirizzo: tutte le interfacce, loopback o specifico.
fn bind_class(addr: &str) -> &'static str {
    match addr {
        "0.0.0.0" | "::" | "*" | "" => "tutte le interfacce",
        a if a.starts_with("127.") || a == "::1" || a == "localhost" => "loopback",
        _ => "indirizzo specifico",
    }
}

/// `10.0.0.5:3306->3306/tcp` → `IP:3306->3306/tcp`; 0.0.0.0, :: e loopback restano.
fn mask_ports(ports: &str) -> String {
    ports
        .split(", ")
        .map(|p| match p.split_once("->").and_then(|(host, rest)| Some((host.rsplit_once(':')?, rest))) {
            Some(((addr, port), rest)) if bind_class(addr.trim_matches(['[', ']'])) == "indirizzo specifico" => format!("IP:{port}->{rest}"),
            _ => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Inventario per la revisione di sicurezza: quello della mappa più kernel,
/// bind delle porte (classificato, l'indirizzo solo con `include_hosts`) e risorse.
pub fn security_inventory(inv: &opskey_vault::ServerInventory, include_hosts: bool) -> Value {
    let mut v = sanitized_inventory(inv, include_hosts);
    v["kernel"] = json!(inv.kernel);
    v["listening_ports"] = json!(
        inv.ports
            .iter()
            .map(|p| json!({ "port": p.port, "process": p.process, "bind": if include_hosts { p.addr.as_str() } else { bind_class(&p.addr) } }))
            .collect::<Vec<_>>()
    );
    v["disks"] = json!(inv.disks.iter().map(|d| json!({ "mount": d.mount, "use_pct": d.use_pct })).collect::<Vec<_>>());
    v["memory"] = json!({ "total_mb": inv.mem_total_mb, "used_mb": inv.mem_used_mb });
    v
}

/// Riscontri delle regole da dire al modello. I titoli sono composti dalle regole con dati che
/// l'inventario ripulito contiene già (le regole sulle porte scattano solo sui bind jolly).
fn known_findings(rules: &[Alert]) -> Value {
    json!(rules.iter().map(|a| json!({ "id": a.id, "title": a.title, "category": a.category, "port": a.port, "component": a.component })).collect::<Vec<_>>())
}

/// L'alert AI dice la stessa cosa di quello della regola. Solo esposizione e versione: sono un
/// problema unico per porta o componente, mentre in config e hardening sullo stesso soggetto ce
/// ne stanno diversi (lì ci si affida al prompt). Un alert con CVE resta: le regole non ne hanno.
fn same_finding(rule: &Alert, ai: &Alert) -> bool {
    rule.category == ai.category
        && matches!(ai.category, AlertCategory::Exposure | AlertCategory::Version)
        && ai.cve.is_empty()
        && match (rule.port, ai.port) {
            (Some(a), Some(b)) => a == b,
            _ => rule.component.is_some() && rule.component == ai.component,
        }
}

const AI_NOTE: &str = "\nNota AI: ";

/// Regole più alert del modello senza doppioni. Titolo e rimedio di un doppione finiscono in coda
/// al rimedio della regola, così i consigli in più non si perdono.
pub fn merge_alerts(mut rules: Vec<Alert>, ai: impl IntoIterator<Item = Alert>) -> Vec<Alert> {
    let mut new = Vec::new();
    for a in ai {
        match rules.iter_mut().find(|r| same_finding(r, &a)) {
            Some(r) => r.remediation.push_str(&format!("{AI_NOTE}{}. {}", a.title.trim_end_matches('.'), a.remediation)),
            None => new.push(a),
        }
    }
    rules.extend(new);
    rules
}

/// Riporta sulle regole ricalcolate le note AI del report precedente.
pub fn keep_ai_notes(rules: &mut [Alert], previous: &[Alert]) {
    for r in rules {
        let noted = |p: &&Alert| p.id == r.id && p.remediation.strip_prefix(&r.remediation).is_some_and(|n| n.starts_with(AI_NOTE));
        if let Some(p) = previous.iter().find(noted) {
            r.remediation = p.remediation.clone();
        }
    }
}

/// Revisione AI dell'ultima scansione, su richiesta: salva il report con le regole locali più
/// gli alert del modello. In caso di errore resta salvato quello di `security_scan`.
#[tauri::command]
pub async fn security_review(app: AppHandle, state: State<'_, AppState>, item_id: String, include_hosts: bool) -> Res<opskey_vault::SecurityReport> {
    let cfg = config(&app, &state, Purpose::Agent)?;
    let scan = with_vault(&state, |v| crate::last_scan(v, &item_id))?;
    let inv = &scan.inventory;
    let known: Vec<String> = inv.components.iter().map(|c| c.id.clone()).chain(inv.containers.iter().map(|c| c.id.clone())).collect();
    let rules = opskey_secscan::engine::rule_alerts(inv, opskey_vault::now());
    let found = opskey_llm::security_review(&cfg, &security_inventory(inv, include_hosts), &known_findings(&rules), &known).await.map_err(err)?;
    let alerts = merge_alerts(rules, found.into_iter().filter_map(|a| serde_json::from_value::<Alert>(a).ok()));
    let provider_model = format!("{} {}", provider_label(&cfg), cfg.model).trim().to_string();
    let report = with_vault(&state, |v| {
        // la chiamata al modello è lunga: una revisione di un inventario superato non va salvata
        if crate::last_scan(v, &item_id)?.scanned_at != scan.scanned_at {
            return Err(opskey_vault::Error::Invalid("il server è stato riscansionato durante la revisione: rilanciala".into()));
        }
        v.set_server_security(&item_id, opskey_vault::SecurityReport { analyzed_at: 0, provider_model, alerts })?;
        Ok(v.register(&item_id).and_then(|r| r.security.clone()).unwrap_or_default())
    })?;
    let _ = app.emit("vault-changed", ());
    Ok(report)
}

fn provider_label(cfg: &ProviderConfig) -> &'static str {
    match cfg.kind {
        ProviderKind::Local => "locale",
        ProviderKind::Anthropic => "anthropic",
        ProviderKind::OpenAi => "openai",
        ProviderKind::ClaudeCli => "claude cli",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ai_duplicates_of_rules_are_merged() {
        // il caso reale: MySQL su 0.0.0.0 visto sia dalla regola sia dal modello
        let inv = opskey_vault::ServerInventory {
            ports: vec![opskey_vault::ListenPort { port: 3306, addr: "0.0.0.0".into(), process: "mysqld".into() }],
            components: vec![opskey_vault::Component { id: "mysql".into(), ports: vec![3306], ..Default::default() }],
            ..Default::default()
        };
        let rules = opskey_secscan::engine::rule_alerts(&inv, 0);
        let exposed = rules.iter().find(|a| a.port == Some(3306)).unwrap().id.clone();
        assert!(known_findings(&rules).to_string().contains(&exposed));
        let ai = |title: &str, category, port, component: Option<&str>| Alert { title: title.into(), category, port, component: component.map(Into::into), remediation: "Verifica che gli utenti non abbiano host '%'".into(), source: "ai".into(), ..Default::default() };
        let cve = Alert { cve: vec!["CVE-2021-2307".into()], ..ai("con CVE", AlertCategory::Exposure, Some(3306), Some("mysql")) };
        let n = rules.len();
        let merged = merge_alerts(rules.clone(), [
            ai("MySQL esposto su 0.0.0.0:3306", AlertCategory::Exposure, Some(3306), None),
            ai("senza porta", AlertCategory::Exposure, None, Some("mysql")),
            ai("altra porta", AlertCategory::Exposure, Some(33060), Some("mysql")),
            ai("utenti anonimi", AlertCategory::Config, Some(3306), Some("mysql")),
            cve,
        ]);
        let titles: Vec<&str> = merged[n..].iter().map(|a| a.title.as_str()).collect();
        assert_eq!(titles, ["altra porta", "utenti anonimi", "con CVE"]);
        let note = &merged.iter().find(|a| a.id == exposed).unwrap().remediation;
        assert!(note.contains("Nota AI: MySQL esposto") && note.contains("host '%'"));

        let mut again = rules;
        keep_ai_notes(&mut again, &merged);
        assert_eq!(again, merged[..n]);
    }

    #[test]
    fn research_context_has_only_the_card_fields() {
        let inv = ServerInventory {
            hostname: "srv-segreto.example.lan".into(),
            addresses: vec![opskey_vault::NetAddr::default()],
            ports: vec![opskey_vault::ListenPort { port: 80, addr: "10.9.8.7".into(), process: "nginx".into() }],
            os_release: opskey_vault::OsRelease { id: "ubuntu".into(), version_id: "22.04".into(), ..Default::default() },
            packages: vec![
                opskey_vault::Package { name: "nginx".into(), version: "1.18.0-6ubuntu14".into(), ..Default::default() },
                opskey_vault::Package { name: "pacchetto-riservato".into(), version: "9".into(), ..Default::default() },
            ],
            facts: [("origin.nginx".to_string(), opskey_vault::Fact::Value("Ubuntu,repo.interno.lan".into())), ("packages".to_string(), opskey_vault::Fact::Value("dpkg".into()))].into(),
            components: vec![opskey_vault::Component { id: "nginx".into(), name: "nginx".into(), version: "1.18.0".into(), ..Default::default() }],
            ..Default::default()
        };
        let input = research_input(&inv, None, Lifecycle::builtin(), "nginx", 1_750_000_000).unwrap();
        assert_eq!((input.provenance.as_str(), input.release.as_deref(), input.version.as_str()), ("distro", Some("22.04"), "1.18.0"));
        let json = serde_json::to_value(&input).unwrap();
        let keys: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["branch", "cve_count", "cve_ids", "distribution", "latest_branch", "latest_in_branch", "name", "product", "provenance", "release", "support_state", "support_until", "version"]);
        let text = json.to_string();
        for banned in ["segreto", "10.9.8.7", "riservato", "interno.lan", "6ubuntu14"] {
            assert!(!text.contains(banned), "{banned}: {text}");
        }
        assert!(research_input(&inv, None, Lifecycle::builtin(), "assente", 0).is_none());
    }

    #[test]
    fn full_access_flag_is_off_until_set_and_not_in_vault_settings() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("locale/ai-accesso-completo");
        assert!(!flag.exists());
        set_flag(&flag, false).unwrap(); // già spento: nessun errore
        set_flag(&flag, true).unwrap();
        assert!(flag.exists());
        set_flag(&flag, false).unwrap();
        assert!(!flag.exists());
        // nulla nelle impostazioni del vault può rappresentarlo
        let imported: opskey_vault::AiSettings = serde_json::from_str(r#"{"provider":"claude_cli","full_access":true,"cli_access":"full"}"#).unwrap();
        assert!(!serde_json::to_string(&imported).unwrap().contains("access"));
    }

    #[test]
    fn stop_works_before_and_after_the_start() {
        let mut c = Chats::default();
        let mut running = c.start("a").unwrap();
        assert!(running.try_recv() == Err(oneshot::error::TryRecvError::Empty));
        c.stop("a".into());
        assert!(running.try_recv() == Err(oneshot::error::TryRecvError::Closed));
        c.stop("b".into());
        assert!(c.start("b").is_none() && c.start("c").is_some());
        // interruzioni senza richiesta (risposta appena finita): l'elenco non cresce
        (0..100).for_each(|i| c.stop(format!("x{i}")));
        assert_eq!(c.early_stops.len(), MAX_EARLY_STOPS);
        assert!(c.start("x99").is_none());
    }

    /// Con i percorsi veri del sistema su cui gira il test (la CI copre i tre).
    #[test]
    fn neutral_dir_is_never_denied() {
        let app = tauri::test::mock_app();
        let denied = denied_dirs(app.handle()).unwrap();
        assert!(!is_denied(&neutral_dir(app.handle()).unwrap(), &denied));
        assert!(is_denied(&denied[0].join("vault"), &denied));
    }

    #[test]
    fn only_the_shown_dir_is_used() {
        assert!(confirm_dir(Some("/a/b"), Path::new("/a/b")).is_ok());
        assert!(confirm_dir(None, Path::new("/a/b")).is_err());
        assert!(confirm_dir(Some("/a"), Path::new("/a/b")).unwrap_err().contains("«/a/b»"));
    }

    #[test]
    fn detached_windows_cannot_use_the_chat() {
        assert!(main_only("main").is_ok());
        assert!(main_only("term-0190").is_err() && main_only("").is_err());
    }

    #[test]
    fn suggestions_have_their_own_model_and_effort() {
        let mut ai = opskey_vault::AiSettings { model: "opus".into(), effort: "max".into(), ..Default::default() };
        assert_eq!(model_and_effort(&ai, Purpose::Agent).unwrap(), ("opus".into(), Some(Effort::Max)));
        assert_eq!(model_and_effort(&ai, Purpose::Suggest).unwrap(), ("opus".into(), None));
        (ai.suggest_model, ai.suggest_effort) = ("haiku".into(), "low".into());
        assert_eq!(model_and_effort(&ai, Purpose::Suggest).unwrap(), ("haiku".into(), Some(Effort::Low)));
        ai.suggest_effort = "boh".into();
        assert!(model_and_effort(&ai, Purpose::Suggest).is_err());
    }

    #[test]
    fn hosts_stay_out_unless_asked() {
        assert_eq!(mask_ports("10.0.0.5:3306->3306/tcp, 0.0.0.0:80->80/tcp, [::]:80->80/tcp, 127.0.0.1:6379->6379/tcp, 9000/tcp"), "IP:3306->3306/tcp, 0.0.0.0:80->80/tcp, [::]:80->80/tcp, 127.0.0.1:6379->6379/tcp, 9000/tcp");
        let inv = opskey_vault::ServerInventory {
            hostname: "web1".into(),
            ports: vec![opskey_vault::ListenPort { port: 5432, addr: "10.0.0.5".into(), process: "postgres".into() }],
            containers: vec![opskey_vault::Container { id: "ct:db".into(), ports: "10.0.0.5:3306->3306/tcp".into(), ..Default::default() }],
            ..Default::default()
        };
        let s = security_inventory(&inv, false).to_string();
        assert!(!s.contains("10.0.0.5") && !s.contains("web1"), "{s}");
        assert!(s.contains("indirizzo specifico"));
        assert!(security_inventory(&inv, true).to_string().contains("10.0.0.5"));
    }
}

/// Chiede al provider la mappa dell'ultima scansione e la salva sulla voce.
#[tauri::command]
pub async fn ai_map(app: AppHandle, state: State<'_, AppState>, item_id: String, include_hosts: bool) -> Res<opskey_vault::ServerScan> {
    let cfg = config(&app, &state, Purpose::Agent)?;
    let inv = with_vault(&state, |v| {
        crate::last_scan(v, &item_id).map(|s| s.inventory)
    })?;
    let known: Vec<String> = inv.components.iter().map(|c| c.id.clone()).chain(inv.containers.iter().map(|c| c.id.clone())).collect();
    let (graph, notes) = opskey_llm::map_architecture(&cfg, &sanitized_inventory(&inv, include_hosts), &known).await.map_err(err)?;
    let scan = with_vault(&state, |v| {
        v.set_server_scan_graph(&item_id, graph, notes)?;
        crate::last_scan(v, &item_id)
    })?;
    let _ = app.emit("vault-changed", ());
    Ok(scan)
}

/// Prova la configurazione salvata con una richiesta fissa e innocua.
/// Campi della scheda di un componente che partono verso il modello: né host o indirizzi,
/// né elenchi di pacchetti, né l'evidenza di provenienza (cita le origini dei repository).
fn research_input(inv: &ServerInventory, reg: Option<&SecurityRegister>, lc: &Lifecycle, component: &str, now: u64) -> Option<ResearchInput> {
    let card = sheet(inv, reg, lc, now).components.into_iter().find(|c| c.id == component)?;
    let (cve_count, mut cve_ids) = match &card.cves {
        Cves::Counted { count, findings, .. } => {
            let ids = findings.iter().filter_map(|f| reg?.findings.get(f)?.cve.as_ref()).flat_map(|c| c.cves.iter().map(|r| r.id.clone()));
            (Some(*count), ids.collect::<Vec<_>>())
        }
        _ => (None, Vec::new()),
    };
    cve_ids.dedup();
    let non_empty = |s: &str| Some(s.to_owned()).filter(|s| !s.is_empty());
    Some(
        ResearchInput {
            name: card.name,
            product: card.product,
            version: card.version,
            branch: card.branch,
            provenance: word(&card.provenance.kind),
            distribution: non_empty(&inv.os_release.id),
            release: non_empty(&inv.os_release.version_id),
            support_state: word(&card.support.state),
            support_until: card.support.until,
            latest_in_branch: card.latest_in_branch,
            latest_branch: card.latest_branch,
            cve_count,
            cve_ids,
        }
        .clean(),
    )
}

/// Il nome `snake_case` con cui un enum della scheda è serializzato.
fn word(v: &impl Serialize) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

async fn component_context(app: &AppHandle, state: &AppState, item_id: &str, component: &str, dir: String) -> Res<ResearchInput> {
    let seq_file = app.path().app_data_dir().map_err(err)?.join(secdata::seq_file_name());
    let lc = tauri::async_runtime::spawn_blocking(move || secdata::lifecycle(&dir, &secdata::trusted_keys(), &seq_file, opskey_vault::now())).await.map_err(err)?;
    with_vault(state, |v| {
        let scan = last_scan(v, item_id)?;
        research_input(&scan.inventory, v.register(item_id), &lc, component, opskey_vault::now()).ok_or(opskey_vault::Error::NotFound)
    })
}

/// Cosa partirebbe e verso chi: l'interfaccia lo mostra prima di chiedere conferma.
#[derive(Serialize)]
pub struct ResearchPreview {
    provider: String,
    input: ResearchInput,
}

#[tauri::command]
pub async fn component_research_preview(app: AppHandle, state: State<'_, AppState>, item_id: String, component_id: String, dir: String) -> Res<ResearchPreview> {
    let input = component_context(&app, &state, &item_id, &component_id, dir).await?;
    config(&app, &state, Purpose::Agent)?; // fallisce subito se l'assistente è spento
    let provider = with_vault(&state, |v| Ok(v.data.settings.ai.provider.clone()))?;
    Ok(ResearchPreview { provider, input })
}

/// Approfondimento AI di un componente. `provider` e `expected` sono ciò che l'utente ha
/// confermato: se nel frattempo sono cambiati non parte nulla. L'esito non si salva e non
/// tocca né il registro né la scheda.
#[tauri::command]
pub async fn component_research(app: AppHandle, state: State<'_, AppState>, item_id: String, component_id: String, dir: String, provider: String, expected: ResearchInput) -> Res<Research> {
    let input = component_context(&app, &state, &item_id, &component_id, dir).await?;
    let cfg = config(&app, &state, Purpose::Agent)?;
    let current = with_vault(&state, |v| Ok(v.data.settings.ai.provider.clone()))?;
    if input != expected || current != provider {
        return Err("la scheda o il provider sono cambiati dopo la conferma: rilancia l'approfondimento".into());
    }
    opskey_llm::research(&cfg, &input, opskey_vault::now()).await.map_err(err)
}

#[tauri::command]
pub async fn ai_test(app: AppHandle, state: State<'_, AppState>) -> Res<Suggestion> {
    let cfg = config(&app, &state, Purpose::Suggest)?;
    let shell = if cfg!(windows) { "pwsh" } else { "default" };
    let ctx = Context { shell: shell.into(), os: std::env::consts::OS.into(), cwd: None, request: "elenca i file della cartella corrente".into() };
    opskey_llm::suggest(&cfg, &ctx).await.map_err(err)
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
        v.check_settings_writable()?;
        let slot = match provider.as_str() {
            "anthropic" => &mut v.data.ai_keys.anthropic,
            "openai" => &mut v.data.ai_keys.openai,
            _ => return Err(opskey_vault::Error::Invalid("provider senza chiave API".into())),
        };
        *slot = key.trim().into();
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
