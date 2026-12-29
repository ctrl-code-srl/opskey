//! OpsKey: vault cifrato locale, terminali (locali e SSH) e SFTP.
//!
//! Il vault sbloccato vive solo in memoria (`AppState::vault`); bloccarlo
//! azzera la chiave e chiude tutte le sessioni.

mod ai;
mod datadir;
mod kube;
mod scan;
mod secdata;
mod ssh;
mod term;
mod totp;
mod tunnel;

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewWindow, WindowEvent};
use opskey_vault::{Item, Node, Settings, SshKey, TunnelDef, Vault};

use term::{Output, Session, SshInput};

type Res<T> = Result<T, String>;

#[derive(Default)]
struct AppState {
    vault: Mutex<Option<Vault>>,
    terms: Mutex<HashMap<String, Session>>,
    sftp: Mutex<HashMap<String, Arc<Sftp>>>,
    tunnels: Mutex<HashMap<String, tunnel::Tunnel>>,
    clip: Mutex<Clip>,
    chats: Mutex<ai::Chats>,
    qr: totp::QrReader,
    mcp_servers: opskey_llm::McpServers,
}

/// Ultimo segreto copiato da OpsKey: solo un hash con chiave casuale del processo, mai il valore.
#[derive(Default)]
struct Clip {
    hasher: std::hash::RandomState,
    /// (generazione, hash): la generazione invalida i timer delle copie precedenti.
    last: Option<(u64, u64)>,
    seq: u64,
}

/// Svuota gli appunti solo se contengono ancora l'ultimo valore copiato da OpsKey.
fn clear_clipboard(app: &AppHandle, only_gen: Option<u64>) {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    let state = app.state::<AppState>();
    let mut clip = state.clip.lock().unwrap();
    let Some((seq, hash)) = clip.last else { return };
    if only_gen.is_some_and(|g| g != seq) {
        return;
    }
    clip.last = None;
    if app.clipboard().read_text().map(zeroize::Zeroizing::new).is_ok_and(|t| clip.hasher.hash_one(&*t) == hash) {
        let _ = app.clipboard().write_text("");
    }
}

/// Copia negli appunti; con `clear_after` > 0 li svuota dopo N secondi (e comunque a blocco e uscita).
#[tauri::command]
fn clipboard_copy(app: AppHandle, state: State<AppState>, text: String, clear_after: u64) -> Res<()> {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    let text = zeroize::Zeroizing::new(text);
    app.clipboard().write_text(text.as_str()).map_err(err)?;
    let mut clip = state.clip.lock().unwrap();
    clip.seq += 1;
    let seq = clip.seq;
    let hash = clip.hasher.hash_one(&*text);
    clip.last = (clear_after > 0).then_some((seq, hash));
    drop(clip);
    if clear_after > 0 {
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(clear_after)).await;
            clear_clipboard(&app, Some(seq));
        });
    }
    Ok(())
}

struct Sftp {
    session: SftpSession,
    _handle: ssh::Conn,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn vault_dir(app: &AppHandle) -> Res<PathBuf> {
    Ok(app.path().app_data_dir().map_err(err)?.join("vault"))
}

fn with_vault<T>(state: &AppState, f: impl FnOnce(&mut Vault) -> Result<T, opskey_vault::Error>) -> Res<T> {
    let mut g = state.vault.lock().unwrap();
    let v = g.as_mut().ok_or("vault bloccato")?;
    f(v).map_err(err)
}

// ---------- vault ----------

#[derive(Serialize)]
struct Status {
    exists: bool,
    unlocked: bool,
}

#[tauri::command]
fn vault_status(app: AppHandle, state: State<AppState>) -> Res<Status> {
    Ok(Status { exists: opskey_vault::exists(&vault_dir(&app)?), unlocked: state.vault.lock().unwrap().is_some() })
}

#[tauri::command]
async fn vault_create(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<()> {
    let dir = vault_dir(&app)?;
    let v = tauri::async_runtime::spawn_blocking(move || Vault::create(&dir, &password)).await.map_err(err)?.map_err(err)?;
    *state.vault.lock().unwrap() = Some(v);
    let _ = app.emit("vault-state", true);
    Ok(())
}

/// Avvisi per l'utente dopo lo sblocco: allegati non migrati dal v1 (solo per lo
/// sblocco che ha migrato) e file del vault ignorati perché estranei o illeggibili.
#[tauri::command]
async fn vault_unlock(app: AppHandle, state: State<'_, AppState>, password: String) -> Res<Vec<String>> {
    let dir = vault_dir(&app)?;
    let (v, synced) = tauri::async_runtime::spawn_blocking(move || {
        let mut v = Vault::unlock(&dir, &password)?;
        // copie in conflitto di Dropbox, Syncthing, OneDrive: un errore non blocca lo sblocco
        let synced = opskey_sync::folder::resolve(&mut v).unwrap_or_else(|e| vec![format!("Copie in conflitto non fuse: {e}.")]);
        Ok::<_, opskey_vault::Error>((v, synced))
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    let skipped: Vec<String> = v.migration_skipped_files().iter().map(|id| v.item(id).map(|i| i.title.clone()).unwrap_or_else(|_| id.clone())).collect();
    let mut notices = Vec::new();
    if !skipped.is_empty() {
        let what = if skipped.len() == 1 { "il contenuto di questo allegato non è stato migrato" } else { "il contenuto di questi allegati non è stato migrato" };
        notices.push(format!(
            "Migrazione del vault: {what} (file mancante o illeggibile): {}. Gli originali restano nella cartella v1-backup del vault.",
            skipped.join(", ")
        ));
    }
    notices.extend(synced);
    notices.extend(v.open_warnings().iter().cloned());
    *state.vault.lock().unwrap() = Some(v);
    let _ = app.emit("vault-state", true);
    Ok(notices)
}

/// Rilegge il vault dalla cartella (modificata da un servizio di sincronizzazione)
/// e fonde le copie in conflitto. Restituisce gli avvisi.
#[tauri::command]
async fn vault_reload(app: AppHandle) -> Res<Vec<String>> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut guard = state.vault.lock().unwrap();
        let vault = guard.as_mut().ok_or("il vault è bloccato")?;
        opskey_sync::folder::reload(vault).map_err(err)
    })
    .await
    .map_err(err)?
}

#[tauri::command]
fn vault_lock(app: AppHandle, state: State<AppState>) {
    clear_clipboard(&app, None);
    // terminali, SFTP e tunnel restano aperti: sono già autenticati e non leggono più il vault
    state.vault.lock().unwrap().take();
    // dopo il vault: una risposta che parte ora non trova più la configurazione
    state.chats.lock().unwrap().clear();
    // le finestre dei terminali staccati si nascondono anche loro (`vault-state`)
    let _ = app.emit("vault-state", false);
}

#[tauri::command]
async fn vault_change_password(state: State<'_, AppState>, old: String, new: String) -> Res<()> {
    // la derivazione Argon2 è lenta ma rara: si tiene il lock per non salvare in parallelo
    with_vault(&state, |v| v.change_password(&old, &new))
}

#[derive(Serialize)]
struct Snapshot {
    nodes: Vec<Node>,
    items: Vec<Item>,
    settings: Settings,
}

/// Albero e voci senza segreti: i valori si chiedono uno per uno con `item_get`.
#[tauri::command]
fn vault_snapshot(state: State<AppState>) -> Res<Snapshot> {
    with_vault(&state, |v| {
        Ok(Snapshot {
            nodes: v.data.nodes.clone(),
            items: v.data.items.iter().map(|i| v.with_register(i.redacted())).collect(),
            settings: v.data.settings.clone(),
        })
    })
}

#[tauri::command]
fn item_get(state: State<AppState>, id: String) -> Res<Item> {
    with_vault(&state, |v| v.item(&id).cloned().map(|i| v.with_register(i.without_totp_secret())))
}

/// Id dei documenti il cui testo corrisponde alla query (il testo non esce dal backend).
#[tauri::command]
fn vault_search_content(state: State<AppState>, query: String) -> Res<Vec<String>> {
    with_vault(&state, |v| Ok(v.search_content(&query)))
}

/// `qr_path`: immagine del QR, già vista in anteprima, da cui prendere la chiave di un codice 2FA.
#[tauri::command]
async fn item_save(window: WebviewWindow, state: State<'_, AppState>, mut item: Item, qr_path: Option<String>) -> Res<Item> {
    let qr = match &qr_path {
        Some(p) => Some(totp::qr_for_save(window.label(), &state, p).await?),
        None => None,
    };
    totp::prepare(&mut item, qr.as_ref().map(|q| q.as_str()))?;
    if let Some(k) = item.kube.as_mut() {
        // i nomi dei contesti li ricava sempre il backend dal YAML salvato
        k.contexts = if k.config.trim().is_empty() { Vec::new() } else { kube::contexts(&k.config)? };
        k.default_context = k.default_context.take().filter(|c| k.contexts.contains(c));
    }
    if let Some(s) = &item.server {
        tunnel::validate(&s.tunnels)?;
    }
    with_vault(&state, |v| save_checked(v, item).map(|i| v.with_register(i.without_totp_secret())))
}

/// Ciclo dei jump host e salvataggio sullo stesso vault, sotto un solo lock: due salvataggi in
/// parallelo non possono chiudere insieme un ciclo che nessuno dei due vede.
fn save_checked(v: &mut Vault, item: Item) -> Result<Item, opskey_vault::Error> {
    if let Some(s) = &item.server {
        // la voce in salvataggio conta con i valori nuovi
        let own = s.jump_host_id.clone().filter(|j| !j.is_empty());
        ssh::jump_chain(&item.id, |id| if id == item.id { own.clone().map(|j| jump_target(&v.data.items, &item.title, j)).transpose() } else { jump_of(&v.data.items, id) })
            .map_err(opskey_vault::Error::Invalid)?;
    }
    v.save_item(item)
}

#[tauri::command]
fn item_duplicate(state: State<AppState>, id: String) -> Res<Item> {
    with_vault(&state, |v| v.duplicate_item(&id).map(|i| i.redacted()))
}

#[tauri::command]
fn item_delete(state: State<AppState>, id: String) -> Res<()> {
    with_vault(&state, |v| v.delete_item(&id))
}

/// L'impronta host la scrive solo il TOFU: `item_save` la conserva, si toglie solo da qui.
#[tauri::command]
fn item_forget_host_key(state: State<AppState>, id: String) -> Res<()> {
    with_vault(&state, |v| v.forget_host_key(&id))
}

#[tauri::command]
fn node_save(state: State<AppState>, node: Node) -> Res<Node> {
    with_vault(&state, |v| v.save_node(node))
}

#[tauri::command]
fn node_delete(state: State<AppState>, id: String) -> Res<()> {
    with_vault(&state, |v| v.delete_node(&id))
}

#[tauri::command]
fn folder_create(state: State<AppState>, node_id: String, name: String) -> Res<()> {
    with_vault(&state, |v| v.folder_create(&node_id, &name))
}

#[tauri::command]
fn folder_rename(state: State<AppState>, node_id: String, old: String, new: String) -> Res<()> {
    with_vault(&state, |v| v.folder_rename(&node_id, &old, &new))
}

#[tauri::command]
fn folder_delete(state: State<AppState>, node_id: String, name: String) -> Res<()> {
    with_vault(&state, |v| v.folder_delete(&node_id, &name))
}

#[tauri::command]
fn settings_save(state: State<AppState>, settings: Settings) -> Res<()> {
    with_vault(&state, |v| {
        v.check_settings_writable()?;
        ai::check_settings(&settings.ai)?;
        v.data.settings = settings;
        v.save()
    })
}

#[tauri::command]
fn file_import(state: State<AppState>, path: String, node_id: Option<String>) -> Res<Item> {
    let p = PathBuf::from(&path);
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).ok_or("percorso non valido")?;
    let bytes = zeroize::Zeroizing::new(std::fs::read(&p).map_err(err)?);
    with_vault(&state, |v| v.import_file(node_id, name, &bytes))
}

/// Scrive una copia in chiaro dove sceglie l'utente (dialogo di salvataggio).
#[tauri::command]
fn file_export(state: State<AppState>, id: String, path: String) -> Res<()> {
    let bytes = with_vault(&state, |v| v.read_file(&id))?;
    std::fs::write(path, bytes.as_slice()).map_err(err)
}

/// Esporta l'ultima scansione del server in JSON (dialogo di salvataggio).
#[tauri::command]
fn scan_export(state: State<AppState>, item_id: String, path: String) -> Res<()> {
    let scan = with_vault(&state, |v| last_scan(v, &item_id))?;
    std::fs::write(path, serde_json::to_vec_pretty(&scan).map_err(err)?).map_err(err)
}

/// Testo di un file del vault, per l'anteprima (solo se UTF-8 e sotto 2 MB).
#[tauri::command]
fn file_text(state: State<AppState>, id: String) -> Res<Option<String>> {
    let bytes = with_vault(&state, |v| v.read_file(&id))?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Ok(None);
    }
    Ok(std::str::from_utf8(&bytes).ok().map(str::to_string))
}

/// Markdown → HTML; l'HTML grezzo nel testo viene mostrato come testo (niente script).
#[tauri::command]
fn markdown_html(text: String) -> String {
    use pulldown_cmark::{Event, Options, Parser, html};
    let parser = Parser::new_ext(&text, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS)
        .map(|e| match e {
            Event::Html(h) | Event::InlineHtml(h) => Event::Text(h),
            e => e,
        });
    let mut out = String::new();
    html::push_html(&mut out, parser);
    out
}

// ---------- chiavi ----------

#[tauri::command]
async fn ssh_keygen(algorithm: String, comment: String, passphrase: String) -> Res<SshKey> {
    tauri::async_runtime::spawn_blocking(move || ssh::generate_key(&algorithm, &comment, &passphrase)).await.map_err(err)?
}

#[tauri::command]
fn ssh_key_inspect(private_key: String, passphrase: String) -> Res<SshKey> {
    ssh::inspect_key(&private_key, &passphrase)
}

/// Legge una chiave privata dal disco (es. `~/.ssh/id_ed25519`) e la verifica con la passphrase.
#[tauri::command]
fn ssh_key_read(state: State<AppState>, path: String, passphrase: String) -> Res<SshKey> {
    ensure_unlocked(&state)?;
    let meta = std::fs::metadata(&path).map_err(err)?;
    if meta.len() > 64 * 1024 {
        return Err("il file è troppo grande per essere una chiave privata".into());
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(&path).map_err(|_| "il file non è una chiave di testo".to_string())?);
    if text.trim_start().starts_with("ssh-") {
        return Err("questa è una chiave pubblica (.pub): scegli il file senza estensione".into());
    }
    ssh::inspect_key(&text, &passphrase)
}

// ---------- kubeconfig ----------

/// Nomi dei contesti di un kubeconfig incollato o importato (solo nomi, niente segreti).
#[tauri::command]
fn kube_contexts(config: String) -> Res<Vec<String>> {
    kube::contexts(&config)
}

/// Legge un kubeconfig dal disco per l'importazione nella voce.
#[tauri::command]
fn kube_read(state: State<AppState>, path: String) -> Res<String> {
    ensure_unlocked(&state)?;
    if std::fs::metadata(&path).map_err(err)?.len() > 1024 * 1024 {
        return Err("il file è troppo grande per essere un kubeconfig".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|_| "il file non è un kubeconfig di testo".to_string())?;
    kube::contexts(&text)?;
    Ok(text)
}

/// Terminale locale con `KUBECONFIG` su un file temporaneo scritto qui dal vault.
#[derive(serde::Deserialize)]
struct KubeTarget {
    item_id: String,
    context: Option<String>,
}

fn kube_file(state: &AppState, t: &KubeTarget) -> Res<kube::KubeFile> {
    let config = with_vault(state, |v| {
        let it = v.item(&t.item_id)?;
        it.kube.as_ref().map(|k| k.config.clone()).ok_or(opskey_vault::Error::Invalid(format!("«{}» non è un kubeconfig", it.title)))
    })?;
    let content = zeroize::Zeroizing::new(kube::with_context(&config, t.context.as_deref())?);
    kube::write(&kube::dir(), &content).map_err(|e| format!("file temporaneo del kubeconfig: {e}"))
}

// ---------- terminali ----------

#[tauri::command]
fn shell_profiles() -> Vec<term::Profile> {
    term::profiles()
}

fn remove_term(app: &AppHandle, id: &str) {
    app.state::<AppState>().terms.lock().unwrap().remove(id);
    // la principale toglie "Stacca" e, al riaggancio, mostra la sessione come terminata
    let _ = app.emit_to("main", "term-ended", id);
}

/// I comandi che danno accesso a una sessione aperta seguono il blocco del vault deciso qui,
/// non quello mostrato dalla webview.
fn require_unlocked(state: &AppState) -> Res<()> {
    state.vault.lock().unwrap().as_ref().map(|_| ()).ok_or_else(|| "vault bloccato".into())
}

#[tauri::command]
fn term_open_local(app: AppHandle, state: State<AppState>, profile: String, cols: u16, rows: u16, on_data: Channel<InvokeResponseBody>, kube: Option<KubeTarget>) -> Res<String> {
    if state.vault.lock().unwrap().is_none() {
        return Err("vault bloccato".into());
    }
    let kube = kube.map(|t| kube_file(&state, &t)).transpose()?;
    let id = opskey_vault::new_id();
    let (app2, id2) = (app.clone(), id.clone());
    let s = term::spawn_local(&profile, cols, rows, on_data, move || remove_term(&app2, &id2), kube)?;
    let mut terms = state.terms.lock().unwrap();
    // blocco arrivato mentre si apriva: la sessione (e il suo kubeconfig) non entra
    if let Err(e) = ensure_unlocked(&state) {
        s.close();
        return Err(e);
    }
    terms.insert(id.clone(), s);
    Ok(id)
}

/// Errore se il vault è bloccato. Chi registra una sessione lo chiama tenendo il lock
/// della mappa: se `vault_lock` è arrivato durante il collegamento, la sessione non entra.
fn ensure_unlocked(state: &AppState) -> Res<()> {
    state.vault.lock().unwrap().as_ref().map(|_| ()).ok_or_else(|| "vault bloccato durante il collegamento".into())
}

/// Titolo, server e chiave collegata, con i segreti, letti dal vault.
fn server_creds(state: &AppState, item_id: &str) -> Res<(String, opskey_vault::Server, Option<SshKey>)> {
    with_vault(state, |v| {
        let it = v.item(item_id)?;
        let server = it.server.clone().ok_or(opskey_vault::Error::Invalid("la voce non è un server".into()))?;
        let key = match &server.key_item_id {
            Some(k) => v.item(k)?.key.clone(),
            None => None,
        };
        Ok((it.title.clone(), server, key))
    })
}

/// Jump host della voce `id`, per [`ssh::jump_chain`]. Gli errori nominano la voce da correggere.
fn jump_of(items: &[Item], id: &str) -> Res<Option<String>> {
    let it = items.iter().find(|i| i.id == id).ok_or_else(|| format!("la voce {id} non esiste più nel vault"))?;
    let s = it.server.as_ref().ok_or_else(|| format!("«{}» non è un server", it.title))?;
    s.jump_host_id.clone().filter(|j| !j.is_empty()).map(|j| jump_target(items, &it.title, j)).transpose()
}

/// Controlla che il jump host `j` scelto dalla voce `owner` esista e sia un server.
fn jump_target(items: &[Item], owner: &str, j: String) -> Res<String> {
    match items.iter().find(|i| i.id == j) {
        None => Err(format!("«{owner}»: il jump host scelto non esiste più nel vault (eliminato?). Scegline un altro o toglilo dalla voce.")),
        Some(t) if t.server.is_none() => Err(format!("«{owner}»: la voce «{}» scelta come jump host non è un server", t.title)),
        Some(_) => Ok(j),
    }
}

/// Collega il server passando per i suoi jump host; ogni salto verifica la propria impronta (TOFU).
async fn connect_item(app: &AppHandle, state: &AppState, item_id: &str) -> Res<ssh::Conn> {
    let chain = {
        let g = state.vault.lock().unwrap();
        let v = g.as_ref().ok_or("vault bloccato")?;
        ssh::jump_chain(item_id, |id| jump_of(&v.data.items, id))?
    };
    let mut hops: Vec<ssh::Handle> = Vec::new();
    for id in &chain {
        let (title, server, key) = server_creds(state, id)?;
        let c = ssh::connect(&server, key.as_ref(), hops.last())
            .await
            .map_err(|e| if chain.len() > 1 { format!("{title}: {e}") } else { e })?;
        if server.host_key.is_empty() && !c.host_key.is_empty() {
            // primo collegamento: si registra l'impronta (TOFU), ma solo se nel frattempo
            // nessun altro collegamento ne ha salvata una diversa
            let saved = with_vault(state, |v| {
                let Some(s) = v.data.items.iter_mut().find(|i| i.id == *id).and_then(|i| i.server.as_mut()) else {
                    return Err(opskey_vault::Error::Invalid(format!("«{title}» è stato eliminato durante il collegamento")));
                };
                if !s.host_key.is_empty() {
                    return Ok(s.host_key == c.host_key);
                }
                s.host_key = c.host_key.clone();
                v.save()?;
                Ok(true)
            })?;
            if !saved {
                return Err(format!("{title}: l'impronta host registrata nel frattempo è diversa da quella ricevuta ({}). Collegamento rifiutato.", c.host_key));
            }
            let _ = app.emit("vault-changed", ());
        }
        hops.push(c.handle);
    }
    let handle = hops.pop().ok_or("nessun server da collegare")?;
    Ok(ssh::Conn { handle, _jumps: hops })
}

#[tauri::command]
async fn term_open_ssh(app: AppHandle, state: State<'_, AppState>, item_id: String, cols: u16, rows: u16, on_data: Channel<InvokeResponseBody>) -> Res<String> {
    let handle = connect_item(&app, &state, &item_id).await?;
    let ch = handle.channel_open_session().await.map_err(err)?;
    ch.request_pty(false, "xterm-256color", cols.into(), rows.into(), 0, 0, &[]).await.map_err(err)?;
    ch.request_shell(false).await.map_err(err)?;
    let (mut rd, wr) = ch.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<SshInput>();
    let id = opskey_vault::new_id();
    let out = Output::new(on_data);
    {
        let mut terms = state.terms.lock().unwrap();
        ensure_unlocked(&state)?;
        terms.insert(id.clone(), Session::Ssh(tx, out.clone()));
    }
    let id2 = id.clone();
    let item_id2 = item_id.clone();
    tauri::async_runtime::spawn(async move {
        // canale separato dopo la shell: se il server ne concede uno solo, perde il rilevamento
        // timeout: un server che non risponde all'apertura non deve bloccare la shell
        if let Ok(Ok(probe)) = tokio::time::timeout(std::time::Duration::from_secs(5), handle.channel_open_session()).await {
            tauri::async_runtime::spawn(detect_os(app.clone(), item_id2, probe));
        }
        let _handle = handle; // la connessione resta viva quanto il canale
        loop {
            tokio::select! {
                input = rx.recv() => match input {
                    Some(SshInput::Data(d)) => if wr.data(&d[..]).await.is_err() { break },
                    Some(SshInput::Resize(c, r)) => { let _ = wr.window_change(c, r, 0, 0).await; }
                    Some(SshInput::Close) | None => { let _ = wr.close().await; break }
                },
                msg = rd.wait() => match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        out.lock().unwrap().push(data.to_vec());
                    }
                    Some(ChannelMsg::Close) | Some(ChannelMsg::Eof) | None => break,
                    _ => {}
                },
            }
        }
        out.lock().unwrap().push(b"\r\n\x1b[2m[connessione chiusa]\x1b[0m\r\n".to_vec());
        remove_term(&app, &id2);
    });
    Ok(id)
}

/// Script della scansione, da mostrare all'utente prima di eseguirlo.
#[tauri::command]
fn scan_script() -> &'static str {
    scan::SCRIPT
}

/// Scansione in sola lettura del server (vedi `scan.rs`); la salva sulla voce.
#[tauri::command]
async fn server_scan(app: AppHandle, state: State<'_, AppState>, item_id: String) -> Res<opskey_vault::ServerScan> {
    let handle = connect_item(&app, &state, &item_id).await?;
    let mut ch = handle.channel_open_session().await.map_err(err)?;
    // `sh -s` legge lo script da stdin: niente quoting e funziona anche con login shell non POSIX
    let out = ssh::exec_capture(&mut ch, "sh -s", scan::SCRIPT.as_bytes(), scan::MAX_OUTPUT, std::time::Duration::from_secs(60)).await?;
    drop(handle);
    let inv = scan::parse(&String::from_utf8_lossy(&out));
    if inv.hostname.is_empty() && inv.kernel.is_empty() && inv.components.is_empty() {
        return Err("il server non ha risposto allo script (serve una shell POSIX: Linux/BSD)".into());
    }
    let os = (!inv.os.is_empty() || !inv.kernel.is_empty()).then(|| opskey_vault::ServerOs { pretty_name: inv.os.clone(), kernel: inv.kernel.clone(), checked_at: 0 });
    let scan = with_vault(&state, |v| {
        if let Some(os) = os {
            v.set_server_os(&item_id, os)?;
        }
        v.set_server_scan(&item_id, inv)?;
        warn_if_register_large(&app, v, &item_id);
        Ok(v.register(&item_id).and_then(|r| r.scan.clone()).unwrap_or_default())
    })?;
    let _ = app.emit("vault-changed", ());
    Ok(scan)
}

/// Apre un collegamento `http`/`https` (le fonti di un approfondimento AI) nel browser di sistema.
/// L'URL è un argomento unico, senza shell.
#[tauri::command]
fn open_url(url: String) -> Res<()> {
    let url = opskey_llm::web_url(&url).ok_or("collegamento non valido")?;
    let (program, args): (&str, &[&str]) = if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else if cfg!(target_os = "macos") {
        ("open", &[])
    } else {
        ("xdg-open", &[])
    };
    let mut child = std::process::Command::new(program).args(args).arg(url).spawn().map_err(|e| format!("browser non avviabile: {e}"))?;
    // si attende a parte: su Linux un processo non atteso resterebbe zombie
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// Ultima scansione salvata nel registro del server.
fn last_scan(v: &Vault, item_id: &str) -> Result<opskey_vault::ServerScan, opskey_vault::Error> {
    v.item(item_id)?;
    v.register(item_id).and_then(|r| r.scan.clone()).ok_or(opskey_vault::Error::Invalid("esegui prima una scansione".into()))
}

/// Id di questa installazione per gli eventi del registro: casuale, fuori dal vault (ogni
/// dispositivo ha il suo), creato al primo uso. Se non si può salvare vale per la sessione,
/// con un avviso: l'analisi non si blocca per questo.
fn device_id(app: &AppHandle) -> String {
    static SESSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SESSION
        .get_or_init(|| {
            let path = app.path().app_data_dir().map(|d| d.join("device-id"));
            if let Some(id) = path.as_ref().ok().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.trim().to_string()).filter(|s| opskey_vault::is_id(s)) {
                return id;
            }
            let id = opskey_vault::new_id();
            let saved = path.map_err(err).and_then(|p| {
                std::fs::create_dir_all(p.parent().ok_or("cartella dati non valida")?).map_err(err)?;
                let tmp = p.with_extension("tmp");
                std::fs::write(&tmp, &id).map_err(err)?;
                std::fs::rename(&tmp, &p).map_err(err)
            });
            if let Err(e) = saved {
                notice(app, format!("Id del dispositivo non salvato ({e}): gli eventi del registro di questa sessione portano un id provvisorio."));
            }
            id
        })
        .clone()
}

/// Avviso non bloccante per l'utente (`app-notice`, mostrato come gli avvisi di sblocco).
fn notice(app: &AppHandle, text: String) {
    let _ = app.emit("app-notice", text);
}

/// Avvisa se il registro del server si avvicina al limite di una busta del sync: oltre
/// `MAX_REMOTE_CT` non si sincronizza più.
fn warn_if_register_large(app: &AppHandle, v: &Vault, item_id: &str) {
    let size = v.register(item_id).and_then(|r| serde_json::to_vec(r).ok()).map_or(0, |b| b.len());
    if size > opskey_vault::MAX_REMOTE_CT * 3 / 4 {
        let title = v.item(item_id).map(|i| i.title.clone()).unwrap_or_default();
        notice(app, format!("Il registro dei riscontri di «{title}» occupa {} KiB: oltre {} KiB non si sincronizza più.", size / 1024, opskey_vault::MAX_REMOTE_CT / 1024));
    }
}

/// Report delle sole regole locali. Gli alert dell'AI della revisione precedente restano
/// se riguardano ancora la stessa scansione (es. invio al provider annullato).
fn rules_report(scan: &opskey_vault::ServerScan, previous: Option<&opskey_vault::SecurityReport>) -> opskey_vault::SecurityReport {
    let mut alerts = opskey_secscan::engine::rule_alerts(&scan.inventory, opskey_vault::now());
    let mut provider_model = String::new();
    if let Some(p) = previous.filter(|p| !p.provider_model.is_empty() && p.analyzed_at >= scan.scanned_at) {
        provider_model = p.provider_model.clone();
        ai::keep_ai_notes(&mut alerts, &p.alerts);
        // anche i report salvati prima della deduplica si fondono qui
        alerts = ai::merge_alerts(alerts, p.alerts.iter().filter(|a| a.source == "ai").cloned());
    }
    opskey_vault::SecurityReport { analyzed_at: 0, provider_model, alerts }
}

/// Regole locali e CVE del pacchetto dati (cartella `dir`, vuota = nessuna) sull'ultima
/// scansione, senza rete né AI; salva il report sulla voce e riconcilia il registro.
#[tauri::command]
async fn security_scan(app: AppHandle, state: State<'_, AppState>, item_id: String, dir: String) -> Res<opskey_vault::SecurityReport> {
    // il pacchetto (decine di MB) si verifica fuori dal thread dei comandi e senza il vault bloccato
    let os = with_vault(&state, |v| Ok(last_scan(v, &item_id)?.inventory.os_release))?;
    let seq_file = app.path().app_data_dir().map_err(err)?.join(secdata::seq_file_name());
    let file = seq_file.clone();
    let (pack, lc) = tauri::async_runtime::spawn_blocking(move || {
        let keys = secdata::trusted_keys();
        (secdata::open(&dir, &keys, &file, opskey_vault::now(), &os), secdata::lifecycle(&dir, &keys, &file, opskey_vault::now()))
    })
    .await
    .map_err(err)?;
    let device = device_id(&app);
    let report = with_vault(&state, |v| {
        let scan = last_scan(v, &item_id)?;
        let report = rules_report(&scan, v.register(&item_id).and_then(|r| r.security.as_ref()));
        let now = opskey_vault::now();
        let eval = opskey_secscan::engine::scan_with(&scan.inventory, now, &lc);
        let found: Vec<_> = eval.findings.iter().map(opskey_secscan::register::Observed::from).collect();
        let mut used_seq = 0;
        v.update_register(&item_id, |r| {
            r.security = Some(opskey_vault::SecurityReport { analyzed_at: now, ..report });
            let cve = secdata::evaluate(r, &pack, &scan.inventory, scan.scanned_at);
            let found: Vec<_> = found.into_iter().chain(cve.found).collect();
            let mut scopes = eval.unevaluable_scopes();
            scopes.extend(cve.not_evaluable);
            used_seq = cve.state.seq;
            let ctx = opskey_secscan::register::ScanContext { now, scanned_at: scan.scanned_at, device, pack_seq: used_seq, rules_version: env!("CARGO_PKG_VERSION").into(), removed: cve.removed, external: cve.external };
            r.cve = Some(cve.state);
            opskey_secscan::register::reconcile(r, &found, &scopes, &ctx);
            Ok(())
        })?;
        // solo dopo che il registro è salvato
        if used_seq > 0
            && let Err(e) = secdata::accept_seq(&seq_file, used_seq)
        {
            notice(&app, format!("Versione del pacchetto dati CVE non salvata ({e}): un pacchetto più vecchio potrebbe non essere rifiutato."));
        }
        warn_if_register_large(&app, v, &item_id);
        Ok(v.register(&item_id).and_then(|r| r.security.clone()).unwrap_or_default())
    })?;
    let _ = app.emit("vault-changed", ());
    Ok(report)
}

/// Registro dei riscontri del server (stato e storia); `null` se non è mai stato analizzato.
/// Contiene solo dati già ripuliti dalla raccolta e testo scritto dall'utente.
/// Scheda per componente dell'ultima scansione (`docs/component-card.schema.json`), con il ciclo
/// di vita del pacchetto dati di `dir` se c'è e le CVE del registro.
#[tauri::command]
async fn component_sheet(app: AppHandle, state: State<'_, AppState>, item_id: String, dir: String) -> Res<opskey_secscan::component::Sheet> {
    let seq_file = app.path().app_data_dir().map_err(err)?.join(secdata::seq_file_name());
    let lc = tauri::async_runtime::spawn_blocking(move || secdata::lifecycle(&dir, &secdata::trusted_keys(), &seq_file, opskey_vault::now())).await.map_err(err)?;
    with_vault(&state, |v| {
        let scan = last_scan(v, &item_id)?;
        Ok(opskey_secscan::component::sheet(&scan.inventory, v.register(&item_id), &lc, opskey_vault::now()))
    })
}

#[tauri::command]
fn security_register(state: State<AppState>, item_id: String) -> Res<Option<opskey_vault::SecurityRegister>> {
    with_vault(&state, |v| {
        v.item(&item_id)?;
        Ok(v.register(&item_id).cloned())
    })
}

/// Azione dell'utente su un riscontro (dichiara corretto, accetta, falso positivo, riapri,
/// verifica): aggiunge l'evento al registro e lo ritorna.
#[tauri::command]
fn security_register_event(app: AppHandle, state: State<'_, AppState>, item_id: String, finding: String, action: opskey_secscan::register::UserAction) -> Res<opskey_vault::RegisterEvent> {
    let device = device_id(&app);
    let ev = with_vault(&state, |v| {
        let ev = v.update_register(&item_id, |r| opskey_secscan::register::apply_user(r, &finding, action, &device, opskey_vault::now()).map_err(opskey_vault::Error::Invalid))?;
        warn_if_register_large(&app, v, &item_id);
        Ok(ev)
    })?;
    let _ = app.emit("vault-changed", ());
    Ok(ev)
}

/// Un solo tentativo di connessione TCP, senza inviare dati, al primo indirizzo del nome.
async fn tcp_probe(host: &str, port: u16) -> opskey_secscan::verify::Probe {
    use opskey_secscan::verify::Probe;
    let attempt = async {
        let addr = tokio::net::lookup_host((host.trim_matches(['[', ']']), port)).await?.next().ok_or(std::io::ErrorKind::NotFound)?;
        tokio::net::TcpStream::connect(addr).await
    };
    match tokio::time::timeout(std::time::Duration::from_secs(3), attempt).await {
        Ok(Ok(_)) => Probe::Open,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Probe::Refused,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::TimedOut => Probe::Timeout,
        Ok(Err(_)) => Probe::Failed,
        Err(_) => Probe::Timeout,
    }
}

/// Verifica puntuale di un riscontro di porta: controllo in sola lettura via SSH e, solo se
/// `probe` (l'utente l'ha confermato per questa volta), un tentativo TCP da questo PC.
/// Registra l'evento `verified`; lo stato lo chiude solo la scansione.
#[tauri::command]
async fn security_verify(app: AppHandle, state: State<'_, AppState>, item_id: String, finding: String, probe: bool) -> Res<opskey_vault::RegisterEvent> {
    use opskey_secscan::verify;
    let (port, udp) = verify::target(&finding).ok_or("per questo riscontro non c'è un controllo automatico")?;
    // la porta da provare viene solo da un riscontro davvero registrato
    let host = with_vault(&state, |v| {
        let known = v.register(&item_id).is_some_and(|r| r.findings.contains_key(&finding));
        let server = v.item(&item_id)?.server.as_ref().filter(|_| known);
        server.map(|s| s.host.clone()).ok_or(opskey_vault::Error::Invalid("riscontro non presente nel registro".into()))
    })?;
    let handle = connect_item(&app, &state, &item_id).await?;
    let mut ch = handle.channel_open_session().await.map_err(err)?;
    let out = ssh::exec_capture(&mut ch, "sh -s", verify::SCRIPT.as_bytes(), 256 * 1024, std::time::Duration::from_secs(30)).await?;
    drop(handle);
    let probe = if probe && !udp { Some(tcp_probe(&host, port).await) } else { None };
    let verdict = verify::judge(&String::from_utf8_lossy(&out), port, udp, probe);
    let action = opskey_secscan::register::UserAction::Verify {
        verification: opskey_vault::Verification { method: opskey_vault::VerifyMethod::Check { check: verdict.check }, outcome: verdict.outcome },
        evidence: verdict.evidence,
        note: String::new(),
    };
    security_register_event(app, state, item_id, finding, action)
}

/// Rileva l'OS sul canale `ch` e lo registra nella voce; ogni errore è ignorato.
async fn detect_os(app: AppHandle, item_id: String, mut ch: russh::Channel<russh::client::Msg>) {
    let out = ssh::exec_capture(&mut ch, ssh::OS_PROBE, &[], 64 * 1024, std::time::Duration::from_secs(5)).await;
    let Some(os) = out.ok().and_then(|o| ssh::parse_os(&String::from_utf8_lossy(&o))) else { return };
    if with_vault(&app.state::<AppState>(), |v| v.set_server_os(&item_id, os)).is_ok() {
        let _ = app.emit("vault-changed", ());
    }
}

#[tauri::command]
fn term_write(state: State<AppState>, id: String, data: String) -> Res<()> {
    require_unlocked(&state)?;
    state.terms.lock().unwrap().get_mut(&id).ok_or("sessione chiusa")?.write(data.as_bytes())
}

#[tauri::command]
fn term_resize(state: State<AppState>, id: String, cols: u16, rows: u16) {
    if let Some(s) = state.terms.lock().unwrap().get_mut(&id) {
        s.resize(cols, rows);
    }
}

#[tauri::command]
fn term_close(state: State<AppState>, id: String) {
    if let Some(s) = state.terms.lock().unwrap().remove(&id) {
        s.close();
    }
}

/// Collega una sessione già aperta alla finestra che chiama (scheda staccata o riagganciata):
/// la shell resta la stessa, il primo messaggio su `on_data` è la coda dell'uscita recente.
#[tauri::command]
fn term_attach(state: State<AppState>, id: String, on_data: Channel<InvokeResponseBody>) -> Res<()> {
    require_unlocked(&state)?;
    let out = state.terms.lock().unwrap().get(&id).ok_or("sessione chiusa")?.out().clone();
    out.lock().unwrap().attach(on_data);
    Ok(())
}

/// Etichetta della finestra di una scheda staccata; la capability `term` vale per `term-*`.
fn term_window(tab: &str) -> Res<String> {
    if tab.is_empty() || !tab.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("scheda non valida".into());
    }
    Ok(format!("term-{tab}"))
}

/// Apre la scheda `tab` in una finestra sua, o porta davanti quella già aperta. `query` porta
/// sessione e dati della scheda alla pagina (`DetachedTerm.vue`). Async: creare una finestra
/// in un comando sincrono blocca il ciclo degli eventi su Windows.
#[tauri::command]
async fn term_detach(app: AppHandle, tab: String, title: String, query: String) -> Res<()> {
    let label = term_window(&tab)?;
    if let Some(w) = app.get_webview_window(&label) {
        let _ = w.unminimize();
        return w.set_focus().map_err(err);
    }
    let url = tauri::WebviewUrl::App(format!("index.html?{query}").into());
    tauri::WebviewWindowBuilder::new(&app, label, url).title(format!("{title} — OpsKey")).inner_size(960.0, 620.0).min_inner_size(480.0, 320.0).build().map_err(err)?;
    Ok(())
}

/// Chiude la finestra della scheda `tab`: la sessione non si chiude, torna alla principale
/// (vedi `on_window_event`).
#[tauri::command]
async fn term_undetach(app: AppHandle, tab: String) -> Res<()> {
    if let Some(w) = app.get_webview_window(&term_window(&tab)?) {
        w.destroy().map_err(err)?;
    }
    Ok(())
}

// ---------- sftp ----------

fn sftp(state: &AppState, id: &str) -> Res<Arc<Sftp>> {
    state.sftp.lock().unwrap().get(id).cloned().ok_or_else(|| "sessione SFTP chiusa".into())
}

#[tauri::command]
async fn sftp_open(app: AppHandle, state: State<'_, AppState>, item_id: String) -> Res<String> {
    let handle = connect_item(&app, &state, &item_id).await?;
    let ch = handle.channel_open_session().await.map_err(err)?;
    ch.request_subsystem(true, "sftp").await.map_err(err)?;
    let session = SftpSession::new(ch.into_stream()).await.map_err(err)?;
    let id = opskey_vault::new_id();
    let mut sftp = state.sftp.lock().unwrap();
    ensure_unlocked(&state)?;
    sftp.insert(id.clone(), Arc::new(Sftp { session, _handle: handle }));
    Ok(id)
}

#[derive(Serialize)]
struct Entry {
    name: String,
    is_dir: bool,
    size: u64,
    mtime: u32,
}

#[derive(Serialize)]
struct Listing {
    path: String,
    entries: Vec<Entry>,
}

#[tauri::command]
async fn sftp_list(state: State<'_, AppState>, id: String, path: String) -> Res<Listing> {
    let s = sftp(&state, &id)?;
    let path = s.session.canonicalize(if path.is_empty() { "." } else { &path }).await.map_err(err)?;
    let mut entries: Vec<Entry> = s
        .session
        .read_dir(path.clone())
        .await
        .map_err(err)?
        .map(|e| {
            let m = e.metadata();
            Entry { name: e.file_name(), is_dir: m.is_dir(), size: m.size.unwrap_or(0), mtime: m.mtime.unwrap_or(0) }
        })
        .filter(|e| e.name != "." && e.name != "..")
        .collect();
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(Listing { path, entries })
}

#[tauri::command]
async fn sftp_download(state: State<'_, AppState>, id: String, remote: String, local: String) -> Res<()> {
    let data = sftp(&state, &id)?.session.read(remote).await.map_err(err)?;
    std::fs::write(local, data).map_err(err)
}

/// Scarica un file remoto direttamente nel vault, cifrato.
#[tauri::command]
async fn sftp_to_vault(state: State<'_, AppState>, id: String, remote: String, node_id: Option<String>) -> Res<Item> {
    let data = zeroize::Zeroizing::new(sftp(&state, &id)?.session.read(remote.clone()).await.map_err(err)?);
    let name = remote.rsplit('/').next().unwrap_or("file").to_string();
    with_vault(&state, |v| v.import_file(node_id, name, &data))
}

#[tauri::command]
async fn sftp_upload(state: State<'_, AppState>, id: String, local: String, remote: String) -> Res<()> {
    let data = std::fs::read(local).map_err(err)?;
    sftp(&state, &id)?.session.write(remote, &data).await.map_err(err)
}

#[tauri::command]
async fn sftp_mkdir(state: State<'_, AppState>, id: String, path: String) -> Res<()> {
    sftp(&state, &id)?.session.create_dir(path).await.map_err(err)
}

#[tauri::command]
async fn sftp_remove(state: State<'_, AppState>, id: String, path: String, is_dir: bool) -> Res<()> {
    let s = sftp(&state, &id)?;
    if is_dir { s.session.remove_dir(path).await } else { s.session.remove_file(path).await }.map_err(err)
}

#[tauri::command]
async fn sftp_rename(state: State<'_, AppState>, id: String, from: String, to: String) -> Res<()> {
    sftp(&state, &id)?.session.rename(from, to).await.map_err(err)
}

#[tauri::command]
fn sftp_close(state: State<AppState>, id: String) {
    state.sftp.lock().unwrap().remove(&id);
}

// ---------- tunnel ----------

#[tauri::command]
async fn tunnel_start(app: AppHandle, state: State<'_, AppState>, item_id: String, def: TunnelDef) -> Res<tunnel::TunnelInfo> {
    tunnel::validate(std::slice::from_ref(&def))?;
    // si occupa la porta prima di collegarsi: se è già in uso si evita la connessione SSH
    let listener = tunnel::bind(def.local_port).await?;
    let title = with_vault(&state, |v| v.item(&item_id).map(|i| i.title.clone()))?;
    let conn = connect_item(&app, &state, &item_id).await?;
    let info = tunnel::TunnelInfo {
        id: opskey_vault::new_id(),
        item_id,
        title,
        local_port: def.local_port,
        remote_host: def.remote_host.trim().to_string(),
        remote_port: def.remote_port,
    };
    let id = info.id.clone();
    // lock tenuto fino all'inserimento: se il tunnel finisce subito, `on_end` lo trova già in mappa
    let mut tunnels = state.tunnels.lock().unwrap();
    ensure_unlocked(&state)?;
    let stop = tunnel::run(conn, listener, def, move || {
        app.state::<AppState>().tunnels.lock().unwrap().remove(&id);
        let _ = app.emit("tunnels-changed", ());
    });
    tunnels.insert(info.id.clone(), tunnel::Tunnel { info: info.clone(), _stop: stop });
    Ok(info)
}

#[tauri::command]
fn tunnel_stop(state: State<AppState>, id: String) {
    state.tunnels.lock().unwrap().remove(&id);
}

#[tauri::command]
fn tunnel_list(state: State<AppState>) -> Vec<tunnel::TunnelInfo> {
    let mut list: Vec<_> = state.tunnels.lock().unwrap().values().map(|t| t.info.clone()).collect();
    list.sort_by_key(|t| t.local_port);
    list
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // vale per tutte le finestre, anche quelle create dal config
        .plugin(tauri::plugin::Builder::<tauri::Wry>::new("nav-guard").on_navigation(|_, url| nav_allowed(url)).build())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(AppState::default())
        .setup(|app| {
            // prima di qualunque accesso al vault: porta i dati dalla cartella del vecchio identificatore
            let new = app.path().app_data_dir()?;
            if let Some(old) = new.parent().map(|p| p.join(datadir::OLD_IDENTIFIER)) {
                match datadir::migrate(&old, &new) {
                    Ok(true) => eprintln!("dati migrati da {} a {}", old.display(), new.display()),
                    Ok(false) => {}
                    // la vecchia cartella resta com'è: si riprova al prossimo avvio
                    Err(e) => eprintln!("migrazione della cartella dati non riuscita: {e}"),
                }
            }
            // kubeconfig temporanei rimasti da una sessione chiusa male
            if let Err(e) = kube::cleanup(&kube::dir()) {
                eprintln!("pulizia dei kubeconfig temporanei non riuscita: {e}");
            }
            Ok(())
        })
        .on_page_load(|w, p| {
            if w.label() != "main" || p.event() != tauri::webview::PageLoadEvent::Started {
                return;
            }
            // principale (ri)caricata: le sue schede sono perse, quindi sessioni e finestre staccate
            // rimaste non hanno più chi le chiuda. SFTP e tunnel non sono legati alle schede e restano.
            let app = w.app_handle();
            // vale anche per le risposte della chat: nessuno le leggerebbe né potrebbe interromperle
            app.state::<AppState>().chats.lock().unwrap().clear();
            for (_, s) in app.state::<AppState>().terms.lock().unwrap().drain() {
                s.close();
            }
            for (label, win) in app.webview_windows() {
                if label.starts_with("term-") {
                    let _ = win.destroy();
                }
            }
        })
        .on_window_event(|w, ev| {
            if !matches!(ev, WindowEvent::Destroyed) {
                return;
            }
            if w.label() == "main" {
                // la principale chiusa è l'uscita dall'app: chiude anche le finestre staccate
                w.app_handle().exit(0);
            } else if let Some(tab) = w.label().strip_prefix("term-") {
                // chiudere una finestra staccata riaggancia la scheda, la sessione resta viva
                let _ = w.emit_to("main", "term-reattach", tab);
            }
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            vault_create,
            vault_unlock,
            vault_lock,
            vault_reload,
            clipboard_copy,
            vault_change_password,
            vault_snapshot,
            item_get,
            vault_search_content,
            totp::totp_code,
            totp::totp_inspect,
            item_save,
            item_delete,
            item_forget_host_key,
            item_duplicate,
            node_save,
            node_delete,
            folder_create,
            folder_rename,
            folder_delete,
            settings_save,
            file_import,
            file_export,
            scan_export,
            file_text,
            markdown_html,
            ssh_keygen,
            ssh_key_inspect,
            ssh_key_read,
            shell_profiles,
            term_open_local,
            kube_contexts,
            kube_read,
            term_open_ssh,
            scan_script,
            server_scan,
            ai::ai_map,
            security_scan,
            component_sheet,
            security_register,
            security_register_event,
            security_verify,
            ai::security_review,
            term_write,
            term_resize,
            term_close,
            term_attach,
            term_detach,
            term_undetach,
            sftp_open,
            sftp_list,
            sftp_download,
            sftp_to_vault,
            sftp_upload,
            sftp_mkdir,
            sftp_remove,
            sftp_rename,
            sftp_close,
            tunnel_start,
            tunnel_stop,
            tunnel_list,
            ai::ai_suggest,
            ai::ai_chat,
            ai::ai_chat_stop, ai::ai_chat_dir,
            ai::ai_full_access,
            ai::ai_full_access_set,
            ai::ai_command_dangerous,
            ai::ai_test,
            ai::component_research_preview,
            ai::component_research,
            open_url,
            ai::ai_keys_status,
            ai::ai_key_set,
            ai::ollama_models,
            ai::ollama_pull,
        ])
        .build(tauri::generate_context!())
        .expect("errore all'avvio di OpsKey")
        .run(|app, ev| {
            if let RunEvent::Exit = ev {
                clear_clipboard(app, None);
                // chiude ascolti e sessioni dei tunnel prima di uscire
                app.state::<AppState>().tunnels.lock().unwrap().clear();
                // chiude le shell e cancella i loro kubeconfig, poi gli eventuali rimasti
                for (_, s) in app.state::<AppState>().terms.lock().unwrap().drain() {
                    s.close();
                }
                let _ = kube::cleanup(&kube::dir());
                opskey_llm::kill_running();
            }
        });
}

/// Origini dell'app: dev, produzione (macOS/Linux) e produzione su Windows. Tutto il resto è rifiutato.
fn nav_allowed(url: &tauri::Url) -> bool {
    matches!(
        (url.scheme(), url.host_str(), url.port()),
        ("http", Some("localhost"), Some(1430)) | ("tauri", Some("localhost"), None) | ("http", Some("tauri.localhost"), None)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn ai_alerts_survive_only_on_the_same_scan() {
        use opskey_vault::{Alert, SecurityReport, ServerScan};
        let alert = |source: &str| Alert { source: source.into(), ..Default::default() };
        let previous = SecurityReport { analyzed_at: 100, provider_model: "locale x".into(), alerts: vec![alert("rule"), alert("ai")] };
        let same = super::rules_report(&ServerScan { scanned_at: 100, ..Default::default() }, Some(&previous));
        assert_eq!(same.alerts.iter().filter(|a| a.source == "ai").count(), 1);
        assert_eq!(same.provider_model, "locale x");
        let newer = super::rules_report(&ServerScan { scanned_at: 101, ..Default::default() }, Some(&previous));
        assert!(newer.alerts.iter().all(|a| a.source != "ai") && newer.provider_model.is_empty());
    }

    /// Report salvato prima del motore dichiarativo (id `rule:…`): si legge ancora e la nuova
    /// analisi sostituisce gli alert delle regole con gli id stabili, tenendo quelli AI.
    #[test]
    fn old_rule_report_still_readable() {
        use opskey_vault::{ListenPort, SecurityReport, ServerInventory, ServerScan};
        let old: SecurityReport = serde_json::from_str(
            r#"{"analyzed_at":100,"provider_model":"locale x","alerts":[
                {"id":"rule:exposed:6379","severity":"critical","category":"exposure","title":"Redis","detail":"","component":"redis","port":6379,"cve":[],"remediation":"","source":"rule"},
                {"id":"ai:1","severity":"high","category":"cve","title":"CVE","detail":"","component":null,"port":null,"cve":["CVE-2024-1"],"remediation":"","source":"ai"}]}"#,
        )
        .unwrap();
        assert_eq!(old.alerts[0].id, "rule:exposed:6379");
        let inv = ServerInventory { ports: vec![ListenPort { port: 6379, addr: "0.0.0.0".into(), process: String::new() }], ..Default::default() };
        let report = super::rules_report(&ServerScan { scanned_at: 100, inventory: inv, ..Default::default() }, Some(&old));
        let ids: Vec<&str> = report.alerts.iter().map(|a| a.id.as_str()).collect();
        assert!(ids.contains(&"net.data-port-exposed:6379") && ids.contains(&"ai:1") && !ids.contains(&"rule:exposed:6379"), "{ids:?}");
    }

    use super::*;

    #[test]
    fn navigation_only_to_app_origins() {
        let ok = |u: &str| nav_allowed(&tauri::Url::parse(u).unwrap());
        for u in ["http://localhost:1430/", "http://localhost:1430/x?y=1#z", "tauri://localhost/", "tauri://localhost/index.html", "http://tauri.localhost/"] {
            assert!(ok(u), "{u}");
        }
        for u in ["https://evil.com/", "http://localhost:1431/", "http://localhost/", "https://localhost:1430/", "http://localhost.evil.com:1430/", "http://tauri.localhost.evil.com/", "http://user@evil.com:1430@localhost/", "javascript:alert(1)", "file:///c:/x", "data:text/html,x", "about:blank"] {
            assert!(!ok(u), "{u}");
        }
    }

    fn server(id: &str, title: &str, jump: Option<&str>) -> Item {
        serde_json::from_value(serde_json::json!({
            "id": id, "node_id": null, "kind": "server", "title": title,
            "server": { "jump_host_id": jump }
        }))
        .unwrap()
    }

    #[test]
    fn jump_errors_name_the_item_to_fix() {
        let items = vec![server("a", "Web", Some("x")), server("b", "Db", Some("a"))];
        let e = ssh::jump_chain("b", |id| jump_of(&items, id)).unwrap_err();
        assert!(e.starts_with("«Web»") && e.contains("non esiste più"), "{e}");
        let ok = vec![server("a", "Web", None), server("b", "Db", Some("a"))];
        assert_eq!(ssh::jump_chain("b", |id| jump_of(&ok, id)).unwrap(), ["a", "b"]);
    }

    #[test]
    fn save_refuses_a_jump_host_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::create(dir.path(), "password di prova lunga").unwrap();
        let a = save_checked(&mut v, server("", "A", None)).unwrap();
        let b = save_checked(&mut v, server("", "B", Some(&a.id))).unwrap();
        assert!(save_checked(&mut v, server(&a.id, "A", Some(&b.id))).unwrap_err().to_string().contains("ciclo"));
        assert_eq!(v.item(&a.id).unwrap().server.as_ref().unwrap().jump_host_id, None);
    }
}
