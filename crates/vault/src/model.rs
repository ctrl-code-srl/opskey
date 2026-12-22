//! Contenuto del vault: albero libero (gruppo, cliente, brand, progetto) e voci.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Valore segreto in chiaro (password, chiave privata, kubeconfig, testo): si
/// azzera quando esce di scena, così il buffer liberato non lo conserva. In JSON
/// è una stringa normale; `Debug` non lo mostra. Le copie fatte fuori da questo
/// tipo (riallocazioni, serde, IPC verso la webview) restano: vedi `FORMAT.md`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::ops::Deref for Secret {
    type Target = String;
    fn deref(&self) -> &String {
        &self.0
    }
}

impl std::ops::DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut String {
        &mut self.0
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Self {
        Secret(s)
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

impl PartialEq<&str> for Secret {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_empty() { "\"\"" } else { "<segreto>" })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Group,
    Client,
    Brand,
    Project,
}

impl NodeKind {
    /// Solo il progetto è una foglia; gli altri tipi annidano qualunque tipo.
    pub fn is_container(self) -> bool {
        !matches!(self, NodeKind::Project)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: NodeKind,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Cartelle esplicite del nodo: restano anche vuote. Le voci le usano per nome (`Item::folder`).
    #[serde(default)]
    pub folders: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// Utente, password, token, link: campi liberi.
    Credential,
    SshKey,
    Server,
    /// Documento markdown.
    Document,
    File,
    /// Kubeconfig YAML, aperto in un terminale locale con `KUBECONFIG`.
    Kubeconfig,
}

/// Scansione in sola lettura di un server: inventario e mappa AI facoltativa.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerScan {
    pub scanned_at: u64,
    pub inventory: ServerInventory,
    /// Mappa proposta dall'AI, già validata contro gli id dell'inventario.
    pub graph: Option<serde_json::Value>,
    pub notes: String,
}

/// Inventario letto dal server (non fidato: ripulito da chi lo produce).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerInventory {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub uptime: String,
    pub cpus: u32,
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    /// Modello della CPU (`lscpu` o `/proc/cpuinfo`).
    pub cpu_model: String,
    /// Core fisici (core per socket × socket); 0 = sconosciuto. `cpus` sono i thread.
    pub cpu_cores: u32,
    /// Architettura, es. `x86_64`.
    pub arch: String,
    /// Carico medio 1/5/15 minuti, es. `0.12 0.30 0.25`.
    pub load: String,
    /// `systemd-detect-virt`: `kvm`, `lxc`, `none` (macchina fisica)…
    pub virt: String,
    /// Ultimo avvio (`uptime -s`, ora locale del server).
    pub boot: String,
    pub disks: Vec<Disk>,
    pub addresses: Vec<NetAddr>,
    pub ports: Vec<ListenPort>,
    pub services: Vec<String>,
    pub components: Vec<Component>,
    pub containers: Vec<Container>,
    // Campi dell'inventario di sicurezza: assenti nelle scansioni più vecchie.
    pub os_release: OsRelease,
    /// Tutti i pacchetti installati, ordinati per nome. Vuoto non significa
    /// "nessun pacchetto": conta [`ServerInventory::fact`] di `packages`.
    pub packages: Vec<Package>,
    pub kernel_info: KernelInfo,
    /// Fatti di configurazione (`sshd.permitrootlogin`, `firewall.active`…).
    pub facts: BTreeMap<String, Fact>,
    /// Porte UDP in ascolto, separate da `ports` (solo TCP, usate da mappa e regole).
    pub udp_ports: Vec<ListenPort>,
}

impl ServerInventory {
    /// Il fatto `key`; uno mai raccolto è [`Fact::Unknown`].
    pub fn fact(&self, key: &str) -> Fact {
        self.facts.get(key).cloned().unwrap_or_default()
    }
}

/// Esito di una sonda: una regola su un fatto sconosciuto è "non valutabile",
/// mai "superata".
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Fact {
    Value(String),
    /// Verificato che non c'è (chiave non impostata, programma non installato).
    Absent,
    /// Non permesso, comando mancante, tempo scaduto o mai raccolto.
    #[default]
    Unknown,
}

/// Campi di `/etc/os-release` che servono a scegliere gli avvisi.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OsRelease {
    pub id: String,
    pub id_like: String,
    pub version_id: String,
    pub codename: String,
}

/// Pacchetto installato. I campi vuoti non si salvano: tengono piccola la voce.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Package {
    pub name: String,
    /// Versione esatta (`[epoca:]versione[-rilascio]`).
    pub version: String,
    /// Pacchetto sorgente; vuoto se ha lo stesso nome del binario.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Versione del sorgente; vuota se uguale a `version`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub arch: String,
    /// Solo rpm: distingue la distribuzione dai terzi.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vendor: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct KernelInfo {
    /// `uname -r`: il kernel in esecuzione, che può essere più vecchio di quello installato.
    pub running: String,
    /// `uname -v`.
    pub build: String,
    /// `/proc/version_signature` (Ubuntu), "" se assente.
    pub signature: String,
    /// Versione del pacchetto del kernel in esecuzione, "" se non identificato.
    pub package_version: String,
    /// Marcatore `/var/run/reboot-required` (famiglia Debian).
    pub reboot_required: Fact,
}

/// Opzioni di un container lette con un modello fisso di `inspect`: mai
/// variabili d'ambiente, comando o etichette (possono contenere segreti).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ContainerSecurity {
    pub privileged: bool,
    pub network_mode: String,
    /// "" = predefinito dell'immagine (di norma root).
    pub user: String,
    /// Sorgenti dei mount sull'host.
    pub mounts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Disk {
    pub mount: String,
    pub fs_type: String,
    pub size: String,
    pub used: String,
    pub use_pct: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetAddr {
    pub iface: String,
    pub state: String,
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ListenPort {
    pub port: u16,
    pub addr: String,
    /// Solo il nome del processo, mai la riga di comando.
    pub process: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Component {
    /// Id stabile nella scansione (es. `nginx`, `port:8080`): lo usa la mappa.
    pub id: String,
    pub name: String,
    pub version: String,
    /// `web`, `app`, `runtime`, `data`, `container`, `network`, `security`, `system`.
    pub kind: String,
    pub ports: Vec<u16>,
    /// `binary`, `package` o `port`.
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Container {
    /// `ct:<nome>`.
    pub id: String,
    pub name: String,
    pub image: String,
    pub ports: String,
    pub status: String,
    /// Progetto compose (`com.docker.compose.project`), "" se assente.
    pub project: String,
    /// `docker` o `podman`.
    pub engine: String,
    /// `None` = non ispezionato (sconosciuto).
    pub security: Option<ContainerSecurity>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: Secret,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SshKey {
    pub algorithm: String,
    pub public_key: String,
    /// Formato OpenSSH; cifrata con `passphrase` se questa non è vuota.
    pub private_key: Secret,
    pub passphrase: Secret,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Secret,
    /// Voce `ssh_key` da usare al posto (o prima) della password.
    pub key_item_id: Option<String>,
    /// Impronta SHA256 della chiave host accettata al primo collegamento (TOFU).
    pub host_key: String,
    /// Sistema operativo rilevato all'ultimo collegamento SSH; lo scrive solo
    /// [`crate::Vault::set_server_os`], `save_item` conserva quello salvato.
    pub os: Option<ServerOs>,
    /// Ultima scansione dell'architettura; la scrive solo
    /// [`crate::Vault::set_server_scan`], `save_item` conserva quella salvata.
    pub scan: Option<ServerScan>,
    /// Ultima analisi di sicurezza; la scrive solo [`crate::Vault::set_server_security`].
    /// Una nuova scansione non la cancella: è "vecchia" se `analyzed_at < scan.scanned_at`.
    pub security: Option<SecurityReport>,
    /// Voce `server` attraverso cui collegarsi (jump host); può a sua volta averne uno.
    pub jump_host_id: Option<String>,
    /// Inoltri di porta locali (`ssh -L`) definiti per questo server.
    pub tunnels: Vec<TunnelDef>,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 22,
            username: String::new(),
            password: Secret::default(),
            key_item_id: None,
            host_key: String::new(),
            os: None,
            scan: None,
            security: None,
            jump_host_id: None,
            tunnels: Vec::new(),
        }
    }
}

/// Kubeconfig di una voce `kubeconfig`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Kubeconfig {
    /// YAML completo: segreto (token e certificati client).
    pub config: Secret,
    /// Contesto da usare quando non se ne sceglie uno; `None` = `current-context` del file.
    pub default_context: Option<String>,
    /// Nomi dei contesti, ricavati dal backend a ogni salvataggio: non segreti.
    pub contexts: Vec<String>,
    /// Voce `server` da usare come jump o tunnel verso l'API: preparato, non ancora usato.
    pub jump_server_id: Option<String>,
}

/// Tunnel locale: `127.0.0.1:local_port` → `remote_host:remote_port` visto dal server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelDef {
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

/// Alert di sicurezza: regole locali (`source = "rule"`) e AI (`"ai"`, CVE da verificare).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct SecurityReport {
    pub analyzed_at: u64,
    /// Es. "anthropic claude-haiku-4-5"; vuoto = solo regole locali.
    pub provider_model: String,
    pub alerts: Vec<Alert>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Warning,
    #[default]
    Info,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertCategory {
    Exposure,
    Version,
    Cve,
    #[default]
    Config,
    Hardening,
    Resources,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Alert {
    pub id: String,
    pub severity: Severity,
    pub category: AlertCategory,
    pub title: String,
    pub detail: String,
    /// Id di un componente o container dell'inventario.
    pub component: Option<String>,
    pub port: Option<u16>,
    pub cve: Vec<String>,
    pub remediation: String,
    /// `rule` o `ai`.
    pub source: String,
}

/// Dati letti dal server (non fidati: già ripuliti e accorciati da chi li produce).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ServerOs {
    /// Es. "Debian GNU/Linux 12 (bookworm)".
    pub pretty_name: String,
    /// Es. "Linux 6.1.0-18-amd64 x86_64".
    pub kernel: String,
    pub checked_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub node_id: Option<String>,
    pub kind: ItemKind,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Cartella libera dentro il nodo ("" = nessuna).
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub key: Option<SshKey>,
    #[serde(default)]
    pub server: Option<Server>,
    #[serde(default)]
    pub kube: Option<Kubeconfig>,
    /// Testo markdown (documenti) o note libere.
    #[serde(default)]
    pub content: Secret,
    /// Il contenuto del file sta cifrato in `blobs/<id>.enc`.
    #[serde(default)]
    pub file: Option<FileMeta>,
    #[serde(default)]
    pub updated_at: u64,
    /// Ultima modifica del materiale segreto (0 = la voce non ha segreti);
    /// la imposta solo il vault in `save_item`.
    #[serde(default)]
    pub secret_changed_at: u64,
}

impl Item {
    /// Copia senza i valori segreti: è quella che va all'interfaccia per elenchi e ricerca.
    /// Anche il testo (`content`) resta nel backend: si legge con `item_get`.
    pub fn redacted(&self) -> Item {
        let mut it = self.clone();
        it.content.clear();
        for f in it.fields.iter_mut().filter(|f| f.secret) {
            f.value.clear();
        }
        if let Some(k) = it.key.as_mut() {
            k.private_key.clear();
            k.passphrase.clear();
        }
        if let Some(s) = it.server.as_mut() {
            s.password.clear();
        }
        if let Some(k) = it.kube.as_mut() {
            k.config.clear();
        }
        it
    }

    /// Materiale segreto non vuoto, per capire se un salvataggio lo cambia.
    pub(crate) fn secret_material(&self) -> Vec<&str> {
        let fields = self.fields.iter().filter(|f| f.secret).map(|f| f.value.as_str());
        let key = self.key.iter().flat_map(|k| [k.private_key.as_str(), k.passphrase.as_str()]);
        let server = self.server.iter().map(|s| s.password.as_str());
        let kube = self.kube.iter().map(|k| k.config.as_str());
        fields.chain(key).chain(server).chain(kube).filter(|v| !v.is_empty()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub clipboard_clear_seconds: u32,
    /// Assistente AI. Le chiavi API non stanno qui ma in [`AiKeys`]: le
    /// `Settings` vanno all'interfaccia così come sono.
    pub ai: AiSettings,
    /// Avviso di rotazione per i segreti più vecchi di così (0 = disattivato).
    pub secret_max_age_days: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_lock_minutes: 10, clipboard_clear_seconds: 30, ai: AiSettings::default(), secret_max_age_days: 180 }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AiSettings {
    /// `""` (disattivato), `local`, `anthropic`, `openai`, `claude_cli`.
    pub provider: String,
    /// Vuoto: modello predefinito del provider.
    pub model: String,
    /// Vuoto: base URL predefinita (usata da `local` e `openai`).
    pub base_url: String,
    /// Id del provider cloud per cui l'utente ha dato il consenso all'invio
    /// della richiesta; vale solo se coincide con `provider`.
    pub cloud_consent: String,
}

/// Chiavi API dell'assistente: cifrate con il resto del vault, mai inviate
/// all'interfaccia (che vede solo se sono impostate).
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AiKeys {
    pub anthropic: Secret,
    pub openai: Secret,
}

impl std::fmt::Debug for AiKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiKeys").field("anthropic", &!self.anthropic.is_empty()).field("openai", &!self.openai.is_empty()).finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultData {
    pub nodes: Vec<Node>,
    pub items: Vec<Item>,
    pub settings: Settings,
    pub ai_keys: AiKeys,
}
