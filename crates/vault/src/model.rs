//! Contenuto del vault: albero libero (gruppo, cliente, brand, progetto) e voci.

use serde::{Deserialize, Serialize};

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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SshKey {
    pub algorithm: String,
    pub public_key: String,
    /// Formato OpenSSH; cifrata con `passphrase` se questa non è vuota.
    pub private_key: String,
    pub passphrase: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    /// Voce `ssh_key` da usare al posto (o prima) della password.
    pub key_item_id: Option<String>,
    /// Impronta SHA256 della chiave host accettata al primo collegamento (TOFU).
    pub host_key: String,
}

impl Default for Server {
    fn default() -> Self {
        Self { host: String::new(), port: 22, username: String::new(), password: String::new(), key_item_id: None, host_key: String::new() }
    }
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
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub key: Option<SshKey>,
    #[serde(default)]
    pub server: Option<Server>,
    /// Testo markdown (documenti) o note libere.
    #[serde(default)]
    pub content: String,
    /// Il contenuto del file sta cifrato in `blobs/<id>.enc`.
    #[serde(default)]
    pub file: Option<FileMeta>,
    #[serde(default)]
    pub updated_at: u64,
}

impl Item {
    /// Copia senza i valori segreti: è quella che va all'interfaccia per elenchi e ricerca.
    pub fn redacted(&self) -> Item {
        let mut it = self.clone();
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
        it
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
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_lock_minutes: 10, clipboard_clear_seconds: 30, ai: AiSettings::default() }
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
    pub anthropic: String,
    pub openai: String,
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
