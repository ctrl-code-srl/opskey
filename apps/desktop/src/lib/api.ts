/** Tipi e comandi IPC del backend (specchio di `crates/vault/src/model.rs` e `src-tauri/src/lib.rs`). */
import { Channel, invoke } from "@tauri-apps/api/core";

export type NodeKind = "group" | "client" | "brand" | "project";
export type ItemKind = "credential" | "ssh_key" | "server" | "document" | "file" | "kubeconfig" | "totp";

export interface VNode {
  id: string;
  parent_id: string | null;
  kind: NodeKind;
  name: string;
  description: string;
  /** Cartelle esplicite (anche vuote); gestite solo con `folder*`, `nodeSave` non le cambia. */
  folders: string[];
}
export interface Field {
  name: string;
  value: string;
  secret: boolean;
}
export interface SshKey {
  algorithm: string;
  public_key: string;
  private_key: string;
  passphrase: string;
  fingerprint: string;
}
export interface Server {
  host: string;
  port: number;
  username: string;
  password: string;
  key_item_id: string | null;
  host_key: string;
  /** Voce `server` attraverso cui collegarsi (jump host); `null` = collegamento diretto. */
  jump_host_id: string | null;
  /** Inoltri di porta locali (`ssh -L`), avviabili con `tunnelStart`. */
  tunnels: TunnelDef[];
  /** Rilevato dal backend al collegamento SSH; `item_save` lo ignora. */
  os?: ServerOs | null;
  /** Ultima scansione dell'architettura (`server_scan`): dal vault v4 sta nel registro e il
   *  backend la copia qui nelle voci che manda; `item_save` la ignora. */
  scan?: ServerScan | null;
  /** Ultima analisi di sicurezza (`security_scan`, `security_review`); come `scan`. */
  security?: SecurityReport | null;
}
/** Specchio di `TunnelDef` in `crates/vault/src/model.rs`: ascolto su 127.0.0.1:local_port. */
export interface TunnelDef {
  local_port: number;
  remote_host: string;
  remote_port: number;
}
/** Tunnel attivo (`src-tauri/src/tunnel.rs`). */
export interface TunnelInfo extends TunnelDef {
  id: string;
  item_id: string;
  title: string;
}
export type Severity = "critical" | "high" | "warning" | "info";
export type AlertCategory = "exposure" | "version" | "cve" | "config" | "hardening" | "resources";
/** Specchio di `SecurityReport`/`Alert` in `crates/vault/src/model.rs`. */
export interface SecurityReport {
  analyzed_at: number;
  /** Vuoto: solo regole locali. */
  provider_model: string;
  alerts: Alert[];
}
export interface Alert {
  id: string;
  severity: Severity;
  category: AlertCategory;
  title: string;
  detail: string;
  /** Id di un componente o container dell'inventario. */
  component: string | null;
  port: number | null;
  /** Con `source = "ai"` sono possibili CVE da verificare. */
  cve: string[];
  remediation: string;
  source: "rule" | "ai";
}
/** Specchio di `SecurityRegister` e collegati in `crates/vault/src/model.rs`. */
export type FindingStatus = "open" | "fixed" | "accepted" | "false_positive";
export type RegisterEventKind =
  | "detected" | "fix_not_confirmed" | "fix_verified" | "not_verifiable" | "regressed" | "waiver_void" | "waiver_expired"
  | "fix_declared" | "accepted" | "false_positive" | "reopened" | "verified" | "legacy";
export type VerifyMethod = { type: "check"; check: string } | { type: "manual"; reason: string };
export type VerifyOutcome = "resolved" | "still_present" | "undetermined";
export interface Verification {
  method: VerifyMethod;
  outcome: VerifyOutcome;
}
export interface Waiver {
  fingerprint: string;
  evidence: string;
  severity: Severity;
  kev: boolean;
  /** Secondi Unix; 0 = nessuna scadenza. */
  expires: number;
}
export interface FindingState {
  status: FindingStatus;
  severity: Severity;
  title: string;
  fingerprint: string;
  evidence: string;
  kev?: boolean;
  first_seen: number;
  last_seen: number;
  fix_declared?: boolean;
  fix_not_confirmed?: boolean;
  not_verifiable?: boolean;
  waiver?: Waiver | null;
  cve?: CveFinding | null;
}
export interface RegisterEvent {
  id: string;
  finding: string;
  at: number;
  device: string;
  author?: string;
  kind: RegisterEventKind;
  before: FindingStatus | null;
  after: FindingStatus | null;
  note?: string;
  evidence?: string;
  expires?: number;
  pack_seq?: number;
  rules_version?: string;
  verification?: Verification | null;
}
/** Campi che `component_research` manda al modello, e nient'altro. */
export interface ResearchInput {
  name: string;
  product: string;
  version: string;
  branch: string | null;
  provenance: string;
  distribution: string | null;
  release: string | null;
  support_state: string;
  support_until: string | null;
  latest_in_branch: string | null;
  latest_branch: string | null;
  cve_count: number | null;
  cve_ids: string[];
}
/** Approfondimento AI (`docs/component-research.schema.json`): testo non fidato, mai come HTML. */
export interface ComponentResearch {
  summary: string;
  issues: { title: string; cve: string | null; severity: "critical" | "high" | "medium" | "low" | "unknown"; source: string | null }[];
  update: { to: string; risks: string[]; migration: string };
  sources: { url: string; title: string }[];
  web: boolean;
  model: string;
  /** Secondi Unix. */
  at: number;
}
/** Scheda per componente (`component_sheet`); schema in `docs/component-card.schema.json`. */
export interface ComponentSheet {
  lifecycle: "secpack" | "builtin";
  date: string;
  components: ComponentCard[];
}
export interface ComponentCard {
  id: string;
  name: string;
  version: string;
  package: { name: string; version: string } | null;
  provenance: { kind: "distro" | "external" | "unknown"; evidence: string };
  product: string;
  branch: string | null;
  support: {
    basis: "distribution" | "upstream" | "none";
    product: string;
    cycle: string | null;
    state: "supported" | "ending" | "eol" | "unknown";
    until: string | null;
    active_until: string | null;
  };
  latest_in_branch: string | null;
  latest_branch: string | null;
  cves:
    | { state: "counted"; count: number; fixed: string | null; findings: string[] }
    | { state: "not_covered"; reason: string }
    | { state: "unavailable"; reason: string };
  actions: { kind: string; text: string; target?: string }[];
}

export interface SecurityRegister {
  id: string;
  server_id: string;
  scan: ServerScan | null;
  security: SecurityReport | null;
  findings: Record<string, FindingState>;
  events: RegisterEvent[];
  cve?: CveEval | null;
}
/** Specchio di `UserAction` in `crates/secscan/src/register.rs`. `expires`: 0 = 90 giorni. */
export type RegisterAction =
  | { action: "declare_fix"; note: string }
  | { action: "accept"; reason: string; expires: number }
  | { action: "false_positive"; reason: string }
  | { action: "reopen"; note: string }
  | { action: "verify"; verification: Verification; evidence: string; note: string };
/** Specchio di `CveEval` in `crates/vault/src/model.rs`. */
export interface CveEval {
  scanned_at: number;
  /** Perché le CVE non sono state valutate; assente se lo sono state. */
  reason?: string;
  release: string;
  seq: number;
  generated_at: number;
}
/** Specchio di `CveFinding` in `crates/vault/src/model.rs`: le CVE di un pacchetto. */
export interface CveFinding {
  package: string;
  installed: string;
  /** Versione che chiude tutte le CVE correggibili. */
  fixed?: string;
  /** EPSS più alto, in millesimi. */
  epss: number;
  kernel: boolean;
  /** Quante CVE; `cves` elenca solo le prime. */
  total: number;
  cves: CveRef[];
}
export interface CveRef {
  id: string;
  severity: Severity;
  kev?: boolean;
  epss?: number;
  fixed?: string;
}

/** Cartella del pacchetto dati CVE: un percorso di questo dispositivo, quindi fuori dal vault. */
export const secpackDir = {
  get: () => localStorage.getItem("secpackDir") ?? "",
  set: (dir: string) => localStorage.setItem("secpackDir", dir),
};

export interface ServerScan {
  scanned_at: number;
  inventory: ServerInventory;
  /** Mappa AI già validata dal backend (`crates/llm/src/archmap.rs`). */
  graph: AiGraph | null;
  notes: string;
}
export type ComponentKind = "web" | "app" | "runtime" | "data" | "container" | "network" | "security" | "system";
export interface InvComponent {
  id: string;
  name: string;
  version: string;
  kind: ComponentKind;
  ports: number[];
  source: string;
}
export interface InvContainer {
  id: string;
  name: string;
  image: string;
  ports: string;
  status: string;
  project: string;
  engine: string;
}
export interface ServerInventory {
  hostname: string;
  os: string;
  kernel: string;
  uptime: string;
  cpus: number;
  mem_total_mb: number;
  mem_used_mb: number;
  // campi aggiunti dopo: assenti nelle scansioni salvate prima (il backend mette i default)
  swap_total_mb: number;
  swap_used_mb: number;
  cpu_model: string;
  /** Core fisici (0 = sconosciuto); `cpus` sono i thread. */
  cpu_cores: number;
  arch: string;
  /** Carico medio 1/5/15 min. */
  load: string;
  /** `systemd-detect-virt`: kvm, lxc, none… */
  virt: string;
  /** Ultimo avvio, ora locale del server. */
  boot: string;
  disks: { mount: string; fs_type: string; size: string; used: string; use_pct: string }[];
  addresses: { iface: string; state: string; addrs: string[] }[];
  ports: { port: number; addr: string; process: string }[];
  services: string[];
  components: InvComponent[];
  containers: InvContainer[];
}
export interface AiGraph {
  groups: { id: string; label: string; kind: ComponentKind }[];
  nodes: { id: string; group: string | null; role: string }[];
  edges: { source: string; target: string; label: string }[];
}
export interface ServerOs {
  pretty_name: string;
  kernel: string;
  checked_at: number;
}
export interface Item {
  id: string;
  node_id: string | null;
  kind: ItemKind;
  title: string;
  description: string;
  tags: string[];
  /** Cartella libera dentro il nodo ("" = nessuna). */
  folder: string;
  url: string;
  fields: Field[];
  key: SshKey | null;
  server: Server | null;
  /** Facoltativo: assente nelle voci salvate prima del tipo kubeconfig. */
  kube?: Kubeconfig | null;
  /** Solo nelle voci `totp`. */
  totp?: Totp | null;
  content: string;
  file: { name: string; size: number } | null;
  updated_at: number;
  /** Ultimo cambio dei segreti, impostato dal backend (0 = nessun segreto). */
  secret_changed_at: number;
}
/** Specchio di `Totp` in `crates/vault/src/model.rs`. */
export interface Totp {
  /** Il backend non la manda mai: qui c'è solo una chiave (o un link otpauth) nuova da salvare. */
  secret: string;
  algorithm: "sha1" | "sha256" | "sha512";
  digits: number;
  period: number;
  issuer: string;
  account: string;
  credential_id: string | null;
}
/** Specchio di `Inspected` in `src-tauri/src/totp.rs`: mai la chiave. */
export interface TotpInspected {
  /** Parametri del link o del QR; null per una chiave da sola. */
  link: Totp | null;
  /** Chiave sotto gli 80 bit. */
  weak: boolean;
}
/** Specchio di `Code` in `src-tauri/src/totp.rs`. */
export interface TotpCode {
  code: string;
  seconds_left: number;
  period: number;
}
/** Specchio di `Kubeconfig` in `crates/vault/src/model.rs`. */
export interface Kubeconfig {
  /** YAML completo: segreto, vuoto nello snapshot. */
  config: string;
  default_context: string | null;
  /** Nomi dei contesti, ricavati dal backend al salvataggio. */
  contexts: string[];
  /** Server per jump/tunnel: preparato, non ancora usato. */
  jump_server_id: string | null;
}
/** Terminale locale con `KUBECONFIG` dalla voce (`context` null = predefinito). */
export interface KubeTarget {
  item_id: string;
  context: string | null;
}
export interface Settings {
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
  /** Avviso di rotazione dopo tanti giorni (0 = disattivato). */
  secret_max_age_days: number;
  /** Facoltativo per compatibilità; il backend lo riempie sempre nello snapshot. */
  ai?: AiSettings;
}
export interface Snapshot {
  nodes: VNode[];
  items: Item[];
  settings: Settings;
}
export interface Profile {
  id: string;
  name: string;
}
export interface SftpEntry {
  name: string;
  is_dir: boolean;
  size: number;
  mtime: number;
}

export function blankItem(kind: ItemKind, nodeId: string | null): Item {
  return {
    id: "",
    node_id: nodeId,
    kind,
    title: "",
    description: "",
    tags: [],
    folder: "",
    url: "",
    fields: kind === "credential" ? [{ name: "utente", value: "", secret: false }, { name: "password", value: "", secret: true }] : [],
    key: kind === "ssh_key" ? { algorithm: "", public_key: "", private_key: "", passphrase: "", fingerprint: "" } : null,
    kube: kind === "kubeconfig" ? { config: "", default_context: null, contexts: [], jump_server_id: null } : null,
    server: kind === "server" ? { host: "", port: 22, username: "", password: "", key_item_id: null, host_key: "", jump_host_id: null, tunnels: [] } : null,
    ...(kind === "totp" ? { totp: { secret: "", algorithm: "sha1", digits: 6, period: 30, issuer: "", account: "", credential_id: null } } : {}),
    content: "",
    file: null,
    updated_at: 0,
    secret_changed_at: 0,
  };
}

export const api = {
  status: () => invoke<{ exists: boolean; unlocked: boolean }>("vault_status"),
  create: (password: string) => invoke<void>("vault_create", { password }),
  unlock: (password: string) => invoke<string[]>("vault_unlock", { password }),
  lock: () => invoke<void>("vault_lock"),
  reload: () => invoke<string[]>("vault_reload"),
  changePassword: (old: string, next: string) => invoke<void>("vault_change_password", { old, new: next }),
  snapshot: () => invoke<Snapshot>("vault_snapshot"),
  searchContent: (query: string) => invoke<string[]>("vault_search_content", { query }),
  itemGet: (id: string) => invoke<Item>("item_get", { id }),
  /** `qrPath`: immagine del QR da cui il backend legge la chiave di un codice 2FA. */
  itemSave: (item: Item, qrPath: string | null = null) => invoke<Item>("item_save", { item, qrPath }),
  totpCode: (id: string) => invoke<TotpCode>("totp_code", { id }),
  /** Controlla chiave, link o QR senza salvare; il QR che si salva deve essere passato di qui. */
  totpInspect: (text: string, qrPath: string | null) => invoke<TotpInspected>("totp_inspect", { text, qrPath }),
  itemDelete: (id: string) => invoke<void>("item_delete", { id }),
  itemDuplicate: (id: string) => invoke<Item>("item_duplicate", { id }),
  // true: con `app.run` distingue il successo dall'errore (che dà undefined)
  itemForgetHostKey: (id: string) => invoke<void>("item_forget_host_key", { id }).then(() => true),
  nodeSave: (node: VNode) => invoke<VNode>("node_save", { node }),
  nodeDelete: (id: string) => invoke<void>("node_delete", { id }),
  folderCreate: (nodeId: string, name: string) => invoke<void>("folder_create", { nodeId, name }),
  folderRename: (nodeId: string, old: string, next: string) => invoke<void>("folder_rename", { nodeId, old, new: next }),
  folderDelete: (nodeId: string, name: string) => invoke<void>("folder_delete", { nodeId, name }),
  settingsSave: (settings: Settings) => invoke<void>("settings_save", { settings }),
  fileImport: (path: string, nodeId: string | null) => invoke<Item>("file_import", { path, nodeId }),
  fileExport: (id: string, path: string) => invoke<void>("file_export", { id, path }),
  fileText: (id: string) => invoke<string | null>("file_text", { id }),
  markdown: (text: string) => invoke<string>("markdown_html", { text }),
  keygen: (algorithm: string, comment: string, passphrase: string) => invoke<SshKey>("ssh_keygen", { algorithm, comment, passphrase }),
  keyRead: (path: string, passphrase: string) => invoke<SshKey>("ssh_key_read", { path, passphrase }),
  keyInspect: (privateKey: string, passphrase: string) => invoke<SshKey>("ssh_key_inspect", { privateKey, passphrase }),
  profiles: () => invoke<Profile[]>("shell_profiles"),
  termOpenLocal: (profile: string, cols: number, rows: number, onData: Channel<ArrayBuffer>, kube: KubeTarget | null = null) =>
    invoke<string>("term_open_local", { profile, cols, rows, onData, kube }),
  kubeContexts: (config: string) => invoke<string[]>("kube_contexts", { config }),
  kubeRead: (path: string) => invoke<string>("kube_read", { path }),
  termOpenSsh: (itemId: string, cols: number, rows: number, onData: Channel<ArrayBuffer>) =>
    invoke<string>("term_open_ssh", { itemId, cols, rows, onData }),
  termWrite: (id: string, data: string) => invoke<void>("term_write", { id, data }),
  termResize: (id: string, cols: number, rows: number) => invoke<void>("term_resize", { id, cols, rows }),
  termClose: (id: string) => invoke<void>("term_close", { id }),
  termAttach: (id: string, onData: Channel<ArrayBuffer>) => invoke<void>("term_attach", { id, onData }),
  termDetach: (tab: string, title: string, query: string) => invoke<void>("term_detach", { tab, title, query }),
  termUndetach: (tab: string) => invoke<void>("term_undetach", { tab }),
  sftpOpen: (itemId: string) => invoke<string>("sftp_open", { itemId }),
  sftpList: (id: string, path: string) => invoke<{ path: string; entries: SftpEntry[] }>("sftp_list", { id, path }),
  sftpDownload: (id: string, remote: string, local: string) => invoke<void>("sftp_download", { id, remote, local }),
  sftpToVault: (id: string, remote: string, nodeId: string | null) => invoke<Item>("sftp_to_vault", { id, remote, nodeId }),
  sftpUpload: (id: string, local: string, remote: string) => invoke<void>("sftp_upload", { id, local, remote }),
  sftpMkdir: (id: string, path: string) => invoke<void>("sftp_mkdir", { id, path }),
  sftpRemove: (id: string, path: string, isDir: boolean) => invoke<void>("sftp_remove", { id, path, isDir }),
  sftpRename: (id: string, from: string, to: string) => invoke<void>("sftp_rename", { id, from, to }),
  sftpClose: (id: string) => invoke<void>("sftp_close", { id }),
  // tunnel locali: le credenziali le legge il backend dal vault
  tunnelStart: (itemId: string, def: TunnelDef) => invoke<TunnelInfo>("tunnel_start", { itemId, def }),
  tunnelStop: (id: string) => invoke<void>("tunnel_stop", { id }),
  tunnelList: () => invoke<TunnelInfo[]>("tunnel_list"),
  // assistente AI (src-tauri/src/ai.rs)
  aiSuggest: (shell: string, os: string, cwd: string | null, request: string) =>
    invoke<AiSuggestion>("ai_suggest", { shell, os, cwd, request }),
  /** Risposta Markdown; output del terminale e server della mappa solo su opt-in dell'utente. */
  aiChat: (messages: ChatMessage[], context: ChatContext, requestId: string, onActivity: Channel<AiActivity>) =>
    invoke<string>("ai_chat", { messages, context, requestId, onActivity }),
  aiChatStop: (requestId: string) => invoke<void>("ai_chat_stop", { requestId }),
  /** Cartella in cui lavorerebbe ora l'agente con accesso completo. */
  aiChatDir: (session?: string) => invoke<string>("ai_chat_dir", { session }),
  aiFullAccess: () => invoke<boolean>("ai_full_access"),
  /** Chiede conferma (dialogo del backend) e restituisce lo stato risultante. */
  aiFullAccessSet: (on: boolean) => invoke<boolean>("ai_full_access_set", { on }),
  aiCommandDangerous: (command: string) => invoke<boolean>("ai_command_dangerous", { command }),
  aiTest: () => invoke<AiSuggestion>("ai_test"),
  aiKeysStatus: () => invoke<{ anthropic: boolean; openai: boolean }>("ai_keys_status"),
  aiKeySet: (provider: "anthropic" | "openai", key: string) => invoke<void>("ai_key_set", { provider, key }),
  scanScript: () => invoke<string>("scan_script"),
  serverScan: (itemId: string) => invoke<ServerScan>("server_scan", { itemId }),
  scanExport: (itemId: string, path: string) => invoke<void>("scan_export", { itemId, path }),
  aiMap: (itemId: string, includeHosts: boolean) => invoke<ServerScan>("ai_map", { itemId, includeHosts }),
  /** Sole regole locali: risponde subito, senza provider AI. */
  /** Scheda per componente dell'ultima scansione, con il ciclo di vita del pacchetto dati se c'è. */
  componentSheet: (itemId: string) => invoke<ComponentSheet>("component_sheet", { itemId, dir: secpackDir.get() }),
  componentResearchPreview: (itemId: string, componentId: string) =>
    invoke<{ provider: string; input: ResearchInput }>("component_research_preview", { itemId, componentId, dir: secpackDir.get() }),
  componentResearch: (itemId: string, componentId: string, provider: string, expected: ResearchInput) =>
    invoke<ComponentResearch>("component_research", { itemId, componentId, dir: secpackDir.get(), provider, expected }),
  openUrl: (url: string) => invoke<void>("open_url", { url }),
  securityScan: (itemId: string) => invoke<SecurityReport>("security_scan", { itemId, dir: secpackDir.get() }),
  /** Registro dei riscontri (stato e storia); `null` se il server non è mai stato analizzato. */
  securityRegister: (itemId: string) => invoke<SecurityRegister | null>("security_register", { itemId }),
  /** Aggiunge un evento dell'utente al registro (anche una verifica) e lo ritorna. */
  /** Controllo di un riscontro di porta; `probe`: l'utente ha appena confermato il tentativo TCP da questo PC. */
  securityVerify: (itemId: string, finding: string, probe: boolean) => invoke<RegisterEvent>("security_verify", { itemId, finding, probe }),
  securityRegisterEvent: (itemId: string, finding: string, action: RegisterAction) =>
    invoke<RegisterEvent>("security_register_event", { itemId, finding, action }),
  /** Aggiunge la revisione dell'AI; se fallisce resta il report delle regole. */
  securityReview: (itemId: string, includeHosts: boolean) => invoke<SecurityReport>("security_review", { itemId, includeHosts }),
  ollamaModels: () => invoke<string[]>("ollama_models"),
  ollamaPull: (model: string, onProgress: Channel<OllamaProgress>) => invoke<void>("ollama_pull", { model, onProgress }),
};

/** Provider dell'assistente: "" = disattivato. */
export type AiProvider = "" | "local" | "anthropic" | "openai" | "claude_cli";
/** Specchio di `Effort` in `crates/llm/src/lib.rs`; vuoto = predefinita del modello. */
export type AiEffort = "" | "low" | "medium" | "high" | "xhigh" | "max";
/** Specchio di `AiSettings` in `crates/vault/src/model.rs`. Le chiavi API non ci sono mai. */
export interface AiSettings {
  provider: AiProvider;
  /** Agenti: chat, mappa, revisione di sicurezza. */
  model: string;
  effort?: AiEffort;
  /** Suggerimento comandi; modello vuoto = `model`. I campi vuoti non arrivano dal backend. */
  suggest_model?: string;
  suggest_effort?: AiEffort;
  base_url: string;
  /** Provider cloud per cui l'utente ha dato il consenso; vale solo se uguale a `provider`. */
  cloud_consent: string;
}
export const blankAi = (): AiSettings => ({ provider: "", model: "", effort: "", suggest_model: "", suggest_effort: "", base_url: "", cloud_consent: "" });
export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}
/** Specchio di `Activity` in `crates/llm/src/cli_full.rs`; `is_error` nullo finché è in corso. */
export interface AiActivity {
  id: string;
  tool: string;
  target: string | null;
  subagent: boolean;
  is_error: boolean | null;
}
/** Specchio di `ChatContext` in `src-tauri/src/ai.rs`. */
export interface ChatContext {
  shell: string;
  os: string;
  cwd?: string | null;
  /** Sessione della scheda: il backend ne ricava la cartella di lavoro dell'accesso completo. */
  session?: string;
  /** Cartella mostrata all'utente (`aiChatDir`): se nel frattempo è cambiata il backend rifiuta. */
  work_dir?: string;
  terminal_output?: string | null;
  server_id?: string | null;
  include_hosts?: boolean;
}
export interface AiSuggestion {
  command: string;
  explanation: string;
  dangerous: boolean;
}
export interface OllamaProgress {
  status: string;
  total: number;
  completed: number;
}
