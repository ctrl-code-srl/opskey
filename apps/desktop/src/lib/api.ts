/** Tipi e comandi IPC del backend (specchio di `crates/vault/src/model.rs` e `src-tauri/src/lib.rs`). */
import { Channel, invoke } from "@tauri-apps/api/core";

export type NodeKind = "group" | "client" | "brand" | "project";
export type ItemKind = "credential" | "ssh_key" | "server" | "document" | "file";

export interface VNode {
  id: string;
  parent_id: string | null;
  kind: NodeKind;
  name: string;
  description: string;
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
}
export interface Item {
  id: string;
  node_id: string | null;
  kind: ItemKind;
  title: string;
  description: string;
  tags: string[];
  url: string;
  fields: Field[];
  key: SshKey | null;
  server: Server | null;
  content: string;
  file: { name: string; size: number } | null;
  updated_at: number;
}
export interface Settings {
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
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
    url: "",
    fields: kind === "credential" ? [{ name: "utente", value: "", secret: false }, { name: "password", value: "", secret: true }] : [],
    key: kind === "ssh_key" ? { algorithm: "", public_key: "", private_key: "", passphrase: "", fingerprint: "" } : null,
    server: kind === "server" ? { host: "", port: 22, username: "", password: "", key_item_id: null, host_key: "" } : null,
    content: "",
    file: null,
    updated_at: 0,
  };
}

export const api = {
  status: () => invoke<{ exists: boolean; unlocked: boolean }>("vault_status"),
  create: (password: string) => invoke<void>("vault_create", { password }),
  unlock: (password: string) => invoke<void>("vault_unlock", { password }),
  lock: () => invoke<void>("vault_lock"),
  changePassword: (old: string, next: string) => invoke<void>("vault_change_password", { old, new: next }),
  snapshot: () => invoke<Snapshot>("vault_snapshot"),
  itemGet: (id: string) => invoke<Item>("item_get", { id }),
  itemSave: (item: Item) => invoke<Item>("item_save", { item }),
  itemDelete: (id: string) => invoke<void>("item_delete", { id }),
  nodeSave: (node: VNode) => invoke<VNode>("node_save", { node }),
  nodeDelete: (id: string) => invoke<void>("node_delete", { id }),
  settingsSave: (settings: Settings) => invoke<void>("settings_save", { settings }),
  fileImport: (path: string, nodeId: string | null) => invoke<Item>("file_import", { path, nodeId }),
  fileExport: (id: string, path: string) => invoke<void>("file_export", { id, path }),
  fileText: (id: string) => invoke<string | null>("file_text", { id }),
  markdown: (text: string) => invoke<string>("markdown_html", { text }),
  keygen: (algorithm: string, comment: string, passphrase: string) => invoke<SshKey>("ssh_keygen", { algorithm, comment, passphrase }),
  keyRead: (path: string, passphrase: string) => invoke<SshKey>("ssh_key_read", { path, passphrase }),
  keyInspect: (privateKey: string, passphrase: string) => invoke<SshKey>("ssh_key_inspect", { privateKey, passphrase }),
  profiles: () => invoke<Profile[]>("shell_profiles"),
  termOpenLocal: (profile: string, cols: number, rows: number, onData: Channel<ArrayBuffer>) =>
    invoke<string>("term_open_local", { profile, cols, rows, onData }),
  termOpenSsh: (itemId: string, cols: number, rows: number, onData: Channel<ArrayBuffer>) =>
    invoke<string>("term_open_ssh", { itemId, cols, rows, onData }),
  termWrite: (id: string, data: string) => invoke<void>("term_write", { id, data }),
  termResize: (id: string, cols: number, rows: number) => invoke<void>("term_resize", { id, cols, rows }),
  termClose: (id: string) => invoke<void>("term_close", { id }),
  sftpOpen: (itemId: string) => invoke<string>("sftp_open", { itemId }),
  sftpList: (id: string, path: string) => invoke<{ path: string; entries: SftpEntry[] }>("sftp_list", { id, path }),
  sftpDownload: (id: string, remote: string, local: string) => invoke<void>("sftp_download", { id, remote, local }),
  sftpToVault: (id: string, remote: string, nodeId: string | null) => invoke<Item>("sftp_to_vault", { id, remote, nodeId }),
  sftpUpload: (id: string, local: string, remote: string) => invoke<void>("sftp_upload", { id, local, remote }),
  sftpMkdir: (id: string, path: string) => invoke<void>("sftp_mkdir", { id, path }),
  sftpRemove: (id: string, path: string, isDir: boolean) => invoke<void>("sftp_remove", { id, path, isDir }),
  sftpRename: (id: string, from: string, to: string) => invoke<void>("sftp_rename", { id, from, to }),
  sftpClose: (id: string) => invoke<void>("sftp_close", { id }),
  // assistente AI (src-tauri/src/ai.rs)
  aiSuggest: (shell: string, os: string, cwd: string | null, request: string) =>
    invoke<AiSuggestion>("ai_suggest", { shell, os, cwd, request }),
  aiTest: () => invoke<AiSuggestion>("ai_test"),
  aiKeysStatus: () => invoke<{ anthropic: boolean; openai: boolean }>("ai_keys_status"),
  aiKeySet: (provider: "anthropic" | "openai", key: string) => invoke<void>("ai_key_set", { provider, key }),
  ollamaModels: () => invoke<string[]>("ollama_models"),
  ollamaPull: (model: string, onProgress: Channel<OllamaProgress>) => invoke<void>("ollama_pull", { model, onProgress }),
};

/** Provider dell'assistente: "" = disattivato. */
export type AiProvider = "" | "local" | "anthropic" | "openai" | "claude_cli";
/** Specchio di `AiSettings` in `crates/vault/src/model.rs`. Le chiavi API non ci sono mai. */
export interface AiSettings {
  provider: AiProvider;
  model: string;
  base_url: string;
  /** Provider cloud per cui l'utente ha dato il consenso; vale solo se uguale a `provider`. */
  cloud_consent: string;
}
export const blankAi = (): AiSettings => ({ provider: "", model: "", base_url: "", cloud_consent: "" });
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
