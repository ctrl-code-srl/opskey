import { listen } from "@tauri-apps/api/event";
import { defineStore } from "pinia";
import { computed, ref, watch } from "vue";
import { api, type ChatMessage, type Item, type KubeTarget, type Settings, type Snapshot, type TunnelInfo, type VNode } from "@/lib/api";
import { researched } from "@/lib/research";
import * as L from "@/lib/layout";
import { DOCK_DEFAULT } from "@/lib/sftpDock";
import { searchItems } from "@/lib/search";

export interface Tab {
  id: string; // id locale della scheda
  kind: "local" | "ssh" | "sftp" | "map";
  title: string;
  target: string; // profilo shell o id della voce server
  kube?: KubeTarget; // solo locale: KUBECONFIG dalla voce del vault
}

export const useApp = defineStore("app", () => {
  const unlocked = ref(false);
  const notice = ref(""); // avviso non bloccante (es. allegati non migrati)
  const snap = ref<Snapshot>({ nodes: [], items: [], settings: { auto_lock_minutes: 10, clipboard_clear_seconds: 30, secret_max_age_days: 180 } });
  const scope = ref<string | null>(null); // nodo selezionato nell'albero
  const query = ref("");
  const selected = ref<string | null>(null);
  const section = ref<"vault" | "servers" | "terminals" | "settings">("vault");
  const tabs = ref<Tab[]>([]);
  // id scheda → id sessione backend (per scrivere nel terminale dall'assistente)
  const sessions = ref<Record<string, string>>({});
  // schede mostrate in una finestra propria: il pannello qui è smontato ma la sessione resta
  const detached = ref<Record<string, true>>({});
  // schede la cui sessione è finita (shell uscita, connessione chiusa): non si staccano né si riaprono da sole
  const ended = ref<Record<string, true>>({});
  void listen<string>("term-ended", (e) => {
    const tab = Object.keys(sessions.value).find((t) => sessions.value[t] === e.payload);
    if (tab) ended.value[tab] = true;
  });
  const assistantOpen = ref(false);
  // barra dell'assistente rapido sotto i terminali, ricordata tra un avvio e l'altro
  const assistBar = ref(localStorage.getItem("assistBar") !== "0");
  watch(assistBar, (v) => localStorage.setItem("assistBar", v ? "1" : "0"));
  // chat dell'assistente per scheda: solo in memoria, mai su disco
  const chats = ref<Record<string, ChatMessage[]>>({});
  /** Accesso completo dell'assistente su questo dispositivo: lo stato vero è nel backend. */
  const fullAccess = ref(false);
  const fullAccessActive = computed(() => fullAccess.value && snap.value.settings.ai?.provider === "claude_cli");
  async function setFullAccess(on: boolean) {
    fullAccess.value = (await run(api.aiFullAccessSet(on))) ?? fullAccess.value;
  }
  // id scheda → testo visibile del terminale (registrato da TerminalPane)
  const termSnapshot: Record<string, () => string> = {};
  // incrementato per riportare il focus al terminale attivo (es. dopo "Inserisci")
  const focusTick = ref(0);
  // zoom dei terminali (Ctrl + / Ctrl - / Ctrl 0), condiviso da tutte le schede come in VS Code
  const TERM_FONT_DEFAULT = 13;
  const termFontSize = ref(Number(localStorage.getItem("termFontSize")) || TERM_FONT_DEFAULT);
  function zoomTerminal(delta: number | null) {
    termFontSize.value = delta === null ? TERM_FONT_DEFAULT : Math.min(32, Math.max(8, termFontSize.value + delta));
    localStorage.setItem("termFontSize", String(termFontSize.value));
  }
  // larghezza della colonna SFTP accanto ai terminali SSH, unica per tutte le schede
  const sftpWidth = ref(Number(localStorage.getItem("sftpWidth")) || DOCK_DEFAULT);
  watch(sftpWidth, (w) => localStorage.setItem("sftpWidth", String(w)));
  const layout = ref<L.Layout | null>(null); // disposizione delle schede in gruppi
  const focusedGroup = ref<string | null>(null);
  const activeTab = computed(() => L.groups(layout.value).find((g) => g.id === focusedGroup.value)?.active ?? null);
  const error = ref("");

  const nodes = computed(() => snap.value.nodes);
  const items = computed(() => snap.value.items);
  const settings = computed(() => snap.value.settings);
  // id dei documenti trovati nel testo: lo cerca il backend, con debounce per non chiamarlo a ogni tasto
  const contentIds = ref<Set<string>>(new Set());
  let contentTimer: ReturnType<typeof setTimeout> | undefined;
  watch(query, (q) => {
    clearTimeout(contentTimer);
    if (!q.trim()) {
      contentIds.value = new Set();
      return;
    }
    contentTimer = setTimeout(async () => {
      const ids = await api.searchContent(q).catch(() => [] as string[]);
      if (q === query.value) contentIds.value = new Set(ids);
    }, 250);
  });
  const results = computed(() => searchItems(items.value, nodes.value, query.value, scope.value, contentIds.value));

  async function refresh() {
    snap.value = await api.snapshot();
  }
  // il backend ha aggiornato una voce da solo (es. OS rilevato al collegamento SSH)
  void listen("vault-changed", () => unlocked.value && refresh().catch(() => {}));
  // avvisi non bloccanti del backend (es. registro dei riscontri vicino al limite del sync)
  void listen<string>("app-notice", (e) => (notice.value = e.payload));

  // tunnel attivi: il backend avvisa quando uno si chiude da solo (sessione SSH caduta)
  const tunnels = ref<TunnelInfo[]>([]);
  async function refreshTunnels() {
    tunnels.value = await api.tunnelList();
  }
  void listen("tunnels-changed", () => refreshTunnels().catch(() => {}));
  async function startTunnel(itemId: string, def: { local_port: number; remote_host: string; remote_port: number }) {
    await run(api.tunnelStart(itemId, def));
    await refreshTunnels();
  }
  async function stopTunnel(id: string) {
    await run(api.tunnelStop(id));
    await refreshTunnels();
  }

  async function run<T>(p: Promise<T>): Promise<T | undefined> {
    try {
      error.value = "";
      return await p;
    } catch (e) {
      error.value = String(e);
      return undefined;
    }
  }

  async function afterUnlock() {
    fullAccess.value = (await run(api.aiFullAccess())) ?? false;
    unlocked.value = true;
    await refresh();
  }

  // il modulo della voce aperta ha modifiche non salvate (lo scrive ItemDetail)
  const unsaved = ref(false);
  /** Rilegge il vault dalla cartella sincronizzata; chiude la voce aperta per non salvarne una copia vecchia. */
  async function reloadVault() {
    if (unsaved.value) {
      notice.value = "Salva o chiudi la voce che stai modificando, poi ricarica.";
      return;
    }
    const notices = await run(api.reload());
    if (!notices) return;
    selected.value = null;
    await refresh();
    notice.value = notices.join(" ") || "Vault ricaricato dalla cartella.";
  }

  async function lock() {
    await api.lock();
    unlocked.value = false;
    notice.value = "";
    // schede, layout, chat e tunnel restano: le sessioni sopravvivono al blocco
    researched.clear();
    selected.value = null;
    snap.value = { nodes: [], items: [], settings: snap.value.settings };
  }

  async function saveItem(item: Item, qrPath: string | null = null) {
    const from = selected.value;
    const saved = await run(api.itemSave(item, qrPath));
    if (saved) {
      await refresh();
      // se intanto è stata aperta un'altra voce, si resta su quella
      if (selected.value === from) selected.value = saved.id;
    }
    return saved;
  }

  async function duplicateItem(id: string) {
    const copy = await run(api.itemDuplicate(id));
    if (copy) {
      await refresh();
      selected.value = copy.id;
    }
  }

  async function deleteItem(id: string) {
    if ((await run(api.itemDelete(id))) !== undefined) {
      selected.value = null;
      await refresh();
    }
  }

  async function saveNode(node: VNode) {
    const saved = await run(api.nodeSave(node));
    if (saved) await refresh();
    return saved;
  }

  async function deleteNode(id: string) {
    if ((await run(api.nodeDelete(id))) !== undefined) {
      if (scope.value === id) scope.value = null;
      await refresh();
    }
  }

  async function saveSettings(s: Settings) {
    if ((await run(api.settingsSave(s))) !== undefined) await refresh();
  }

  function openTab(kind: Tab["kind"], target: string, title: string, kube?: KubeTarget) {
    // id unico anche fra ricaricamenti: dà il nome alla finestra staccata (`term-<id>`)
    const tab: Tab = { id: crypto.randomUUID(), kind, target, title, kube };
    tabs.value.push(tab);
    layout.value = L.addTab(layout.value, tab.id, focusedGroup.value ?? undefined);
    focusedGroup.value = L.groupOf(layout.value, tab.id)!.id;
    section.value = "terminals";
    return tab.id;
  }

  /** Server la cui mappa deve aprirsi sul pannello Sicurezza (lo consuma MapPane). */
  const securityFocus = ref("");

  /** Mappa del server: riusa la scheda già aperta. */
  /** Apre la voce nel dettaglio del vault, fuori da qualsiasi filtro di nodo. */
  function editItem(itemId: string) {
    scope.value = null;
    selected.value = itemId;
    section.value = "vault";
  }

  function openMap(itemId: string, title: string, panel?: "security") {
    if (panel) securityFocus.value = itemId;
    const open = tabs.value.find((t) => t.kind === "map" && t.target === itemId);
    if (!open) return openTab("map", itemId, `Mappa ${title}`);
    selectTab(open.id);
    section.value = "terminals";
  }

  /** Nuova sessione con lo stesso profilo o server, accanto all'originale. */
  function duplicateTab(id: string) {
    const t = tabs.value.find((x) => x.id === id);
    if (!t) return;
    focusedGroup.value = L.groupOf(layout.value, id)?.id ?? focusedGroup.value;
    openTab(t.kind, t.target, t.title, t.kube);
  }

  /** Sposta il terminale della scheda in una finestra nativa; la sessione è la stessa. */
  async function detachTab(id: string) {
    const t = tabs.value.find((x) => x.id === id);
    const sid = sessions.value[id];
    if (!t || !sid || ended.value[id] || (t.kind !== "local" && t.kind !== "ssh")) return;
    detached.value[id] = true; // prima di smontare il pannello, che altrimenti chiuderebbe la sessione
    const query = new URLSearchParams({ term: id, sid, kind: t.kind, target: t.target, title: t.title }).toString();
    if ((await run(api.termDetach(id, t.title, query))) === undefined) delete detached.value[id];
  }
  /** Riporta la scheda qui e chiude la sua finestra (anche se non si è mai aperta). */
  function reattachTab(id: string) {
    delete detached.value[id];
    api.termUndetach(id).catch(() => {});
  }
  // finestra staccata chiusa (anche dal suo "Riaggancia"): il pannello si rimonta e si ricollega alla sessione
  void listen<string>("term-reattach", (e) => void delete detached.value[e.payload]);

  function closeTab(id: string) {
    const i = tabs.value.findIndex((t) => t.id === id);
    if (i < 0) return;
    delete ended.value[id];
    if (detached.value[id]) {
      // nessun pannello montato che la chiuda: sessione e finestra si chiudono da qui
      delete detached.value[id];
      const sid = sessions.value[id];
      delete sessions.value[id];
      if (sid) api.termClose(sid).catch(() => {});
      api.termUndetach(id).catch(() => {});
    }
    tabs.value.splice(i, 1);
    delete chats.value[id];
    layout.value = L.removeTab(layout.value, id);
    const gs = L.groups(layout.value);
    if (!gs.some((g) => g.id === focusedGroup.value)) focusedGroup.value = gs[0]?.id ?? null;
  }

  /** Rende attiva la scheda nel suo gruppo e dà il focus al gruppo. */
  function selectTab(id: string) {
    const g = L.groupOf(layout.value, id);
    if (!g) return;
    g.active = id;
    focusedGroup.value = g.id;
  }

  function moveTab(id: string, groupId: string, zone: L.Zone) {
    if (!layout.value) return;
    layout.value = L.moveTab(layout.value, id, groupId, zone);
    focusedGroup.value = L.groupOf(layout.value, id)?.id ?? focusedGroup.value;
  }

  return {
    sessions, detached, ended, detachTab, reattachTab, assistantOpen, assistBar, chats, fullAccess, fullAccessActive, setFullAccess, termSnapshot, focusTick, termFontSize, zoomTerminal, sftpWidth, duplicateTab,
    unlocked, notice, snap, scope, query, selected, section, tabs, layout, focusedGroup, activeTab, error,
    nodes, items, settings, results, securityFocus, tunnels, refreshTunnels, startTunnel, stopTunnel,
    refresh, run, afterUnlock, lock, unsaved, reloadVault, saveItem, duplicateItem, deleteItem, saveNode, deleteNode, saveSettings, openTab, openMap, editItem, closeTab, selectTab, moveTab,
  };
});
