<script setup lang="ts">
import { save as saveDialog, ask, open as openDialog } from "@tauri-apps/plugin-dialog";
import { Boxes, Copy, Download, GripVertical, Eye, FolderOpen, KeyRound, Loader2, Network, Pencil, Play, Plus, Square, SquareTerminal, Trash2, X } from "lucide-vue-next";
import { computed, defineAsyncComponent, nextTick, onUnmounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { api, blankItem, type Item, type ItemKind, type SshKey, type TotpInspected, type TunnelDef } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { daysSince, nodePath, osStale, secretExpired } from "@/lib/search";
import { totpPreview } from "@/lib/totp";
import { useApp } from "@/stores/app";
import { kindInfo } from "./icons";
import KeyImport from "./KeyImport.vue";
import SecretInput from "./SecretInput.vue";
import TotpCode from "./TotpCode.vue";
const DocEditor = defineAsyncComponent(() => import("./DocEditor.vue"));

/**
 * Dettaglio e modifica di una voce. Riceve l'id (voce esistente, letta con i
 * segreti) oppure il tipo per una voce nuova.
 */
const props = defineProps<{ id: string | null; newKind: ItemKind | null }>();
const emit = defineEmits<{ close: [] }>();
const app = useApp();

const item = ref<Item | null>(null);
// copia dell'elenco: età dei segreti e OS li scrive il backend, qui restano aggiornati senza toccare il form
const stored = computed(() => app.items.find((i) => i.id === props.id));
const fmtDate = (ts: number) => new Date(ts * 1000).toLocaleDateString("it-IT");
const ago = (ts: number) => ((d) => (d <= 0 ? "oggi" : d === 1 ? "ieri" : `${d} giorni fa`))(daysSince(ts));
const original = ref("");
const busy = ref(false);
/** Salvataggio con lettura di un QR: può durare secondi, e intanto il modulo non si modifica. */
const savingQr = ref(false);
const tagText = ref("");
const editingDoc = ref(false);
const preview = ref("");
const fileText = ref<string | null>(null);
const showKube = ref(false);
// immagine del QR scelta per una voce 2FA: la legge il backend al salvataggio
const qrPath = ref<string | null>(null);
// esito del controllo della chiave, del link o del QR nel modulo
const checked = ref<TotpInspected | null>(null);
const checking = ref(false);

const dirty = computed(() => {
  if (!item.value) return false;
  if (qrPath.value) return true;
  return JSON.stringify({ ...item.value, tags: splitTags(tagText.value) }) !== original.value;
});
watch(dirty, (d) => (app.unsaved = d), { immediate: true });
onUnmounted(() => (app.unsaved = false));
// cartella cambiata da fuori (rinomina/elimina cartella): si allinea solo se non ci sono modifiche non salvate
watch(
  () => app.items.find((i) => i.id === props.id)?.folder,
  (f) => {
    if (!item.value || f === undefined || f === item.value.folder || dirty.value) return;
    item.value.folder = f;
    original.value = JSON.stringify({ ...item.value, tags: splitTags(tagText.value) });
  },
);
const splitTags = (s: string) =>
  s
    .split(/[,\s]+/)
    .map((t) => t.replace(/^#/, ""))
    .filter(Boolean);

async function save() {
  const it = item.value;
  if (!it) return;
  busy.value = true;
  savingQr.value = !!qrPath.value;
  const srv = it.server;
  // un campo porta vuoto vale "" con v-model.number: 0 fa arrivare il messaggio di validazione del backend invece di un errore serde
  const port = (n: unknown) => (typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 65535 ? n : 0);
  const server = srv && { ...srv, tunnels: srv.tunnels.map((t) => ({ ...t, local_port: port(t.local_port), remote_port: port(t.remote_port) })) };
  const t = it.totp;
  const totp = t && { ...t, period: Number.isInteger(t.period) && t.period > 0 && t.period < 2 ** 32 ? t.period : 0 };
  const saved = await app.saveItem({ ...it, title: shownTotp.value?.title || it.title, server, ...(totp && { totp }), tags: splitTags(tagText.value) }, qrPath.value);
  busy.value = savingQr.value = false;
  // leggere un QR può richiedere secondi: intanto l'utente può aver aperto un'altra voce
  if (saved && item.value === it) {
    clearNewKey();
    item.value = saved;
    original.value = JSON.stringify(saved);
    tagText.value = saved.tags.join(", ");
    if (saved.kind === "document") renderPreview();
  }
}

// `item_save` conserva l'impronta: si dimentica con un comando a parte, anche a modulo modificato
async function forgetHostKey() {
  const it = item.value;
  if (!it?.id || !it.server || !(await app.run(api.itemForgetHostKey(it.id)))) return;
  it.server.host_key = "";
  // anche nella copia di riferimento: le altre modifiche in corso restano non salvate, questa no
  const ref0 = JSON.parse(original.value) as Item;
  if (ref0.server) ref0.server.host_key = "";
  original.value = JSON.stringify(ref0);
}

// --- riordino campi: trascinamento dalla maniglia o Alt+frecce
const dragFrom = ref<number | null>(null);
const dragOver = ref<number | null>(null);
function onFieldDragStart(e: DragEvent, i: number) {
  dragFrom.value = i;
  e.dataTransfer!.effectAllowed = "move";
  e.dataTransfer!.setData("text/x-opskey-field", String(i));
  const row = (e.currentTarget as HTMLElement).parentElement;
  if (row) e.dataTransfer!.setDragImage(row, 12, 12);
}
function moveField(from: number | null, to: number, refocus = false) {
  const fields = item.value?.fields;
  dragFrom.value = dragOver.value = null;
  if (!fields || from === null || from === to || to < 0 || to >= fields.length) return;
  fields.splice(to, 0, ...fields.splice(from, 1));
  // tiene il focus sulla maniglia del campo spostato
  if (refocus) nextTick(() => document.querySelectorAll<HTMLElement>("[aria-label^='Sposta campo']")[to]?.focus());
}

async function remove() {
  if (!item.value?.id) return emit("close");
  if (await ask(`Eliminare "${item.value.title}"? L'operazione non si può annullare.`, { title: "Elimina", kind: "warning" })) {
    await app.deleteItem(item.value.id);
    emit("close");
  }
}

// --- nodi: il select mostra il percorso completo
const nodeOptions = computed(() =>
  app.nodes.map((n) => ({ id: n.id, label: nodePath(app.nodes, n.id).join(" › ") })).sort((a, b) => a.label.localeCompare(b.label, "it")),
);

// --- chiavi SSH
const keyItems = computed(() => app.items.filter((i) => i.kind === "ssh_key"));
// cartelle già usate nello stesso nodo, proposte nel campo "Cartella"
const folderOptions = computed(() => {
  const nodeId = item.value?.node_id;
  const used = app.items.filter((i) => i.node_id === nodeId && i.folder).map((i) => i.folder);
  return [...new Set([...(app.nodes.find((n) => n.id === nodeId)?.folders ?? []), ...used])].sort((a, b) => a.localeCompare(b, "it"));
});
const genAlgo = ref("ed25519");
async function generateKey() {
  const it = item.value;
  if (!it?.key) return;
  if (it.key.private_key && !(await ask("Sostituire la chiave esistente?", { kind: "warning" }))) return;
  busy.value = true;
  const k = await app.run(api.keygen(genAlgo.value, it.title || "opskey", it.key.passphrase));
  busy.value = false;
  if (k) it.key = k;
}
async function inspectKey() {
  const it = item.value;
  if (!it?.key?.private_key) return;
  const k = await app.run(api.keyInspect(it.key.private_key, it.key.passphrase));
  if (k) it.key = { ...k, private_key: it.key.private_key, passphrase: it.key.passphrase };
}
// chiave importata da file: nella voce chiave sostituisce quella corrente
async function onKeyImported(k: SshKey) {
  const it = item.value;
  if (!it?.key) return;
  if (it.key.private_key && !(await ask("Sostituire la chiave esistente?", { kind: "warning" }))) return;
  it.key = k;
}
// nel server: diventa una nuova voce chiave nella stessa posizione e viene abbinata
async function importKeyForServer(k: SshKey, fileName: string) {
  const it = item.value;
  if (!it?.server) return;
  const saved = await app.run(api.itemSave({ ...blankItem("ssh_key", it.node_id), title: it.title ? `${it.title} · ${fileName}` : fileName, key: k }));
  if (!saved) return;
  await app.refresh();
  it.server.key_item_id = saved.id;
}
// --- documento markdown
async function renderPreview() {
  preview.value = (await app.run(api.markdown(item.value?.content ?? ""))) ?? "";
}
async function togglePreview() {
  if (editingDoc.value) await renderPreview();
  editingDoc.value = !editingDoc.value;
}

// --- file
async function exportFile() {
  const it = item.value;
  if (!it?.file) return;
  const path = await saveDialog({ defaultPath: it.file.name });
  if (path) await app.run(api.fileExport(it.id, path));
}
async function showFile() {
  if (!item.value) return;
  const t = await app.run(api.fileText(item.value.id));
  fileText.value = t ?? "(file binario o più grande di 2 MB: usa Esporta)";
}
function addField() {
  item.value?.fields.push({ name: "", value: "", secret: false });
}

function connect(kind: "ssh" | "sftp") {
  const it = item.value;
  if (!it?.id || !it.server) return;
  app.openTab(kind, it.id, `${kind === "sftp" ? "SFTP " : ""}${it.title}`);
}
// --- codici 2FA: la chiave salvata non arriva mai qui, si può solo sostituire
const credentials = computed(() => app.items.filter((i) => i.kind === "credential"));
const linkedTotp = computed(() => app.items.filter((i) => item.value?.id && i.totp?.credential_id === item.value.id));
const fromLink = computed(() => !!qrPath.value || !!item.value?.totp?.secret.includes(":"));
const shownTotp = computed(() => item.value?.totp && totpPreview(item.value.totp, item.value.title, checked.value?.link ?? null));
let checkSeq = 0;
/** Dimentica QR e anteprima, e scarta un controllo ancora in corso. */
function clearNewKey() {
  checkSeq++;
  qrPath.value = null;
  checked.value = null;
  checking.value = false;
}
async function inspectTotp(path: string | null) {
  const it = item.value;
  clearNewKey();
  if (!it?.totp || (!path && !it.totp.secret.trim())) return false;
  const seq = checkSeq;
  checking.value = true;
  const found = await app.run(api.totpInspect(path ? "" : it.totp.secret, path));
  if (seq !== checkSeq) return false;
  checking.value = false;
  checked.value = found ?? null;
  return !!found;
}
async function pickQr() {
  const p = await openDialog({ multiple: false, directory: false, title: "Immagine del QR", filters: [{ name: "Immagini", extensions: ["png", "jpg", "jpeg"] }] });
  if (!p || !item.value?.totp) return;
  item.value.totp.secret = "";
  if (await inspectTotp(p)) qrPath.value = p;
}

// --- kubeconfig: i nomi dei contesti li ricava il backend, il YAML non esce dal vault per il terminale
async function kubeContexts() {
  const k = item.value?.kube;
  if (!k) return;
  const list = k.config.trim() ? await app.run(api.kubeContexts(k.config)) : [];
  if (!list) return;
  k.contexts = list;
  if (k.default_context && !list.includes(k.default_context)) k.default_context = null;
}
async function importKube() {
  const k = item.value?.kube;
  const p = await openDialog({ multiple: false, directory: false, title: "Kubeconfig" });
  if (!k || !p) return;
  const text = await app.run(api.kubeRead(p));
  if (text === undefined) return;
  k.config = text;
  showKube.value = true;
  if (!item.value!.title) item.value!.title = p.split(/[\\/]/).pop() ?? "kubeconfig";
  await kubeContexts();
}
async function openKube(context: string | null) {
  const it = item.value;
  if (!it?.id) return;
  const profile = (await app.run(api.profiles()))?.[0];
  if (!profile) return;
  app.openTab("local", profile.id, `kubectl ${context ?? it.kube?.default_context ?? it.title}`, { item_id: it.id, context: context ?? it.kube?.default_context ?? null });
}
function openMap() {
  const it = item.value;
  if (it?.id) app.openMap(it.id, it.title);
}

// --- jump host e tunnel
const jumpOptions = computed(() => app.items.filter((i) => i.kind === "server" && i.id !== item.value?.id));
const activeTunnel = (t: TunnelDef) =>
  app.tunnels.find((a) => a.item_id === item.value?.id && a.local_port === t.local_port && a.remote_host === t.remote_host.trim() && a.remote_port === t.remote_port);
function addTunnel() {
  item.value?.server?.tunnels.push({ local_port: 0, remote_host: "localhost", remote_port: 0 });
}
void app.refreshTunnels().catch(() => {});

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

/** Link nell'anteprima: niente navigazione della finestra (potrebbe mostrare una finta schermata di sblocco). */
function blockLinks(e: MouseEvent) {
  if ((e.target as HTMLElement).closest("a")) e.preventDefault();
}

// In fondo: parte subito, durante il setup, e usa variabili dichiarate in tutto lo script.
watch(
  () => [props.id, props.newKind] as const,
  async ([id, kind]) => {
    item.value = null;
    preview.value = "";
    fileText.value = null;
    showKube.value = false;
    clearNewKey();
    const it = id ? await app.run(api.itemGet(id)) : kind ? blankItem(kind, app.scope) : null;
    if (!it) return;
    item.value = it;
    original.value = JSON.stringify(it);
    tagText.value = it.tags.join(", ");
    editingDoc.value = !id;
    if (it.kind === "document" && id) renderPreview();
  },
  { immediate: true },
);
</script>

<template>
  <div v-if="item" class="flex h-full flex-col">
    <header class="flex items-center gap-2 border-b border-border px-5 py-3">
      <component :is="kindInfo(item.kind).icon" class="size-4 text-muted-foreground" />
      <span class="text-[11px] tracking-wider text-muted-foreground uppercase">{{ kindInfo(item.kind).label }}</span>
      <span v-if="item.node_id" class="truncate text-[12px] text-subtle-foreground">· {{ nodePath(app.nodes, item.node_id).join(" › ") }}</span>
      <div class="ml-auto flex items-center gap-1">
        <template v-if="item.kind === 'server' && item.id">
          <Button size="sm" title="Apri terminale SSH" @click="connect('ssh')"><SquareTerminal /> Terminale</Button>
          <Button size="sm" variant="secondary" title="Apri SFTP" @click="connect('sftp')"><FolderOpen /> SFTP</Button>
          <Button size="sm" variant="secondary" :title="stored?.server?.scan ? `Ultima scansione: ${fmtDate(stored.server.scan.scanned_at)}` : 'Nessuna scansione'" @click="openMap"><Network /> Mappa architettura</Button>
        </template>
        <Button v-if="item.kind === 'kubeconfig' && item.id" size="sm" :disabled="dirty" :title="dirty ? 'Salva prima di aprire' : 'Terminale locale con KUBECONFIG sul contesto predefinito'" @click="openKube(null)">
          <SquareTerminal /> Apri terminale kubectl
        </Button>
        <Button v-if="item.id" variant="ghost" size="icon-sm" :disabled="dirty" :title="dirty ? 'Salva prima di duplicare' : 'Duplica'" @click="app.duplicateItem(item.id)"><Copy /></Button>
        <Button variant="ghost" size="icon-sm" title="Elimina" @click="remove"><Trash2 /></Button>
        <Button variant="ghost" size="icon-sm" title="Chiudi" @click="emit('close')"><X /></Button>
      </div>
    </header>

    <form class="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4" :inert="savingQr" :aria-busy="savingQr" @submit.prevent="save">
      <div>
        <label class="label" for="it-title">Titolo</label>
        <input id="it-title" v-model="item.title" class="input text-[15px] font-medium" :placeholder="shownTotp?.title" :autofocus="!item.id" />
      </div>
      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="label" for="it-node">Posizione</label>
          <select id="it-node" v-model="item.node_id" class="input">
            <option :value="null">— nessuna —</option>
            <option v-if="item.node_id && !app.nodes.some((n) => n.id === item!.node_id)" :value="item.node_id">Eliminata o non leggibile: scegline una</option>
            <option v-for="o in nodeOptions" :key="o.id" :value="o.id">{{ o.label }}</option>
          </select>
        </div>
        <div>
          <label class="label" for="it-tags">Tag</label>
          <input id="it-tags" v-model="tagText" class="input" placeholder="vpn, prod" />
        </div>
        <div class="col-span-2">
          <label class="label" for="it-folder">Cartella</label>
          <input id="it-folder" v-model="item.folder" class="input" list="it-folder-list" placeholder="— nessuna —" />
          <datalist id="it-folder-list"><option v-for="f in folderOptions" :key="f" :value="f" /></datalist>
        </div>
      </div>
      <div>
        <label class="label" for="it-desc">Descrizione</label>
        <textarea id="it-desc" v-model="item.description" class="input" rows="2" />
      </div>

      <p
        v-if="stored?.secret_changed_at"
        :class="['text-[12px]', secretExpired(stored, app.settings.secret_max_age_days) ? 'text-warning' : 'text-muted-foreground']"
      >
        Segreto aggiornato il {{ fmtDate(stored.secret_changed_at) }} ({{ ago(stored.secret_changed_at) }})
        <template v-if="secretExpired(stored, app.settings.secret_max_age_days)">
          · più vecchio di {{ app.settings.secret_max_age_days }} giorni: ruotalo (genera un nuovo valore dal campo segreto e salva)
        </template>
      </p>

      <!-- credenziale -->
      <template v-if="item.kind === 'credential'">
        <div>
          <label class="label" for="it-url">Link al servizio</label>
          <div class="flex items-center gap-1">
            <SecretInput id="it-url" v-model="item.url" class="flex-1" placeholder="https://…" />
            <a v-if="/^https?:\/\//.test(item.url)" :href="item.url" target="_blank" rel="noopener" class="text-[12px] text-blue hover:underline">Apri</a>
          </div>
        </div>
      </template>

      <div v-if="linkedTotp.length" class="space-y-2">
        <span class="label">Codice 2FA</span>
        <TotpCode v-for="t in linkedTotp" :id="t.id" :key="`${t.id}:${t.updated_at}`" :label="t.title" />
      </div>

      <!-- codice 2FA -->
      <template v-if="item.totp">
        <TotpCode v-if="stored?.totp" :id="stored.id" :key="`${stored.id}:${stored.updated_at}`" :label="stored.title" />
        <div>
          <label class="label flex items-center" for="tp-key">
            {{ item.id ? "Sostituisci la chiave" : "Chiave o link otpauth" }}
            <button type="button" class="ml-2 text-blue normal-case hover:underline" @click="pickQr">leggi un QR da file</button>
          </label>
          <SecretInput
            id="tp-key"
            v-model="item.totp.secret"
            secret
            mono
            :placeholder="item.id ? 'Vuoto: resta la chiave salvata' : 'JBSW Y3DP … oppure otpauth://totp/…'"
            @input="clearNewKey"
            @change="inspectTotp(null)"
          />
          <p v-if="checking" role="status" class="mt-1 flex items-center gap-1 text-[12px] text-muted-foreground"><Loader2 class="size-3.5 animate-spin" /> Controllo della chiave…</p>
          <p v-else-if="qrPath" class="mt-1 flex items-center gap-1 text-[12px] text-muted-foreground">
            Chiave dal QR in {{ qrPath.split(/[\\/]/).pop() }}: salva per usarla.
            <Button type="button" variant="ghost" size="icon-xs" title="Non usare il QR" @click="clearNewKey"><X /></Button>
          </p>
          <p v-else-if="item.id" class="mt-1 text-[11px] text-subtle-foreground">La chiave salvata resta nel vault e non si può rileggere da qui.</p>
          <p v-if="checked?.weak" role="status" class="mt-1 text-[12px] text-warning">Chiave corta (meno di 80 bit): è più facile da indovinare. Se il servizio lo permette, creane una nuova.</p>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="label" for="tp-issuer">Emittente</label>
            <input id="tp-issuer" v-model="item.totp.issuer" class="input" :placeholder="shownTotp?.issuer" />
          </div>
          <div>
            <label class="label" for="tp-account">Account</label>
            <input id="tp-account" v-model="item.totp.account" class="input" :placeholder="shownTotp?.account" />
          </div>
        </div>
        <div class="grid grid-cols-3 gap-3">
          <div>
            <label class="label" for="tp-algo">Algoritmo</label>
            <select v-if="fromLink" id="tp-algo" :value="shownTotp?.algorithm" class="input" disabled><option :value="shownTotp?.algorithm">{{ shownTotp?.algorithm.toUpperCase() }}</option></select>
            <select v-else id="tp-algo" v-model="item.totp.algorithm" class="input">
              <option value="sha1">SHA1</option>
              <option value="sha256">SHA256</option>
              <option value="sha512">SHA512</option>
            </select>
          </div>
          <div>
            <label class="label" for="tp-digits">Cifre</label>
            <select v-if="fromLink" id="tp-digits" :value="shownTotp?.digits" class="input" disabled><option :value="shownTotp?.digits">{{ shownTotp?.digits }}</option></select>
            <select v-else id="tp-digits" v-model="item.totp.digits" class="input">
              <option v-for="n in [6, 7, 8]" :key="n" :value="n">{{ n }}</option>
            </select>
          </div>
          <div>
            <label class="label" for="tp-period">Periodo (secondi)</label>
            <input v-if="fromLink" id="tp-period" :value="shownTotp?.period" class="input" disabled />
            <input v-else id="tp-period" v-model.number="item.totp.period" type="number" min="10" max="300" class="input" />
          </div>
        </div>
        <div>
          <label class="label" for="tp-cred">Credenziale collegata</label>
          <select id="tp-cred" v-model="item.totp.credential_id" class="input">
            <option :value="null">Nessuna</option>
            <option v-if="item.totp.credential_id && !credentials.some((c) => c.id === item!.totp!.credential_id)" :value="item.totp.credential_id">Voce non disponibile</option>
            <option v-for="c in credentials" :key="c.id" :value="c.id">{{ c.title }} · {{ nodePath(app.nodes, c.node_id).join(" › ") || "senza posizione" }}</option>
          </select>
          <p class="mt-1 text-[11px] text-subtle-foreground">Password e codice nello stesso vault proteggono meno: chi lo apre ha tutti e due i fattori.</p>
        </div>
      </template>

      <!-- campi liberi (tutti i tipi) -->
      <fieldset v-if="item.kind !== 'document' && item.kind !== 'file'" class="space-y-2">
        <legend class="label flex w-full items-center">
          Campi
          <Button type="button" variant="ghost" size="icon-xs" class="ml-1" title="Aggiungi campo" @click="addField"><Plus /></Button>
        </legend>
        <div
          v-for="(f, i) in item.fields"
          :key="i"
          :class="['flex items-center gap-2 rounded-md', dragOver === i && dragFrom !== i && 'outline-2 outline-lime']"
          @dragover.prevent="dragFrom !== null && (dragOver = i)"
          @dragleave="dragOver === i && (dragOver = null)"
          @drop.prevent="moveField(dragFrom, i)"
        >
          <button
            type="button"
            draggable="true"
            class="shrink-0 cursor-grab rounded p-0.5 text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-lime"
            :title="`Trascina per riordinare (Alt+↑/↓)`"
            :aria-label="`Sposta campo ${f.name || i + 1}`"
            @dragstart="onFieldDragStart($event, i)"
            @dragend="dragFrom = dragOver = null"
            @keydown.alt.up.prevent="moveField(i, i - 1, true)"
            @keydown.alt.down.prevent="moveField(i, i + 1, true)"
          >
            <GripVertical class="size-4" />
          </button>
          <input v-model="f.name" class="input w-36 shrink-0" placeholder="nome" :aria-label="`Nome campo ${i + 1}`" />
          <SecretInput v-model="f.value" class="flex-1" :secret="f.secret" generate mono />
          <label class="flex shrink-0 items-center gap-1 text-[11px] text-muted-foreground" title="Valore segreto">
            <input v-model="f.secret" type="checkbox" class="accent-[var(--lime)]" /> segreto
          </label>
          <Button type="button" variant="ghost" size="icon-xs" title="Rimuovi campo" @click="item.fields.splice(i, 1)"><X /></Button>
        </div>
      </fieldset>

      <!-- server -->
      <template v-if="item.server">
        <div class="grid grid-cols-[1fr_90px] gap-3">
          <div>
            <label class="label" for="sv-host">Host</label>
            <SecretInput id="sv-host" v-model="item.server.host" placeholder="188.15.15.10" mono />
          </div>
          <div>
            <label class="label" for="sv-port">Porta</label>
            <input id="sv-port" v-model.number="item.server.port" class="input" type="number" min="1" max="65535" />
          </div>
        </div>
        <div>
          <label class="label" for="sv-user">Utente</label>
          <SecretInput id="sv-user" v-model="item.server.username" mono />
        </div>
        <div>
          <label class="label" for="sv-pw">Password (se non si usa la chiave, o per sudo)</label>
          <SecretInput id="sv-pw" v-model="item.server.password" secret generate mono />
        </div>
        <div>
          <label class="label" for="sv-key">Chiave SSH</label>
          <select id="sv-key" v-model="item.server.key_item_id" class="input">
            <option :value="null">— nessuna (password) —</option>
            <option v-for="k in keyItems" :key="k.id" :value="k.id">{{ k.title }} · {{ nodePath(app.nodes, k.node_id).join(" › ") || "senza posizione" }}</option>
          </select>
          <KeyImport class="mt-2" @imported="importKeyForServer" />
          <p class="mt-1 text-[11px] text-subtle-foreground">La chiave importata viene cifrata nel vault come nuova voce; ricordati di salvare il server.</p>
        </div>
        <div>
          <label class="label" for="sv-jump">Jump host</label>
          <select id="sv-jump" v-model="item.server.jump_host_id" class="input">
            <option :value="null">— nessuno (collegamento diretto) —</option>
            <option v-for="j in jumpOptions" :key="j.id" :value="j.id">{{ j.title }} · {{ nodePath(app.nodes, j.node_id).join(" › ") || "senza posizione" }}</option>
          </select>
          <p class="mt-1 text-[11px] text-subtle-foreground">Il collegamento passa da questo server (che può averne a sua volta uno); l'impronta host si verifica a ogni salto.</p>
        </div>
        <fieldset class="space-y-2">
          <legend class="label flex w-full items-center">
            Tunnel locali
            <Button type="button" variant="ghost" size="icon-xs" class="ml-1" title="Aggiungi tunnel" @click="addTunnel"><Plus /></Button>
          </legend>
          <div v-for="(t, i) in item.server.tunnels" :key="i" class="flex items-center gap-2">
            <span class="text-[12px] text-muted-foreground">127.0.0.1:</span>
            <input v-model.number="t.local_port" class="input w-24" type="number" min="1" max="65535" placeholder="porta" :aria-label="`Porta locale del tunnel ${i + 1}`" />
            <span class="text-[12px] text-muted-foreground">→</span>
            <input v-model="t.remote_host" class="input flex-1 font-mono" placeholder="localhost" :aria-label="`Host remoto del tunnel ${i + 1}`" />
            <span class="text-[12px] text-muted-foreground">:</span>
            <input v-model.number="t.remote_port" class="input w-24" type="number" min="1" max="65535" placeholder="porta" :aria-label="`Porta remota del tunnel ${i + 1}`" />
            <Button v-if="activeTunnel(t)" type="button" variant="secondary" size="sm" title="Ferma il tunnel" @click="app.stopTunnel(activeTunnel(t)!.id)"><Square /> Ferma</Button>
            <Button v-else type="button" size="sm" :disabled="!item.id || dirty" :title="dirty || !item.id ? 'Salva prima di avviare' : 'Avvia il tunnel'" @click="app.startTunnel(item.id, t)"><Play /> Avvia</Button>
            <Button type="button" variant="ghost" size="icon-xs" :disabled="!!activeTunnel(t)" title="Rimuovi tunnel" @click="item.server.tunnels.splice(i, 1)"><Trash2 /></Button>
          </div>
          <p class="text-[11px] text-subtle-foreground">Porta locale → host e porta raggiungibili dal server (es. 15432 → localhost:5432). Ascolto solo su 127.0.0.1.</p>
        </fieldset>
        <div v-if="item.server.host_key" class="text-[12px] text-muted-foreground">
          Impronta host registrata: <code class="selectable font-mono">{{ item.server.host_key }}</code>
          <button type="button" class="ml-2 text-blue hover:underline" @click="forgetHostKey">dimentica</button>
        </div>
        <div v-if="stored?.server" class="text-[12px] text-muted-foreground">
          <template v-if="stored.server.os">
            Sistema: <span class="selectable text-foreground">{{ stored.server.os.pretty_name || "sconosciuto" }}</span>
            <template v-if="stored.server.os.kernel">
              · kernel <code class="selectable font-mono">{{ stored.server.os.kernel }}</code>
            </template>
            · rilevato il {{ fmtDate(stored.server.os.checked_at) }}
            <span v-if="osStale(stored)" class="text-subtle-foreground">(da verificare: apri un terminale per aggiornarlo)</span>
          </template>
          <span v-else class="text-subtle-foreground">OS non rilevato: si legge al prossimo collegamento SSH.</span>
          <template v-if="stored.server.scan"> · mappa architettura del {{ fmtDate(stored.server.scan.scanned_at) }}</template>
        </div>
      </template>

      <!-- chiave SSH -->
      <template v-if="item.key">
        <div class="flex items-end gap-2 rounded-[var(--radius-control)] border border-border bg-surface-1 p-3">
          <div class="flex-1">
            <label class="label" for="k-algo">Genera nuova chiave</label>
            <select id="k-algo" v-model="genAlgo" class="input">
              <option value="ed25519">Ed25519 (consigliata)</option>
              <option value="rsa-4096">RSA 4096</option>
              <option value="rsa-3072">RSA 3072</option>
            </select>
          </div>
          <Button type="button" variant="secondary" :disabled="busy" @click="generateKey">
            <Loader2 v-if="busy" class="animate-spin" /><KeyRound v-else /> Genera
          </Button>
        </div>
        <KeyImport @imported="onKeyImported" />
        <div>
          <label class="label" for="k-pass">Passphrase di protezione (cifra la chiave privata)</label>
          <SecretInput id="k-pass" v-model="item.key.passphrase" secret generate mono />
          <p class="mt-1 text-[11px] text-subtle-foreground">Impostala prima di generare; per una chiave incollata, è quella con cui è già cifrata.</p>
        </div>
        <div v-if="item.key.fingerprint" class="text-[12px] text-muted-foreground">
          {{ item.key.algorithm }} · <code class="selectable font-mono">{{ item.key.fingerprint }}</code>
        </div>
        <div>
          <label class="label flex items-center" for="k-pub">
            Chiave pubblica
            <button v-if="item.key.public_key" type="button" class="ml-2 text-blue normal-case hover:underline" @click="copy(item.key.public_key)">copia</button>
          </label>
          <textarea id="k-pub" :value="item.key.public_key" class="input font-mono text-[11px]" rows="3" readonly placeholder="Si ricava dalla chiave privata" />
        </div>
        <div>
          <label class="label flex items-center" for="k-priv">
            Chiave privata
            <button v-if="item.key.private_key" type="button" class="ml-2 text-blue normal-case hover:underline" @click="copy(item.key.private_key, app.settings.clipboard_clear_seconds)">copia</button>
            <button v-if="item.key.private_key" type="button" class="ml-2 text-blue normal-case hover:underline" @click="inspectKey">verifica</button>
          </label>
          <textarea id="k-priv" v-model="item.key.private_key" class="input font-mono text-[11px]" rows="5" spellcheck="false" placeholder="Incolla una chiave OpenSSH/PEM esistente o generane una" @change="inspectKey" />
        </div>
      </template>

      <!-- kubeconfig -->
      <template v-if="item.kube">
        <div>
          <label class="label flex items-center" for="kc-config">
            Kubeconfig (YAML)
            <button v-if="item.id && !showKube" type="button" class="ml-2 text-blue normal-case hover:underline" @click="showKube = true">mostra</button>
            <button v-if="showKube || !item.id" type="button" class="ml-2 text-blue normal-case hover:underline" @click="importKube">importa file</button>
          </label>
          <textarea
            v-if="showKube || !item.id"
            id="kc-config"
            v-model="item.kube.config"
            class="input font-mono text-[11px]"
            rows="10"
            spellcheck="false"
            placeholder="Incolla il kubeconfig oppure importa un file"
            @change="kubeContexts"
          />
          <p v-else class="text-[12px] text-muted-foreground">Contiene token e certificati: nascosto finché non lo mostri.</p>
        </div>
        <div>
          <span class="label">Contesti</span>
          <p v-if="!item.kube.contexts.length" class="text-[12px] text-subtle-foreground">Nessun contesto trovato.</p>
          <ul v-else class="space-y-1">
            <li v-for="c in item.kube.contexts" :key="c" class="flex items-center gap-2 text-[13px]">
              <Boxes class="size-3.5 text-muted-foreground" />
              <span class="selectable flex-1 font-mono">{{ c }}</span>
              <Button type="button" variant="secondary" size="sm" :disabled="!item.id || dirty" :title="dirty || !item.id ? 'Salva prima di aprire' : `Terminale kubectl sul contesto ${c}`" @click="openKube(c)">
                <SquareTerminal /> Terminale
              </Button>
            </li>
          </ul>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="label" for="kc-default">Contesto predefinito</label>
            <select id="kc-default" v-model="item.kube.default_context" class="input">
              <option :value="null">— quello del file (current-context) —</option>
              <option v-for="c in item.kube.contexts" :key="c" :value="c">{{ c }}</option>
            </select>
          </div>
          <div>
            <label class="label" for="kc-jump">Server di accesso</label>
            <select id="kc-jump" v-model="item.kube.jump_server_id" class="input">
              <option :value="null">— nessuno —</option>
              <option v-for="j in jumpOptions" :key="j.id" :value="j.id">{{ j.title }}</option>
            </select>
          </div>
        </div>
        <p class="text-[11px] text-subtle-foreground">
          Il terminale usa un file temporaneo privato, cancellato alla chiusura della scheda, al blocco del vault e all'uscita. Il server di accesso è solo annotato: il tunnel verso l'API non è ancora automatico.
        </p>
      </template>

      <!-- documento -->
      <div v-if="item.kind === 'document'">
        <div class="mb-1 flex items-center">
          <span class="label mb-0 flex-1">Contenuto (Markdown)</span>
          <Button type="button" variant="ghost" size="sm" @click="togglePreview">
            <template v-if="editingDoc"><Eye /> Anteprima</template><template v-else><Pencil /> Modifica</template>
          </Button>
        </div>
        <DocEditor v-if="editingDoc" v-model="item.content" />
        <!-- HTML generato dal backend: l'HTML grezzo del testo è già reso come testo -->
        <div v-else class="prose-md min-h-[200px] rounded-[var(--radius-control)] border border-border bg-surface-1 p-4" v-html="preview" @click="blockLinks" @dblclick="editingDoc = true" />
      </div>

      <!-- file -->
      <div v-if="item.kind === 'file' && item.file" class="space-y-3">
          <p class="text-[13px]"><span class="font-mono">{{ item.file.name }}</span> · {{ fmtSize(item.file.size) }}</p>
          <div class="flex gap-2">
            <Button type="button" variant="secondary" size="sm" @click="exportFile"><Download /> Esporta in chiaro</Button>
            <Button type="button" variant="ghost" size="sm" @click="showFile"><Eye /> Mostra testo</Button>
          </div>
          <pre v-if="fileText !== null" class="selectable max-h-[420px] overflow-auto rounded-[var(--radius-control)] border border-border bg-surface-1 p-3 font-mono text-[12px] whitespace-pre-wrap">{{ fileText }}</pre>
      </div>

      <div class="sticky bottom-0 flex items-center justify-end gap-2 border-t border-border bg-background py-3">
        <span v-if="dirty" class="mr-auto text-[12px] text-warning">Modifiche non salvate</span>
        <Button type="submit" :disabled="busy || checking || !(shownTotp?.title || item.title.trim()) || (!dirty && !!item.id)"><Loader2 v-if="savingQr" class="animate-spin" /> Salva</Button>
      </div>
    </form>
  </div>
  <div v-else class="grid h-full place-items-center text-muted-foreground"><Loader2 class="animate-spin" /></div>
</template>
