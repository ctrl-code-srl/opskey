<script setup lang="ts">
import { save as saveDialog, ask } from "@tauri-apps/plugin-dialog";
import { Download, Eye, FolderOpen, KeyRound, Loader2, Pencil, Plus, SquareTerminal, Trash2, X } from "lucide-vue-next";
import { computed, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { api, blankItem, type Item, type ItemKind, type SshKey } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { nodePath } from "@/lib/search";
import { useApp } from "@/stores/app";
import { kindInfo } from "./icons";
import KeyImport from "./KeyImport.vue";
import SecretInput from "./SecretInput.vue";

/**
 * Dettaglio e modifica di una voce. Riceve l'id (voce esistente, letta con i
 * segreti) oppure il tipo per una voce nuova.
 */
const props = defineProps<{ id: string | null; newKind: ItemKind | null }>();
const emit = defineEmits<{ close: [] }>();
const app = useApp();

const item = ref<Item | null>(null);
const original = ref("");
const busy = ref(false);
const tagText = ref("");

watch(
  () => [props.id, props.newKind] as const,
  async ([id, kind]) => {
    item.value = null;
    preview.value = "";
    fileText.value = null;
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

const dirty = computed(() => {
  if (!item.value) return false;
  return JSON.stringify({ ...item.value, tags: splitTags(tagText.value) }) !== original.value;
});
const splitTags = (s: string) =>
  s
    .split(/[,\s]+/)
    .map((t) => t.replace(/^#/, ""))
    .filter(Boolean);

async function save() {
  if (!item.value) return;
  busy.value = true;
  const saved = await app.saveItem({ ...item.value, tags: splitTags(tagText.value) });
  busy.value = false;
  if (saved) {
    item.value = saved;
    original.value = JSON.stringify(saved);
    tagText.value = saved.tags.join(", ");
    if (saved.kind === "document") renderPreview();
  }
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
const genAlgo = ref("ed25519");
async function generateKey() {
  const it = item.value;
  if (!it?.key) return;
  if (it.key.private_key && !(await ask("Sostituire la chiave esistente?", { kind: "warning" }))) return;
  busy.value = true;
  const k = await app.run(api.keygen(genAlgo.value, it.title || "termadv", it.key.passphrase));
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
const editingDoc = ref(false);
const preview = ref("");
async function renderPreview() {
  preview.value = (await app.run(api.markdown(item.value?.content ?? ""))) ?? "";
}
async function togglePreview() {
  if (editingDoc.value) await renderPreview();
  editingDoc.value = !editingDoc.value;
}

// --- file
const fileText = ref<string | null>(null);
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

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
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
        </template>
        <Button variant="ghost" size="icon-sm" title="Elimina" @click="remove"><Trash2 /></Button>
        <Button variant="ghost" size="icon-sm" title="Chiudi" @click="emit('close')"><X /></Button>
      </div>
    </header>

    <form class="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4" @submit.prevent="save">
      <div>
        <label class="label" for="it-title">Titolo</label>
        <input id="it-title" v-model="item.title" class="input text-[15px] font-medium" :autofocus="!item.id" />
      </div>
      <div class="grid grid-cols-2 gap-3">
        <div>
          <label class="label" for="it-node">Posizione</label>
          <select id="it-node" v-model="item.node_id" class="input">
            <option :value="null">— nessuna —</option>
            <option v-for="o in nodeOptions" :key="o.id" :value="o.id">{{ o.label }}</option>
          </select>
        </div>
        <div>
          <label class="label" for="it-tags">Tag</label>
          <input id="it-tags" v-model="tagText" class="input" placeholder="vpn, prod" />
        </div>
      </div>
      <div>
        <label class="label" for="it-desc">Descrizione</label>
        <textarea id="it-desc" v-model="item.description" class="input" rows="2" />
      </div>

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

      <!-- campi liberi (tutti i tipi) -->
      <fieldset v-if="item.kind !== 'document' && item.kind !== 'file'" class="space-y-2">
        <legend class="label flex w-full items-center">
          Campi
          <Button type="button" variant="ghost" size="icon-xs" class="ml-1" title="Aggiungi campo" @click="addField"><Plus /></Button>
        </legend>
        <div v-for="(f, i) in item.fields" :key="i" class="flex items-center gap-2">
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
        <div v-if="item.server.host_key" class="text-[12px] text-muted-foreground">
          Impronta host registrata: <code class="selectable font-mono">{{ item.server.host_key }}</code>
          <button type="button" class="ml-2 text-blue hover:underline" @click="item.server.host_key = ''">dimentica</button>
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

      <!-- documento -->
      <div v-if="item.kind === 'document'">
        <div class="mb-1 flex items-center">
          <span class="label mb-0 flex-1">Contenuto (Markdown)</span>
          <Button type="button" variant="ghost" size="sm" @click="togglePreview">
            <template v-if="editingDoc"><Eye /> Anteprima</template><template v-else><Pencil /> Modifica</template>
          </Button>
        </div>
        <textarea v-if="editingDoc" v-model="item.content" class="input min-h-[360px] font-mono text-[13px]" rows="18" spellcheck="false" />
        <!-- HTML generato dal backend: l'HTML grezzo del testo è già reso come testo -->
        <div v-else class="prose-md min-h-[200px] rounded-[var(--radius-control)] border border-border bg-surface-1 p-4" v-html="preview" @dblclick="editingDoc = true" />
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
        <Button type="submit" :disabled="busy || !item.title.trim() || (!dirty && !!item.id)">Salva</Button>
      </div>
    </form>
  </div>
  <div v-else class="grid h-full place-items-center text-muted-foreground"><Loader2 class="animate-spin" /></div>
</template>
