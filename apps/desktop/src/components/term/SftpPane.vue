<script setup lang="ts">
import { ask, open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { ArrowUp, Download, File, Folder, FolderPlus, Loader2, Lock, Pencil, RefreshCw, Trash2, Upload } from "lucide-vue-next";
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { api, type SftpEntry } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { useApp } from "@/stores/app";

/**
 * Navigatore SFTP: elenco, scarica, carica, cifra nel vault, rinomina, elimina.
 * Usato come scheda e come colonna accanto a un terminale; `follow` è la cartella della shell da seguire.
 */
const props = defineProps<{ tab: { target: string }; follow?: string }>();
const app = useApp();
const sid = ref<string>();
const path = ref("");
const pathInput = ref("");
const entries = ref<SftpEntry[]>([]);
const busy = ref(false);
const err = ref("");
const filter = ref("");

const join = (name: string) => (path.value.endsWith("/") ? path.value : `${path.value}/`) + name;
const parent = computed(() => path.value.replace(/\/[^/]+\/?$/, "") || "/");
const shown = computed(() => entries.value.filter((e) => e.name.toLowerCase().includes(filter.value.toLowerCase())));

async function task<T>(p: Promise<T>): Promise<T | undefined> {
  busy.value = true;
  err.value = "";
  try {
    return await p;
  } catch (e) {
    err.value = String(e);
  } finally {
    busy.value = false;
  }
}

let listing = 0; // con la cartella seguita le richieste possono accavallarsi: vale solo l'ultima
async function list(p: string) {
  if (!sid.value) return;
  const n = ++listing;
  const r = await task(api.sftpList(sid.value, p));
  if (r && n === listing) {
    if (r.path !== path.value) naming.value = null;
    path.value = pathInput.value = r.path;
    entries.value = r.entries;
    filter.value = "";
  }
}

let gone = false;
onMounted(async () => {
  const id = await task(api.sftpOpen(props.tab.target));
  // chiusa mentre si collegava: la sessione non deve restare orfana
  if (gone) return void (id && api.sftpClose(id).catch(() => {}));
  sid.value = id;
  if (sid.value) await list(props.follow ?? ".");
});
onBeforeUnmount(() => {
  gone = true;
  if (sid.value) api.sftpClose(sid.value).catch(() => {});
});
watch(
  () => props.follow,
  (p) => p && list(p),
);

const open = (e: SftpEntry) => (e.is_dir ? list(join(e.name)) : download(e));

async function download(e: SftpEntry) {
  const remote = join(e.name);
  const local = await saveDialog({ defaultPath: e.name });
  if (local && sid.value) await task(api.sftpDownload(sid.value, remote, local));
}
async function toVault(e: SftpEntry) {
  if (!sid.value) return;
  const it = await task(api.sftpToVault(sid.value, join(e.name), app.scope));
  if (it) await app.refresh();
}
async function upload() {
  // cartella e contenuto si fissano prima: seguendo il terminale possono cambiare durante i dialoghi
  const dir = path.value;
  const existing = new Set(entries.value.map((e) => e.name));
  const to = (name: string) => (dir.endsWith("/") ? dir : `${dir}/`) + name;
  const files = await openDialog({ multiple: true, directory: false });
  if (!files?.length || !sid.value) return;
  for (const f of files) {
    const name = f.split(/[\\/]/).pop()!;
    if (existing.has(name) && !(await ask(`"${name}" esiste già. Sovrascrivere?`, { kind: "warning" }))) continue;
    await task(api.sftpUpload(sid.value, f, to(name)));
  }
  await list(path.value);
}
// prompt() non esiste nel webview: campo inline per nuove cartelle e rinomina
const naming = ref<{ from: string | null; value: string } | null>(null);
async function commitName() {
  const n = naming.value;
  naming.value = null;
  if (!n?.value.trim() || !sid.value || n.value.includes("/")) return;
  await task(n.from === null ? api.sftpMkdir(sid.value, join(n.value)) : api.sftpRename(sid.value, join(n.from), join(n.value)));
  await list(path.value);
}
async function remove(e: SftpEntry) {
  const target = join(e.name);
  if (!sid.value || !(await ask(`Eliminare ${e.is_dir ? "la cartella (deve essere vuota)" : "il file"} "${e.name}" dal server?`, { kind: "warning" }))) return;
  await task(api.sftpRemove(sid.value, target, e.is_dir));
  await list(path.value);
}

const fmtSize = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} K` : `${(n / 1048576).toFixed(1)} M`);
const fmtDate = (s: number) => (s ? new Date(s * 1000).toLocaleString("it-IT", { dateStyle: "short", timeStyle: "short" }) : "");
</script>

<template>
  <div class="@container flex h-full flex-col">
    <div class="flex flex-wrap items-center gap-1 border-b border-border p-2">
      <Button variant="ghost" size="icon-sm" title="Cartella superiore" :disabled="!sid || path === '/'" @click="list(parent)"><ArrowUp /></Button>
      <input v-model="pathInput" class="input min-w-32 flex-1 font-mono" aria-label="Percorso remoto" @keydown.enter="list(pathInput)" />
      <input v-model="filter" class="input w-24 @lg:w-40" placeholder="Filtra" aria-label="Filtra" />
      <Button variant="ghost" size="icon-sm" title="Aggiorna" :disabled="!sid" @click="list(path)"><RefreshCw /></Button>
      <Button variant="ghost" size="icon-sm" title="Nuova cartella" :disabled="!sid" @click="naming = { from: null, value: '' }"><FolderPlus /></Button>
      <Button variant="secondary" size="sm" :disabled="!sid" @click="upload"><Upload /> Carica</Button>
      <Loader2 v-if="busy" class="ml-1 size-4 animate-spin text-muted-foreground" />
    </div>
    <p v-if="err" role="alert" class="selectable border-b border-border px-3 py-2 text-[12px] text-danger">{{ err }}</p>
    <div class="min-h-0 flex-1 overflow-y-auto">
      <table class="w-full text-[13px]">
        <thead class="sticky top-0 bg-background text-left text-[11px] text-muted-foreground uppercase">
          <tr>
            <th class="px-3 py-1.5 font-medium">Nome</th>
            <th class="hidden w-24 px-3 py-1.5 text-right font-medium @md:table-cell">Dim.</th>
            <th class="hidden w-36 px-3 py-1.5 font-medium @xl:table-cell">Modificato</th>
            <th class="w-36" />
          </tr>
        </thead>
        <tbody>
          <tr v-if="naming && naming.from === null">
            <td class="px-3 py-1" colspan="4">
              <input v-model="naming.value" class="input" placeholder="Nome nuova cartella" autofocus @keydown.enter="commitName" @keydown.esc="naming = null" @blur="commitName" />
            </td>
          </tr>
          <tr v-for="e in shown" :key="e.name" class="group hover:bg-surface-2" @dblclick="open(e)">
            <td class="px-3 py-1">
              <input
                v-if="naming && naming.from === e.name"
                v-model="naming.value"
                class="input"
                autofocus
                @keydown.enter="commitName"
                @keydown.esc="naming = null"
                @blur="commitName"
              />
              <button v-else class="flex items-center gap-2 text-left" @click="e.is_dir && list(join(e.name))">
                <Folder v-if="e.is_dir" class="size-4 text-blue" /><File v-else class="size-4 text-muted-foreground" />
                <span class="selectable break-all">{{ e.name }}</span>
              </button>
            </td>
            <td class="hidden px-3 py-1 text-right font-mono @md:table-cell text-[12px] text-muted-foreground">{{ e.is_dir ? "" : fmtSize(e.size) }}</td>
            <td class="hidden px-3 py-1 text-[12px] text-muted-foreground @xl:table-cell">{{ fmtDate(e.mtime) }}</td>
            <td class="px-2 py-1">
              <div class="flex justify-end opacity-0 group-hover:opacity-100 group-focus-within:opacity-100">
                <Button variant="ghost" size="icon-xs" title="Copia percorso" @click="copy(join(e.name))"><span class="font-mono text-[10px]">/</span></Button>
                <template v-if="!e.is_dir">
                  <Button variant="ghost" size="icon-xs" title="Scarica" @click="download(e)"><Download /></Button>
                  <Button variant="ghost" size="icon-xs" title="Cifra nel vault (posizione selezionata)" @click="toVault(e)"><Lock /></Button>
                </template>
                <Button variant="ghost" size="icon-xs" title="Rinomina" @click="naming = { from: e.name, value: e.name }"><Pencil /></Button>
                <Button variant="ghost" size="icon-xs" title="Elimina" @click="remove(e)"><Trash2 /></Button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
