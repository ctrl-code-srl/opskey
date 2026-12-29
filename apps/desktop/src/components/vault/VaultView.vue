<script setup lang="ts">
import { ask, open as openDialog } from "@tauri-apps/plugin-dialog";
import { ChevronDown, ChevronRight, Copy, TriangleAlert, Folder, FolderPlus, LayoutList, Pencil, Trash2, Plus, Search, SquareTerminal, Wand2 } from "lucide-vue-next";
import { ContextMenuContent, ContextMenuItem, ContextMenuPortal, ContextMenuRoot, ContextMenuTrigger, DropdownMenuContent, DropdownMenuItem, DropdownMenuPortal, DropdownMenuRoot, DropdownMenuTrigger } from "reka-ui";
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from "vue";
import { Button } from "@/components/ui/button";
import Modal from "@/components/ui/Modal.vue";
import { api, type Item, type ItemKind } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { groupItems, nodePath, osStale, secretExpired, subtree, type ListMode } from "@/lib/search";
import { cn } from "@/lib/utils";
import { useApp } from "@/stores/app";
import Generator from "./Generator.vue";
import { KINDS, kindInfo } from "./icons";
import ItemDetail from "./ItemDetail.vue";
import NodeTree from "./NodeTree.vue";

const app = useApp();
const newKind = ref<ItemKind | null>(null);
const gen = ref(false);
const searchEl = ref<HTMLInputElement>();
const detailOpen = computed(() => !!app.selected || !!newKind.value);

const MODES: { mode: ListMode; label: string }[] = [
  { mode: "tree", label: "Cartelle › tipologia" },
  { mode: "folder", label: "Cartelle" },
  { mode: "kind", label: "Tipologia" },
  { mode: "name", label: "Nome" },
];
// chiave nuova: la vista "tree" è il default anche per chi aveva già scelto un'altra vista
const mode = ref<ListMode>((localStorage.getItem("vaultListView") as ListMode) || "tree");
const byFolder = computed(() => mode.value === "folder" || mode.value === "tree");
function setMode(m: ListMode) {
  mode.value = m;
  localStorage.setItem("vaultListView", m);
}
// nodi del progetto selezionato e discendenti: le loro cartelle esplicite compaiono anche vuote
const scopeNodes = computed(() => (app.scope ? app.nodes.filter((n) => subtree(app.nodes, app.scope!).has(n.id)) : []));
const expired = (it: Item) => secretExpired(it, app.settings.secret_max_age_days);
const expiredCount = computed(() => app.results.filter(expired).length);
// filtro "da ruotare": si spegne da solo quando non resta nulla da ruotare
const onlyExpired = ref(false);
const listed = computed(() => (onlyExpired.value && expiredCount.value ? app.results.filter(expired) : app.results));
const groups = computed(() => groupItems(listed.value, mode.value, KINDS.map((k) => k.kind), scopeNodes.value.flatMap((n) => n.folders)));
// nessuna intestazione se c'è un solo gruppo "senza cartella" o in modalità nome
const showHeaders = computed(() => mode.value !== "name" && !(groups.value.length === 1 && groups.value[0]?.key === ""));
const groupLabel = (key: string) => (mode.value === "kind" ? kindInfo(key as ItemKind).label : key || "Senza cartella");
const collapsed = ref(new Set<string>());
function toggle(key: string) {
  const k = `${mode.value}:${key}`;
  if (!collapsed.value.delete(k)) collapsed.value.add(k);
}
const isCollapsed = (key: string) => collapsed.value.has(`${mode.value}:${key}`);

/** Trascina una voce su un'intestazione di cartella per spostarla. */
async function dropOnFolder(e: DragEvent, folder: string) {
  const id = e.dataTransfer?.getData("text/x-opskey-item");
  if (!id) return;
  const full = await app.run(api.itemGet(id));
  if (!full || full.folder === folder) return;
  if (await app.run(api.itemSave({ ...full, folder }))) await app.refresh();
}

const itemCls = "flex h-8 cursor-default items-center gap-2 rounded-lg px-2 outline-none data-[highlighted]:bg-surface-3";

// --- cartelle: si creano nel nodo selezionato; rinomina/elimina valgono per tutti i nodi dell'ambito che la usano
const newFolder = ref<string | null>(null);
async function createFolder() {
  if (!app.scope || !newFolder.value?.trim()) return;
  await app.run(api.folderCreate(app.scope, newFolder.value));
  if (app.error) return; // resta aperta: errore mostrato dallo store (es. nome già usato)
  newFolder.value = null;
  await app.refresh();
}
const nodesWith = (folder: string) =>
  scopeNodes.value.filter((n) => n.folders.includes(folder) || app.items.some((i) => i.node_id === n.id && i.folder === folder)).map((n) => n.id);
async function eachNode(folder: string, op: (nodeId: string) => Promise<void>) {
  for (const id of nodesWith(folder)) {
    await app.run(op(id));
    if (app.error) break;
  }
  await app.refresh(); // ItemDetail aggiorna da sé la cartella della voce aperta, se non ha modifiche
}
const renaming = ref<{ key: string; name: string } | null>(null);
const renameEl = ref<HTMLInputElement[]>();
async function startRename(key: string) {
  renaming.value = { key, name: key };
  await nextTick();
  renameEl.value?.[0]?.select();
}
async function commitRename() {
  const r = renaming.value;
  renaming.value = null;
  if (r && r.name.trim() && r.name.trim() !== r.key) await eachNode(r.key, (id) => api.folderRename(id, r.key, r.name));
}
async function deleteFolder(key: string) {
  const msg = `Eliminare la cartella "${key}"? Le voci che contiene non vengono eliminate: passano in "Senza cartella".`;
  if (await ask(msg, { title: "Elimina cartella", kind: "warning" })) await eachNode(key, (id) => api.folderDelete(id, key));
}

function select(id: string) {
  newKind.value = null;
  app.selected = id;
}
async function create(kind: ItemKind) {
  app.selected = null;
  newKind.value = null;
  if (kind !== "file") return (newKind.value = kind);
  const paths = await openDialog({ multiple: true, directory: false, title: "File da cifrare nel vault" });
  for (const p of paths ?? []) {
    const it = await app.run(api.fileImport(p, app.scope));
    if (it) app.selected = it.id;
  }
  await app.refresh();
}
function closeDetail() {
  app.selected = null;
  newKind.value = null;
}

/** Copia rapida: codice corrente (2FA), primo valore segreto (credenziale), user@host (server), pubblica (chiave). */
async function quickCopy(it: Item) {
  if (it.kind === "totp") {
    const c = await app.run(api.totpCode(it.id));
    return c && copy(c.code, app.settings.clipboard_clear_seconds);
  }
  const full = await app.run(api.itemGet(it.id));
  if (!full) return;
  const secret = full.fields.find((f) => f.secret && f.value);
  if (full.server) return copy(`${full.server.username}@${full.server.host}`);
  if (full.key) return copy(full.key.public_key);
  if (secret) return copy(secret.value, app.settings.clipboard_clear_seconds);
  if (full.content) return copy(full.content);
}
const subtitle = (it: Item) =>
  it.server
    ? `${it.server.username}@${it.server.host}${it.server.port !== 22 ? `:${it.server.port}` : ""}${it.server.os?.pretty_name ? ` · ${it.server.os.pretty_name}` : ""}`
    : it.file ? it.file.name : it.totp ? [it.totp.issuer, it.totp.account].filter(Boolean).join(" · ") || it.description : it.url || it.description;

function onKey(e: KeyboardEvent) {
  if (app.section !== "vault") return;
  if (e.ctrlKey && e.key.toLowerCase() === "f") {
    e.preventDefault();
    searchEl.value?.focus();
    searchEl.value?.select();
  }
}
onMounted(() => window.addEventListener("keydown", onKey));
onBeforeUnmount(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="flex h-full">
    <aside class="w-60 shrink-0 border-r border-border"><NodeTree /></aside>

    <section :class="cn('flex min-w-0 flex-col border-r border-border', detailOpen ? 'w-[340px] shrink-0' : 'flex-1')">
      <div class="flex items-center gap-2 p-3">
        <div class="relative flex-1">
          <Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <input ref="searchEl" v-model="app.query" class="input pl-8" placeholder="Cerca (Ctrl+F)  ·  #tag  ·  host" aria-label="Cerca nel vault" />
        </div>
        <Button
          v-if="expiredCount"
          variant="ghost"
          size="sm"
          :class="cn('text-warning', onlyExpired && 'bg-surface-3')"
          :aria-pressed="onlyExpired"
          :title="`Segreti più vecchi di ${app.settings.secret_max_age_days} giorni`"
          @click="onlyExpired = !onlyExpired"
        >
          <TriangleAlert /> {{ expiredCount }} da ruotare
        </Button>
        <DropdownMenuRoot>
          <DropdownMenuTrigger as-child>
            <Button variant="ghost" size="icon-sm" :title="`Elenca per: ${MODES.find((m) => m.mode === mode)?.label}`"><LayoutList /></Button>
          </DropdownMenuTrigger>
          <DropdownMenuPortal>
            <DropdownMenuContent align="end" :side-offset="4" class="z-50 min-w-36 rounded-xl border border-border bg-popover p-1 text-[13px] shadow-xl">
              <DropdownMenuItem
                v-for="m in MODES"
                :key="m.mode"
                :class="cn('flex h-8 cursor-default items-center gap-2 rounded-lg px-2 outline-none data-[highlighted]:bg-surface-3', mode === m.mode && 'font-medium text-foreground')"
                @select="setMode(m.mode)"
              >
                {{ m.label }}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenuPortal>
        </DropdownMenuRoot>
        <span v-if="byFolder" :title="app.scope ? 'Nuova cartella' : 'Seleziona un progetto nel menu a sinistra'">
          <Button variant="ghost" size="icon-sm" :disabled="!app.scope" aria-label="Nuova cartella" @click="newFolder = ''"><FolderPlus /></Button>
        </span>
        <Button variant="ghost" size="icon-sm" title="Generatore password/token" @click="gen = true"><Wand2 /></Button>
        <DropdownMenuRoot>
          <DropdownMenuTrigger as-child>
            <Button size="sm"><Plus /> Nuovo</Button>
          </DropdownMenuTrigger>
          <DropdownMenuPortal>
            <DropdownMenuContent align="end" :side-offset="4" class="z-50 min-w-44 rounded-xl border border-border bg-popover p-1 text-[13px] shadow-xl">
              <DropdownMenuItem
                v-for="k in KINDS"
                :key="k.kind"
                class="flex h-8 cursor-default items-center gap-2 rounded-lg px-2 outline-none data-[highlighted]:bg-surface-3"
                @select="create(k.kind)"
              >
                <component :is="k.icon" class="size-4 text-muted-foreground" /> {{ k.label }}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenuPortal>
        </DropdownMenuRoot>
      </div>
      <ul class="min-h-0 flex-1 overflow-y-auto px-2 pb-3" aria-label="Voci">
        <template v-for="g in groups" :key="g.key">
        <li v-if="showHeaders">
          <div v-if="renaming?.key === g.key && byFolder" class="flex items-center gap-1.5 px-1.5 pt-2 pb-0.5">
            <Folder class="size-3.5 shrink-0 text-muted-foreground" />
            <input
              ref="renameEl"
              v-model="renaming.name"
              class="input h-7 text-[12px]"
              aria-label="Nuovo nome della cartella"
              @keydown.enter.prevent="commitRename"
              @keydown.esc.prevent="renaming = null"
              @blur="commitRename"
            />
          </div>
          <ContextMenuRoot v-else>
            <ContextMenuTrigger as-child :disabled="!byFolder || !g.key || !app.scope">
              <button
                type="button"
                class="flex w-full items-center gap-1.5 rounded-md px-1.5 pt-3 pb-1 text-left text-[11px] font-medium tracking-wide text-muted-foreground uppercase hover:text-foreground"
                :aria-expanded="!isCollapsed(g.key)"
                @click="toggle(g.key)"
                @dragover="byFolder && $event.preventDefault()"
                @drop.prevent="byFolder && dropOnFolder($event, g.key)"
              >
                <component :is="isCollapsed(g.key) ? ChevronRight : ChevronDown" class="size-3.5" />
                <Folder v-if="byFolder" class="size-3.5" />
                <span class="truncate">{{ groupLabel(g.key) }}</span>
                <span class="ml-auto font-normal">{{ g.items.length }}</span>
              </button>
            </ContextMenuTrigger>
            <ContextMenuPortal>
              <ContextMenuContent class="z-50 min-w-44 rounded-xl border border-border bg-popover p-1 text-[13px] shadow-xl" @close-auto-focus.prevent>
                <ContextMenuItem :class="itemCls" @select="startRename(g.key)"><Pencil class="size-4 text-muted-foreground" /> Rinomina</ContextMenuItem>
                <ContextMenuItem :class="itemCls" @select="deleteFolder(g.key)"><Trash2 class="size-4 text-muted-foreground" /> Elimina cartella</ContextMenuItem>
              </ContextMenuContent>
            </ContextMenuPortal>
          </ContextMenuRoot>
        </li>
        <li v-for="(it, i) in isCollapsed(g.key) ? [] : g.items" :key="it.id">
          <div
            v-if="mode === 'tree' && it.kind !== g.items[i - 1]?.kind"
            class="flex items-center gap-1.5 px-2.5 pt-1.5 pb-0.5 text-[10px] text-subtle-foreground"
          >
            <component :is="kindInfo(it.kind).icon" class="size-3" /> {{ kindInfo(it.kind).label }}
          </div>
          <div
            :draggable="byFolder && app.selected !== it.id"
            @dragstart="$event.dataTransfer?.setData('text/x-opskey-item', it.id)"
            :class="cn('group flex cursor-default items-center gap-3 rounded-lg px-2.5 py-2 hover:bg-surface-2', app.selected === it.id && 'bg-surface-3')"
            role="button"
            tabindex="0"
            @click="select(it.id)"
            @keydown.enter="select(it.id)"
          >
            <component :is="kindInfo(it.kind).icon" class="size-4 shrink-0 text-muted-foreground" />
            <div class="min-w-0 flex-1">
              <div class="flex items-center gap-1 text-[13px] font-medium">
                <span class="truncate">{{ it.title }}</span>
                <TriangleAlert v-if="expired(it)" class="size-3.5 shrink-0 text-warning" aria-label="Segreto da ruotare" />
              </div>
              <div class="truncate text-[11px] text-muted-foreground">
                <span v-if="!app.scope && it.node_id">{{ nodePath(app.nodes, it.node_id).join(" › ") }} · </span>{{ subtitle(it) }}<span v-if="osStale(it)" class="text-subtle-foreground"> · {{ it.server?.os ? "OS da verificare" : "OS non rilevato" }}</span>
              </div>
              <div v-if="it.tags.length" class="mt-0.5 flex flex-wrap gap-1">
                <button
                  v-for="t in it.tags"
                  :key="t"
                  class="rounded-full bg-surface-3 px-1.5 text-[10px] text-muted-foreground hover:text-foreground"
                  @click.stop="app.query = `#${t}`"
                >
                  #{{ t }}
                </button>
              </div>
            </div>
            <Button
              v-if="it.kind === 'server'"
              variant="ghost"
              size="icon-xs"
              class="opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
              title="Apri terminale SSH"
              @click.stop="app.openTab('ssh', it.id, it.title)"
            >
              <SquareTerminal />
            </Button>
            <Button variant="ghost" size="icon-xs" class="opacity-0 group-hover:opacity-100 focus-visible:opacity-100" title="Copia" @click.stop="quickCopy(it)">
              <Copy />
            </Button>
          </div>
        </li>
        </template>
        <li v-if="!app.results.length" class="px-3 py-8 text-center text-[13px] text-muted-foreground">
          {{ app.query ? "Nessun risultato." : "Nessuna voce qui. Usa “Nuovo”." }}
        </li>
      </ul>
    </section>

    <section v-if="detailOpen" class="min-w-0 flex-1">
      <ItemDetail :id="app.selected" :new-kind="newKind" @close="closeDetail" />
    </section>
    <Generator v-model:open="gen" />
    <Modal :open="newFolder !== null" title="Nuova cartella" :description="`In ${nodePath(app.nodes, app.scope).join(' › ')}`" @update:open="(v) => !v && (newFolder = null)">
      <form v-if="newFolder !== null" class="space-y-4" @submit.prevent="createFolder">
        <div>
          <label class="label" for="nf">Nome</label>
          <input id="nf" v-model="newFolder" class="input" placeholder="Nome della cartella" autofocus />
        </div>
        <div class="flex justify-end gap-2">
          <Button type="button" variant="ghost" @click="newFolder = null">Annulla</Button>
          <Button type="submit" :disabled="!newFolder.trim()">Crea</Button>
        </div>
      </form>
    </Modal>
  </div>
</template>
