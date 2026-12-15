<script setup lang="ts">
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { Copy, Plus, Search, SquareTerminal, Wand2 } from "lucide-vue-next";
import { DropdownMenuContent, DropdownMenuItem, DropdownMenuPortal, DropdownMenuRoot, DropdownMenuTrigger } from "reka-ui";
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { Button } from "@/components/ui/button";
import { api, type Item, type ItemKind } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { nodePath } from "@/lib/search";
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

/** Copia rapida: primo valore segreto (credenziale), user@host (server), pubblica (chiave). */
async function quickCopy(it: Item) {
  const full = await app.run(api.itemGet(it.id));
  if (!full) return;
  const secret = full.fields.find((f) => f.secret && f.value);
  if (full.server) return copy(`${full.server.username}@${full.server.host}`);
  if (full.key) return copy(full.key.public_key);
  if (secret) return copy(secret.value, app.settings.clipboard_clear_seconds);
  if (full.content) return copy(full.content);
}
const subtitle = (it: Item) =>
  it.server ? `${it.server.username}@${it.server.host}${it.server.port !== 22 ? `:${it.server.port}` : ""}` : it.file ? it.file.name : it.url || it.description;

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
        <li v-for="it in app.results" :key="it.id">
          <div
            :class="cn('group flex cursor-default items-center gap-3 rounded-lg px-2.5 py-2 hover:bg-surface-2', app.selected === it.id && 'bg-surface-3')"
            role="button"
            tabindex="0"
            @click="select(it.id)"
            @keydown.enter="select(it.id)"
          >
            <component :is="kindInfo(it.kind).icon" class="size-4 shrink-0 text-muted-foreground" />
            <div class="min-w-0 flex-1">
              <div class="truncate text-[13px] font-medium">{{ it.title }}</div>
              <div class="truncate text-[11px] text-muted-foreground">
                <span v-if="!app.scope && it.node_id">{{ nodePath(app.nodes, it.node_id).join(" › ") }} · </span>{{ subtitle(it) }}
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
        <li v-if="!app.results.length" class="px-3 py-8 text-center text-[13px] text-muted-foreground">
          {{ app.query ? "Nessun risultato." : "Nessuna voce qui. Usa “Nuovo”." }}
        </li>
      </ul>
    </section>

    <section v-if="detailOpen" class="min-w-0 flex-1">
      <ItemDetail :id="app.selected" :new-kind="newKind" @close="closeDetail" />
    </section>
    <Generator v-model:open="gen" />
  </div>
</template>
