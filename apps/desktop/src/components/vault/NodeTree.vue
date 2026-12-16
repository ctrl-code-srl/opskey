<script setup lang="ts">
import { Building2, ChevronRight, FolderKanban, FolderTree, Network, Pencil, Plus, Tag, Trash2 } from "lucide-vue-next";
import { computed, ref } from "vue";
import { Button } from "@/components/ui/button";
import Modal from "@/components/ui/Modal.vue";
import type { NodeKind, VNode } from "@/lib/api";
import { childrenOf, isContainer, parentOptions, suggestedChild } from "@/lib/search";
import { cn } from "@/lib/utils";
import { useApp } from "@/stores/app";

const app = useApp();
const collapsed = ref(new Set<string>());
const KINDS = [
  { kind: "group", label: "Gruppo", icon: Network },
  { kind: "client", label: "Cliente", icon: Building2 },
  { kind: "brand", label: "Brand", icon: Tag },
  { kind: "project", label: "Progetto", icon: FolderKanban },
] as const;
const LABEL = Object.fromEntries(KINDS.map((k) => [k.kind, k.label.toLowerCase()])) as Record<NodeKind, string>;

interface Row {
  node: VNode;
  depth: number;
  hasChildren: boolean;
}
const rows = computed(() => {
  const out: Row[] = [];
  const walk = (parent: string | null, depth: number) => {
    for (const n of childrenOf(app.nodes, parent)) {
      const kids = app.nodes.some((c) => c.parent_id === n.id);
      out.push({ node: n, depth, hasChildren: kids });
      if (!collapsed.value.has(n.id)) walk(n.id, depth + 1);
    }
  };
  walk(null, 0);
  return out;
});
const count = (id: string) => app.items.filter((i) => i.node_id === id).length;

function toggle(id: string) {
  const s = new Set(collapsed.value);
  s.has(id) ? s.delete(id) : s.add(id);
  collapsed.value = s;
}

const editing = ref<VNode | null>(null);
const open = computed({ get: () => !!editing.value, set: (v) => !v && (editing.value = null) });
function add(parent: VNode | null) {
  editing.value = { id: "", parent_id: parent?.id ?? null, kind: suggestedChild(parent?.kind ?? null), name: "", description: "", folders: [] };
}
const parents = computed(() => (editing.value ? parentOptions(app.nodes, editing.value.id || null) : []));
// un nodo con figli non può diventare progetto
const hasChildren = computed(() => !!editing.value?.id && app.nodes.some((n) => n.parent_id === editing.value!.id));
async function save() {
  if (editing.value && (await app.saveNode(editing.value))) editing.value = null;
}
async function remove(n: VNode) {
  const { ask } = await import("@tauri-apps/plugin-dialog");
  if (await ask(`Eliminare ${LABEL[n.kind]} "${n.name}"? Deve essere vuoto.`, { title: "Elimina", kind: "warning" })) app.deleteNode(n.id);
}
</script>

<template>
  <div class="flex h-full flex-col">
    <div class="flex items-center gap-2 px-3 pt-3 pb-2">
      <h2 class="flex-1 text-[11px] font-medium tracking-wider text-muted-foreground uppercase">Struttura</h2>
      <Button variant="ghost" size="icon-xs" title="Nuovo elemento" aria-label="Nuovo elemento" @click="add(null)"><Plus /></Button>
    </div>
    <div class="min-h-0 flex-1 overflow-y-auto px-2 pb-3 text-[13px]" role="tree" aria-label="Gruppi, clienti e progetti">
      <button
        :class="cn('flex h-8 w-full items-center gap-2 rounded-lg px-2 text-left hover:bg-surface-2', app.scope === null && 'bg-surface-3')"
        @click="app.scope = null"
      >
        <FolderTree class="size-4 text-muted-foreground" />
        <span class="flex-1">Tutto</span>
        <span class="font-mono text-[11px] text-muted-foreground">{{ app.items.length }}</span>
      </button>
      <div
        v-for="r in rows"
        :key="r.node.id"
        role="treeitem"
        :aria-selected="app.scope === r.node.id"
        :aria-expanded="r.hasChildren ? !collapsed.has(r.node.id) : undefined"
        :class="cn('group flex h-8 items-center gap-1 rounded-lg pr-1 hover:bg-surface-2', app.scope === r.node.id && 'bg-surface-3')"
        :style="{ paddingLeft: `${r.depth * 14 + 4}px` }"
      >
        <button
          class="grid size-5 place-items-center text-muted-foreground"
          :class="!r.hasChildren && 'invisible'"
          :aria-label="collapsed.has(r.node.id) ? 'Espandi' : 'Comprimi'"
          @click="toggle(r.node.id)"
        >
          <ChevronRight :class="cn('size-3.5 transition-transform', !collapsed.has(r.node.id) && 'rotate-90')" />
        </button>
        <button class="min-w-0 flex-1 truncate text-left" :title="r.node.description || r.node.name" @click="app.scope = r.node.id">
          {{ r.node.name }}
          <span class="ml-1 text-[10px] text-subtle-foreground">{{ LABEL[r.node.kind] }}</span>
        </button>
        <span class="font-mono text-[11px] text-muted-foreground group-hover:hidden">{{ count(r.node.id) || "" }}</span>
        <span class="hidden items-center group-hover:flex group-focus-within:flex">
          <Button v-if="isContainer(r.node.kind)" variant="ghost" size="icon-xs" title="Aggiungi dentro" @click="add(r.node)"><Plus /></Button>
          <Button variant="ghost" size="icon-xs" title="Rinomina" @click="editing = { ...r.node }"><Pencil /></Button>
          <Button variant="ghost" size="icon-xs" title="Elimina" @click="remove(r.node)"><Trash2 /></Button>
        </span>
      </div>
      <p v-if="!rows.length" class="px-2 py-4 text-[12px] text-muted-foreground">Crea un gruppo (es. "dylog"), poi clienti e progetti al suo interno.</p>
    </div>

    <Modal
      v-model:open="open"
      wide
      :title="editing?.id ? 'Modifica elemento' : 'Nuovo elemento'"
      description="Gruppi, clienti e brand organizzano l'albero e si annidano liberamente; il progetto è l'ultimo livello."
    >
      <form v-if="editing" class="space-y-4" @submit.prevent="save">
        <div>
          <span class="label">Tipo</span>
          <div class="grid grid-cols-4 gap-1 rounded-xl bg-surface-1 p-1" role="radiogroup" aria-label="Tipo">
            <button
              v-for="k in KINDS"
              :key="k.kind"
              type="button"
              role="radio"
              :aria-checked="editing.kind === k.kind"
              :disabled="k.kind === 'project' && hasChildren"
              :class="cn('flex h-9 items-center justify-center gap-2 rounded-lg text-[13px] text-muted-foreground hover:text-foreground disabled:opacity-40', editing.kind === k.kind && 'bg-surface-3 text-foreground')"
              @click="editing.kind = k.kind"
            >
              <component :is="k.icon" class="size-4" /> {{ k.label }}
            </button>
          </div>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="label" for="nn">Nome</label>
            <input id="nn" v-model="editing.name" class="input" placeholder="Nome dell'elemento" autofocus />
          </div>
          <div>
            <label class="label" for="np">Dentro</label>
            <select id="np" v-model="editing.parent_id" class="input">
              <option :value="null">Radice dell'albero</option>
              <option v-for="o in parents" :key="o.id" :value="o.id">{{ o.label }}</option>
            </select>
          </div>
        </div>
        <div>
          <label class="label" for="nd">Descrizione</label>
          <textarea id="nd" v-model="editing.description" class="input" rows="3" />
        </div>
        <div class="flex justify-end gap-2">
          <Button type="button" variant="ghost" @click="editing = null">Annulla</Button>
          <Button type="submit" :disabled="!editing.name.trim()">{{ editing.id ? "Salva" : "Crea" }}</Button>
        </div>
      </form>
    </Modal>
  </div>
</template>
