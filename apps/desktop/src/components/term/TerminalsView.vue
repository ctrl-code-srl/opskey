<script setup lang="ts">
import { Bot, Copy, FolderOpen, Network, Plus, Server, SquareTerminal, X } from "lucide-vue-next";
import { ContextMenuContent, ContextMenuItem, ContextMenuPortal, ContextMenuRoot, ContextMenuTrigger, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuPortal, DropdownMenuRoot, DropdownMenuSeparator, DropdownMenuTrigger } from "reka-ui";
import { computed, defineAsyncComponent, onMounted, ref } from "vue";
import { Button } from "@/components/ui/button";
import { api, type Profile } from "@/lib/api";
import { rects, resize, type Rect, type SepRect, type Zone } from "@/lib/layout";
import { cn } from "@/lib/utils";
import { useApp } from "@/stores/app";
import AssistantChat from "@/components/AssistantChat.vue";
import AssistantPanel from "@/components/AssistantPanel.vue";
import SftpPane from "./SftpPane.vue";
import TerminalPane from "./TerminalPane.vue";

// Vue Flow solo quando si apre una mappa
const MapPane = defineAsyncComponent(() => import("./MapPane.vue"));
const app = useApp();
const profiles = ref<Profile[]>([]);
const servers = computed(() => app.items.filter((i) => i.kind === "server"));
onMounted(async () => (profiles.value = (await app.run(api.profiles())) ?? []));

const itemCls = "flex h-8 cursor-default items-center gap-2 rounded-lg px-2 outline-none data-[highlighted]:bg-surface-3";
const BAR = 36; // altezza in px della barra schede di ogni gruppo
const DND = "application/x-termadv-tab";

const box = ref<HTMLDivElement>();
const layoutRects = computed(() => rects(app.layout));
const tabGroup = computed(() => new Map(layoutRects.value.groups.flatMap((g) => g.group.tabs.map((t) => [t, g] as const))));
const tabsById = computed(() => new Map(app.tabs.map((t) => [t.id, t])));

const pct = (n: number) => `${n * 100}%`;
const barStyle = (r: Rect) => ({ left: pct(r.x), top: pct(r.y), width: pct(r.w), height: `${BAR}px` });
const contentStyle = (r: Rect) => ({ left: pct(r.x), top: `calc(${pct(r.y)} + ${BAR}px)`, width: pct(r.w), height: `calc(${pct(r.h)} - ${BAR}px)` });
const sepStyle = (s: SepRect) =>
  s.dir === "row" ? { left: `calc(${pct(s.x)} - 3px)`, top: pct(s.y), width: "6px", height: pct(s.h) } : { left: pct(s.x), top: `calc(${pct(s.y)} - 3px)`, width: pct(s.w), height: "6px" };

// --- ridimensionamento: si riapplica il delta totale al layout di partenza, così il clamp non accumula errori
let drag: { sep: SepRect; start: typeof app.layout; x: number; y: number; px: number } | null = null;
function sepDown(e: PointerEvent, sep: SepRect) {
  const b = box.value!.getBoundingClientRect();
  drag = { sep, start: app.layout, x: e.clientX, y: e.clientY, px: (sep.dir === "row" ? b.width : b.height) * sep.extent };
  (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
}
function sepMove(e: PointerEvent) {
  if (!drag?.start) return;
  const d = drag.sep.dir === "row" ? e.clientX - drag.x : e.clientY - drag.y;
  app.layout = resize(drag.start, drag.sep.path, drag.sep.index, d / drag.px);
}
function sepEnd() {
  drag = null;
}
function sepKey(e: KeyboardEvent, sep: SepRect) {
  const step = { ArrowLeft: -0.05, ArrowUp: -0.05, ArrowRight: 0.05, ArrowDown: 0.05 }[e.key];
  if (!step || !app.layout) return;
  e.preventDefault();
  app.layout = resize(app.layout, sep.path, sep.index, step);
}

// --- drag & drop delle schede
const dragging = ref<string | null>(null);
const hover = ref<{ group: string; zone: Zone } | null>(null);
function tabDragStart(e: DragEvent, id: string) {
  e.dataTransfer!.setData(DND, id);
  e.dataTransfer!.effectAllowed = "move";
  dragging.value = id;
}
function dragEnd() {
  dragging.value = null;
  hover.value = null;
}
function zoneAt(e: DragEvent): Zone {
  const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
  const px = (e.clientX - r.left) / r.width;
  const py = (e.clientY - r.top) / r.height;
  const d: [Zone, number][] = [["left", px], ["right", 1 - px], ["top", py], ["bottom", 1 - py]];
  const [zone, dist] = d.reduce((a, b) => (b[1] < a[1] ? b : a));
  return dist < 0.25 ? zone : "center";
}
function dragOver(e: DragEvent, group: string, zone: Zone) {
  if (!e.dataTransfer?.types.includes(DND)) return;
  e.preventDefault();
  e.dataTransfer.dropEffect = "move";
  hover.value = { group, zone };
}
function dragLeave(group: string) {
  if (hover.value?.group === group) hover.value = null;
}
function drop(e: DragEvent, group: string, zone: Zone) {
  const id = e.dataTransfer?.getData(DND);
  if (id) app.moveTab(id, group, zone);
  dragEnd();
}
const previewCls: Record<Zone, string> = {
  center: "inset-0",
  left: "inset-y-0 left-0 w-1/2",
  right: "inset-y-0 right-0 w-1/2",
  top: "inset-x-0 top-0 h-1/2",
  bottom: "inset-x-0 bottom-0 h-1/2",
};

// assistente: shell della scheda attiva (id profilo locale o "ssh"); SFTP non ha shell
const activeMeta = computed(() => app.tabs.find((t) => t.id === app.activeTab));
const assistantShell = computed(() => (activeMeta.value?.kind === "local" ? activeMeta.value.target : activeMeta.value?.kind === "ssh" ? "ssh" : ""));
const assistantMode = ref<"quick" | "chat">("quick");
function insertCommand(cmd: string) {
  const sid = app.activeTab ? app.sessions[app.activeTab] : undefined;
  if (sid) app.run(api.termWrite(sid, cmd)).then(() => app.focusTick++);
}
</script>

<template>
  <div class="flex h-full">
  <div class="flex min-w-0 flex-1 flex-col">
  <header class="flex h-14 shrink-0 items-center gap-3 border-b border-border px-4">
    <div class="min-w-0 flex-1">
      <h1 class="text-[15px] font-semibold">Terminali</h1>
      <p class="text-[11px] text-muted-foreground">Shell locali, SSH e SFTP. Trascina le schede per affiancarle.</p>
    </div>
    <button
      v-if="!app.assistantOpen"
      class="grid size-9 place-items-center rounded-full bg-lime text-lime-foreground transition-opacity hover:opacity-90"
      title="Assistente AI per i comandi"
      aria-label="Apri l'assistente AI"
      @click="app.assistantOpen = true"
    >
      <Bot class="size-5" />
    </button>
  </header>
  <div ref="box" class="relative min-h-0 flex-1 overflow-hidden">
    <!-- barre schede, una per gruppo -->
    <div
      v-for="r in layoutRects.groups"
      :key="r.group.id"
      class="absolute flex items-center gap-1 border-b border-border px-2"
      :style="barStyle(r)"
      @pointerdown="app.focusedGroup = r.group.id"
      @dragover="dragOver($event, r.group.id, 'center')"
      @dragleave="dragLeave(r.group.id)"
      @drop.prevent="drop($event, r.group.id, 'center')"
    >
      <div class="flex min-w-0 items-center gap-1 overflow-x-auto" role="tablist" aria-label="Sessioni">
        <ContextMenuRoot v-for="t in r.group.tabs.map((id) => tabsById.get(id)!).filter(Boolean)" :key="t.id">
        <ContextMenuTrigger as-child>
        <div
          role="tab"
          draggable="true"
          :aria-selected="r.group.active === t.id"
          :class="
            cn(
              'group flex h-7 max-w-52 shrink-0 items-center gap-1.5 rounded-lg pr-1 pl-2.5 text-[12px] text-muted-foreground hover:bg-surface-2',
              r.group.active === t.id && (app.focusedGroup === r.group.id ? 'bg-surface-3 text-foreground' : 'bg-surface-2 text-foreground'),
            )
          "
          @click="app.selectTab(t.id)"
          @auxclick.middle="app.closeTab(t.id)"
          @dragstart="tabDragStart($event, t.id)"
          @dragend="dragEnd"
        >
          <Server v-if="t.kind === 'ssh'" class="size-3.5 shrink-0 text-lime" />
          <FolderOpen v-else-if="t.kind === 'sftp'" class="size-3.5 shrink-0 text-blue" />
          <Network v-else-if="t.kind === 'map'" class="size-3.5 shrink-0 text-cat-4" />
          <SquareTerminal v-else class="size-3.5 shrink-0" />
          <span class="truncate">{{ t.title }}</span>
          <button class="grid size-5 place-items-center rounded opacity-60 hover:bg-surface-2 hover:opacity-100" :aria-label="`Chiudi ${t.title}`" @click.stop="app.closeTab(t.id)">
            <X class="size-3" />
          </button>
        </div>
        </ContextMenuTrigger>
        <ContextMenuPortal>
          <ContextMenuContent class="z-50 min-w-48 rounded-xl border border-border bg-popover p-1 text-[13px] shadow-xl">
            <ContextMenuItem :class="itemCls" @select="app.duplicateTab(t.id)">
              <Copy class="size-4 text-muted-foreground" /> Duplica <span class="ml-auto pl-4 font-mono text-[11px] text-muted-foreground">Ctrl+Shift+D</span>
            </ContextMenuItem>
            <ContextMenuItem :class="itemCls" @select="app.closeTab(t.id)">
              <X class="size-4 text-muted-foreground" /> Chiudi
            </ContextMenuItem>
          </ContextMenuContent>
        </ContextMenuPortal>
        </ContextMenuRoot>
      </div>
      <DropdownMenuRoot>
        <DropdownMenuTrigger as-child>
          <Button variant="ghost" size="icon-sm" class="shrink-0" title="Nuova sessione" aria-label="Nuova sessione"><Plus /></Button>
        </DropdownMenuTrigger>
        <DropdownMenuPortal>
          <DropdownMenuContent align="start" :side-offset="4" class="z-50 max-h-[70vh] min-w-56 overflow-y-auto rounded-xl border border-border bg-popover p-1 text-[13px] shadow-xl">
            <DropdownMenuLabel class="px-2 py-1 text-[11px] text-muted-foreground uppercase">Terminale locale</DropdownMenuLabel>
            <DropdownMenuItem v-for="p in profiles" :key="p.id" :class="itemCls" @select="app.openTab('local', p.id, p.name)">
              <SquareTerminal class="size-4 text-muted-foreground" /> {{ p.name }}
            </DropdownMenuItem>
            <template v-if="servers.length">
              <DropdownMenuSeparator class="my-1 h-px bg-border" />
              <DropdownMenuLabel class="px-2 py-1 text-[11px] text-muted-foreground uppercase">Server (SSH)</DropdownMenuLabel>
              <DropdownMenuItem v-for="s in servers" :key="s.id" :class="itemCls" @select="app.openTab('ssh', s.id, s.title)">
                <Server class="size-4 text-muted-foreground" /> {{ s.title }}
              </DropdownMenuItem>
            </template>
          </DropdownMenuContent>
        </DropdownMenuPortal>
      </DropdownMenuRoot>
    </div>

    <!-- pannelli: lista piatta keyed per scheda, così un cambio di layout non li rimonta mai (chiuderebbe la sessione) -->
    <template v-for="t in app.tabs" :key="t.id">
      <div
        v-if="tabGroup.get(t.id)"
        v-show="tabGroup.get(t.id)!.group.active === t.id"
        class="absolute"
        role="tabpanel"
        :style="contentStyle(tabGroup.get(t.id)!)"
        @pointerdown.capture="app.focusedGroup = tabGroup.get(t.id)!.group.id"
      >
        <SftpPane v-if="t.kind === 'sftp'" :tab="t" />
        <MapPane v-else-if="t.kind === 'map'" :tab="t" :visible="tabGroup.get(t.id)!.group.active === t.id && app.section === 'terminals'" />
        <TerminalPane
          v-else
          :tab="t"
          :visible="tabGroup.get(t.id)!.group.active === t.id && app.section === 'terminals'"
          :focused="app.activeTab === t.id && app.section === 'terminals'"
        />
      </div>
    </template>

    <!-- separatori ridimensionabili -->
    <div
      v-for="s in layoutRects.seps"
      :key="`${s.path.join('.')}:${s.index}`"
      role="separator"
      tabindex="0"
      :aria-orientation="s.dir === 'row' ? 'vertical' : 'horizontal'"
      :aria-valuenow="Math.round(s.value * 100)"
      aria-valuemin="0"
      aria-valuemax="100"
      aria-label="Ridimensiona gruppi"
      :class="cn('group/sep absolute z-10 flex justify-center outline-none', s.dir === 'row' ? 'cursor-col-resize' : 'cursor-row-resize flex-col')"
      :style="sepStyle(s)"
      @pointerdown="sepDown($event, s)"
      @pointermove="sepMove"
      @pointerup="sepEnd"
      @pointercancel="sepEnd"
      @keydown="sepKey($event, s)"
    >
      <div :class="cn('bg-border group-hover/sep:bg-blue group-focus-visible/sep:bg-blue', s.dir === 'row' ? 'h-full w-px' : 'h-px w-full')" />
    </div>

    <!-- overlay di drop sopra i contenuti (xterm altrimenti cattura gli eventi) -->
    <template v-if="dragging">
      <div
        v-for="r in layoutRects.groups"
        :key="r.group.id"
        class="absolute z-20"
        :style="contentStyle(r)"
        @dragover="dragOver($event, r.group.id, zoneAt($event))"
        @dragleave="dragLeave(r.group.id)"
        @drop.prevent="drop($event, r.group.id, zoneAt($event))"
      >
        <div v-if="hover?.group === r.group.id" :class="cn('pointer-events-none absolute rounded-md border border-blue bg-blue/20 transition-all', previewCls[hover.zone])" />
      </div>
    </template>

    <div v-if="!app.tabs.length" class="grid h-full place-items-center">
      <div class="text-center">
        <p class="mb-3 text-[13px] text-muted-foreground">Nessuna sessione aperta.</p>
        <div class="flex flex-wrap justify-center gap-2">
          <Button v-for="p in profiles.slice(0, 5)" :key="p.id" variant="secondary" size="sm" @click="app.openTab('local', p.id, p.name)">
            <SquareTerminal /> {{ p.name }}
          </Button>
        </div>
      </div>
    </div>
  </div>
  </div>
  <aside v-if="app.assistantOpen" :class="cn('flex shrink-0 flex-col border-l border-border bg-surface-1', assistantMode === 'chat' ? 'w-96' : 'w-80')" aria-label="Assistente AI">
    <header class="flex h-14 shrink-0 items-center gap-2 border-b border-border px-4">
      <Bot class="size-4 text-blue" />
      <div class="min-w-0 flex-1">
        <h2 class="text-[13px] font-semibold">Assistente</h2>
        <p class="truncate text-[11px] text-muted-foreground">{{ assistantMode === "chat" ? "Chat su" : "Comandi per" }} {{ activeMeta?.title ?? "la scheda attiva" }}</p>
      </div>
      <div class="flex rounded-full bg-surface-2 p-0.5" role="radiogroup" aria-label="Modalità dell'assistente">
        <button
          v-for="m in [{ id: 'quick', label: 'Rapido' }, { id: 'chat', label: 'Chat' }] as const"
          :key="m.id"
          role="radio"
          :aria-checked="assistantMode === m.id"
          :class="cn('h-6 rounded-full px-2.5 text-[12px] text-muted-foreground', assistantMode === m.id && 'bg-surface-3 text-foreground')"
          @click="assistantMode = m.id"
        >
          {{ m.label }}
        </button>
      </div>
      <Button variant="ghost" size="icon-sm" title="Chiudi" aria-label="Chiudi l'assistente" @click="app.assistantOpen = false"><X /></Button>
    </header>
    <template v-if="assistantMode === 'chat'">
      <AssistantChat v-if="activeMeta && activeMeta.kind !== 'sftp'" :tab="activeMeta" />
      <p v-else class="p-4 text-[12px] text-muted-foreground">Apri o seleziona un terminale o una mappa per conversare.</p>
    </template>
    <AssistantPanel v-else-if="assistantShell" :shell="assistantShell" os="" @insert="insertCommand" />
    <p v-else class="p-4 text-[12px] text-muted-foreground">Apri o seleziona un terminale per chiedere un comando.</p>
  </aside>
  </div>
</template>
