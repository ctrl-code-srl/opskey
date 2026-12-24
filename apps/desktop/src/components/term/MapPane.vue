<script setup lang="ts">
import { save as saveDialog } from "@tauri-apps/plugin-dialog";
import { Background, Controls, Handle, MiniMap, Position, VueFlow, setupVueFlow } from "@xyflow/vue";
import "@xyflow/vue/style.css";
import { Copy, Download, Loader2, Radar, ShieldAlert, Sparkles } from "lucide-vue-next";
import { computed, nextTick, onMounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { confirmAiSend } from "@/lib/aiSend";
import { api, type Alert, type ComponentSheet, type SecurityReport, type ServerScan, type Severity } from "@/lib/api";
import { busyKind, runBatch, type JobKind } from "@/lib/jobs";
import { KIND_INFO, type MapEdge, type MapNode, buildMap } from "@/lib/archmap";
import { SEVERITIES, SEVERITY_INFO, alertCounts, securityStale } from "@/lib/servers";
import { useApp } from "@/stores/app";
import ComponentCardInfo from "./ComponentCardInfo.vue";
import RegisterPanel from "./RegisterPanel.vue";
import ServerNav from "./ServerNav.vue";

/**
 * Mappa dell'architettura di un server (scheda `map`): scansione in sola
 * lettura via SSH, grafo deterministico o proposto dall'AI, elenco componenti.
 */
const props = defineProps<{ tab: { id: string; target: string }; visible: boolean }>();
const app = useApp();
const { fitView } = setupVueFlow({ id: `map-${props.tab.id}` });

const item = computed(() => app.items.find((i) => i.id === props.tab.target));
const scan = computed<ServerScan | null>(() => item.value?.server?.scan ?? null);
/** Con una mappa AI salvata si può tornare a quella dedotta in locale. */
const view = ref<"ai" | "base">("ai");
const graph = computed(() => (scan.value ? buildMap(scan.value.inventory, view.value === "ai" ? scan.value.graph : null) : { nodes: [], edges: [] }));
// copie locali: con @xyflow/vue un `:nodes` senza v-model è controllato e i nodi non si trascinano
const nodes = ref<MapNode[]>([]);
const edges = ref<MapEdge[]>([]);
watch(graph, (g) => ((nodes.value = g.nodes), (edges.value = g.edges)), { immediate: true });
// anche i lavori lanciati dalla sezione Server
const busy = computed(() => busyKind(props.tab.target));
const err = ref("");
/** Esito dell'ultima azione andata a buon fine, accanto agli errori. */
const status = ref("");
const script = ref("");
const showScript = ref(false);
const includeHosts = ref(false);
const filter = ref("");

const provider = computed(() => app.settings.ai?.provider ?? "");

const rows = computed(() => {
  const inv = scan.value?.inventory;
  if (!inv) return [];
  const q = filter.value.trim().toLowerCase();
  return [
    ...inv.components.map((c) => ({ id: c.id, name: c.name, version: c.version, kind: c.kind, ports: c.ports.join(", ") })),
    ...inv.containers.map((c) => ({ id: c.id, name: c.name, version: c.image, kind: "container" as const, ports: c.ports.replace(/0\.0\.0\.0:|\[::\]:/g, "") })),
  ]
    .filter((r) => !q || `${r.name} ${r.version} ${r.ports}`.toLowerCase().includes(q))
    .map((r) => ({ ...r, role: view.value === "ai" ? scan.value?.graph?.nodes.find((n) => n.id === r.id)?.role : undefined }));
});

// scheda per componente: si ricalcola a ogni scansione e a ogni analisi di sicurezza (CVE del registro)
const sheet = ref<ComponentSheet | null>(null);
const sheetErr = ref("");
watch(
  () => [props.tab.target, scan.value, item.value?.server?.security],
  async () => {
    sheetErr.value = "";
    if (!scan.value) return (sheet.value = null);
    try {
      sheet.value = await api.componentSheet(props.tab.target);
    } catch (e) {
      sheet.value = null;
      sheetErr.value = String(e);
    }
  },
  { immediate: true },
);
const cardOf = (id: string) => sheet.value?.components.find((c) => c.id === id);
// le schede senza riga nella mappa (kernel, OpenSSL di sistema)
const extraCards = computed(() => (sheet.value?.components ?? []).filter((c) => !rows.value.some((r) => r.id === c.id)));

// minimappa e sfondo scrivono il colore in attributi SVG, dove var() non vale: serve il valore
const cssVar = (c: string) => c.replace(/var\((--[\w-]+)\)/, (_, v: string) => getComputedStyle(document.documentElement).getPropertyValue(v).trim());
const fmt = (ts: number) => new Date(ts * 1000).toLocaleString("it-IT");
const fit = () => nextTick(() => fitView({ padding: 0.15 }));

onMounted(async () => {
  script.value = (await app.run(api.scanScript())) ?? "";
  showScript.value = !scan.value; // prima scansione: lo script è visibile prima di eseguirlo
});
watch(graph, fit);
watch(() => props.visible, (v) => v && fit());

/** Lavoro su questo server; `undefined` se è fallito (l'errore è già in `err`). */
async function task<T>(kind: JobKind, label: string, p: () => Promise<T>, errorText = (e: string) => e): Promise<T | undefined> {
  err.value = "";
  status.value = "";
  const id = props.tab.target;
  const after = async () => {
    if (app.unlocked) await app.run(app.refresh());
  };
  const res = await runBatch({ kind, label, errorLabel: `${label}: errore`, targets: [{ id, title: item.value?.title ?? props.tab.target }], step: p, after });
  const failure = res.failed.get(id);
  if (failure !== undefined) err.value = errorText(failure);
  return res.results.get(id);
}

const scanNow = () => task("scan", "Scansione", () => api.serverScan(props.tab.target));

async function analyze() {
  if (!provider.value) {
    err.value = "Assistente AI non configurato: sceglilo in Impostazioni.";
    return;
  }
  if (!(await confirmAiSend(provider.value, includeHosts.value))) return;
  await task("ai", "Mappa AI", async () => {
    const res = await api.aiMap(props.tab.target, includeHosts.value);
    view.value = "ai";
    const g = res.graph;
    status.value = `Mappa AI applicata: ${g?.nodes.length ?? 0} nodi, ${g?.edges.length ?? 0} collegamenti, ${g?.groups.length ?? 0} gruppi${res.notes ? " · note AI nel pannello a destra" : ""}.`;
    panel.value = "components";
  });
}

// --- sicurezza ---
const panel = ref<"components" | "security" | "register">("components");
const report = computed<SecurityReport | null>(() => item.value?.server?.security ?? null);
const stale = computed(() => securityStale(report.value, scan.value?.scanned_at ?? 0));
const counts = computed(() => alertCounts(report.value?.alerts ?? []));
const sevFilter = ref<Severity | "">("");
const CAT: Record<Alert["category"], string> = { exposure: "esposizione", version: "versione", cve: "CVE", config: "configurazione", hardening: "hardening", resources: "risorse" };
const groups = computed(() =>
  SEVERITIES.filter((s) => !sevFilter.value || s === sevFilter.value)
    .map((s) => ({ sev: s, alerts: (report.value?.alerts ?? []).filter((a) => a.severity === s) }))
    .filter((g) => g.alerts.length),
);
const compName = (id: string | null) => (id ? (rows.value.find((r) => r.id === id)?.name ?? id) : "");

watch(
  () => app.securityFocus,
  (id) => {
    if (id && id === props.tab.target) {
      panel.value = "security";
      app.securityFocus = "";
    }
  },
  { immediate: true },
);

async function analyzeSecurity() {
  panel.value = "security";
  const id = props.tab.target;
  // prima le regole locali, subito visibili; la revisione AI si aggiunge dopo
  await task("security", "Analisi", async () => {
    const n = (await api.securityScan(id)).alerts.length;
    status.value = `Analisi sicurezza salvata: ${n} alert.`;
  });
  if (err.value || !provider.value) return;
  if (!(await confirmAiSend(provider.value, includeHosts.value, { extra: ["indirizzo di bind delle porte (tutte le interfacce / loopback / specifico)", "kernel, uso di disco e memoria"] }))) return;
  const review = await task("review", "Revisione AI", () => api.securityReview(id, includeHosts.value), (e) => `Revisione AI non riuscita: ${e}. Restano gli alert delle regole locali.`);
  if (review) status.value = `Revisione AI aggiunta: ${review.alerts.length} alert (regole locali + ${review.provider_model}).`;
}

/** Seleziona e inquadra il nodo dell'alert. */
function focusNode(id: string | null) {
  if (!id || !nodes.value.some((n) => n.id === id)) return;
  nodes.value = nodes.value.map((n) => ({ ...n, selected: n.id === id }));
  nextTick(() => fitView({ nodes: [{ id }], padding: 0.6, duration: 300, maxZoom: 1.2 }));
}
const copy = (t: string) => navigator.clipboard.writeText(t).catch(() => {});

async function exportJson() {
  const name = `${(item.value?.title ?? "server").replace(/[^\w.-]+/g, "_")}-mappa.json`;
  const path = await saveDialog({ defaultPath: name, filters: [{ name: "JSON", extensions: ["json"] }] });
  if (path) await app.run(api.scanExport(props.tab.target, path));
}

const sides = [["top", Position.Top], ["right", Position.Right], ["bottom", Position.Bottom], ["left", Position.Left]] as const;
</script>

<template>
  <div class="flex h-full min-w-0 flex-col">
    <header class="flex flex-wrap items-center gap-2 border-b border-border px-3 py-2">
      <div class="min-w-0 flex-1">
        <h2 class="truncate text-[14px] font-semibold">{{ item?.title ?? "Server rimosso" }}</h2>
        <p class="text-[11px] text-muted-foreground">
          <template v-if="scan">Scansione del {{ fmt(scan.scanned_at) }} · {{ scan.inventory.os || scan.inventory.kernel }}<template v-if="scan.graph && view === 'ai'"> · mappa AI</template></template>
          <template v-else>Nessuna scansione: i comandi sono in sola lettura, senza sudo.</template>
        </p>
      </div>
      <template v-if="item">
        <ServerNav :id="item.id" :title="item.title" current="map" />
      </template>
      <label class="flex items-center gap-1.5 text-[12px] text-muted-foreground" title="Se attivo, hostname e indirizzi IP vengono inviati all'AI">
        <input v-model="includeHosts" type="checkbox" /> host e IP all'AI
      </label>
      <Button size="sm" :disabled="!!busy || !item" @click="scanNow">
        <Loader2 v-if="busy === 'scan'" class="animate-spin" /><Radar v-else /> Scansiona ora
      </Button>
      <Button size="sm" variant="secondary" :disabled="!!busy || !scan" @click="analyze">
        <Loader2 v-if="busy === 'ai'" class="animate-spin" /><Sparkles v-else /> Analizza con AI
      </Button>
      <Button size="sm" variant="secondary" :disabled="!!busy || !scan" title="Regole locali e, se configurato, revisione dell'AI" @click="analyzeSecurity">
        <Loader2 v-if="busy === 'security' || busy === 'review'" class="animate-spin" /><ShieldAlert v-else /> Analisi sicurezza
      </Button>
      <Button size="sm" variant="secondary" :disabled="!scan" @click="exportJson"><Download /> Esporta JSON</Button>
      <div v-if="scan?.graph" class="flex rounded-md border border-border text-[11px]" role="group" aria-label="Mappa mostrata">
        <button
          v-for="v in (['ai', 'base'] as const)"
          :key="v"
          class="px-2 py-1 first:rounded-l-md last:rounded-r-md"
          :class="view === v ? 'bg-surface-3 text-foreground' : 'text-muted-foreground hover:text-foreground'"
          :aria-pressed="view === v"
          @click="view = v"
        >
          {{ v === "ai" ? "Mappa AI" : "Mappa base" }}
        </button>
      </div>
    </header>
    <p v-if="err" role="alert" class="selectable border-b border-border px-3 py-2 text-[12px] text-danger">{{ err }}</p>
    <p v-if="status" role="status" class="border-b border-border px-3 py-1.5 text-[12px] text-ok">{{ status }}</p>
    <p v-else-if="busy === 'ai' || busy === 'review'" role="status" class="border-b border-border px-3 py-1.5 text-[12px] text-muted-foreground">
      {{ busy === "ai" ? "L'AI sta ricostruendo la mappa…" : "Revisione AI in corso: gli alert delle regole locali sono già visibili…" }} (fino a 2 minuti)
    </p>
    <details :open="showScript" class="border-b border-border px-3 py-1.5 text-[12px]" @toggle="showScript = ($event.target as HTMLDetailsElement).open">
      <summary class="cursor-pointer text-muted-foreground select-none">Comandi eseguiti (script in sola lettura via SSH)</summary>
      <pre class="selectable mt-1.5 max-h-64 overflow-auto rounded-lg bg-surface-1 p-2 font-mono text-[11px] leading-snug">{{ script }}</pre>
    </details>

    <div class="flex min-h-0 flex-1">
      <div class="archmap relative min-w-0 flex-1">
        <VueFlow
          v-if="scan"
          v-model:nodes="nodes"
          v-model:edges="edges"
          :nodes-connectable="false"
          :elevate-edges-on-select="true"
          :min-zoom="0.2"
          fit-view
        >
          <template #node-infra="p">
            <div class="infra" :style="{ '--kc': p.data.color }" :title="p.data.role || undefined">
              <div class="row"><span class="badge">{{ p.data.badge }}</span><span class="t">{{ p.data.title }}</span></div>
              <div v-if="p.data.subtitle" class="s">{{ p.data.subtitle }}</div>
              <div v-if="p.data.value" class="z">{{ p.data.value }}</div>
              <template v-for="[name, pos] in sides" :key="name">
                <Handle :id="`s-${name}`" type="source" :position="pos" :connectable="false" />
                <Handle :id="`t-${name}`" type="target" :position="pos" :connectable="false" />
              </template>
            </div>
          </template>
          <template #node-group="p">
            <div class="grp" :style="{ '--kc': p.data.color }">
              <div class="gh"><span class="gt">{{ p.data.title }}</span><span class="gs">{{ p.data.subtitle }}</span></div>
            </div>
          </template>
          <Background :color="cssVar('var(--border-strong)')" :gap="22" />
          <Controls position="bottom-left" :show-interactive="false" />
          <MiniMap position="bottom-right" pannable zoomable :node-color="(n) => (n.type === 'group' ? 'transparent' : cssVar(n.data.color as string))" mask-color="rgb(0 0 0 / 0.45)" />
        </VueFlow>
        <div v-else class="grid h-full place-items-center p-6 text-center text-[13px] text-muted-foreground">
          <div>
            <p>Avvia una scansione per disegnare la mappa di web server, applicazioni, database e container.</p>
            <p class="mt-1 text-[12px] text-subtle-foreground">Controlla prima i comandi qui sopra: nessuna scrittura, nessun sudo, timeout di 3 s per comando.</p>
            <Button class="mt-4" :disabled="!!busy || !item" @click="scanNow">
              <Loader2 v-if="busy === 'scan'" class="animate-spin" /><Radar v-else /> Scansiona ora
            </Button>
          </div>
        </div>
      </div>

      <aside v-if="scan" class="flex w-80 shrink-0 flex-col border-l border-border" aria-label="Dettagli">
        <div class="flex border-b border-border text-[12px]" role="tablist">
          <button
            v-for="t in (['components', 'security', 'register'] as const)"
            :key="t"
            role="tab"
            :aria-selected="panel === t"
            class="flex-1 px-3 py-2"
            :class="panel === t ? 'border-b-2 border-[var(--lime)] font-medium text-foreground' : 'text-muted-foreground hover:text-foreground'"
            @click="panel = t"
          >
            {{ t === "components" ? "Componenti" : t === "security" ? "Sicurezza" : "Registro" }}<template v-if="t === 'security' && report"> ({{ report.alerts.length }})</template>
          </button>
        </div>

        <template v-if="panel === 'components'">
          <div v-if="scan.notes && view === 'ai'" class="max-h-48 overflow-y-auto border-b border-border bg-surface-1 p-3 text-[12px]">
            <p class="mb-1 text-[10px] font-bold tracking-wider text-muted-foreground uppercase">Note AI</p>
            <p class="selectable whitespace-pre-line">{{ scan.notes }}</p>
          </div>
          <div class="border-b border-border p-2">
            <input v-model="filter" class="input" placeholder="Cerca componente o versione" aria-label="Cerca componente" />
          </div>
          <ul class="min-h-0 flex-1 overflow-y-auto text-[12px]">
            <li v-for="r in rows" :key="r.id" class="flex items-baseline gap-2 border-b border-border px-3 py-1.5">
              <span class="w-9 shrink-0 text-[9px] font-bold tracking-wider" :style="{ color: KIND_INFO[r.kind].color }">{{ KIND_INFO[r.kind].badge }}</span>
              <span class="min-w-0 flex-1">
                <span class="block truncate font-medium">{{ r.name }}</span>
                <span class="selectable block truncate font-mono text-[11px] text-muted-foreground">{{ r.version || "versione n/d" }}<template v-if="r.ports"> · {{ r.ports }}</template></span>
                <span v-if="r.role" class="block text-[11px] text-subtle-foreground">{{ r.role }}</span>
                <ComponentCardInfo v-if="cardOf(r.id)" :card="cardOf(r.id)!" :item-id="tab.target" :server="item?.title ?? tab.target" />
              </span>
            </li>
            <li v-for="c in extraCards" :key="c.id" class="flex items-baseline gap-2 border-b border-border px-3 py-1.5">
              <span class="w-9 shrink-0 text-[9px] font-bold tracking-wider text-muted-foreground">SIS</span>
              <span class="min-w-0 flex-1">
                <span class="block truncate font-medium">{{ c.name }}</span>
                <span class="selectable block truncate font-mono text-[11px] text-muted-foreground">{{ c.version || "versione n/d" }}</span>
                <ComponentCardInfo :card="c" :item-id="tab.target" :server="item?.title ?? tab.target" />
              </span>
            </li>
            <li v-if="!rows.length" class="px-3 py-3 text-muted-foreground">Nessun componente.</li>
            <li v-if="sheetErr" class="px-3 py-2 text-[11px] text-destructive">Scheda dei componenti non disponibile: {{ sheetErr }}</li>
            <li v-else-if="sheet" class="px-3 py-2 text-[10px] text-subtle-foreground">
              Ciclo di vita: {{ sheet.lifecycle === "secpack" ? "pacchetto dati (endoflife.date)" : "tabella inclusa (solo date di fine)" }} · al {{ sheet.date }}
            </li>
          </ul>
        </template>

        <template v-else-if="panel === 'security'">
          <div v-if="!report" class="p-3 text-[12px] text-muted-foreground">
            Nessuna analisi. «Analisi sicurezza» applica regole locali (porte esposte, versioni fuori supporto, risorse) e, se l'assistente è configurato, la revisione dell'AI.
          </div>
          <template v-else>
            <div class="space-y-1.5 border-b border-border p-2 text-[11px]">
              <p :class="stale ? 'text-warning' : 'text-muted-foreground'" :title="stale ? 'Analisi precedente all’ultima scansione: rilanciala' : undefined">
                Analisi del {{ fmt(report.analyzed_at) }} · {{ report.provider_model || "solo regole locali" }}<template v-if="stale"> · precedente all'ultima scansione</template>
              </p>
              <div class="flex flex-wrap gap-1" role="group" aria-label="Filtra per gravità">
                <button class="rounded-full border border-border px-2 py-0.5" :class="!sevFilter ? 'bg-surface-3 text-foreground' : 'text-muted-foreground'" :aria-pressed="!sevFilter" @click="sevFilter = ''">Tutti</button>
                <button
                  v-for="sv in SEVERITIES"
                  :key="sv"
                  class="sev-chip rounded-full px-2 py-0.5"
                  :class="sevFilter && sevFilter !== sv && 'opacity-40'"
                  :style="{ '--sc': SEVERITY_INFO[sv].color }"
                  :aria-pressed="sevFilter === sv"
                  @click="sevFilter = sevFilter === sv ? '' : sv"
                >
                  {{ SEVERITY_INFO[sv].label }} {{ counts[sv] }}
                </button>
              </div>
            </div>
            <div class="min-h-0 flex-1 overflow-y-auto text-[12px]">
              <section v-for="g in groups" :key="g.sev">
                <h3 class="sticky top-0 bg-background px-3 py-1 text-[10px] font-bold tracking-wider uppercase" :style="{ color: SEVERITY_INFO[g.sev].color }">{{ SEVERITY_INFO[g.sev].label }} · {{ g.alerts.length }}</h3>
                <details v-for="a in g.alerts" :key="a.id" class="border-b border-border px-3 py-1.5" @toggle="($event.target as HTMLDetailsElement).open && focusNode(a.component)">
                  <summary class="cursor-pointer list-none">
                    <span class="sev-chip mr-1.5 inline-block rounded px-1 text-[9px] font-bold" :style="{ '--sc': SEVERITY_INFO[a.severity].color }">{{ SEVERITY_INFO[a.severity].short }}</span>
                    <span class="font-medium">{{ a.title }}</span>
                    <span class="block text-[11px] text-muted-foreground">
                      {{ CAT[a.category] }}<template v-if="a.component"> · {{ compName(a.component) }}</template><template v-if="a.port"> · :{{ a.port }}</template> · {{ a.source === "ai" ? "AI" : "regola" }}
                    </span>
                  </summary>
                  <div class="mt-1.5 space-y-1.5">
                    <p v-if="a.detail" class="selectable whitespace-pre-line">{{ a.detail }}</p>
                    <p v-if="a.remediation" class="selectable"><span class="text-muted-foreground">Rimedio:</span> {{ a.remediation }}</p>
                    <div v-if="a.cve.length" class="flex flex-wrap items-center gap-1">
                      <button
                        v-for="c in a.cve"
                        :key="c"
                        class="inline-flex items-center gap-1 rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] hover:text-foreground"
                        :title="`Copia ${c}`"
                        @click="copy(c)"
                      >
                        {{ c }} <Copy class="size-3" />
                      </button>
                      <span v-if="a.source === 'ai'" class="text-[10px] text-warning" title="CVE possibili dedotti dalle versioni: verificali su un database CVE">da verificare</span>
                    </div>
                  </div>
                </details>
              </section>
              <p v-if="!groups.length" class="px-3 py-3 text-muted-foreground">{{ report.alerts.length ? "Nessun alert con questo filtro." : "Nessun problema rilevato." }}</p>
            </div>
          </template>
        </template>
        <RegisterPanel v-else :server-id="tab.target" />
        <p class="border-t border-border px-3 py-2 text-[11px] text-subtle-foreground">
          {{ scan.inventory.cpus }} CPU · RAM {{ scan.inventory.mem_used_mb }}/{{ scan.inventory.mem_total_mb }} MB · {{ scan.inventory.uptime }}
        </p>
      </aside>
    </div>
  </div>
</template>

<style scoped>
/* stile delle mappe di visual_deploy, con i token del tema */
.archmap :deep(.vue-flow) {
  background: var(--background);
}
.archmap :deep(.vue-flow__node-infra),
.archmap :deep(.vue-flow__node-group) {
  padding: 0;
  border: 0;
  background: transparent;
  border-radius: 10px;
}
.archmap :deep(.vue-flow__node-group) {
  box-shadow: none !important;
}
.infra {
  width: 100%;
  height: 100%;
  overflow: hidden;
  border-radius: 10px;
  padding: 7px 10px;
  background: var(--surface-1);
  border: 1px solid color-mix(in srgb, var(--kc) 55%, var(--surface-3));
  border-left: 4px solid var(--kc);
  transition: box-shadow 0.2s;
}
.infra:hover {
  box-shadow: 0 0 0 1px var(--kc);
}
.infra .row {
  display: flex;
  align-items: center;
  gap: 6px;
}
.infra .badge {
  border-radius: 4px;
  padding: 1px 5px;
  font-size: 9px;
  font-weight: 700;
  letter-spacing: 0.06em;
  background: color-mix(in srgb, var(--kc) 30%, transparent);
}
.infra .t {
  flex: 1;
  overflow: hidden;
  font-size: 13px;
  font-weight: 600;
  white-space: nowrap;
  text-overflow: ellipsis;
}
.infra .s,
.grp .gs {
  font-family: var(--font-mono);
  color: var(--muted-foreground);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.infra .s {
  margin-top: 3px;
  font-size: 10.5px;
}
.infra .z {
  margin-top: 4px;
  overflow: hidden;
  font-size: 11px;
  color: color-mix(in srgb, var(--kc) 75%, var(--foreground));
  white-space: nowrap;
  text-overflow: ellipsis;
}
.grp {
  width: 100%;
  height: 100%;
  border-radius: 14px;
  border: 1px dashed color-mix(in srgb, var(--kc) 60%, transparent);
  background: color-mix(in srgb, var(--kc) 5%, transparent);
}
.grp .gh {
  display: flex;
  gap: 10px;
  align-items: baseline;
  padding: 8px 12px;
}
.grp .gt {
  font-size: 13px;
  font-weight: 700;
  color: color-mix(in srgb, var(--kc) 70%, var(--foreground));
}
.grp .gs {
  font-size: 11px;
}
.archmap :deep(.vue-flow__handle) {
  opacity: 0;
  width: 6px;
  height: 6px;
  min-width: 0;
  min-height: 0;
  border: 0;
  pointer-events: none;
}
.archmap :deep(.vue-flow__edge-path) {
  stroke-width: 1.6;
}
.archmap :deep(.vue-flow__edge-textbg) {
  fill: var(--background);
}
.archmap :deep(.vue-flow__edge-text) {
  fill: var(--muted-foreground);
  font-size: 10px;
}
.archmap :deep(.vue-flow__controls) {
  border: 1px solid var(--border-strong);
  box-shadow: none;
}
.archmap :deep(.vue-flow__controls-button) {
  background: var(--surface-2);
  border-bottom: 1px solid var(--border);
}
.archmap :deep(.vue-flow__controls-button svg) {
  fill: var(--foreground);
}
.archmap :deep(.vue-flow__minimap) {
  background: var(--surface-1);
  border: 1px solid var(--border-strong);
}
</style>
