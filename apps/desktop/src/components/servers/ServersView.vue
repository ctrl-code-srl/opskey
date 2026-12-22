<script setup lang="ts">
import { ArrowDown, ArrowUp, FolderOpen, Loader2, Pencil, Radar, Search, ShieldAlert, Square, SquareTerminal } from "lucide-vue-next";
import { computed, reactive, ref } from "vue";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { confirmAiSend } from "@/lib/aiSend";
import { api } from "@/lib/api";
import { SEVERITIES, SEVERITY_INFO, filterRows, serverRows, sortRows, type SortKey } from "@/lib/servers";
import { useApp } from "@/stores/app";

const app = useApp();
void app.refreshTunnels().catch(() => {});
const query = ref("");
const sort = ref<{ key: SortKey; desc: boolean }>({ key: "client", desc: false });
const rows = computed(() => sortRows(filterRows(serverRows(app.items, app.nodes, app.settings.secret_max_age_days), query.value), sort.value.key, sort.value.desc));

const cols: { key: SortKey; label: string }[] = [
  { key: "client", label: "Cliente" },
  { key: "project", label: "Progetto" },
  { key: "title", label: "Nome" },
  { key: "host", label: "Host / IP" },
  { key: "user", label: "Utente" },
  { key: "os", label: "OS" },
  { key: "cpu", label: "CPU" },
  { key: "ram", label: "RAM" },
  { key: "disk", label: "Disco" },
  { key: "load", label: "Uptime / Load" },
  { key: "scan", label: "Ultima scansione" },
  { key: "alerts", label: "Alert" },
  { key: "status", label: "Stato" },
];
function sortBy(key: SortKey) {
  sort.value = { key, desc: sort.value.key === key ? !sort.value.desc : false };
}

const scanning = reactive(new Set<string>());
/** Errore dell'ultima operazione per riga: in un'azione su più server un solo banner perderebbe i precedenti. */
const failed = reactive(new Map<string, { label: string; msg: string }>());
async function scan(id: string) {
  scanning.add(id);
  failed.delete(id);
  try {
    await api.serverScan(id); // aggiorna anche l'OS
  } catch (e) {
    failed.set(id, { label: "Scansione fallita", msg: String(e) });
  }
  scanning.delete(id);
  await app.refresh();
}
/** Un passo dell'analisi (regole o revisione AI) su un server; l'errore resta segnato sulla riga. */
async function analyzeStep(id: string, label: string, step: () => Promise<unknown>) {
  scanning.add(id);
  failed.delete(id);
  try {
    await step();
  } catch (e) {
    failed.set(id, { label, msg: String(e) });
  }
  scanning.delete(id);
  await app.refresh();
}
const bulk = ref<{ label: string; done: number; total: number; stop: boolean } | null>(null);
// selezione multipla: conta solo sulle righe visibili, così la ricerca non lancia server nascosti
const picked = reactive(new Set<string>());
const pickedRows = computed(() => rows.value.filter((r) => picked.has(r.id)));
const allPicked = computed(() => rows.value.length > 0 && pickedRows.value.length === rows.value.length);
function togglePick(id: string) {
  if (!picked.delete(id)) picked.add(id);
}
function toggleAll() {
  if (allPicked.value) rows.value.forEach((r) => picked.delete(r.id));
  else rows.value.forEach((r) => picked.add(r.id));
}
const targets = () => (pickedRows.value.length ? pickedRows.value : rows.value);
/** Esegue `step` in sequenza sui server, con avanzamento e "Ferma" (termina dopo quello in corso). */
async function runBulk(label: string, ids: string[], step: (id: string) => Promise<void>) {
  bulk.value = { label, done: 0, total: ids.length, stop: false };
  for (const id of ids) {
    if (bulk.value.stop) break;
    await step(id);
    bulk.value.done++;
  }
  const stopped = bulk.value.stop;
  bulk.value = null;
  return stopped;
}
const scanAll = () => runBulk("Scansione", targets().map((r) => r.id), scan);
const includeHosts = ref(false);
async function secureAll() {
  // solo i server già scansionati: l'analisi lavora sull'inventario salvato
  const ids = targets().filter((r) => !r.noScan).map((r) => r.id);
  if (!ids.length) return;
  // prima le regole locali su tutti, poi la revisione AI dove sono andate a buon fine
  if (await runBulk("Analisi", ids, (id) => analyzeStep(id, "Analisi fallita", () => api.securityScan(id)))) return;
  const reviewable = ids.filter((id) => !failed.has(id));
  const provider = app.settings.ai?.provider ?? "";
  if (!provider || !reviewable.length || !(await confirmAiSend(provider, includeHosts.value, { extra: ["indirizzo di bind delle porte (tutte le interfacce / loopback / specifico)", "kernel, uso di disco e memoria"], servers: reviewable.length }))) return;
  const hosts = includeHosts.value;
  await runBulk("Revisione AI", reviewable, (id) => analyzeStep(id, "AI non riuscita (restano le regole locali)", () => api.securityReview(id, hosts)));
}
const securable = computed(() => targets().filter((r) => !r.noScan).length);


const fmtDate = (ts: number) => (ts ? new Date(ts * 1000).toLocaleDateString("it-IT") : "—");
const fmtRam = (mb: number) => (mb >= 1024 ? `${(mb / 1024).toFixed(mb < 10240 ? 1 : 0)} GB` : `${mb} MB`);
const pctCls = (p: number) => (p >= 90 ? "text-destructive" : p >= 75 ? "text-warning" : "");
</script>

<template>
  <div class="flex h-full flex-col">
    <header class="flex h-14 shrink-0 items-center gap-3 border-b border-border px-4">
      <div class="min-w-0 flex-1">
        <h1 class="text-[15px] font-semibold">Server</h1>
        <p class="text-[11px] text-muted-foreground">Tutti i server del vault con OS e risorse dell'ultima scansione. Clic su una riga per aprire la mappa.</p>
      </div>
      <div class="relative w-72">
        <Search class="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <input v-model="query" class="input pl-8" placeholder="Cerca cliente, IP, OS…" aria-label="Cerca tra i server" />
      </div>
      <span v-if="!bulk && failed.size" class="text-[11px] text-danger">{{ failed.size }} operazioni fallite</span>
      <template v-if="bulk">
        <span class="flex items-center gap-1.5 text-[12px] text-muted-foreground" role="status"><Loader2 class="size-4 animate-spin" /> {{ bulk.label }} {{ bulk.done }}/{{ bulk.total }}</span>
      </template>
      <template v-else>
        <Button size="sm" variant="secondary" :disabled="!rows.length" title="Scansiona in sequenza i server elencati" @click="scanAll">
          <Radar /> {{ pickedRows.length ? `Scansiona selezionati (${pickedRows.length})` : "Scansiona tutti" }}
        </Button>
        <label class="flex items-center gap-1.5 text-[12px] text-muted-foreground" title="Se attivo, hostname e indirizzi IP vengono inviati all'AI">
          <input v-model="includeHosts" type="checkbox" /> host e IP all'AI
        </label>
        <Button size="sm" variant="secondary" :disabled="!securable" title="Regole locali e revisione AI, in sequenza, sui server già scansionati" @click="secureAll">
          <ShieldAlert /> Analizza sicurezza ({{ securable }})
        </Button>
      </template>
      <Button v-if="bulk" size="sm" variant="ghost" :disabled="bulk.stop" title="Termina dopo il server in corso" @click="bulk.stop = true">Ferma</Button>
    </header>
    <section v-if="app.tunnels.length" class="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2 text-[12px]" aria-label="Tunnel attivi">
      <span class="text-muted-foreground">Tunnel attivi:</span>
      <span v-for="t in app.tunnels" :key="t.id" class="flex items-center gap-1 rounded border border-border px-2 py-0.5">
        <code class="font-mono">127.0.0.1:{{ t.local_port }} → {{ t.remote_host }}:{{ t.remote_port }}</code>
        <span class="text-muted-foreground">via {{ t.title }}</span>
        <Button variant="ghost" size="icon-xs" :title="`Ferma il tunnel sulla porta ${t.local_port}`" @click="app.stopTunnel(t.id)"><Square /></Button>
      </span>
    </section>

    <div class="min-h-0 flex-1 overflow-auto">
      <table class="w-full border-separate border-spacing-0 text-[12px]">
        <thead class="sticky top-0 z-10 bg-background">
          <tr>
            <th scope="col" class="w-8 border-b border-border px-2 py-1.5">
              <input
                type="checkbox"
                class="accent-[var(--lime)]"
                :checked="allPicked"
                :indeterminate="pickedRows.length > 0 && !allPicked"
                aria-label="Seleziona tutti i server elencati"
                @change="toggleAll"
              />
            </th>
            <th
              v-for="c in cols"
              :key="c.key"
              scope="col"
              :aria-sort="sort.key === c.key ? (sort.desc ? 'descending' : 'ascending') : 'none'"
              class="border-b border-border px-2 py-1.5 text-left font-medium whitespace-nowrap text-muted-foreground"
            >
              <button class="inline-flex items-center gap-1 rounded hover:text-foreground focus-visible:text-foreground" @click="sortBy(c.key)">
                {{ c.label }}
                <component :is="sort.desc ? ArrowDown : ArrowUp" v-if="sort.key === c.key" class="size-3" />
              </button>
            </th>
            <th scope="col" class="border-b border-border px-2 py-1.5 text-right font-medium text-muted-foreground">Azioni</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="r in rows"
            :key="r.id"
            tabindex="0"
            class="cursor-pointer outline-none hover:bg-surface-2 focus-visible:bg-surface-2 [&>td]:border-b [&>td]:border-border [&>td]:px-2 [&>td]:py-1 [&>td]:align-middle"
            :aria-label="`Apri la mappa di ${r.title}`"
            @click="app.openMap(r.id, r.title)"
            @keydown.enter.self="app.openMap(r.id, r.title)"
          >
            <td @click.stop>
              <input type="checkbox" class="accent-[var(--lime)]" :checked="picked.has(r.id)" :aria-label="`Seleziona ${r.title}`" @change="togglePick(r.id)" />
            </td>
            <td :title="r.path">{{ r.client || "—" }}</td>
            <td :title="r.path">{{ r.project || "—" }}</td>
            <td class="font-medium">{{ r.title }}</td>
            <td class="font-mono">
              {{ r.host }}
              <div v-if="r.ips.length" class="text-[10px] text-muted-foreground">{{ r.ips.join(", ") }}</div>
            </td>
            <td class="font-mono">{{ r.user }}</td>
            <td :title="r.kernel">{{ r.os || "—" }}</td>
            <td :title="r.cores ? `${r.cores} core, ${r.threads} thread` : r.threads ? `${r.threads} thread` : ''">
              <span v-if="r.threads || r.cpu">{{ r.cpu || "CPU" }}<span class="text-muted-foreground"> · {{ r.cores ? `${r.cores}c/` : "" }}{{ r.threads }}t</span></span>
              <span v-else>—</span>
            </td>
            <td class="whitespace-nowrap">
              <template v-if="r.ramMb">{{ fmtRam(r.ramMb) }} <span :class="pctCls(r.ramPct)">{{ r.ramPct }}%</span></template>
              <template v-else>—</template>
            </td>
            <td class="whitespace-nowrap" :title="r.disk">
              <span v-if="r.diskPct >= 0" :class="pctCls(r.diskPct)">{{ r.diskPct }}%</span>
              <template v-else>—</template>
            </td>
            <td class="whitespace-nowrap">
              {{ r.uptime || "—" }}
              <div v-if="r.load" class="font-mono text-[10px] text-muted-foreground" title="Carico medio 1/5/15 min">{{ r.load }}</div>
            </td>
            <td class="whitespace-nowrap" :title="r.osCheckedAt ? `OS rilevato il ${fmtDate(r.osCheckedAt)}` : 'OS mai rilevato'">{{ fmtDate(r.scannedAt) }}</td>
            <td class="whitespace-nowrap" @click.stop>
              <button
                v-if="r.alerts"
                class="inline-flex items-center gap-0.5 rounded hover:bg-surface-3"
                :class="r.alertsStale && 'opacity-50'"
                :title="r.alertsStale ? 'Analisi precedente all\'ultima scansione' : 'Apri gli alert sulla mappa'"
                :aria-label="`Alert di ${r.title}`"
                @click="app.openMap(r.id, r.title, 'security')"
              >
                <template v-for="sv in SEVERITIES" :key="sv">
                  <span v-if="r.alerts[sv]" class="sev-chip rounded px-1 text-[10px] font-semibold" :style="{ '--sc': SEVERITY_INFO[sv].color }" :title="SEVERITY_INFO[sv].label">{{ r.alerts[sv] }} {{ SEVERITY_INFO[sv].short }}</span>
                </template>
                <span v-if="!SEVERITIES.some((sv) => r.alerts![sv])" class="px-1 text-[10px] text-ok">0</span>
              </button>
              <template v-else>—</template>
            </td>
            <td>
              <div class="flex flex-wrap gap-1">
                <Badge v-if="r.osStale" variant="warning" class="h-5 px-2 text-[10px]">{{ r.osCheckedAt ? "OS da verificare" : "OS non rilevato" }}</Badge>
                <Badge v-if="r.secretExpired" variant="warning" class="h-5 px-2 text-[10px]">Segreto da ruotare</Badge>
                <Badge v-if="failed.has(r.id)" variant="warning" class="h-5 px-2 text-[10px] text-danger" :title="failed.get(r.id)!.msg">{{ failed.get(r.id)!.label }}</Badge>
                <Badge v-if="r.noScan" variant="paused" class="h-5 px-2 text-[10px]">Nessuna scansione</Badge>
              </div>
            </td>
            <td>
              <div class="flex justify-end gap-0.5">
                <Button variant="ghost" size="icon-xs" title="Terminale SSH" :aria-label="`Terminale ${r.title}`" @click.stop="app.openTab('ssh', r.id, r.title)"><SquareTerminal /></Button>
                <Button variant="ghost" size="icon-xs" title="SFTP" :aria-label="`SFTP ${r.title}`" @click.stop="app.openTab('sftp', r.id, `SFTP ${r.title}`)"><FolderOpen /></Button>
                <Button variant="ghost" size="icon-xs" title="Modifica nel vault" :aria-label="`Modifica ${r.title}`" @click.stop="app.editItem(r.id)"><Pencil /></Button>
                <Button variant="ghost" size="icon-xs" :disabled="scanning.has(r.id)" title="Scansiona (aggiorna anche l'OS)" :aria-label="`Scansiona ${r.title}`" @click.stop="scan(r.id)">
                  <Loader2 v-if="scanning.has(r.id)" class="animate-spin" /><Radar v-else />
                </Button>
              </div>
            </td>
          </tr>
          <tr v-if="!rows.length">
            <td :colspan="cols.length + 2" class="px-2 py-8 text-center text-muted-foreground">{{ query ? "Nessun server corrisponde alla ricerca." : "Nessun server nel vault." }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
