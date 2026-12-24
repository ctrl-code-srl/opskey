<script setup lang="ts">
// Scheda di un componente nella vista "Componenti": provenienza, supporto, ultima versione,
// CVE e azione consigliata, calcolati dal backend (`component_sheet`). Sotto, l'eventuale
// approfondimento AI: un suggerimento che non cambia né la scheda né il registro.
import { computed, ref } from "vue";
import { ask } from "@tauri-apps/plugin-dialog";
import { Loader2, WandSparkles } from "lucide-vue-next";
import { api, type ComponentCard } from "@/lib/api";
import { ORIGIN_LABEL, cveText, latestText, supportText } from "@/lib/componentCard";
import { jobs, runBatch } from "@/lib/jobs";
import { confirmText, researchKey, researched } from "@/lib/research";

const props = defineProps<{ card: ComponentCard; itemId: string; server: string }>();

// un lavoro per componente: la chiave non è il solo server
const jobId = computed(() => `${props.itemId}/${props.card.id}`);
const busy = computed(() => !!jobs.running.get(jobId.value)?.size);
const result = computed(() => researched.get(researchKey(props.itemId, props.card.id, props.card.version)));
const err = ref("");

const SEVERITY = { critical: "critica", high: "alta", medium: "media", low: "bassa", unknown: "n/d" } as const;

async function research() {
  err.value = "";
  const { itemId, card, server } = props;
  const id = jobId.value;
  try {
    const { provider, input } = await api.componentResearchPreview(itemId, card.id);
    if (!(await ask(confirmText(provider, input), { title: `Approfondire ${card.name} con l'AI?`, kind: "warning", okLabel: "Invia", cancelLabel: "Annulla" }))) return;
    const res = await runBatch({
      kind: "research",
      label: "Approfondimento AI",
      errorLabel: "Approfondimento AI: errore",
      targets: [{ id, title: `${server} · ${card.name}` }],
      step: () => api.componentResearch(itemId, card.id, provider, input),
      after: async () => {},
    });
    const answer = res.results.get(id);
    if (answer) researched.set(researchKey(itemId, card.id, card.version), answer);
    err.value = res.failed.get(id) ?? "";
    // l'errore si vede qui: fuori dalla scheda conterebbe fra i server falliti
    jobs.failed.delete(id);
  } catch (e) {
    err.value = String(e);
  }
}

const open = (url: string) => api.openUrl(url).catch((e) => (err.value = String(e)));

const STATE_COLOR = { supported: "var(--muted-foreground)", ending: "var(--warning)", eol: "var(--danger)", unknown: "var(--subtle-foreground)" } as const;
</script>

<template>
  <span class="mt-0.5 block space-y-0.5 text-[11px]">
    <span class="block text-subtle-foreground" :title="card.provenance.evidence">
      {{ ORIGIN_LABEL[card.provenance.kind] }}<template v-if="card.package"> · {{ card.package.name }}</template>
    </span>
    <span class="block" :style="{ color: STATE_COLOR[card.support.state] }">{{ supportText(card) }}</span>
    <span v-if="latestText(card)" class="block text-muted-foreground">{{ latestText(card) }}</span>
    <span class="block text-muted-foreground" :title="card.cves.state === 'counted' ? card.cves.findings.join(', ') : card.cves.reason">{{ cveText(card) }}</span>
    <span v-for="a in card.actions" :key="a.kind + a.text" class="block font-medium text-foreground">→ {{ a.text }}</span>
    <button type="button" :disabled="busy" class="mt-0.5 inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10px] text-muted-foreground hover:text-foreground disabled:opacity-60" @click="research">
      <Loader2 v-if="busy" class="size-3 animate-spin" /><WandSparkles v-else class="size-3" /> Approfondisci (AI)
    </button>
    <span v-if="err" role="alert" class="selectable block text-danger">{{ err }}</span>
    <!-- testo del modello: solo interpolazione, mai v-html -->
    <span v-if="result" class="selectable mt-1 block space-y-1 rounded-md border border-border bg-surface-1 p-2 break-words">
      <span class="block font-medium text-warning">Suggerimento AI — da verificare</span>
      <span class="block text-subtle-foreground">{{ new Date(result.at * 1000).toLocaleString("it-IT") }} · {{ result.model || "modello n/d" }} · {{ result.web ? "con ricerca web" : "senza ricerca web: fonti non verificate" }}</span>
      <span v-if="card.provenance.kind === 'distro'" class="block text-subtle-foreground">Pacchetto della distribuzione: le correzioni arrivano con i backport, aggiorna il pacchetto o la distribuzione senza cambiare ramo.</span>
      <span class="block whitespace-pre-line text-foreground">{{ result.summary }}</span>
      <template v-if="result.issues.length">
        <span class="block font-medium">Problemi noti</span>
        <span v-for="(i, n) in result.issues" :key="n" class="block">
          • {{ i.title }}<template v-if="i.cve"> ({{ i.cve }})</template> — gravità {{ SEVERITY[i.severity] }}
          <button v-if="i.source" type="button" class="text-blue hover:underline" :title="i.source" @click="open(i.source)">fonte</button>
        </span>
      </template>
      <span v-if="result.update.to" class="block"><span class="font-medium">Aggiornamento consigliato:</span> {{ result.update.to }}</span>
      <span v-for="(r, n) in result.update.risks" :key="n" class="block text-muted-foreground">• {{ r }}</span>
      <span v-if="result.update.migration" class="block whitespace-pre-line text-muted-foreground">{{ result.update.migration }}</span>
      <template v-if="result.sources.length">
        <span class="block font-medium">Fonti</span>
        <button v-for="s in result.sources" :key="s.url" type="button" class="block max-w-full text-left break-all text-blue hover:underline" :title="s.url" @click="open(s.url)">
          {{ s.title }} <span class="text-subtle-foreground">{{ s.url }}</span>
        </button>
      </template>
    </span>
  </span>
</template>
