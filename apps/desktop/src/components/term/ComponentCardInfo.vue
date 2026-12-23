<script setup lang="ts">
// Scheda di un componente nella vista "Componenti": provenienza, supporto, ultima versione,
// CVE e azione consigliata, calcolati dal backend (`component_sheet`).
import { WandSparkles } from "lucide-vue-next";
import type { ComponentCard } from "@/lib/api";
import { ORIGIN_LABEL, cveText, latestText, supportText } from "@/lib/componentCard";

defineProps<{ card: ComponentCard }>();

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
    <!-- punto di aggancio per l'approfondimento con l'AI: non ancora attivo -->
    <span class="inline-block" title="In arrivo">
      <button type="button" disabled class="mt-0.5 inline-flex items-center gap-1 rounded border border-border px-1.5 py-0.5 text-[10px] text-subtle-foreground opacity-60" aria-label="Approfondisci (AI), in arrivo">
        <WandSparkles class="size-3" /> Approfondisci (AI)
      </button>
    </span>
  </span>
</template>
