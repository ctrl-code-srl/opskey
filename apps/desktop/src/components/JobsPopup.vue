<script setup lang="ts">
/** Avanzamento dei lavori sui server, visibile in tutte le sezioni. */
import { CircleAlert, CircleCheck, Loader2 } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { dismiss, jobs, type Batch } from "@/lib/jobs";

const outcome = (b: Batch) => `${b.stop && b.done < b.total ? "interrotta" : "terminata"}${b.errors.length ? `, ${b.errors.length} errori` : ""}`;
</script>

<template>
  <!-- sempre montato: la regione live deve esistere prima che cambi il contenuto -->
  <div role="status" aria-live="polite" class="flex flex-col gap-2">
    <div v-for="b in jobs.batches" :key="b.id" class="pointer-events-auto w-80 rounded-xl border border-border bg-surface-2 px-4 py-3 text-[12px] shadow-xl">
      <div class="flex items-center gap-2">
        <Loader2 v-if="!b.finished" class="size-4 shrink-0 animate-spin" />
        <CircleAlert v-else-if="b.errors.length" class="size-4 shrink-0 text-danger" />
        <CircleCheck v-else class="size-4 shrink-0 text-ok" />
        <span class="min-w-0 flex-1 font-medium">{{ b.label }} {{ b.finished ? outcome(b) : "" }} <span class="text-muted-foreground">{{ b.done }}/{{ b.total }}</span></span>
        <Button v-if="!b.finished && b.total > 1" size="sm" variant="ghost" :disabled="b.stop" title="Termina dopo il server in corso" @click="b.stop = true">Ferma</Button>
        <Button v-else-if="b.finished" size="icon-xs" variant="ghost" aria-label="Chiudi" @click="dismiss(b)">✕</Button>
      </div>
      <p v-if="!b.finished" class="truncate text-muted-foreground">{{ b.current }}</p>
      <ul v-if="b.errors.length" class="selectable mt-1 max-h-24 overflow-y-auto text-danger">
        <li v-for="e in b.errors" :key="e.id">{{ e.title }}: {{ e.msg }}</li>
      </ul>
    </div>
  </div>
</template>
