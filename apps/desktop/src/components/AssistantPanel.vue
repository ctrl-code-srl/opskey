<script setup lang="ts">
// Assistente AI dei comandi: chiede un comando per la shell indicata e lo
// propone; "Inserisci" lo emette senza Invio, l'esecuzione resta all'utente.
import { computed, ref } from "vue";
import { Button } from "@/components/ui/button";
import { api, type AiSuggestion } from "@/lib/api";
import { copy } from "@/lib/clipboard";

const props = defineProps<{
  /** Id del profilo shell (`pwsh`, `powershell`, `cmd`, `gitbash`, `wsl:Ubuntu`...) o `ssh`. */
  shell: string;
  /** Sistema operativo; vuoto per una shell locale = quello della macchina. */
  os: string;
  cwd?: string;
}>();
const emit = defineEmits<{ insert: [command: string] }>();

const request = ref("");
const busy = ref(false);
const error = ref("");
const result = ref<AiSuggestion | null>(null);
const copied = ref(false);
// un a capo scritto nel terminale eseguirebbe il comando: in quel caso solo "Copia"
const multiline = computed(() => !!result.value?.command.includes("\n"));

async function ask() {
  const text = request.value.trim();
  if (!text || busy.value) return;
  busy.value = true;
  error.value = "";
  result.value = null;
  try {
    result.value = await api.aiSuggest(props.shell, props.os, props.cwd || null, text);
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

async function copyCommand() {
  if (!result.value?.command) return;
  await copy(result.value.command);
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}

function insert() {
  if (result.value?.command && !multiline.value) emit("insert", result.value.command);
}
</script>

<template>
  <div class="flex flex-col gap-3 bg-surface-1 p-3 text-sm">
    <form class="space-y-2" @submit.prevent="ask">
      <label class="label" for="assist-req">Cosa vuoi fare?</label>
      <textarea
        id="assist-req"
        v-model="request"
        class="input min-h-16 resize-y"
        rows="2"
        maxlength="2000"
        placeholder="es. trova i file più grandi di 100MB"
        @keydown.enter.exact.prevent="ask"
      />
      <div class="flex items-center justify-between gap-2">
        <span class="truncate text-[12px] text-muted-foreground">{{ shell }}{{ cwd ? ` · ${cwd}` : "" }}</span>
        <Button type="submit" size="sm" :disabled="busy || !request.trim()">{{ busy ? "Attendi..." : "Suggerisci" }}</Button>
      </div>
    </form>

    <p v-if="error" role="alert" class="text-[12px] text-danger">{{ error }}</p>

    <div v-if="result" class="space-y-2" role="status">
      <p v-if="!result.command" class="text-[12px] text-muted-foreground">{{ result.explanation || "Nessun comando proposto." }}</p>
      <template v-else>
        <div
          v-if="result.dangerous"
          class="rounded-md border border-danger/50 bg-danger/10 p-2 text-[12px] font-medium text-danger"
          role="alert"
        >
          Attenzione: comando potenzialmente distruttivo o difficile da annullare. Controllalo prima di eseguirlo.
        </div>
        <pre class="overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-surface-2 p-2 font-mono text-[13px] select-text">{{ result.command }}</pre>
        <p v-if="result.explanation" class="text-[12px] text-muted-foreground">{{ result.explanation }}</p>
        <p v-if="multiline" class="text-[12px] text-muted-foreground">Comando su più righe: copialo e incollalo a mano.</p>
        <div class="flex gap-2">
          <Button size="sm" :disabled="multiline" @click="insert">Inserisci</Button>
          <Button size="sm" variant="secondary" @click="copyCommand">{{ copied ? "Copiato" : "Copia" }}</Button>
        </div>
      </template>
    </div>
  </div>
</template>
