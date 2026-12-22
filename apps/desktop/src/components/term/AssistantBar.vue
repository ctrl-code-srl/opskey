<script setup lang="ts">
// Barra dell'assistente rapido sotto il terminale: chiede un comando per la shell
// della scheda e lo propone. Nulla viene eseguito senza due clic su "Esegui".
// Al modello vanno solo la richiesta e il tipo di shell.
import { ArrowUp, Check, Copy, CornerDownLeft, Loader2, MessageSquare, Play, X } from "lucide-vue-next";
import { computed, nextTick, ref } from "vue";
import { Button } from "@/components/ui/button";
import { api, type AiSuggestion } from "@/lib/api";
import { inputKey, writable } from "@/lib/assistBar";
import { copy } from "@/lib/clipboard";
import { useApp } from "@/stores/app";

/** `shell`: id del profilo locale o `ssh`. */
const props = defineProps<{ shell: string }>();
const emit = defineEmits<{ write: [data: string]; leave: [] }>();
const app = useApp();

const input = ref<HTMLTextAreaElement>();
const request = ref("");
const busy = ref(false);
const error = ref("");
const result = ref<AiSuggestion | null>(null);
const armed = ref(false); // primo clic su "Esegui" già fatto
const copied = ref(false);
const configured = computed(() => !!app.settings.ai?.provider);
const canWrite = computed(() => !!result.value && writable(result.value.command));

defineExpose({ focus: () => input.value?.focus() });

async function ask() {
  const text = request.value.trim();
  if (!text || busy.value) return;
  busy.value = true;
  dismiss();
  try {
    result.value = await api.aiSuggest(props.shell, "", null, text);
  } catch (e) {
    error.value = String(e);
  } finally {
    busy.value = false;
  }
}

function dismiss() {
  result.value = null;
  error.value = "";
  armed.value = false;
  copied.value = false;
}

function close() {
  dismiss();
  input.value?.focus();
}

function onKey(e: KeyboardEvent) {
  const action = inputKey(e);
  if (!action) return;
  e.preventDefault();
  if (action === "send") ask();
  else {
    armed.value = false;
    emit("leave");
  }
}

function insert() {
  if (canWrite.value) emit("write", result.value!.command);
}

function execute(e: MouseEvent) {
  if (!canWrite.value) return;
  if (!armed.value) armed.value = true;
  else if (e.detail < 2) {
    // il secondo colpo di un doppio clic non vale come conferma
    armed.value = false;
    emit("write", `${result.value!.command}\r`);
  }
}

async function copyCommand() {
  if (!result.value?.command) return;
  await app.run(copy(result.value.command).then(() => (copied.value = true)));
  setTimeout(() => (copied.value = false), 1500);
}

function openSettings() {
  app.section = "settings";
  nextTick(() => document.getElementById("ai-title")?.scrollIntoView());
}
</script>

<template>
  <div class="shrink-0 bg-surface-1 px-2 pb-2 text-[13px]" role="region" aria-label="Assistente rapido" @keydown.esc="emit('leave')">
    <div class="rounded-xl border border-border transition-colors focus-within:border-ring focus-within:ring-1 focus-within:ring-ring/60">
      <div aria-live="polite">
        <div v-if="error || result" class="max-h-48 space-y-2 overflow-y-auto border-b border-border p-2">
          <p v-if="error" role="alert" class="text-[12px] break-words text-danger">{{ error }}</p>
          <p v-else-if="!result!.command" class="text-[12px] text-muted-foreground">{{ result!.explanation || "Nessun comando proposto." }}</p>
          <template v-else>
            <p v-if="result!.dangerous" role="alert" class="rounded-md border border-danger/50 bg-danger/10 p-2 text-[12px] font-medium text-danger">
              Attenzione: comando potenzialmente distruttivo o difficile da annullare. Controllalo prima di eseguirlo.
            </p>
            <pre :class="['rounded-md bg-surface-2 p-2 font-mono break-all whitespace-pre-wrap select-text', result!.dangerous && 'ring-1 ring-danger/60']">{{ result!.command }}</pre>
            <p v-if="result!.explanation" class="text-[12px] text-muted-foreground">{{ result!.explanation }}</p>
            <p v-if="!canWrite" class="text-[12px] text-muted-foreground">Comando su più righe o con caratteri di controllo: copialo e controllalo a mano.</p>
          </template>
          <div class="flex flex-wrap gap-1">
            <template v-if="result?.command">
              <Button size="sm" variant="secondary" class="h-7" :disabled="!canWrite" title="Scrive il comando nel terminale senza Invio" @click="insert"><CornerDownLeft /> Inserisci</Button>
              <Button
                size="sm"
                variant="ghost"
                :class="['h-7', armed && (result.dangerous ? 'bg-danger/15 text-danger' : 'bg-surface-3 text-foreground')]"
                :disabled="!canWrite"
                title="Scrive e avvia il comando: serve un secondo clic di conferma"
                @click="execute"
                @keydown="$event.repeat && $event.preventDefault()"
                @blur="armed = false"
              >
                <Play /> {{ armed ? "Conferma esecuzione" : "Esegui" }}
              </Button>
              <Button size="sm" variant="ghost" class="h-7" @click="copyCommand"><Check v-if="copied" /><Copy v-else /> {{ copied ? "Copiato" : "Copia" }}</Button>
            </template>
            <Button size="sm" variant="ghost" class="ml-auto h-7" @click="close"><X /> Chiudi</Button>
          </div>
        </div>
      </div>

      <p v-if="!configured" class="px-3 pt-2 text-muted-foreground">
        Assistente AI non configurato.
        <button type="button" class="rounded text-blue underline outline-none focus-visible:ring-2 focus-visible:ring-ring/60" @click="openSettings">Configuralo nelle impostazioni</button>
      </p>
      <textarea
        v-else
        ref="input"
        v-model="request"
        class="block max-h-28 w-full resize-none field-sizing-content bg-transparent px-3 pt-2 outline-none placeholder:text-muted-foreground"
        :rows="Math.min(5, request.split('\n').length)"
        maxlength="2000"
        aria-label="Chiedi un comando all'assistente"
        placeholder="Chiedi un comando…"
        @keydown.esc.stop="onKey"
        @keydown.enter="onKey"
      />
      <div class="flex items-center gap-1 px-1.5 py-1">
        <Button variant="ghost" size="icon-xs" title="Apri la chat completa" aria-label="Apri la chat completa" @click="app.assistantOpen = true"><MessageSquare /></Button>
        <span class="ml-auto flex items-center gap-1.5 text-[12px] text-muted-foreground" role="status">
          <template v-if="busy"><Loader2 class="size-3.5 animate-spin" /> Sto pensando…</template>
        </span>
        <Button size="icon-xs" variant="secondary" :disabled="!configured || busy || !request.trim()" title="Invia (Invio)" aria-label="Invia" @click="ask"><ArrowUp /></Button>
      </div>
    </div>
  </div>
</template>
