<script setup lang="ts">
// Chat dell'assistente per la scheda attiva: conversazione in memoria (store),
// contesto aggiuntivo solo su opt-in per messaggio, comandi eseguiti solo dopo conferma.
import { ask } from "@tauri-apps/plugin-dialog";
import { Check, Copy, Loader2, RotateCcw, SquarePen } from "lucide-vue-next";
import { computed, nextTick, onBeforeUnmount, reactive, ref, watch } from "vue";
import { Channel } from "@tauri-apps/api/core";
import { Button } from "@/components/ui/button";
import { confirmAiSend, confirmContextSend } from "@/lib/aiSend";
import { api, type AiActivity, type ChatContext, type ChatMessage } from "@/lib/api";
import { mergeActivity, runnableCommand, splitBlocks, tailText, type Part } from "@/lib/chat";
import { copy } from "@/lib/clipboard";
import type { Tab } from "@/stores/app";
import { useApp } from "@/stores/app";

const SHOWN_ACTIVITIES = 8;
const props = defineProps<{ tab: Tab }>();
const app = useApp();

const isTerm = computed(() => props.tab.kind === "local" || props.tab.kind === "ssh");
const isMap = computed(() => props.tab.kind === "map");
const shell = computed(() => (props.tab.kind === "local" ? props.tab.target : props.tab.kind === "ssh" ? "ssh" : ""));
const thread = computed<ChatMessage[]>(() => app.chats[props.tab.id] ?? []);

const input = ref("");
const withOutput = ref(false);
const withInfra = ref(false);
const withHosts = ref(false);
const busy = ref(false);
const error = ref("");
const copied = ref("");
const activities = ref<AiActivity[]>([]); // azioni dell'accesso completo, dell'ultima risposta
const running = ref<{ id: string; tab: Tab } | null>(null);
const workDir = ref(""); // dove lavorerebbe l'agente: la calcola il backend
let token = 0; // ogni richiesta ha il suo; Esc lo incrementa e la risposta tardiva viene ignorata
let lastCtx: ChatContext | null = null;
const list = ref<HTMLElement>();
const rendered = reactive(new Map<string, string>());
const pending = new Set<string>();

watch(() => props.tab.id, () => {
  stop();
  error.value = "";
  withOutput.value = withInfra.value = withHosts.value = false;
});
const session = computed(() => (props.tab.kind === "local" ? app.sessions[props.tab.id] : undefined));
let dirAsk = 0;
async function refreshDir() {
  const mine = ++dirAsk;
  const dir = app.fullAccessActive ? await api.aiChatDir(session.value).catch(() => "") : "";
  if (mine === dirAsk) workDir.value = dir;
}
watch(() => [app.fullAccessActive, props.tab.id, session.value], refreshDir, { immediate: true });
watch(() => [thread.value.length, busy.value, error.value, activities.value.length], () => nextTick(() => list.value?.scrollTo({ top: list.value.scrollHeight })), { immediate: true });

/** HTML della parte Markdown da `markdown_html` (HTML grezzo già reso come testo). */
function html(text: string): string {
  if (!rendered.has(text) && !pending.has(text)) {
    pending.add(text);
    api.markdown(text).then((h) => rendered.set(text, h)).finally(() => pending.delete(text));
  }
  return rendered.get(text) ?? "";
}
const parts = (m: ChatMessage): Part[] => splitBlocks(m.content);

async function send() {
  const text = input.value.trim();
  if (!text || busy.value) return;
  const provider = app.settings.ai?.provider ?? "";
  const ctx: ChatContext = { shell: shell.value, os: "", cwd: null };
  if (isTerm.value && withOutput.value) {
    const out = tailText(app.termSnapshot[props.tab.id]?.() ?? "");
    if (out) ctx.terminal_output = out;
  }
  if (isMap.value && withInfra.value) {
    ctx.server_id = props.tab.target;
    ctx.include_hosts = withHosts.value;
  }
  if (ctx.terminal_output && !(await confirmContextSend(provider, [`ultime righe dell'output del terminale "${props.tab.title}" (fino a 200)`]))) return;
  if (ctx.server_id && !(await confirmAiSend(provider, withHosts.value, { extra: ["alert di sicurezza (titolo, gravità, componente, porta, CVE)", "note della mappa AI"] }))) return;
  app.chats[props.tab.id] = [...thread.value, { role: "user", content: text }];
  input.value = "";
  withOutput.value = withInfra.value = false;
  await request(ctx);
}

async function request(ctx: ChatContext) {
  const tabId = props.tab.id;
  const mine = ++token;
  const requestId = crypto.randomUUID();
  const onActivity = new Channel<AiActivity>();
  onActivity.onmessage = (a) => mine === token && (activities.value = mergeActivity(activities.value, a));
  activities.value = [];
  running.value = { id: requestId, tab: props.tab };
  if (app.fullAccessActive) Object.assign(ctx, { session: session.value, work_dir: workDir.value });
  lastCtx = ctx;
  busy.value = true;
  error.value = "";
  try {
    const reply = await api.aiChat(app.chats[tabId] ?? [], ctx, requestId, onActivity);
    if (mine !== token || !app.chats[tabId]) return;
    app.chats[tabId] = [...app.chats[tabId], { role: "assistant", content: reply }];
    lastCtx = null;
  } catch (e) {
    if (mine === token) error.value = String(e);
  } finally {
    if (mine === token) {
      busy.value = false;
      running.value = null;
      void refreshDir(); // se è cambiata, l'avviso mostra quella nuova prima di un altro invio
    }
  }
}

function retry() {
  if (lastCtx && !busy.value) request(lastCtx);
}

function stop() {
  if (!busy.value) return;
  token++;
  if (running.value) void app.run(api.aiChatStop(running.value.id));
  running.value = null;
  busy.value = false;
  error.value = app.fullAccessActive ? "Risposta interrotta. Le azioni già fatte restano." : "Risposta interrotta.";
}

// scheda chiusa durante la risposta: nessuno la leggerebbe
watch(
  () => running.value && !app.chats[running.value.tab.id],
  (closed) => closed && stop(),
);
// con gli strumenti attivi nulla deve proseguire fuori vista e senza «Interrompi»
onBeforeUnmount(() => {
  const tabId = running.value?.tab.id;
  if (!tabId || !app.fullAccessActive) return;
  stop();
  if (app.chats[tabId]) app.chats[tabId] = [...app.chats[tabId], { role: "assistant", content: "_Risposta interrotta: il pannello della chat è stato chiuso._" }];
});

function reset() {
  stop();
  delete app.chats[props.tab.id];
  activities.value = [];
  error.value = "";
  lastCtx = null;
}

async function copyText(key: string, text: string) {
  await copy(text);
  copied.value = key;
  setTimeout(() => copied.value === key && (copied.value = ""), 1500);
}

function write(tabId: string, cmd: string, enter: boolean) {
  const sid = app.sessions[tabId];
  if (!sid) return app.run(Promise.reject(new Error("terminale non connesso")));
  return app.run(api.termWrite(sid, enter ? `${cmd}\r` : cmd)).then(() => app.focusTick++);
}

const insert = (cmd: string) => write(props.tab.id, cmd, false);

async function execute(cmd: string) {
  const tab = props.tab;
  const dangerous = (await app.run(api.aiCommandDangerous(cmd))) ?? true;
  const ok = await ask(
    `${dangerous ? "ATTENZIONE: il comando sembra distruttivo o difficile da annullare.\n\n" : ""}Terminale: ${tab.title}\n\n${cmd}`,
    { title: dangerous ? "Eseguire un comando pericoloso?" : "Eseguire il comando?", kind: dangerous ? "warning" : "info", okLabel: "Esegui", cancelLabel: "Annulla" },
  );
  if (ok && app.sessions[tab.id]) write(tab.id, cmd, true);
}

/** Dalla mappa: apre un terminale SSH sul server e inserisce il comando (senza Invio) appena connesso. */
function openAndInsert(cmd: string) {
  const id = app.openTab("ssh", props.tab.target, props.tab.title);
  const stopWatch = watch(() => app.sessions[id], (sid) => {
    if (!sid) return;
    stopWatch();
    clearTimeout(timer);
    write(id, cmd, false);
  });
  const timer = setTimeout(stopWatch, 60_000); // connessione fallita o scheda chiusa
}

/** Link nelle risposte: niente navigazione della finestra. */
function onClick(e: MouseEvent) {
  if ((e.target as HTMLElement).closest("a")) e.preventDefault();
}

function onKey(e: KeyboardEvent) {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    send();
  }
}
</script>

<template>
  <div class="flex min-h-0 flex-1 flex-col text-sm" @keydown.esc="stop">
    <div ref="list" class="min-h-0 flex-1 space-y-3 overflow-y-auto p-3" aria-live="polite" @click="onClick">
      <p v-if="!thread.length && !busy" class="text-[12px] text-muted-foreground">
        {{ isMap ? "Chiedi approfondimenti su sicurezza, componenti, aggiornamenti o architettura del server." : "Discuti di comandi, errori, configurazioni. I comandi proposti si possono inserire o eseguire dopo conferma." }}
      </p>
      <div v-for="(m, i) in thread" :key="i" :class="m.role === 'user' ? 'ml-6 rounded-lg bg-surface-3 px-3 py-2' : 'group relative'">
        <p v-if="m.role === 'user'" class="whitespace-pre-wrap break-words select-text">{{ m.content }}</p>
        <template v-else>
          <template v-for="(p, j) in parts(m)" :key="j">
            <div v-if="p.kind === 'md'" class="prose-md select-text text-[13px]" v-html="html(p.text)" />
            <div v-else class="my-2 rounded-md bg-surface-2">
              <pre class="overflow-x-auto whitespace-pre-wrap break-all p-2 font-mono text-[12px] select-text">{{ p.code }}</pre>
              <div class="flex flex-wrap gap-1 border-t border-border px-1.5 py-1">
                <template v-if="runnableCommand(p)">
                  <template v-if="isTerm">
                    <Button size="sm" variant="ghost" class="h-6 px-2 text-[12px]" title="Scrive il comando nel terminale senza Invio" @click="insert(runnableCommand(p)!)">Inserisci</Button>
                    <Button size="sm" variant="ghost" class="h-6 px-2 text-[12px]" title="Scrive e avvia il comando, dopo conferma" @click="execute(runnableCommand(p)!)">Esegui</Button>
                  </template>
                  <Button v-else-if="isMap" size="sm" variant="ghost" class="h-6 px-2 text-[12px]" title="Apre un terminale SSH sul server e inserisce il comando senza Invio" @click="openAndInsert(runnableCommand(p)!)">Apri terminale e inserisci</Button>
                </template>
                <Button size="sm" variant="ghost" class="h-6 px-2 text-[12px]" @click="copyText(`${i}:${j}`, p.code)">{{ copied === `${i}:${j}` ? "Copiato" : "Copia" }}</Button>
              </div>
            </div>
          </template>
          <Button variant="ghost" size="icon-xs" class="absolute -top-1 right-0 opacity-0 group-hover:opacity-100 focus-visible:opacity-100" :title="copied === `m${i}` ? 'Copiato' : 'Copia la risposta'" aria-label="Copia la risposta" @click="copyText(`m${i}`, m.content)">
            <Check v-if="copied === `m${i}`" /><Copy v-else />
          </Button>
        </template>
      </div>
      <ul v-if="activities.length" class="space-y-0.5 rounded-md bg-surface-2 p-2 text-[12px] text-muted-foreground" aria-label="Azioni dell'assistente">
        <li v-if="activities.length > SHOWN_ACTIVITIES">… {{ activities.length - SHOWN_ACTIVITIES }} azioni precedenti</li>
        <li v-for="a in activities.slice(-SHOWN_ACTIVITIES)" :key="a.id" class="flex gap-1.5" :class="a.subagent && 'pl-3'">
          <span class="shrink-0" :class="a.is_error && 'text-danger'">{{ a.is_error === null ? (busy ? "in corso" : "interrotta") : a.is_error ? "errore" : "fatto" }}</span>
          <span class="shrink-0 font-semibold">{{ a.tool }}</span>
          <span class="truncate font-mono" :title="a.target ?? ''">{{ a.target }}</span>
        </li>
      </ul>
      <p v-if="busy" class="flex items-center gap-2 text-[12px] text-muted-foreground" role="status"><Loader2 class="size-3.5 animate-spin" /> {{ running && running.tab.id !== tab.id ? `Risposta in corso per «${running.tab.title}»...` : "Sto pensando..." }} (Esc per interrompere)</p>
      <div v-if="error" role="alert" class="flex items-start gap-2 rounded-md border border-danger/40 bg-danger/10 p-2 text-[12px] text-danger">
        <span class="min-w-0 flex-1 break-words">{{ error }}</span>
        <Button v-if="lastCtx" size="sm" variant="ghost" class="h-6 px-2 text-[12px]" @click="retry"><RotateCcw class="size-3" /> Riprova</Button>
      </div>
    </div>

    <div v-if="app.fullAccessActive" class="flex items-center gap-2 border-t border-danger/40 bg-danger/10 px-3 py-1.5 text-[12px]" role="status">
      <span class="min-w-0 flex-1"><strong>Accesso completo attivo.</strong> Claude può eseguire comandi e modificare file su questo computer senza chiedere.
        <span class="block break-all">Cartella di lavoro: <code>{{ workDir || "non disponibile" }}</code></span></span>
      <Button type="button" size="sm" variant="secondary" class="h-6 px-2 text-[12px]" title="Spegne l'accesso completo e interrompe la risposta in corso" @click="app.setFullAccess(false)">Spegni</Button>
    </div>
    <form class="space-y-2 border-t border-border p-3" @submit.prevent="send">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-muted-foreground">
        <label v-if="isTerm" class="flex items-center gap-1.5" title="Invia le ultime righe visibili del terminale (al massimo 200) solo con questo messaggio">
          <input v-model="withOutput" type="checkbox" class="accent-[var(--lime)]" /> Includi output del terminale (ultime 200 righe)
        </label>
        <template v-if="isMap">
          <label class="flex items-center gap-1.5" title="Inventario ripulito, alert di sicurezza e note della mappa, solo con questo messaggio">
            <input v-model="withInfra" type="checkbox" class="accent-[var(--lime)]" /> Includi inventario e alert di sicurezza
          </label>
          <label v-if="withInfra" class="flex items-center gap-1.5" title="Se attivo, hostname e indirizzi IP vengono inviati all'AI">
            <input v-model="withHosts" type="checkbox" class="accent-[var(--lime)]" /> host e IP
          </label>
        </template>
      </div>
      <textarea
        v-model="input"
        class="input min-h-16 resize-y"
        rows="3"
        maxlength="8000"
        aria-label="Messaggio all'assistente"
        :placeholder="isMap ? 'es. quali servizi esposti dovrei chiudere?' : 'es. perché questo comando fallisce?'"
        @focus="refreshDir"
        @keydown="onKey"
      />
      <div class="flex items-center justify-between gap-2">
        <Button type="button" size="sm" variant="ghost" :disabled="!thread.length && !error" title="Cancella la conversazione di questa scheda" @click="reset"><SquarePen /> Nuova conversazione</Button>
        <Button v-if="busy" type="button" size="sm" variant="secondary" @click="stop">Interrompi</Button>
        <Button v-else type="submit" size="sm" :disabled="!input.trim()">Invia</Button>
      </div>
    </form>
  </div>
</template>
