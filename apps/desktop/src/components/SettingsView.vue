<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { Channel } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { Button } from "@/components/ui/button";
import { api, blankAi, secpackDir, type AiEffort, type AiProvider, type AiSuggestion, type OllamaProgress, type Settings } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { useApp } from "@/stores/app";

const app = useApp();
// copia profonda di `ai`: le modifiche non devono toccare lo snapshot prima del salvataggio
const clone = (v: Settings) => ({ ...v, ai: { ...blankAi(), ...v.ai } });
const s = ref(clone(app.settings));
watch(
  () => app.settings,
  (v) => (s.value = clone(v)),
);

// ---------- assistente AI ----------
const providers: { id: AiProvider; label: string }[] = [
  { id: "", label: "Disattivato" },
  { id: "local", label: "Server locale (Ollama / LM Studio)" },
  { id: "anthropic", label: "Anthropic (chiave API)" },
  { id: "openai", label: "OpenAI o compatibile (chiave API)" },
  { id: "claude_cli", label: "Claude con abbonamento (CLI claude)" },
];
const ai = computed(() => s.value.ai);
const isCloud = computed(() => ["anthropic", "openai", "claude_cli"].includes(ai.value.provider));
const hasKey = computed(() => ai.value.provider === "anthropic" || ai.value.provider === "openai");
const hasBaseUrl = computed(() => ai.value.provider === "local" || ai.value.provider === "openai");
const consent = computed({
  get: () => isCloud.value && ai.value.cloud_consent === ai.value.provider,
  set: (on: boolean) => (ai.value.cloud_consent = on ? ai.value.provider : ""),
});
const modelHint = computed(
  () =>
    ({ local: "qwen2.5-coder:1.5b", anthropic: "claude-haiku-5-5", openai: "obbligatorio (nome del modello)", claude_cli: "haiku", "": "" })[
      ai.value.provider
    ],
);
const modelOptions = computed(() =>
  ai.value.provider === "local"
    ? ollamaList.value
    : ai.value.provider === "anthropic"
      ? ["claude-haiku-5-5", "claude-sonnet-5-6", "claude-opus-5-6"]
      : ai.value.provider === "claude_cli"
        ? ["haiku", "sonnet", "opus", "claude-haiku-5-5", "claude-sonnet-5-6", "claude-opus-5-6"]
        : [],
);
const modelRows = [
  { id: "agents", label: "Agenti (chat e analisi)", help: "Chat, mappa dell'architettura e revisione di sicurezza.", model: "model", effort: "effort" },
  { id: "suggest", label: "Suggerimento comandi", help: "Il comando proposto accanto al terminale. Lo usa anche «Prova».", model: "suggest_model", effort: "suggest_effort" },
] as const;
// i server locali riportano i livelli più alti al predefinito senza dirlo: il backend li rifiuta
const effortOptions = computed(() => {
  const all: { id: AiEffort; label: string }[] = [
    { id: "", label: "Predefinita del modello" },
    { id: "low", label: "Bassa" },
    { id: "medium", label: "Media" },
    { id: "high", label: "Alta" },
    { id: "xhigh", label: "Molto alta" },
    { id: "max", label: "Massima" },
  ];
  return ai.value.provider === "local" ? all.slice(0, 4) : all;
});
watch(effortOptions, (opts) => {
  for (const r of modelRows) if (!opts.some((o) => o.id === ai.value[r.effort])) ai.value[r.effort] = "";
});
const baseHint = computed(() => (ai.value.provider === "local" ? "http://127.0.0.1:11434/v1 (LM Studio: http://127.0.0.1:1234/v1)" : "https://api.openai.com/v1"));

const keys = ref({ anthropic: false, openai: false });
const keyInput = ref("");
async function loadKeys() {
  keys.value = (await app.run(api.aiKeysStatus())) ?? keys.value;
}
async function saveKey(value: string) {
  const p = ai.value.provider;
  if (p !== "anthropic" && p !== "openai") return;
  if ((await app.run(api.aiKeySet(p, value))) !== undefined) keyInput.value = "";
  await loadKeys();
}

const fullBusy = ref(false);
async function toggleFullAccess() {
  fullBusy.value = true;
  if (!app.fullAccess) await app.saveSettings(s.value); // il backend controlla il provider salvato
  await app.setFullAccess(!app.fullAccess);
  fullBusy.value = false;
}

const testing = ref(false);
const testResult = ref<AiSuggestion | null>(null);
const testError = ref("");
async function saveAi() {
  await app.saveSettings(s.value);
}
async function testAi() {
  testing.value = true;
  testResult.value = null;
  testError.value = "";
  await app.saveSettings(s.value);
  try {
    testResult.value = await api.aiTest();
  } catch (e) {
    testError.value = String(e);
  } finally {
    testing.value = false;
  }
}

// Ollama: solo 127.0.0.1:11434
const ollamaList = ref<string[]>([]);
const ollamaState = ref<"unknown" | "ok" | "missing">("unknown");
const pullName = ref("qwen2.5-coder:1.5b");
const pulling = ref(false);
const pullStatus = ref("");
const pullPct = ref<number | null>(null);
async function loadOllama() {
  try {
    ollamaList.value = await api.ollamaModels();
    ollamaState.value = "ok";
  } catch {
    ollamaList.value = [];
    ollamaState.value = "missing";
  }
}
async function pull() {
  const name = pullName.value.trim();
  if (!name) return;
  pulling.value = true;
  pullStatus.value = "avvio...";
  pullPct.value = null;
  const ch = new Channel<OllamaProgress>();
  ch.onmessage = (p) => {
    pullStatus.value = p.status;
    pullPct.value = p.total > 0 ? Math.round((p.completed / p.total) * 100) : null;
  };
  try {
    await api.ollamaPull(name, ch);
    pullStatus.value = `${name} scaricato.`;
    if (!ai.value.model) ai.value.model = name;
  } catch (e) {
    pullStatus.value = `Download non riuscito: ${e}`;
  } finally {
    pulling.value = false;
    pullPct.value = null;
    await loadOllama();
  }
}

onMounted(() => {
  void loadKeys();
  void loadOllama();
});

const oldPw = ref("");
const newPw = ref("");
const newPw2 = ref("");
const msg = ref("");
const busy = ref(false);
async function changePassword() {
  msg.value = "";
  if (newPw.value.length < 10) return (msg.value = "La nuova password deve avere almeno 10 caratteri.");
  if (newPw.value !== newPw2.value) return (msg.value = "Le nuove password non coincidono.");
  busy.value = true;
  const ok = (await app.run(api.changePassword(oldPw.value, newPw.value))) !== undefined;
  busy.value = false;
  if (ok) {
    oldPw.value = newPw.value = newPw2.value = "";
    msg.value = "Password cambiata.";
  }
}

async function reloadVault() {
  // le impostazioni non salvate andrebbero perse
  if (JSON.stringify(s.value) !== JSON.stringify(clone(app.settings))) {
    app.notice = "Salva le impostazioni modificate, poi ricarica.";
    return;
  }
  await app.reloadVault();
}

// percorso di questo dispositivo: si salva subito, non passa dal vault
const cveDir = ref(secpackDir.get());
function setCveDir(dir: string) {
  secpackDir.set(dir);
  cveDir.value = dir;
}
async function pickCveDir() {
  const dir = await open({ directory: true, title: "Cartella del pacchetto dati CVE" });
  if (typeof dir === "string") setCveDir(dir);
}

const SECTIONS = [
  { id: "set-security", label: "Sicurezza" },
  { id: "ai-title", label: "Assistente AI" },
  { id: "set-password", label: "Password principale" },
  { id: "set-cve", label: "Dati CVE" },
  { id: "set-sync", label: "Cartella sincronizzata" },
  { id: "set-shortcuts", label: "Scorciatoie" },
];
function goTo(id: string) {
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
}
</script>

<template>
  <div class="flex h-full">
    <nav class="w-48 shrink-0 space-y-0.5 border-r border-border p-3 text-[13px]" aria-label="Sezioni impostazioni">
      <a
        v-for="sec in SECTIONS"
        :key="sec.id"
        :href="`#${sec.id}`"
        class="block rounded-lg px-2.5 py-1.5 text-muted-foreground hover:bg-surface-2 hover:text-foreground"
        @click.prevent="goTo(sec.id)"
        >{{ sec.label }}</a
      >
    </nav>
    <div class="min-w-0 flex-1 overflow-y-auto">
  <div class="mx-auto max-w-xl space-y-8 p-8">
    <section class="space-y-4">
      <h2 id="set-security" class="scroll-mt-4 text-lg font-semibold">Sicurezza</h2>
      <div class="grid grid-cols-2 gap-4">
        <div>
          <label class="label" for="s-lock">Blocco automatico (minuti, 0 = mai)</label>
          <input id="s-lock" v-model.number="s.auto_lock_minutes" class="input" type="number" min="0" max="1440" />
        </div>
        <div>
          <label class="label" for="s-clip">Svuota appunti dopo (secondi, 0 = mai)</label>
          <input id="s-clip" v-model.number="s.clipboard_clear_seconds" class="input" type="number" min="0" max="3600" />
        </div>
        <div>
          <label class="label" for="s-age">Avviso rotazione segreti dopo (giorni, 0 = disattivato)</label>
          <input id="s-age" v-model.number="s.secret_max_age_days" class="input" type="number" min="0" max="3650" />
        </div>
      </div>
      <Button @click="app.saveSettings(s)">Salva impostazioni</Button>
    </section>

    <section class="space-y-3" aria-labelledby="set-cve">
      <h2 id="set-cve" class="scroll-mt-4 text-lg font-semibold">Dati CVE</h2>
      <p class="text-[12px] text-muted-foreground">
        Cartella del pacchetto dati firmato con cui la scansione cerca le CVE. Vale solo per questo dispositivo.
      </p>
      <p class="selectable break-all text-[12px]">{{ cveDir || "Nessuna cartella: le CVE non vengono valutate." }}</p>
      <div class="flex gap-2">
        <Button size="sm" @click="pickCveDir">Scegli cartella</Button>
        <Button v-if="cveDir" size="sm" variant="outline" @click="setCveDir('')">Rimuovi</Button>
      </div>
    </section>

    <section class="space-y-3" aria-labelledby="set-sync">
      <h2 id="set-sync" class="scroll-mt-4 text-lg font-semibold">Cartella sincronizzata</h2>
      <p class="text-[12px] text-muted-foreground">
        Se il vault è in Dropbox, Syncthing o OneDrive, rilegge le modifiche arrivate da altri dispositivi e fonde le copie in conflitto. Succede anche a ogni sblocco.
      </p>
      <Button variant="ghost" @click="reloadVault">Ricarica dalla cartella</Button>
    </section>

    <section class="space-y-4" aria-labelledby="ai-title">
      <h2 id="ai-title" class="scroll-mt-4 text-lg font-semibold">Assistente AI</h2>
      <p class="text-[12px] text-muted-foreground">
        Suggerisce comandi per il terminale in uso. Il comando viene solo scritto nel terminale: l'esecuzione resta a te.
      </p>
      <div>
        <label class="label" for="ai-provider">Provider</label>
        <select id="ai-provider" v-model="ai.provider" class="input">
          <option v-for="p in providers" :key="p.id" :value="p.id">{{ p.label }}</option>
        </select>
      </div>

      <template v-if="ai.provider">
        <div v-if="hasBaseUrl">
          <label class="label" for="ai-base">Base URL</label>
          <input id="ai-base" v-model.trim="ai.base_url" class="input" :placeholder="baseHint" autocomplete="off" />
        </div>
        <datalist id="ai-models">
          <option v-for="m in modelOptions" :key="m" :value="m" />
        </datalist>
        <fieldset v-for="r in modelRows" :key="r.id">
          <legend class="text-sm font-semibold">{{ r.label }}</legend>
          <p class="mb-2 text-[12px] text-muted-foreground">{{ r.help }}</p>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label class="label" :for="`ai-model-${r.id}`">Modello</label>
              <input
                :id="`ai-model-${r.id}`"
                v-model.trim="ai[r.model]"
                class="input"
                list="ai-models"
                :placeholder="r.id === 'suggest' ? `come gli agenti${ai.model ? ` (${ai.model})` : ''}` : modelHint"
                autocomplete="off"
              />
            </div>
            <div>
              <label class="label" :for="`ai-effort-${r.id}`">Precisione</label>
              <select :id="`ai-effort-${r.id}`" v-model="ai[r.effort]" class="input">
                <option v-for="e in effortOptions" :key="e.id" :value="e.id">{{ e.label }}</option>
              </select>
            </div>
          </div>
        </fieldset>
        <p class="text-[12px] text-muted-foreground">Più precisione significa risposte più lente e più costose. Non tutti i modelli accettano ogni livello.</p>
        <p v-if="ai.provider === 'local'" class="text-[12px] text-muted-foreground">
          Solo indirizzi locali (127.0.0.1, ::1, localhost): nessun dato lascia il computer.
        </p>
        <p v-if="ai.provider === 'claude_cli'" class="text-[12px] text-muted-foreground">
          Usa il login della CLI <code class="font-mono">claude</code> (nessuna chiave). Se non hai fatto l'accesso, esegui
          <code class="font-mono">claude</code> una volta in un terminale. I nomi brevi (<code class="font-mono">opus</code>) usano la versione più recente prevista dalla CLI, quelli completi la fissano.
        </p>

        <div v-if="hasKey">
          <label class="label" for="ai-key">
            Chiave API · <span :class="keys[ai.provider as 'anthropic' | 'openai'] ? 'text-lime' : 'text-muted-foreground'">{{
              keys[ai.provider as "anthropic" | "openai"] ? "impostata" : "non impostata"
            }}</span>
          </label>
          <div class="flex gap-2">
            <input id="ai-key" v-model="keyInput" class="input" type="password" autocomplete="off" placeholder="incolla la nuova chiave" />
            <Button variant="secondary" :disabled="!keyInput.trim()" @click="saveKey(keyInput)">Salva chiave</Button>
            <Button v-if="keys[ai.provider as 'anthropic' | 'openai']" variant="ghost" @click="saveKey('')">Rimuovi</Button>
          </div>
          <p class="mt-1 text-[12px] text-muted-foreground">Cifrata nel vault; dopo il salvataggio non viene più mostrata.</p>
        </div>

        <div v-if="isCloud" class="space-y-2 rounded-md border border-border bg-surface-2 p-3 text-[12px]">
          <p>
            Il provider è un servizio esterno. Riceve <strong>solo</strong> la tua richiesta, il tipo di shell, il sistema operativo e,
            se disponibile, la cartella corrente. Output del terminale e inventari solo se li alleghi a un messaggio; mai i segreti del vault.
          </p>
          <label class="flex items-center gap-2">
            <input v-model="consent" type="checkbox" />
            Attiva l'invio a questo provider
          </label>
        </div>

        <div v-if="ai.provider === 'claude_cli'" class="space-y-2 rounded-md border p-3 text-[12px]" :class="app.fullAccess ? 'border-danger/40 bg-danger/10' : 'border-border bg-surface-2'">
          <p class="text-sm font-semibold">Accesso completo nella chat: {{ app.fullAccess ? "attivo" : "spento" }}</p>
          <p>
            Claude usa skill, sotto-agenti, comandi, file, web e i tuoi server MCP, come in Claude Code. Tutto ciò che legge va al provider.
            Vale solo per la chat e solo su questo computer: suggerimento comandi, mappa e revisione restano senza strumenti.
          </p>
          <Button variant="secondary" :disabled="fullBusy || (!app.fullAccess && !consent)" @click="toggleFullAccess">
            {{ app.fullAccess ? "Spegni" : "Attiva..." }}
          </Button>
        </div>

        <div class="flex gap-2">
          <Button @click="saveAi">Salva assistente</Button>
          <Button variant="secondary" :disabled="testing || (isCloud && !consent)" @click="testAi">{{ testing ? "Prova in corso..." : "Prova" }}</Button>
        </div>
        <p v-if="testError" role="alert" class="text-[12px] text-danger">{{ testError }}</p>
        <div v-if="testResult" role="status" class="space-y-1 text-[12px]">
          <p class="text-lime">Funziona. Esempio di risposta:</p>
          <pre class="overflow-x-auto rounded bg-surface-2 p-2 font-mono">{{ testResult.command }}</pre>
          <p class="text-muted-foreground">{{ testResult.explanation }}</p>
        </div>
      </template>

      <div class="space-y-2 border-t border-border pt-4">
        <h3 class="text-sm font-semibold">Modelli Ollama</h3>
        <template v-if="ollamaState === 'ok'">
          <p class="text-[12px] text-muted-foreground">
            Installati: {{ ollamaList.length ? ollamaList.join(", ") : "nessuno" }}
          </p>
          <div class="flex gap-2">
            <input v-model.trim="pullName" class="input" aria-label="Modello da scaricare" :disabled="pulling" />
            <Button variant="secondary" :disabled="pulling || !pullName" @click="pull">Scarica modello</Button>
          </div>
          <div v-if="pullStatus" class="space-y-1 text-[12px] text-muted-foreground" role="status">
            <p>{{ pullStatus }}<span v-if="pullPct !== null"> · {{ pullPct }}%</span></p>
            <progress v-if="pullPct !== null" class="w-full" max="100" :value="pullPct" />
          </div>
        </template>
        <div v-else-if="ollamaState === 'missing'" class="space-y-2 text-[12px] text-muted-foreground">
          <p>Ollama non risponde su 127.0.0.1:11434. Installalo e avvialo, poi aggiorna.</p>
          <div class="flex items-center gap-2">
            <code class="font-mono text-foreground">https://ollama.com/download</code>
            <Button variant="ghost" size="sm" @click="copy('https://ollama.com/download')">Copia link</Button>
          </div>
        </div>
        <Button variant="ghost" size="sm" @click="loadOllama">Aggiorna</Button>
      </div>
    </section>

    <form class="space-y-3" @submit.prevent="changePassword">
      <h2 id="set-password" class="scroll-mt-4 text-lg font-semibold">Password principale</h2>
      <p class="text-[12px] text-muted-foreground">Cambia solo la chiave che protegge il vault: i dati non vengono ricifrati.</p>
      <div>
        <label class="label" for="pw-old">Password attuale</label>
        <input id="pw-old" v-model="oldPw" class="input" type="password" autocomplete="current-password" />
      </div>
      <div class="grid grid-cols-2 gap-4">
        <div>
          <label class="label" for="pw-new">Nuova password</label>
          <input id="pw-new" v-model="newPw" class="input" type="password" autocomplete="new-password" />
        </div>
        <div>
          <label class="label" for="pw-new2">Ripeti</label>
          <input id="pw-new2" v-model="newPw2" class="input" type="password" autocomplete="new-password" />
        </div>
      </div>
      <p v-if="msg" role="status" class="text-[12px] text-muted-foreground">{{ msg }}</p>
      <Button type="submit" variant="secondary" :disabled="busy || !oldPw || !newPw">Cambia password</Button>
    </form>

    <section class="space-y-1 text-[12px] text-muted-foreground">
      <h2 id="set-shortcuts" class="scroll-mt-4 text-lg font-semibold text-foreground">Scorciatoie</h2>
      <p><kbd class="font-mono">Ctrl+L</kbd> blocca · <kbd class="font-mono">Ctrl+F</kbd> cerca nel vault</p>
      <p><kbd class="font-mono">Ctrl+Shift+C / V</kbd> copia / incolla nel terminale · <kbd class="font-mono">Ctrl+Shift+Space</kbd> barra dell'assistente (<kbd class="font-mono">Esc</kbd> torna al terminale) · clic centrale chiude una scheda</p>
      <p><kbd class="font-mono">Ctrl + / Ctrl − / Ctrl 0</kbd> zoom dei terminali · <kbd class="font-mono">Ctrl+Shift+D</kbd> o clic destro sulla scheda per duplicarla</p>
    </section>
  </div>
    </div>
  </div>
</template>
