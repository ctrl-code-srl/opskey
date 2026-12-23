<script setup lang="ts">
import { emitTo, listen } from "@tauri-apps/api/event";
import { Lock } from "lucide-vue-next";
import { onMounted } from "vue";
import { api } from "@/lib/api";
import { type Tab, useApp } from "@/stores/app";
import TerminalPane from "./TerminalPane.vue";

/**
 * Radice di una finestra `term-*`: una scheda terminale staccata dalla principale. La sessione è
 * la stessa (`term_attach`); chiudere la finestra la riaggancia (vedi `on_window_event` in lib.rs).
 */
const q = new URLSearchParams(location.search);
const tab: Tab = { id: q.get("term") ?? "", kind: q.get("kind") === "ssh" ? "ssh" : "local", target: q.get("target") ?? "", title: q.get("title") ?? "" };
const app = useApp();
app.sessions[tab.id] = q.get("sid") ?? "";

// lo stato del vault lo dice il backend (stato iniziale ed evento a ogni blocco/sblocco), come per la principale
async function setUnlocked(v: boolean) {
  app.unlocked = v;
  if (v) await app.refresh().catch(() => {});
  else app.snap = { nodes: [], items: [], settings: app.snap.settings };
}

// il blocco automatico conta l'attività nella finestra principale: questa la segnala, al massimo ogni 10 s
let lastPing = 0;
function activity() {
  if (Date.now() - lastPing < 10_000) return;
  lastPing = Date.now();
  emitTo("main", "term-activity").catch(() => {});
}

onMounted(async () => {
  // prima l'ascolto, poi lo stato: un blocco fra le due chiamate non va perso
  await listen<boolean>("vault-state", (e) => setUnlocked(e.payload));
  for (const e of ["keydown", "pointerdown", "wheel"]) window.addEventListener(e, activity, { passive: true });
  await setUnlocked((await api.status()).unlocked);
});

const reattach = () => api.termUndetach(tab.id).catch((e) => (app.error = String(e)));
</script>

<template>
  <div class="flex h-screen flex-col bg-background text-foreground">
    <div v-if="!app.unlocked" class="grid min-h-0 flex-1 place-items-center">
      <p class="flex items-center gap-2 text-[13px] text-muted-foreground"><Lock class="size-4" /> Vault bloccato: sbloccalo dalla finestra principale.</p>
    </div>
    <!-- v-show + inert come nella principale: da bloccato la sessione resta collegata ma non raggiungibile -->
    <div v-show="app.unlocked" :inert="!app.unlocked" class="min-h-0 flex-1">
      <TerminalPane :tab="tab" :visible="app.unlocked" :focused="app.unlocked" detached @reattach="reattach" />
    </div>
    <div v-if="app.error" role="alert" class="flex items-center gap-2 border-t border-border px-3 py-1.5 text-[12px]">
      <span class="selectable min-w-0 flex-1 text-danger">{{ app.error }}</span>
      <button class="text-muted-foreground hover:text-foreground" aria-label="Chiudi" @click="app.error = ''">✕</button>
    </div>
  </div>
</template>
