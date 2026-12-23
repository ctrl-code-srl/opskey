<script setup lang="ts">
import { listen } from "@tauri-apps/api/event";
import { FolderLock, Lock, Server, Settings, SquareTerminal } from "lucide-vue-next";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import JobsPopup from "@/components/JobsPopup.vue";
import LockScreen from "@/components/LockScreen.vue";
import SettingsView from "@/components/SettingsView.vue";
import TitleBar from "@/components/TitleBar.vue";
import ServersView from "@/components/servers/ServersView.vue";
import TerminalsView from "@/components/term/TerminalsView.vue";
import VaultView from "@/components/vault/VaultView.vue";
import { useApp } from "@/stores/app";
import { cn } from "@/lib/utils";
import { copied } from "@/lib/clipboard";

const app = useApp();

const nav = [
  { id: "vault", label: "Vault", icon: FolderLock },
  { id: "servers", label: "Server", icon: Server },
  { id: "terminals", label: "Terminali", icon: SquareTerminal },
  { id: "settings", label: "Impostazioni", icon: Settings },
] as const;

// blocco automatico dopo N minuti senza input (stile Cryptomator)
let last = Date.now();
const touch = () => (last = Date.now());
const events = ["keydown", "pointerdown", "wheel"] as const;
let timer: ReturnType<typeof setInterval>;
onMounted(() => {
  events.forEach((e) => window.addEventListener(e, touch, { passive: true }));
  timer = setInterval(() => {
    const m = app.settings.auto_lock_minutes;
    if (app.unlocked && m > 0 && Date.now() - last > m * 60_000) app.lock();
  }, 15_000);
});
onBeforeUnmount(() => {
  events.forEach((e) => window.removeEventListener(e, touch));
  clearInterval(timer);
});
watch(() => app.unlocked, touch);
// attività nelle finestre dei terminali staccati (DetachedTerm.vue)
void listen("term-activity", touch);

// conferma della copia, visibile per poco
const copyMsg = ref("");
let copyTimer: ReturnType<typeof setTimeout>;
watch(copied, (c) => {
  if (!c) return;
  copyMsg.value = c.msg;
  clearTimeout(copyTimer);
  copyTimer = setTimeout(() => (copyMsg.value = ""), 1800);
});

function onKey(e: KeyboardEvent) {
  if (e.ctrlKey && e.key.toLowerCase() === "l" && app.unlocked) {
    e.preventDefault();
    app.lock();
  }
}
onMounted(() => window.addEventListener("keydown", onKey));
onBeforeUnmount(() => window.removeEventListener("keydown", onKey));
</script>

<template>
  <div class="flex h-screen flex-col bg-background text-foreground">
  <TitleBar />
  <LockScreen v-if="!app.unlocked" class="min-h-0 flex-1" />
  <!-- v-show + inert: da bloccato le sessioni restano montate ma nascoste e non raggiungibili -->
  <div v-show="app.unlocked" :inert="!app.unlocked" class="flex min-h-0 flex-1">
    <nav class="flex w-14 shrink-0 flex-col items-center gap-2 border-r border-border py-3" aria-label="Sezioni">
      <button
        v-for="n in nav"
        :key="n.id"
        :title="n.label"
        :aria-label="n.label"
        :aria-current="app.section === n.id ? 'page' : undefined"
        :class="cn('grid size-10 place-items-center rounded-xl text-muted-foreground transition-colors hover:bg-surface-2 hover:text-foreground', app.section === n.id && 'bg-surface-3 text-foreground')"
        @click="app.section = n.id"
      >
        <component :is="n.icon" class="size-5" />
      </button>
      <span v-if="app.tabs.length" class="font-mono text-[10px] text-muted-foreground" :title="`${app.tabs.length} sessioni aperte`">{{ app.tabs.length }}</span>
      <button
        class="mt-auto grid size-10 place-items-center rounded-xl text-muted-foreground hover:bg-surface-2 hover:text-foreground"
        title="Blocca (Ctrl+L)"
        aria-label="Blocca"
        @click="app.lock()"
      >
        <Lock class="size-5" />
      </button>
    </nav>
    <main class="relative min-w-0 flex-1">
      <VaultView v-show="app.section === 'vault'" />
      <!-- v-show: le sessioni restano vive cambiando sezione -->
      <ServersView v-if="app.section === 'servers'" />
      <TerminalsView v-show="app.section === 'terminals'" />
      <SettingsView v-if="app.section === 'settings'" />
      <div
        role="status"
        aria-live="polite"
        :class="cn('pointer-events-none absolute bottom-4 left-1/2 z-50 -translate-x-1/2 rounded-full border border-border bg-surface-3 px-4 py-1.5 text-[12px] shadow-lg transition-opacity', copyMsg ? 'opacity-100' : 'opacity-0')"
      >
        {{ copyMsg }}
      </div>
      <div class="pointer-events-none absolute right-4 bottom-4 z-40 flex flex-col items-end gap-2">
        <div
          v-if="app.notice"
          role="alert"
          class="pointer-events-auto flex max-w-md items-start gap-3 rounded-xl border border-warning/40 bg-surface-2 px-4 py-3 text-[13px] shadow-xl"
        >
          <span class="selectable min-w-0 flex-1 text-warning">{{ app.notice }}</span>
          <button class="text-muted-foreground hover:text-foreground" aria-label="Chiudi" @click="app.notice = ''">✕</button>
        </div>
        <JobsPopup />
        <div
          v-if="app.error"
          role="alert"
          class="pointer-events-auto flex max-w-md items-start gap-3 rounded-xl border border-danger/40 bg-surface-2 px-4 py-3 text-[13px] shadow-xl"
        >
          <span class="selectable min-w-0 flex-1 text-danger">{{ app.error }}</span>
          <button class="text-muted-foreground hover:text-foreground" aria-label="Chiudi" @click="app.error = ''">✕</button>
        </div>
      </div>
    </main>
  </div>
  </div>
</template>
