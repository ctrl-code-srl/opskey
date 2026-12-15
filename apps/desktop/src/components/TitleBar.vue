<script setup lang="ts">
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Copy, Lock, Minus, Square, X } from "lucide-vue-next";
import { onBeforeUnmount, onMounted, ref } from "vue";
import logo from "@/assets/logo.svg";
import { useApp } from "@/stores/app";

/** Barra del titolo dell'app (la finestra non ha decorazioni di sistema). */
const app = useApp();
const win = getCurrentWindow();
const maximized = ref(false);
let unlisten: (() => void) | undefined;

const sync = async () => (maximized.value = await win.isMaximized());
onMounted(async () => {
  await sync();
  unlisten = await win.onResized(sync);
});
onBeforeUnmount(() => unlisten?.());

const btn = "grid h-full w-11 place-items-center text-muted-foreground transition-colors hover:bg-surface-3 hover:text-foreground";
</script>

<template>
  <!-- data-tauri-drag-region: trascina e doppio clic per ingrandire; solo sugli elementi che lo hanno -->
  <header class="flex h-9 shrink-0 items-center border-b border-border bg-background select-none" data-tauri-drag-region>
    <img :src="logo" alt="" class="pointer-events-none ml-3 size-4" />
    <span class="pointer-events-none ml-2 text-[12px] font-medium">termAdv</span>
    <span v-if="!app.unlocked" class="pointer-events-none ml-2 flex items-center gap-1 text-[11px] text-muted-foreground"><Lock class="size-3" /> bloccato</span>
    <div class="h-full flex-1" data-tauri-drag-region />
    <button :class="btn" aria-label="Riduci a icona" title="Riduci a icona" @click="win.minimize()"><Minus class="size-4" /></button>
    <button :class="btn" :aria-label="maximized ? 'Ripristina' : 'Ingrandisci'" :title="maximized ? 'Ripristina' : 'Ingrandisci'" @click="win.toggleMaximize()">
      <Copy v-if="maximized" class="size-3.5 -scale-x-100" /><Square v-else class="size-3.5" />
    </button>
    <button :class="[btn, 'hover:bg-[#e81123] hover:text-white']" aria-label="Chiudi" title="Chiudi" @click="win.close()"><X class="size-4" /></button>
  </header>
</template>
