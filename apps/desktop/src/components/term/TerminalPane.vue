<script setup lang="ts">
import { Channel } from "@tauri-apps/api/core";
import { FitAddon } from "@xterm/addon-fit";
import { readText } from "@tauri-apps/plugin-clipboard-manager";
import { Terminal } from "@xterm/xterm";
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { api } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { type Tab, useApp } from "@/stores/app";

/** Un terminale xterm collegato a una shell locale o a una sessione SSH. */
const props = defineProps<{ tab: Tab; visible: boolean; focused: boolean }>();
const app = useApp();
const el = ref<HTMLDivElement>();
let term: Terminal | undefined;
let fit: FitAddon | undefined;
let sid: string | undefined;
let ro: ResizeObserver | undefined;
const SNAPSHOT_LINES = 400; // la chat ne tiene poi al massimo 200 (tailText)

function css(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

onMounted(async () => {
  term = new Terminal({
    fontFamily: css("--font-mono") || "Consolas, monospace",
    fontSize: app.termFontSize,
    cursorBlink: true,
    scrollback: 10000,
    allowProposedApi: false,
    theme: { background: css("--surface-1"), foreground: css("--foreground"), cursor: css("--lime"), selectionBackground: "rgba(91,140,255,0.35)" },
  });
  fit = new FitAddon();
  term.loadAddon(fit);
  term.open(el.value!);
  fit.fit();
  // Ctrl+Shift+C / Ctrl+Shift+V come in VS Code; Ctrl+C resta al processo
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown" || !e.ctrlKey || e.altKey) return true;
    // zoom: "+" e "=" coprono tastiera italiana, US e tastierino numerico
    const zoom = e.key === "+" || e.key === "=" ? 1 : e.key === "-" ? -1 : e.key === "0" ? null : undefined;
    if (zoom !== undefined) {
      e.preventDefault();
      app.zoomTerminal(zoom);
      return false;
    }
    if (!e.shiftKey) return true;
    if (e.code === "KeyD") {
      e.preventDefault();
      app.duplicateTab(props.tab.id);
      return false;
    }
    if (e.code === "KeyC" && term!.hasSelection()) {
      copy(term!.getSelection());
      return false;
    }
    if (e.code === "KeyV") {
      readText()
        .then((t) => t && term!.paste(t))
        .catch(() => {});
      return false;
    }
    return true;
  });

  const onData = new Channel<ArrayBuffer>();
  onData.onmessage = (buf) => term?.write(new Uint8Array(buf));
  try {
    term.write(props.tab.kind === "ssh" ? "\x1b[2mconnessione in corso…\x1b[0m\r\n" : "");
    sid = props.tab.kind === "ssh" ? await api.termOpenSsh(props.tab.target, term.cols, term.rows, onData) : await api.termOpenLocal(props.tab.target, term.cols, term.rows, onData);
  } catch (e) {
    term.write(`\r\n\x1b[31m${String(e)}\x1b[0m\r\n`);
    return;
  }
  app.sessions[props.tab.id] = sid;
  app.termSnapshot[props.tab.id] = () => {
    const b = term!.buffer.active; // testo già reso: niente sequenze ANSI
    const lines: string[] = [];
    for (let i = Math.max(0, b.length - SNAPSHOT_LINES); i < b.length; i++) lines.push(b.getLine(i)?.translateToString(true) ?? "");
    return lines.join("\n");
  };
  term.onData((d) => sid && api.termWrite(sid, d).catch(() => {}));
  term.onResize(({ cols, rows }) => sid && api.termResize(sid, cols, rows).catch(() => {}));
  ro = new ResizeObserver(() => props.visible && fit?.fit());
  ro.observe(el.value!);
  if (props.focused) term.focus();
});

watch(
  () => app.focusTick,
  () => props.focused && term?.focus(),
);

watch(
  () => [props.visible, props.focused],
  ([v, f]) => {
    if (!v) return;
    requestAnimationFrame(() => {
      fit?.fit();
      if (f) term?.focus();
    });
  },
);

watch(
  () => app.termFontSize,
  (size) => {
    if (!term) return;
    term.options.fontSize = size;
    if (props.visible) fit?.fit();
  },
);

onBeforeUnmount(() => {
  ro?.disconnect();
  delete app.sessions[props.tab.id];
  delete app.termSnapshot[props.tab.id];
  if (sid) api.termClose(sid).catch(() => {});
  term?.dispose();
});
</script>

<template>
  <div ref="el" class="h-full w-full bg-surface-1 p-2" />
</template>
