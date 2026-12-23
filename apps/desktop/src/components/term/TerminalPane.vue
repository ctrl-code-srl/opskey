<script setup lang="ts">
import { Channel } from "@tauri-apps/api/core";
import { FitAddon } from "@xterm/addon-fit";
import { readText } from "@tauri-apps/plugin-clipboard-manager";
import { Terminal } from "@xterm/xterm";
import { ClipboardPaste, Copy, PanelTopClose, PanelTopOpen, PanelRightClose, PanelRightOpen, Sparkles, X } from "lucide-vue-next";
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { barShortcut } from "@/lib/assistBar";
import { copy } from "@/lib/clipboard";
import { clampDock, DOCK_MIN, dockMax, followScript, parseOsc7 } from "@/lib/sftpDock";
import { type Tab, useApp } from "@/stores/app";
import AssistantBar from "./AssistantBar.vue";
import ServerNav from "./ServerNav.vue";
import SftpPane from "./SftpPane.vue";

/**
 * Un terminale xterm collegato a una shell locale o a una sessione SSH. Se la scheda ha già una
 * sessione (`app.sessions`) si ricollega a quella invece di aprirne una nuova: così la scheda passa
 * fra la finestra principale e una staccata (`detached`) senza ricominciare.
 */
const props = defineProps<{ tab: Tab; visible: boolean; focused: boolean; detached?: boolean }>();
const emit = defineEmits<{ reattach: [] }>();
const app = useApp();
const el = ref<HTMLDivElement>();
// barra del server solo per le sessioni SSH
const server = computed(() => (props.tab.kind === "ssh" ? app.items.find((i) => i.id === props.tab.target) : undefined));
let term: Terminal | undefined;
let fit: FitAddon | undefined;
let sid: string | undefined;
let ro: ResizeObserver | undefined;
const SNAPSHOT_LINES = 400; // la chat ne tiene poi al massimo 200 (tailText)

// colonna SFTP (solo schede SSH): sessione SFTP propria, come la scheda, chiusa insieme alla colonna
const body = ref<HTMLDivElement>();
const sftpOpen = ref(false);
const total = ref(0);
const width = computed(() => clampDock(app.sftpWidth, total.value));
let bodyRo: ResizeObserver | undefined;
let gone = false;

function toggleSftp() {
  if (props.tab.kind !== "ssh") return;
  sftpOpen.value = !sftpOpen.value;
  if (!sftpOpen.value) nextTick(() => term?.focus());
}
function onKey(e: KeyboardEvent) {
  if (!e.ctrlKey || !e.shiftKey || e.altKey || (e.code !== "KeyE" && e.code !== "Space")) return;
  e.preventDefault();
  if (e.code === "KeyE") return toggleSftp();
  const action = barShortcut(app.assistBar, !!barBox.value?.contains(document.activeElement));
  if (action === "focus") bar.value?.focus();
  else toggleBar();
}

// barra dell'assistente rapido: visibilità globale, stato (richiesta e risposta) per scheda
const barBox = ref<HTMLDivElement>();
const bar = ref<InstanceType<typeof AssistantBar>>();
function toggleBar() {
  app.assistBar = !app.assistBar;
  nextTick(() => (app.assistBar ? bar.value?.focus() : term?.focus()));
}
async function writeFromBar(data: string) {
  if (!sid) return void app.run(Promise.reject(new Error("terminale non connesso")));
  await app.run(api.termWrite(sid, data));
  term?.focus();
}

const hasSelection = ref(false);
function copySelection() {
  if (term?.hasSelection()) app.run(copy(term.getSelection()));
  term?.focus();
}
function paste() {
  readText()
    .then((t) => t && term?.paste(t))
    .catch(() => {});
  term?.focus();
}

// cartella della shell (OSC 7); `followChoice` null = segue solo se la shell la emette già da sola
const cwd = ref<string>();
const followChoice = ref<boolean | null>(null);
const following = computed(() => followChoice.value ?? cwd.value !== undefined);
const followNote = ref("");
function setFollow(e: Event) {
  const box = e.target as HTMLInputElement;
  followNote.value = "";
  if (box.checked && cwd.value === undefined) {
    // in un programma a schermo intero (vim, less, top) la riga finirebbe dentro il programma
    if (!term || !sid || term.buffer.active.type === "alternate") {
      followNote.value = "Torna al prompt della shell e riprova.";
      box.checked = false;
      return;
    }
    api.termWrite(sid, followScript(term.buffer.active.cursorX, term.cols)).catch(() => {});
    followNote.value = "Funziona con bash e zsh.";
  }
  followChoice.value = box.checked;
}

// divisore: la colonna è a destra, quindi trascinando a sinistra si allarga
let drag: { x: number; width: number } | null = null;
function sepDown(e: PointerEvent) {
  drag = { x: e.clientX, width: width.value };
  (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
}
function sepMove(e: PointerEvent) {
  if (drag) app.sftpWidth = clampDock(drag.width + drag.x - e.clientX, total.value);
}
function sepKey(e: KeyboardEvent) {
  const to = { ArrowLeft: width.value + 24, ArrowRight: width.value - 24, Home: DOCK_MIN, End: dockMax(total.value) }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  app.sftpWidth = clampDock(to, total.value);
}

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
  term.onSelectionChange(() => (hasSelection.value = !!term?.hasSelection()));
  bodyRo = new ResizeObserver(([r]) => r!.contentRect.width && (total.value = r!.contentRect.width));
  bodyRo.observe(body.value!);
  term.parser.registerOscHandler(7, (data) => {
    const path = parseOsc7(data);
    if (path) {
      cwd.value = path;
      followNote.value = "";
    }
    return true;
  });
  // il font mono si carica dopo il primo fit: senza rifarlo le righe calcolate sforano in basso
  document.fonts.ready.then(() => props.visible && fit?.fit());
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
    // gestita da onKey sul riquadro: qui si evita solo che arrivi alla shell
    if (e.code === "Space" || (e.code === "KeyE" && props.tab.kind === "ssh")) return false;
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
      e.preventDefault(); // senza, segue anche l'evento paste nativo e il testo arriva due volte
      paste();
      return false;
    }
    return true;
  });

  const existing = app.sessions[props.tab.id];
  // la coda rimandata all'attach contiene anche domande al terminale (ESC[6n, ESC[c, OSC 11;?): le risposte
  // di xterm non devono arrivare alla shell. Il primo messaggio dopo l'attach è sempre la coda, anche vuota.
  let replaying = !!existing;
  const onData = new Channel<ArrayBuffer>();
  onData.onmessage = (buf) => {
    if (!replaying) return void term?.write(new Uint8Array(buf));
    term?.write(new Uint8Array(buf), () => (replaying = false));
  };
  if (app.ended[props.tab.id]) return void term.write("\r\n\x1b[2m[processo terminato]\x1b[0m\r\n");
  // riaggancio a vault bloccato (finestra staccata chiusa): il backend rifiuta l'attach, si aspetta lo sblocco
  if (existing && !app.unlocked) {
    await new Promise<void>((done) => {
      const stop = watch(() => app.unlocked, (v) => v && (stop(), done()));
    });
    if (gone) return;
  }
  try {
    if (existing) {
      // il primo messaggio è l'uscita recente della sessione: ridisegna lo schermo
      await api.termAttach(existing, onData);
      sid = existing;
    } else {
      term.write(props.tab.kind === "ssh" ? "\x1b[2mconnessione in corso…\x1b[0m\r\n" : "");
      sid = props.tab.kind === "ssh" ? await api.termOpenSsh(props.tab.target, term.cols, term.rows, onData) : await api.termOpenLocal(props.tab.target, term.cols, term.rows, onData, props.tab.kube);
    }
  } catch (e) {
    term.write(`\r\n\x1b[31m${String(e)}\x1b[0m\r\n`);
    return;
  }
  // scheda chiusa mentre si collegava: la sessione non deve restare orfana (se staccata la tiene l'altra finestra)
  if (gone) return void (keep() || api.termClose(sid!).catch(() => {}));
  app.sessions[props.tab.id] = sid;
  // i fit fatti mentre la sessione si apriva (font caricato, scheda mostrata) non sono arrivati alla shell:
  // senza questo la shell resta alla dimensione iniziale e il testo si sovrappone finché non si ridimensiona
  if (props.visible) {
    fit?.fit();
    api.termResize(sid, term.cols, term.rows).catch(() => {}); // da nascosto sarebbe 80x24, non la misura vera
  }
  app.termSnapshot[props.tab.id] = () => {
    const b = term!.buffer.active; // testo già reso: niente sequenze ANSI
    const lines: string[] = [];
    for (let i = Math.max(0, b.length - SNAPSHOT_LINES); i < b.length; i++) lines.push(b.getLine(i)?.translateToString(true) ?? "");
    return lines.join("\n");
  };
  term.onData((d) => sid && !replaying && api.termWrite(sid, d).catch(() => {}));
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
      // chi ha cliccato nella barra di un riquadro non attivo deve restarci
      if (f && !barBox.value?.contains(document.activeElement)) term?.focus();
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

// smontato perché la scheda cambia finestra: la sessione resta aperta
const keep = () => props.detached || !!app.detached[props.tab.id];

onBeforeUnmount(() => {
  gone = true;
  ro?.disconnect();
  bodyRo?.disconnect();
  delete app.termSnapshot[props.tab.id];
  if (!keep()) {
    delete app.sessions[props.tab.id];
    if (sid) api.termClose(sid).catch(() => {});
  }
  term?.dispose();
  term = undefined; // il canale può ricevere ancora qualche byte prima che il backend lo sostituisca
});
</script>

<template>
  <div class="flex h-full min-w-0 flex-col" @keydown="onKey">
    <header class="flex flex-wrap items-center gap-2 border-b border-border px-3 py-1.5">
      <h2 class="min-w-0 flex-1 truncate text-[13px] font-semibold">{{ server?.title ?? tab.title }}</h2>
      <ServerNav v-if="server && !detached" :id="server.id" :title="server.title" current="ssh" />
      <Button size="icon-sm" variant="ghost" :disabled="!hasSelection" title="Copia la selezione (Ctrl+Shift+C)" aria-label="Copia la selezione" @click="copySelection"><Copy /></Button>
      <Button size="icon-sm" variant="ghost" title="Incolla (Ctrl+Shift+V)" aria-label="Incolla" @click="paste"><ClipboardPaste /></Button>
      <Button
        size="icon-sm"
        :variant="app.assistBar ? 'secondary' : 'ghost'"
        :title="`${app.assistBar ? 'Nascondi' : 'Mostra'} la barra dell'assistente (Ctrl+Shift+Space)`"
        aria-label="Barra dell'assistente"
        :aria-pressed="app.assistBar"
        @click="toggleBar"
      >
        <Sparkles />
      </Button>
      <Button
        v-if="tab.kind === 'ssh'"
        size="icon-sm"
        :variant="sftpOpen ? 'secondary' : 'ghost'"
        :title="`${sftpOpen ? 'Chiudi' : 'Apri'} la colonna SFTP (Ctrl+Shift+E)`"
        aria-label="Colonna SFTP"
        :aria-pressed="sftpOpen"
        @click="toggleSftp"
      >
        <PanelRightClose v-if="sftpOpen" /><PanelRightOpen v-else />
      </Button>
      <Button v-if="detached" size="icon-sm" variant="ghost" title="Riaggancia alla finestra principale" aria-label="Riaggancia alla finestra principale" @click="emit('reattach')"><PanelTopClose /></Button>
      <Button
        v-else-if="app.sessions[tab.id] && !app.ended[tab.id]"
        size="icon-sm"
        variant="ghost"
        title="Stacca in una finestra"
        aria-label="Stacca in una finestra"
        @click="app.detachTab(tab.id)"
      >
        <PanelTopOpen />
      </Button>
    </header>
    <div ref="body" class="flex min-h-0 flex-1">
      <!-- padding sul contenitore esterno: FitAddon misura il genitore di xterm compreso il suo padding e taglierebbe l'ultima riga -->
      <div class="flex min-h-0 min-w-0 flex-1 flex-col">
        <div class="min-h-24 flex-1 overflow-hidden bg-surface-1 p-2">
          <div ref="el" class="h-full w-full" />
        </div>
        <div v-show="app.assistBar" ref="barBox">
          <AssistantBar ref="bar" :shell="tab.kind === 'ssh' ? 'ssh' : tab.target" @write="writeFromBar" @leave="term?.focus()" />
        </div>
      </div>
      <template v-if="sftpOpen">
        <div
          role="separator"
          tabindex="0"
          aria-orientation="vertical"
          aria-label="Ridimensiona la colonna SFTP"
          :aria-valuenow="width"
          :aria-valuemin="Math.min(DOCK_MIN, dockMax(total))"
          :aria-valuemax="dockMax(total)"
          class="w-1.5 shrink-0 cursor-col-resize touch-none border-l border-border outline-none hover:bg-blue/40 focus-visible:bg-blue"
          @pointerdown.prevent="sepDown"
          @pointermove="sepMove"
          @pointerup="drag = null"
          @pointercancel="drag = null"
          @keydown="sepKey"
        />
        <aside class="flex min-w-0 shrink-0 flex-col" :style="{ width: `${width}px` }" aria-label="File del server (SFTP)">
          <div class="flex items-center gap-2 border-b border-border px-2 py-1 text-[12px]">
            <label class="flex shrink-0 items-center gap-1.5" title="La colonna va nella cartella del terminale. Se la shell non la comunica, invia al prompt una riga di configurazione per bash o zsh, valida per questa sessione.">
              <input type="checkbox" :checked="following" @change="setFollow" /> Segui il terminale
            </label>
            <span class="min-w-0 flex-1 truncate text-muted-foreground" role="status" :title="followNote">{{ followNote }}</span>
            <Button variant="ghost" size="icon-xs" title="Chiudi" aria-label="Chiudi la colonna SFTP" @click="toggleSftp"><X /></Button>
          </div>
          <SftpPane class="min-h-0 flex-1" :tab="tab" :follow="following ? cwd : undefined" />
        </aside>
      </template>
    </div>
  </div>
</template>
