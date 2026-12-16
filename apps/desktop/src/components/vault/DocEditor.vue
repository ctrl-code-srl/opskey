<script setup lang="ts">
import { EditorContent, useEditor } from "@tiptap/vue-3";
import {
  Bold, Code, Code2, FileCode, Heading1, Heading2, Heading3, Italic, Link, List, ListChecks, ListOrdered, Minus, Quote, Redo2, Strikethrough, Undo2,
} from "lucide-vue-next";
import { onBeforeUnmount, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { docExtensions } from "@/lib/markdown";

/** Editor WYSIWYG per i documenti; il valore resta Markdown e viene riscritto solo quando l'utente modifica. */
const model = defineModel<string>({ required: true });
const source = ref(false);
const linkUrl = ref<string | null>(null);
let emitted = model.value;

const editor = useEditor({
  extensions: docExtensions(),
  content: model.value,
  contentType: "markdown",
  editorProps: { attributes: { class: "prose-md min-h-[360px] p-4 outline-none" } },
  onUpdate: ({ editor }) => (model.value = emitted = editor.getMarkdown()),
});
onBeforeUnmount(() => editor.value?.destroy());

// valore cambiato da fuori (altra voce, modo sorgente): ricarica senza emettere, così non diventa "modificato"
watch(model, (md) => {
  if (md !== emitted) {
    emitted = md;
    editor.value?.commands.setContent(md, { contentType: "markdown", emitUpdate: false });
  }
});

const cmd = () => editor.value!.chain().focus();
const tools = [
  { icon: Bold, title: "Grassetto (Ctrl+B)", run: () => cmd().toggleBold().run(), on: "bold" },
  { icon: Italic, title: "Corsivo (Ctrl+I)", run: () => cmd().toggleItalic().run(), on: "italic" },
  { icon: Strikethrough, title: "Barrato", run: () => cmd().toggleStrike().run(), on: "strike" },
  { icon: Code, title: "Codice in linea", run: () => cmd().toggleCode().run(), on: "code" },
  { icon: Heading1, title: "Titolo 1", run: () => cmd().toggleHeading({ level: 1 }).run(), on: ["heading", { level: 1 }] },
  { icon: Heading2, title: "Titolo 2", run: () => cmd().toggleHeading({ level: 2 }).run(), on: ["heading", { level: 2 }] },
  { icon: Heading3, title: "Titolo 3", run: () => cmd().toggleHeading({ level: 3 }).run(), on: ["heading", { level: 3 }] },
  { icon: List, title: "Elenco puntato", run: () => cmd().toggleBulletList().run(), on: "bulletList" },
  { icon: ListOrdered, title: "Elenco numerato", run: () => cmd().toggleOrderedList().run(), on: "orderedList" },
  { icon: ListChecks, title: "Lista di attività", run: () => cmd().toggleTaskList().run(), on: "taskList" },
  { icon: Quote, title: "Citazione", run: () => cmd().toggleBlockquote().run(), on: "blockquote" },
  { icon: Code2, title: "Blocco di codice", run: () => cmd().toggleCodeBlock().run(), on: "codeBlock" },
  { icon: Minus, title: "Linea orizzontale", run: () => cmd().setHorizontalRule().run(), on: "horizontalRule" },
] as const;
const active = (on: (typeof tools)[number]["on"]) =>
  !!editor.value && (typeof on === "string" ? editor.value.isActive(on) : editor.value.isActive(on[0], on[1]));

function toggleLink() {
  linkUrl.value = linkUrl.value === null ? (editor.value?.getAttributes("link").href ?? "") : null;
}
function applyLink() {
  const url = linkUrl.value?.trim();
  if (url) cmd().extendMarkRange("link").setLink({ href: url }).run();
  else cmd().extendMarkRange("link").unsetLink().run();
  linkUrl.value = null;
}
</script>

<template>
  <div class="overflow-hidden rounded-[var(--radius-control)] border border-border bg-surface-1">
    <div class="flex flex-wrap items-center gap-0.5 border-b border-border bg-surface-2 px-1.5 py-1">
      <template v-if="!source && editor">
        <Button
          v-for="t in tools"
          :key="t.title"
          type="button"
          variant="ghost"
          size="icon-xs"
          :title="t.title"
          :aria-label="t.title"
          :aria-pressed="active(t.on)"
          :class="{ 'bg-surface-3 text-foreground': active(t.on) }"
          @click="t.run"
        >
          <component :is="t.icon" />
        </Button>
        <Button type="button" variant="ghost" size="icon-xs" title="Link" aria-label="Link" :class="{ 'bg-surface-3 text-foreground': editor.isActive('link') }" @click="toggleLink"><Link /></Button>
        <span class="mx-1 h-4 w-px bg-border" />
        <Button type="button" variant="ghost" size="icon-xs" title="Annulla (Ctrl+Z)" aria-label="Annulla" :disabled="!editor.can().undo()" @click="cmd().undo().run()"><Undo2 /></Button>
        <Button type="button" variant="ghost" size="icon-xs" title="Ripeti (Ctrl+Y)" aria-label="Ripeti" :disabled="!editor.can().redo()" @click="cmd().redo().run()"><Redo2 /></Button>
      </template>
      <Button type="button" variant="ghost" size="sm" class="ml-auto" :class="{ 'bg-surface-3 text-foreground': source }" title="Modifica il Markdown grezzo" @click="source = !source; linkUrl = null">
        <FileCode /> Sorgente
      </Button>
      <div v-if="linkUrl !== null && !source" class="flex w-full items-center gap-1 pt-1">
        <!-- Invio non deve inviare il form della voce -->
        <input v-model="linkUrl" class="input h-7 flex-1 text-[12px]" placeholder="https://… (vuoto per rimuovere)" aria-label="Indirizzo del link" autofocus @keydown.enter.prevent="applyLink" @keydown.esc.prevent="linkUrl = null" />
        <Button type="button" size="sm" @click="applyLink">Applica</Button>
      </div>
    </div>
    <textarea v-if="source" v-model="model" class="input min-h-[360px] rounded-none border-0 font-mono text-[13px]" rows="18" spellcheck="false" />
    <EditorContent v-else :editor="editor" class="selectable" />
  </div>
</template>

<style>
.prose-md ul[data-type="taskList"] { list-style: none; padding-left: 0.2em; }
.prose-md ul[data-type="taskList"] li { display: flex; gap: 0.5em; align-items: baseline; }
.prose-md ul[data-type="taskList"] li > div { flex: 1; }
.prose-md ul[data-type="taskList"] input { accent-color: var(--lime); }
.prose-md hr.ProseMirror-selectednode { outline: 2px solid var(--lime); }
</style>
