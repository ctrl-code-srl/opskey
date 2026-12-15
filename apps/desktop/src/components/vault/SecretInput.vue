<script setup lang="ts">
import { Copy, Eye, EyeOff, Wand2 } from "lucide-vue-next";
import { ref } from "vue";
import { Button } from "@/components/ui/button";
import { copy } from "@/lib/clipboard";
import { useApp } from "@/stores/app";
import Generator from "./Generator.vue";

/** Campo con valore nascosto: mostra, copia (con svuotamento appunti) e generatore. */
const model = defineModel<string>({ required: true });
defineProps<{ id?: string; secret?: boolean; generate?: boolean; placeholder?: string; mono?: boolean }>();
const app = useApp();
const shown = ref(false);
const gen = ref(false);
</script>

<template>
  <div class="flex items-center gap-1">
    <input
      :id="id"
      v-model="model"
      :type="secret && !shown ? 'password' : 'text'"
      :class="['input min-w-0', mono && 'font-mono']"
      :placeholder="placeholder"
      autocomplete="off"
      spellcheck="false"
    />
    <Button v-if="secret" type="button" variant="ghost" size="icon-sm" :title="shown ? 'Nascondi' : 'Mostra'" @click="shown = !shown">
      <EyeOff v-if="shown" /><Eye v-else />
    </Button>
    <Button
      type="button"
      variant="ghost"
      size="icon-sm"
      title="Copia"
      :disabled="!model"
      @click="copy(model, secret ? app.settings.clipboard_clear_seconds : 0)"
    >
      <Copy />
    </Button>
    <Button v-if="generate" type="button" variant="ghost" size="icon-sm" title="Genera" @click="gen = true"><Wand2 /></Button>
    <Generator v-if="generate" v-model:open="gen" selectable @use="(v) => (model = v)" />
  </div>
</template>
