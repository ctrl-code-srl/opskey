<script setup lang="ts">
import { Copy, RefreshCw } from "lucide-vue-next";
import { computed, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import Modal from "@/components/ui/Modal.vue";
import { copy } from "@/lib/clipboard";
import { type Charset, entropyBits, passphrase, password, token } from "@/lib/generate";
import { cn } from "@/lib/utils";
import { useApp } from "@/stores/app";

const open = defineModel<boolean>("open", { required: true });
const props = defineProps<{ selectable?: boolean }>();
const emit = defineEmits<{ use: [value: string] }>();
const app = useApp();

const mode = ref<"password" | "passphrase" | "token">("password");
const length = ref(24);
const sets = ref<Charset[]>(["lower", "upper", "digits", "symbols"]);
const words = ref(5);
const bytes = ref(32);
const format = ref<"hex" | "base64url">("base64url");
const value = ref("");
const err = ref("");

function regen() {
  try {
    err.value = "";
    value.value =
      mode.value === "password" ? password(length.value, sets.value) : mode.value === "passphrase" ? passphrase(words.value) : token(bytes.value, format.value);
  } catch (e) {
    err.value = (e as Error).message;
    value.value = "";
  }
}
watch([mode, length, sets, words, bytes, format, open], () => open.value && regen(), { deep: true, immediate: true });

const bits = computed(() =>
  mode.value === "password" ? entropyBits(length.value, sets.value) : mode.value === "passphrase" ? Math.floor(words.value * 3 * Math.log2(65)) : bytes.value * 8,
);
const SETS: { id: Charset; label: string }[] = [
  { id: "lower", label: "a-z" },
  { id: "upper", label: "A-Z" },
  { id: "digits", label: "0-9" },
  { id: "symbols", label: "!#$" },
];
</script>

<template>
  <Modal v-model:open="open" title="Generatore" description="Password, passphrase e token casuali generati sul dispositivo.">
    <div class="space-y-4">
      <div class="flex rounded-full bg-surface-1 p-0.5" role="radiogroup" aria-label="Tipo">
        <button
          v-for="m in ['password', 'passphrase', 'token'] as const"
          :key="m"
          role="radio"
          :aria-checked="mode === m"
          :class="cn('h-7 flex-1 rounded-full text-[13px] capitalize text-muted-foreground', mode === m && 'bg-surface-3 text-foreground')"
          @click="mode = m"
        >
          {{ m }}
        </button>
      </div>
      <div class="flex items-center gap-2 rounded-[var(--radius-control)] border border-border-strong bg-surface-1 p-2">
        <code class="selectable min-w-0 flex-1 font-mono text-[13px] break-all">{{ value || err }}</code>
        <Button variant="ghost" size="icon-sm" title="Rigenera" @click="regen"><RefreshCw /></Button>
        <Button variant="ghost" size="icon-sm" title="Copia" :disabled="!value" @click="copy(value, app.settings.clipboard_clear_seconds)"><Copy /></Button>
      </div>
      <p class="text-[12px] text-muted-foreground">
        Robustezza ≈ <span :class="bits >= 100 ? 'text-ok' : bits >= 70 ? 'text-warning' : 'text-danger'">{{ bits }} bit</span>
      </p>
      <template v-if="mode === 'password'">
        <div>
          <label class="label" for="g-len">Lunghezza: {{ length }}</label>
          <input id="g-len" v-model.number="length" type="range" min="8" max="128" class="w-full accent-[var(--lime)]" />
        </div>
        <div class="flex gap-2">
          <label v-for="s in SETS" :key="s.id" class="flex items-center gap-1.5 text-[13px]">
            <input v-model="sets" type="checkbox" :value="s.id" class="accent-[var(--lime)]" /> {{ s.label }}
          </label>
        </div>
      </template>
      <div v-else-if="mode === 'passphrase'">
        <label class="label" for="g-w">Parole: {{ words }}</label>
        <input id="g-w" v-model.number="words" type="range" min="3" max="12" class="w-full accent-[var(--lime)]" />
      </div>
      <template v-else>
        <div>
          <label class="label" for="g-b">Byte: {{ bytes }}</label>
          <input id="g-b" v-model.number="bytes" type="range" min="16" max="128" step="8" class="w-full accent-[var(--lime)]" />
        </div>
        <div class="flex gap-3 text-[13px]">
          <label class="flex items-center gap-1.5"><input v-model="format" type="radio" value="base64url" class="accent-[var(--lime)]" /> base64url</label>
          <label class="flex items-center gap-1.5"><input v-model="format" type="radio" value="hex" class="accent-[var(--lime)]" /> hex</label>
        </div>
      </template>
      <div v-if="props.selectable" class="flex justify-end">
        <Button :disabled="!value" @click="emit('use', value); open = false">Usa questo valore</Button>
      </div>
    </div>
  </Modal>
</template>
