<script setup lang="ts">
import { Check, Copy } from "lucide-vue-next";
import { computed, onUnmounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { api, type TotpCode } from "@/lib/api";
import { copy } from "@/lib/clipboard";
import { expiresAt, groupCode, isStale } from "@/lib/totp";
import { useApp } from "@/stores/app";

/** Codice 2FA corrente: lo chiede al backend solo quando scade, il conto alla rovescia è locale. */
const props = defineProps<{ id: string; label: string }>();
const app = useApp();
const current = ref<(TotpCode & { until: number }) | null>(null);
const failed = ref("");
const now = ref(Date.now());
const copied = ref(false);
const left = computed(() => (current.value ? Math.min(current.value.period, Math.max(0, Math.ceil((current.value.until - now.value) / 1000))) : 0));

let loading = false;
async function load() {
  if (loading) return;
  loading = true;
  const id = props.id;
  const asked = Date.now();
  try {
    const c = await api.totpCode(id);
    if (id === props.id) current.value = { ...c, until: expiresAt(asked, c.seconds_left) };
  } catch (e) {
    // niente nuovi tentativi: l'errore resta finché non si riapre la voce
    if (id === props.id) {
      current.value = null;
      failed.value = String(e);
    }
  } finally {
    loading = false;
  }
  if (id !== props.id) load();
}
watch(
  () => props.id,
  () => {
    current.value = null;
    failed.value = "";
    copied.value = false;
    load();
  },
  { immediate: true },
);

const timer = setInterval(() => {
  now.value = Date.now();
  if (current.value && isStale(current.value.until, current.value.period, now.value)) {
    copied.value = false;
    load();
  }
}, 500);
onUnmounted(() => clearInterval(timer));

async function copyCode() {
  if (!current.value) return;
  if (await app.run(copy(current.value.code, app.settings.clipboard_clear_seconds).then(() => true))) copied.value = true;
}
</script>

<template>
  <div class="rounded-lg border border-border px-3 py-2">
    <div class="text-[11px] text-muted-foreground">{{ label }}</div>
    <p v-if="failed" role="alert" class="text-[12px] text-danger">Codice non disponibile: {{ failed }}</p>
    <div v-else class="flex items-center gap-3">
      <span class="font-mono text-2xl tracking-wider tabular-nums">{{ current ? groupCode(current.code) : "··· ···" }}</span>
      <Button type="button" size="sm" variant="secondary" :disabled="!current" :aria-label="`Copia il codice di ${label}`" @click="copyCode">
        <Check v-if="copied" /><Copy v-else /> {{ copied ? "Copiato" : "Copia" }}
      </Button>
      <!-- role=timer: leggibile a richiesta, non annunciato a ogni secondo -->
      <span v-if="current" role="timer" :aria-label="`Il codice scade fra ${left} secondi`" :class="['text-[12px] tabular-nums', left <= 5 ? 'text-warning' : 'text-muted-foreground']">{{ left }} s</span>
      <span class="sr-only" role="status">{{ copied ? "Codice copiato" : "" }}</span>
    </div>
    <div v-if="current" class="mt-1.5 h-1 overflow-hidden rounded bg-surface-3" aria-hidden="true">
      <div :class="['h-full', left <= 5 ? 'bg-warning' : 'bg-lime']" :style="{ width: `${(left / current.period) * 100}%` }" />
    </div>
  </div>
</template>
