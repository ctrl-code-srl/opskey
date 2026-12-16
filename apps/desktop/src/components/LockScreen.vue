<script setup lang="ts">
import { KeyRound, Loader2 } from "lucide-vue-next";
import { nextTick, onMounted, ref } from "vue";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { useApp } from "@/stores/app";

const app = useApp();
const exists = ref<boolean | null>(null);
const password = ref("");
const confirm = ref("");
const busy = ref(false);
const error = ref("");
const input = ref<HTMLInputElement>();

onMounted(async () => {
  const s = await api.status();
  exists.value = s.exists;
  if (s.unlocked) return app.afterUnlock();
  await nextTick();
  input.value?.focus();
});

async function submit() {
  error.value = "";
  if (!exists.value) {
    if (password.value.length < 10) return (error.value = "Almeno 10 caratteri.");
    if (password.value !== confirm.value) return (error.value = "Le password non coincidono.");
  }
  busy.value = true;
  try {
    if (exists.value) {
      const skipped = await api.unlock(password.value);
      if (skipped.length) {
        app.notice = `Migrazione del vault: ${skipped.length === 1 ? "il contenuto di questo allegato non è stato migrato" : "il contenuto di questi allegati non è stato migrato"} (file mancante o illeggibile): ${skipped.join(", ")}. Gli originali restano nella cartella v1-backup del vault.`;
      }
    } else await api.create(password.value);
    password.value = confirm.value = "";
    await app.afterUnlock();
  } catch (e) {
    error.value = String(e);
    input.value?.select();
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="grid place-items-center">
    <form v-if="exists !== null" class="w-[360px] space-y-4 rounded-[var(--radius-card)] border border-border bg-card p-7" @submit.prevent="submit">
      <div class="flex items-center gap-3">
        <div class="grid size-10 place-items-center rounded-xl bg-lime-soft text-lime"><KeyRound class="size-5" /></div>
        <div>
          <h1 class="text-lg font-semibold">OpsKey</h1>
          <p class="text-[12px] text-muted-foreground">{{ exists ? "Vault bloccato" : "Crea il vault" }}</p>
        </div>
      </div>
      <p v-if="!exists" class="text-[12px] text-muted-foreground">
        La password principale cifra tutto il vault. Non è recuperabile: se la perdi, i dati sono persi.
      </p>
      <div>
        <label class="label" for="pw">Password principale</label>
        <input id="pw" ref="input" v-model="password" class="input" type="password" autocomplete="current-password" :disabled="busy" />
      </div>
      <div v-if="!exists">
        <label class="label" for="pw2">Ripeti la password</label>
        <input id="pw2" v-model="confirm" class="input" type="password" autocomplete="new-password" :disabled="busy" />
      </div>
      <p v-if="error" role="alert" class="text-[12px] text-danger">{{ error }}</p>
      <Button type="submit" class="w-full" :disabled="busy || !password">
        <Loader2 v-if="busy" class="animate-spin" />
        {{ exists ? "Sblocca" : "Crea vault" }}
      </Button>
    </form>
  </div>
</template>
