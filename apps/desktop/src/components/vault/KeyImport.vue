<script setup lang="ts">
import { homeDir, join } from "@tauri-apps/api/path";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { FileKey } from "lucide-vue-next";
import { ref } from "vue";
import { Button } from "@/components/ui/button";
import { api, type SshKey } from "@/lib/api";

/** Importa una chiave privata dal PC (di default da ~/.ssh); chiede la passphrase se la chiave è cifrata. */
const emit = defineEmits<{ imported: [key: SshKey, fileName: string] }>();
const path = ref("");
const passphrase = ref("");
const needPass = ref(false);
const err = ref("");

async function pick() {
  const ssh = await join(await homeDir(), ".ssh").catch(() => undefined);
  const p = await openDialog({ multiple: false, directory: false, defaultPath: ssh, title: "Chiave privata SSH" });
  if (!p) return;
  path.value = p;
  passphrase.value = "";
  needPass.value = false;
  await read();
}

async function read() {
  err.value = "";
  try {
    const key = await api.keyRead(path.value, passphrase.value);
    emit("imported", key, path.value.split(/[\\/]/).pop() ?? "chiave");
    path.value = passphrase.value = "";
    needPass.value = false;
  } catch (e) {
    const msg = String(e);
    // chiave cifrata letta senza passphrase: la chiediamo invece di mostrare l'errore
    if (!needPass.value && !passphrase.value && msg.includes("passphrase")) needPass.value = true;
    else err.value = msg;
  }
}
</script>

<template>
  <div class="space-y-2">
    <Button type="button" variant="secondary" size="sm" @click="pick"><FileKey /> Importa da file…</Button>
    <form v-if="needPass" class="flex items-center gap-2" @submit.prevent="read">
      <input v-model="passphrase" class="input" type="password" placeholder="Passphrase della chiave" aria-label="Passphrase della chiave" autofocus />
      <Button type="submit" size="sm" :disabled="!passphrase">Sblocca</Button>
    </form>
    <p v-if="err" role="alert" class="selectable text-[12px] text-danger">{{ err }}</p>
  </div>
</template>
