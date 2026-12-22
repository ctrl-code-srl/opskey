import { invoke } from "@tauri-apps/api/core";
import { ref } from "vue";

/** Ultima copia riuscita, per la conferma visiva in `App.vue`. */
export const copied = ref<{ msg: string; at: number } | null>(null);

/** Copia; se `clearAfter` > 0 il backend svuota gli appunti dopo N secondi, a blocco o a chiusura, solo se contengono ancora il valore. */
export async function copy(text: string, clearAfter = 0): Promise<void> {
  await invoke("clipboard_copy", { text, clearAfter });
  copied.value = { msg: clearAfter > 0 ? `Copiato: gli appunti si svuotano tra ${clearAfter} s` : "Copiato negli appunti", at: Date.now() };
}
