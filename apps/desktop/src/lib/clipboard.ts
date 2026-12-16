import { invoke } from "@tauri-apps/api/core";

/** Copia; se `clearAfter` > 0 il backend svuota gli appunti dopo N secondi, a blocco o a chiusura, solo se contengono ancora il valore. */
export function copy(text: string, clearAfter = 0): Promise<void> {
  return invoke("clipboard_copy", { text, clearAfter });
}
