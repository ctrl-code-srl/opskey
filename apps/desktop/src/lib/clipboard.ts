import { readText, writeText } from "@tauri-apps/plugin-clipboard-manager";

let timer: ReturnType<typeof setTimeout> | undefined;

/** Copia; se `clearAfter` > 0 svuota gli appunti dopo N secondi, solo se contengono ancora il valore. */
export async function copy(text: string, clearAfter = 0): Promise<void> {
  await writeText(text);
  clearTimeout(timer);
  if (clearAfter > 0) {
    timer = setTimeout(async () => {
      if ((await readText().catch(() => "")) === text) await writeText("");
    }, clearAfter * 1000);
  }
}
