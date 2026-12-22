/** Tastiera e controlli della barra dell'assistente sotto il terminale. Puro, senza Vue. */

import { CONTROL_CHARS } from "./chat.ts";

/** Ctrl+Shift+Space: apre la barra, la mette a fuoco se è aperta, la chiude se ci si è già dentro. */
export function barShortcut(open: boolean, inBar: boolean): "open" | "focus" | "close" {
  return !open ? "open" : inBar ? "close" : "focus";
}

/** Tasti nel campo: Invio invia, Shift+Invio va a capo (null = comportamento nativo), Esc torna al terminale. */
export function inputKey(e: { key: string; shiftKey: boolean; isComposing: boolean }): "send" | "leave" | null {
  if (e.isComposing) return null;
  if (e.key === "Escape") return "leave";
  return e.key === "Enter" && !e.shiftKey ? "send" : null;
}

/** false se il comando contiene a capo o altri caratteri di controllo: scritto nel terminale agirebbe da tasti. */
export const writable = (command: string) => !!command && !CONTROL_CHARS.test(command);
