/** Conferma prima di inviare l'inventario di un server a un provider AI cloud. */
import { ask } from "@tauri-apps/plugin-dialog";

export const CLOUD_PROVIDERS = new Set(["anthropic", "openai", "claude_cli"]);

/** true se si può procedere: provider locale, oppure l'utente ha confermato l'elenco di cosa viene inviato. */
export async function confirmAiSend(provider: string, includeHosts: boolean, opts: { extra?: string[]; servers?: number } = {}): Promise<boolean> {
  if (!CLOUD_PROVIDERS.has(provider)) return true;
  const sent = ["nomi e versioni dei componenti", "porte in ascolto e nomi dei processi", "immagini e porte dei container", "servizi attivi e sistema operativo", ...(opts.extra ?? [])];
  if (includeHosts) sent.push("hostname e indirizzi IP");
  const n = opts.servers ?? 1;
  return ask(
    `Verranno inviati al provider cloud (${provider})${n > 1 ? `, per ciascuno dei ${n} server` : ""}:\n• ${sent.join("\n• ")}\n\nNessuna password, chiave, variabile d'ambiente o file di configurazione.${includeHosts ? "" : " Hostname e IP esclusi."}`,
    { title: n > 1 ? `Inviare l'inventario di ${n} server?` : "Inviare l'inventario del server?", kind: "warning", okLabel: "Invia", cancelLabel: "Annulla" },
  );
}

/** Conferma prima di inviare a un provider cloud dati oltre a messaggio, shell, OS e cartella (es. output del terminale). */
export async function confirmContextSend(provider: string, sent: string[]): Promise<boolean> {
  if (!CLOUD_PROVIDERS.has(provider) || !sent.length) return true;
  return ask(`Oltre al messaggio e alla conversazione, verranno inviati al provider cloud (${provider}):\n• ${sent.join("\n• ")}\n\nL'output del terminale può contenere segreti (password, token, chiavi): viene filtrato al meglio, ma il filtro può non riconoscerli tutti.`, {
    title: "Inviare il contesto aggiuntivo?",
    kind: "warning",
    okLabel: "Invia",
    cancelLabel: "Annulla",
  });
}
