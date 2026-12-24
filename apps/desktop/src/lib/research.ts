/** Approfondimenti AI della sessione (solo in memoria, mai nel vault) e testo della conferma. */
import { reactive } from "vue";
import type { ComponentResearch, ResearchInput } from "./api.ts";

/** Ultima risposta per componente, chiave `researchKey`; si svuota al blocco del vault. */
export const researched = reactive(new Map<string, ComponentResearch>());

/** La versione fa parte della chiave: dopo un aggiornamento la risposta vecchia non vale più. */
export const researchKey = (itemId: string, componentId: string, version: string) => `${itemId}/${componentId}/${version}`;

const LABELS: Record<keyof ResearchInput, string> = {
  name: "nome",
  product: "prodotto",
  version: "versione",
  branch: "ramo",
  provenance: "provenienza",
  distribution: "distribuzione",
  release: "release",
  support_state: "stato del supporto",
  support_until: "supporto fino al",
  latest_in_branch: "ultima versione del ramo",
  latest_branch: "ultimo ramo",
  cve_count: "CVE note (numero)",
  cve_ids: "CVE note (id)",
};

/** Un campo per riga, tutti e nel valore che parte; "—" se assente. */
export function sentFields(input: ResearchInput): string[] {
  return (Object.keys(LABELS) as (keyof ResearchInput)[]).map((k) => {
    const v = input[k];
    const text = Array.isArray(v) ? v.join(", ") : String(v ?? "");
    return `${LABELS[k]}: ${text || "—"}`;
  });
}

/** Messaggio della conferma: provider, ricerca web e campi inviati. */
export function confirmText(provider: string, input: ResearchInput): string {
  const web = provider === "anthropic" || provider === "claude_cli" ? "Il modello cercherà sul web." : "Questo provider non cerca sul web: risponderà con le sole conoscenze del modello.";
  return `Provider: ${provider}. ${web}\n\nVengono inviati solo questi campi:\n• ${sentFields(input).join("\n• ")}\n\nNessun hostname o indirizzo IP, elenco di pacchetti o segreto.`;
}
