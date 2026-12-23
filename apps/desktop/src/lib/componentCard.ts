// Testi della scheda per componente (vista "Componenti" della mappa).
import type { ComponentCard } from "./api.ts";

export const ORIGIN_LABEL: Record<ComponentCard["provenance"]["kind"], string> = {
  distro: "Distribuzione",
  external: "Terzi",
  unknown: "Provenienza sconosciuta",
};

/** Riga del supporto: "supportato fino al 2028-06-30 (Debian 12)". */
export function supportText(c: ComponentCard): string {
  const s = c.support;
  if (s.basis === "none" || s.state === "unknown") return "supporto non noto";
  const distro = [s.product.replace(/^os:/, ""), s.cycle].filter(Boolean).join(" ");
  const who = s.basis === "distribution" ? ` (segue ${distro})` : s.cycle ? ` (ramo ${s.cycle})` : "";
  const until = s.until ? ` il ${s.until}` : "";
  switch (s.state) {
    case "eol":
      return `fuori supporto${s.until ? ` dal ${s.until}` : ""}${who}`;
    case "ending":
      return `supporto in scadenza${until}${who}`;
    default:
      return `supportato${s.until ? ` fino al ${s.until}` : ""}${who}`;
  }
}

/** Riga delle CVE: mai "nessuna CVE" se i dati non coprono il componente. */
export function cveText(c: ComponentCard): string {
  const v = c.cves;
  if (v.state === "not_covered") return "CVE: non coperto";
  if (v.state === "unavailable") return "CVE: dati non disponibili";
  if (!v.count) return "CVE note: 0";
  return `CVE note: ${v.count}${v.fixed ? ` · corrette in ${v.fixed}` : ""}`;
}

/** Ultima versione nota: del ramo, e il ramo più recente se diverso. */
export function latestText(c: ComponentCard): string {
  const parts: string[] = [];
  if (c.latest_in_branch) parts.push(`ultima del ramo ${c.latest_in_branch}`);
  if (c.latest_branch && c.latest_branch !== c.branch) parts.push(`ramo più recente ${c.latest_branch}`);
  return parts.join(" · ");
}
