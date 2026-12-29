import type { Totp } from "./api.ts";

/** Codice in due gruppi: `123 456`, `1234 5678`. */
export function groupCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/** Scadenza (ms) del codice chiesto a `askedAt`: il backend conta a secondi interi con lo stesso orologio. */
export const expiresAt = (askedAt: number, secondsLeft: number) => (Math.floor(askedAt / 1000) + secondsLeft) * 1000;

/** Da richiedere di nuovo: scaduto, o l'orologio è tornato indietro oltre un periodo intero. */
export const isStale = (until: number, period: number, now: number) => now >= until || until - now > period * 1000;

/**
 * Cosa mostrare nel modulo mentre c'è un link o un QR non ancora salvato. Il modulo non cambia:
 * i parametri li applica il backend al salvataggio, così togliere il link non lascia tracce.
 * Emittente e account del link valgono solo dove il campo è vuoto, come nel backend.
 */
export function totpPreview(form: Totp, title: string, link: Totp | null) {
  const from = link ?? form;
  return {
    algorithm: from.algorithm,
    digits: from.digits,
    period: from.period,
    issuer: link?.issuer ?? "",
    account: link?.account ?? "",
    title: title.trim() || link?.issuer || link?.account || "",
  };
}
