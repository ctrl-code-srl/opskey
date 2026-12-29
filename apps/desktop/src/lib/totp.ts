/** Codice in due gruppi: `123 456`, `1234 5678`. */
export function groupCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/** Scadenza (ms) del codice chiesto a `askedAt`: il backend conta a secondi interi con lo stesso orologio. */
export const expiresAt = (askedAt: number, secondsLeft: number) => (Math.floor(askedAt / 1000) + secondsLeft) * 1000;
