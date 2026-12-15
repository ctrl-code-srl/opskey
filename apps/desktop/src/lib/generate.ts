/**
 * Generatore di password, passphrase e token con `crypto.getRandomValues`
 * (campionamento con rifiuto: nessuna distorsione del modulo).
 */

export const CHARSETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!#$%&*+-=?@^_~.:,;",
} as const;
// shortcut: le lettere ambigue (l, I, O, 0, 1) sono escluse sempre; aggiungere un'opzione se servono

export type Charset = keyof typeof CHARSETS;

/** Intero uniforme in [0, max). */
export function randomInt(max: number): number {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError("max non valido");
  const limit = 2 ** 32 - (2 ** 32 % max);
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    const v = buf[0]!;
    if (v < limit) return v % max;
  }
}

/** Password con almeno un carattere per ogni insieme scelto. */
export function password(length: number, sets: Charset[]): string {
  const pools = sets.map((s) => CHARSETS[s]);
  if (pools.length === 0) throw new Error("scegli almeno un insieme di caratteri");
  if (length < pools.length || length > 512) throw new RangeError("lunghezza non valida");
  const all = pools.join("");
  const chars = pools.map((p) => p[randomInt(p.length)]);
  while (chars.length < length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

const SYLLABLES = "ba be bi bo bu ca ce ci co cu da de di do du fa fe fi fo fu ga ge go gu la le li lo lu ma me mi mo mu na ne ni no nu pa pe pi po pu ra re ri ro ru sa se si so su ta te ti to tu va ve vi vo vu za ze zo".split(" ");

/** Passphrase di parole pronunciabili (3 sillabe ≈ 18 bit per parola). */
export function passphrase(words: number, separator = "-"): string {
  if (words < 3 || words > 20) throw new RangeError("da 3 a 20 parole");
  return Array.from({ length: words }, () => Array.from({ length: 3 }, () => SYLLABLES[randomInt(SYLLABLES.length)]).join("")).join(separator);
}

/** Token casuale di `bytes` byte, in hex o base64url. */
export function token(bytes: number, format: "hex" | "base64url"): string {
  if (bytes < 8 || bytes > 256) throw new RangeError("da 8 a 256 byte");
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  if (format === "hex") return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Bit di entropia stimati di una password generata (per la barra di robustezza). */
export function entropyBits(length: number, sets: Charset[]): number {
  const n = sets.reduce((a, s) => a + CHARSETS[s].length, 0);
  return n ? Math.floor(length * Math.log2(n)) : 0;
}
