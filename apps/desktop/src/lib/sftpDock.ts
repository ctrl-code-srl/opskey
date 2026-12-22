/** Colonna SFTP accanto al terminale: larghezza e sincronizzazione con la cartella della shell (OSC 7). Puro, senza Vue. */

export const DOCK_MIN = 260;
export const DOCK_DEFAULT = 420;
const TERM_MIN = 240;

/** Larghezza massima della colonna in un riquadro largo `total` px: al terminale resta sempre spazio. */
export function dockMax(total: number) {
  const max = total - TERM_MIN;
  return max >= DOCK_MIN ? max : Math.floor(total / 2);
}

/** `total` 0 = riquadro nascosto, non ancora misurabile: la larghezza resta com'è. */
export function clampDock(width: number, total: number) {
  if (!total) return width;
  return Math.round(Math.min(dockMax(total), Math.max(DOCK_MIN, width)));
}

/** Percorso contenuto in una OSC 7 (`file://host/percorso`), o null se malformata. */
export function parseOsc7(data: string): string | null {
  const m = /^file:\/\/[^/]*(\/.*)$/s.exec(data);
  if (!m) return null;
  try {
    const path = decodeURIComponent(m[1]!);
    return /[\x00-\x1f\x7f]/.test(path) ? null : path;
  } catch {
    return null;
  }
}

// lo spazio iniziale tiene la riga fuori dalla history (bash con ignorespace, zsh con HIST_IGNORE_SPACE);
// eval: la sintassi ad array di zsh non deve rompere sh e dash. Si codifica solo "%", il resto passa com'è.
const HOOK =
  " __opskey_cwd(){ local r=$?; printf '\\033]7;file://%s%s\\007' \"$HOSTNAME\" \"${PWD//\\%/%25}\"; return $r; }; " +
  'if [ -n "$ZSH_VERSION" ]; then eval \'precmd_functions=(${precmd_functions:#__opskey_cwd} __opskey_cwd)\'; ' +
  'elif [ -n "$BASH_VERSION" ]; then case "$PROMPT_COMMAND" in *__opskey_cwd*) ;; *) PROMPT_COMMAND="__opskey_cwd${PROMPT_COMMAND:+;$PROMPT_COMMAND}";; esac; fi';

/**
 * Riga da inviare alla shell perché emetta OSC 7 a ogni prompt (solo bash e zsh, vale per la sessione).
 * L'ultimo comando risale sulle righe occupate dall'eco e le cancella, senza pulire lo schermo.
 */
export function followScript(cursorX: number, cols: number) {
  const line = (rows: number) => `${HOOK}; printf '\\033[${rows}A\\r\\033[J'`;
  const rows = Math.ceil((cursorX + line(10).length) / Math.max(1, cols));
  // \x15 (Ctrl+U) toglie ciò che era già scritto al prompt: si recupera con Ctrl+Y
  return `\x15${line(rows)}\r`;
}
