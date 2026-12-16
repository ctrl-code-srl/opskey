/** Funzioni pure della chat dell'assistente (risposte Markdown, output del terminale). */

export type Part = { kind: "md"; text: string } | { kind: "code"; lang: string; code: string };

/** Linguaggi dei blocchi che si possono inserire/eseguire nel terminale. */
const SHELL_LANGS = new Set(["bash", "sh", "shell", "zsh", "console", "powershell", "pwsh", "ps1", "ps", "cmd", "bat", "batch"]);

/** Divide la risposta in testo Markdown e blocchi di codice recintati (``` o ~~~). Un blocco non chiuso arriva fino alla fine. */
export function splitBlocks(md: string): Part[] {
  const parts: Part[] = [];
  const lines = md.split(/\r?\n/);
  let text: string[] = [];
  const flush = () => {
    if (text.join("").trim()) parts.push({ kind: "md", text: text.join("\n") });
    text = [];
  };
  const closes = (line: string, fence: string) => line.trim().startsWith(fence) && !line.trim().replace(/[`~]/g, "");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const open = /^\s*(`{3,}|~{3,})\s*([\w+-]*)/.exec(line);
    if (!open) {
      text.push(line);
      continue;
    }
    flush();
    const fence = open[1] ?? "```";
    const code: string[] = [];
    for (i++; i < lines.length && !closes(lines[i] ?? "", fence); i++) code.push(lines[i] ?? "");
    parts.push({ kind: "code", lang: (open[2] ?? "").toLowerCase(), code: code.join("\n") });
  }
  flush();
  return parts;
}

/** Blocco eseguibile: linguaggio di shell e un solo comando su una riga (un a capo nel terminale eseguirebbe). */
export function runnableCommand(part: Part): string | null {
  if (part.kind !== "code" || !SHELL_LANGS.has(part.lang)) return null;
  const cmd = part.code.trim().replace(/^(\$|PS [^>]*>|>)\s+/, "");
  return cmd && !cmd.includes("\n") ? cmd : null;
}

/** Ultime `maxLines` righe non vuote in fondo, al massimo `maxChars` caratteri. */
export function tailText(text: string, maxLines = 200, maxChars = 16_000): string {
  const lines = text.replace(/\s+$/, "").split("\n").map((l) => l.trimEnd());
  const out = lines.slice(-maxLines).join("\n");
  return out.length > maxChars ? out.slice(-maxChars) : out;
}
