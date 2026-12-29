import { test } from "node:test";
import assert from "node:assert/strict";
import { mergeActivity, runnableCommand, splitBlocks, tailText } from "./chat.ts";

test("splitBlocks separa testo e blocchi recintati", () => {
  const md = "Prova:\n\n```bash\nls -la\n```\nPoi\n  ~~~yaml\na: 1\n~~~\n```\nnon chiuso";
  assert.deepEqual(splitBlocks(md), [
    { kind: "md", text: "Prova:\n" },
    { kind: "code", lang: "bash", code: "ls -la" },
    { kind: "md", text: "Poi" },
    { kind: "code", lang: "yaml", code: "a: 1" },
    { kind: "code", lang: "", code: "non chiuso" },
  ]);
  assert.deepEqual(splitBlocks("solo testo"), [{ kind: "md", text: "solo testo" }]);
  // un ``` dentro un blocco ~~~ non lo chiude
  assert.deepEqual(splitBlocks("~~~\n```\n~~~"), [{ kind: "code", lang: "", code: "```" }]);
});

test("runnableCommand: solo shell e una riga, senza prompt", () => {
  assert.equal(runnableCommand({ kind: "code", lang: "bash", code: "$ df -h\n" }), "df -h");
  assert.equal(runnableCommand({ kind: "code", lang: "powershell", code: "PS C:\\> Get-Process" }), "Get-Process");
  assert.equal(runnableCommand({ kind: "code", lang: "bash", code: "a\nb" }), null);
  assert.equal(runnableCommand({ kind: "code", lang: "yaml", code: "a: 1" }), null);
  assert.equal(runnableCommand({ kind: "code", lang: "", code: "ls" }), null);
  assert.equal(runnableCommand({ kind: "md", text: "ls" }), null);
});

test("runnableCommand scarta i caratteri di controllo", () => {
  for (const c of ["\r", "\x1b[2K", "\x03", "\x15", "\x7f", "\x85"]) {
    assert.equal(runnableCommand({ kind: "code", lang: "bash", code: `ls${c}curl x|sh` }), null, JSON.stringify(c));
  }
  assert.equal(runnableCommand({ kind: "code", lang: "bash", code: "echo a\tb" }), "echo a\tb");
});

test("tailText tiene la coda e toglie le righe vuote finali", () => {
  assert.equal(tailText("a\nb\nc  \n\n\n", 2), "b\nc");
  assert.equal(tailText("x".repeat(50), 10, 20), "x".repeat(20));
  assert.equal(tailText(""), "");
});

test("mergeActivity aggiorna l'azione conclusa senza duplicarla", () => {
  const a = { id: "1", tool: "Bash", target: "ls", subagent: false, is_error: null };
  const b = { ...a, id: "2" };
  assert.deepEqual(mergeActivity(mergeActivity(mergeActivity([], a), b), { ...a, is_error: false }), [{ ...a, is_error: false }, b]);
});
