import assert from "node:assert/strict";
import { test } from "node:test";
import { barShortcut, inputKey, writable } from "./assistBar.ts";

test("scorciatoia: apre, mette a fuoco, chiude", () => {
  assert.equal(barShortcut(false, false), "open");
  assert.equal(barShortcut(true, false), "focus");
  assert.equal(barShortcut(true, true), "close");
});

test("tasti del campo", () => {
  const k = (key: string, shiftKey = false, isComposing = false) => inputKey({ key, shiftKey, isComposing });
  assert.equal(k("Enter"), "send");
  assert.equal(k("Enter", true), null);
  assert.equal(k("Enter", false, true), null);
  assert.equal(k("Escape"), "leave");
  assert.equal(k("a"), null);
});

test("si scrivono nel terminale solo comandi senza caratteri di controllo", () => {
  assert.ok(writable("ls -la"));
  for (const c of ["", "ls\nrm x", "ls\r", "ls\x03", "a\x1b[A"]) assert.ok(!writable(c), JSON.stringify(c));
});
