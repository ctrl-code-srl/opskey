import { test } from "node:test";
import assert from "node:assert/strict";
import { clampDock, DOCK_MIN, followScript, parseOsc7 } from "./sftpDock.ts";

test("OSC 7: decodifica il percorso, con o senza host", () => {
  assert.equal(parseOsc7("file://web01/var/www"), "/var/www");
  assert.equal(parseOsc7("file:///"), "/");
  assert.equal(parseOsc7("file://h/tmp/con%20spazi/%C3%A8"), "/tmp/con spazi/è");
  assert.equal(parseOsc7("file://h/tmp/a b'c\"#?;$x/100%25"), "/tmp/a b'c\"#?;$x/100%");
});

test("OSC 7: input malformato o con caratteri di controllo", () => {
  for (const bad of ["", "/var/www", "http://h/x", "file://host", "file://h/100%", "file://h/a%0Ab", "file://h/a\x1bb"])
    assert.equal(parseOsc7(bad), null, JSON.stringify(bad));
});

test("larghezza della colonna entro i limiti", () => {
  assert.equal(clampDock(100, 1200), DOCK_MIN);
  assert.equal(clampDock(2000, 1200), 960);
  assert.equal(clampDock(420, 1200), 420);
  assert.equal(clampDock(420, 400), 200); // riquadro stretto: metà
  assert.equal(clampDock(420, 0), 420);
});

test("riga per la shell: una sola, fuori dalla history, cancella le proprie righe", () => {
  const s = followScript(20, 80);
  assert.ok(s.startsWith("\x15 __opskey_cwd()"));
  assert.equal(s.indexOf("\r"), s.length - 1);
  assert.ok(!s.includes("\n"));
  const typed = s.slice(1, -1);
  assert.ok(s.includes(`\\033[${Math.ceil((20 + typed.length) / 80)}A`));
});
