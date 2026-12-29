import { test } from "node:test";
import assert from "node:assert/strict";
import { expiresAt, groupCode, isStale, totpPreview } from "./totp.ts";

test("codice a gruppi", () => {
  assert.deepEqual(["012345", "1234567", "12345678"].map(groupCode), ["012 345", "1234 567", "1234 5678"]);
});

test("la scadenza cade sul cambio di periodo anche se il codice è chiesto a metà secondo", () => {
  assert.equal(expiresAt(59_700, 1), 60_000);
  assert.equal(expiresAt(60_000, 30), 90_000);
});

test("codice da richiedere: scaduto o orologio tornato indietro", () => {
  assert.equal(isStale(90_000, 30, 60_000), false);
  assert.equal(isStale(90_000, 30, 89_999), false);
  assert.equal(isStale(90_000, 30, 90_000), true);
  assert.equal(isStale(90_000, 30, 59_000), true);
});

test("i parametri di un link sono solo un'anteprima: tolto il link tornano quelli della voce", () => {
  const form = { secret: "", algorithm: "sha1", digits: 6, period: 30, issuer: "Mio", account: "", credential_id: null } as const;
  const link = { ...form, algorithm: "sha256", digits: 8, period: 60, issuer: "Acme", account: "mario" } as const;
  const before = JSON.stringify(form);
  assert.deepEqual(totpPreview(form, "", link), { algorithm: "sha256", digits: 8, period: 60, issuer: "Acme", account: "mario", title: "Acme" });
  assert.equal(totpPreview(form, " Titolo ", link).title, "Titolo");
  assert.equal(JSON.stringify(form), before);
  assert.deepEqual(totpPreview(form, "", null), { algorithm: "sha1", digits: 6, period: 30, issuer: "", account: "", title: "" });
});
