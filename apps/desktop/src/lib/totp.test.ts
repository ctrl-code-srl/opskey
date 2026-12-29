import { test } from "node:test";
import assert from "node:assert/strict";
import { expiresAt, groupCode } from "./totp.ts";

test("codice a gruppi", () => {
  assert.deepEqual(["012345", "1234567", "12345678"].map(groupCode), ["012 345", "1234 567", "1234 5678"]);
});

test("la scadenza cade sul cambio di periodo anche se il codice è chiesto a metà secondo", () => {
  assert.equal(expiresAt(59_700, 1), 60_000);
  assert.equal(expiresAt(60_000, 30), 90_000);
});
