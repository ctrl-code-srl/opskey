import { test } from "node:test";
import assert from "node:assert/strict";
import { CHARSETS, password, passphrase, randomInt, token } from "./generate.ts";

test("password contiene ogni insieme e solo quelli", () => {
  for (let i = 0; i < 200; i++) {
    const p = password(12, ["lower", "digits", "symbols"]);
    assert.equal(p.length, 12);
    assert.ok([...p].some((c) => CHARSETS.lower.includes(c)));
    assert.ok([...p].some((c) => CHARSETS.digits.includes(c)));
    assert.ok([...p].some((c) => CHARSETS.symbols.includes(c)));
    assert.ok(![...p].some((c) => CHARSETS.upper.includes(c)));
  }
  assert.throws(() => password(2, ["lower", "upper", "digits"]));
  assert.throws(() => password(10, []));
});

test("randomInt resta nel range e copre tutti i valori", () => {
  const seen = new Set<number>();
  for (let i = 0; i < 2000; i++) {
    const n = randomInt(7);
    assert.ok(n >= 0 && n < 7);
    seen.add(n);
  }
  assert.equal(seen.size, 7);
});

test("token e passphrase hanno il formato atteso", () => {
  assert.match(token(16, "hex"), /^[0-9a-f]{32}$/);
  assert.match(token(32, "base64url"), /^[A-Za-z0-9_-]{43}$/);
  assert.equal(passphrase(5).split("-").length, 5);
});
