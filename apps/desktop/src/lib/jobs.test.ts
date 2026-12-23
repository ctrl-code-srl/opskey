import assert from "node:assert/strict";
import { test } from "node:test";
import { busyKind, jobs, runBatch } from "./jobs.ts";

const targets = ["a", "b", "c"].map((id) => ({ id, title: id.toUpperCase() }));
const base = { kind: "scan" as const, label: "Scansione", errorLabel: "Scansione fallita", after: async () => {} };

test("doppione, errori, stop e rimozione dell'esito", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const calls: string[] = [];
  const step = async (id: string) => {
    calls.push(id);
    await gate;
    if (id === "a") throw "vault bloccato";
    return id;
  };

  const bulk = runBatch({ ...base, bulk: true, targets, step });
  const single = runBatch({ ...base, targets: targets.slice(0, 1), step });
  await new Promise((r) => setImmediate(r));
  assert.equal(busyKind("a"), "scan");
  assert.deepEqual(calls, ["a"]); // il secondo lancio si aggancia al primo

  jobs.batches[0]!.stop = true;
  release();
  const [r1, r2] = await Promise.all([bulk, single]);
  assert.equal(r1.stopped, true);
  assert.equal(r2.failed.get("a"), "vault bloccato");
  assert.deepEqual(calls, ["a"]);
  assert.equal(busyKind("a"), "");
  assert.equal(jobs.failed.get("a")!.label, "Scansione fallita");

  const ok = await runBatch({ ...base, targets: targets.slice(0, 1), step: async () => 1 });
  assert.equal(ok.results.get("a"), 1);
  assert.equal(jobs.failed.has("a"), false);

  t.mock.timers.tick(15_000);
  assert.equal(jobs.batches.length, 0);
});
