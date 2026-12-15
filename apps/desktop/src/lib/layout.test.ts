import { test } from "node:test";
import assert from "node:assert/strict";
import { addTab, groupOf, groups, moveTab, removeTab, resize, rects, type Layout, type Split } from "./layout.ts";

const ids = (l: Layout | null) => groups(l).map((g) => g.tabs);

test("addTab crea il primo gruppo e aggiunge al gruppo indicato", () => {
  let l = addTab(null, "a");
  l = addTab(l, "b");
  assert.deepEqual(ids(l), [["a", "b"]]);
  assert.equal(groupOf(l, "b")!.active, "b");
});

test("moveTab a destra crea uno split row 0.5/0.5", () => {
  let l = addTab(addTab(null, "a"), "b");
  const g = groupOf(l, "a")!.id;
  l = moveTab(l, "b", g, "right");
  assert.equal(l.type, "split");
  assert.equal((l as Split).dir, "row");
  assert.deepEqual((l as Split).sizes, [0.5, 0.5]);
  assert.deepEqual(ids(l), [["a"], ["b"]]);
  assert.equal(groupOf(l, "a")!.active, "a");
});

test("moveTab nella stessa direzione aggiunge un fratello dividendo il target", () => {
  let l = addTab(addTab(addTab(null, "a"), "b"), "c");
  const g = groupOf(l, "a")!.id;
  l = moveTab(l, "c", g, "right"); // [a,b] | [c]
  l = moveTab(l, "b", groupOf(l, "c")!.id, "left"); // [a] | [b] | [c]
  assert.deepEqual(ids(l), [["a"], ["b"], ["c"]]);
  assert.deepEqual((l as Split).sizes, [0.5, 0.25, 0.25]);
});

test("moveTab in direzione diversa annida uno split col", () => {
  let l = addTab(addTab(addTab(null, "a"), "b"), "c");
  l = moveTab(l, "c", groupOf(l, "a")!.id, "right"); // [a,b] | [c]
  l = moveTab(l, "b", groupOf(l, "c")!.id, "top");
  const s = l as Split;
  assert.equal(s.dir, "row");
  assert.equal((s.children[1] as Split).dir, "col");
  assert.deepEqual(ids(l), [["a"], ["b"], ["c"]]);
});

test("spostare l'unica scheda sul proprio gruppo non cambia nulla", () => {
  const l = addTab(null, "a");
  assert.equal(moveTab(l, "a", groupOf(l, "a")!.id, "left"), l);
});

test("moveTab al centro sposta e rimuove il gruppo vuoto collassando lo split", () => {
  let l = addTab(addTab(null, "a"), "b");
  l = moveTab(l, "b", groupOf(l, "a")!.id, "bottom");
  l = moveTab(l, "b", groupOf(l, "a")!.id, "center");
  assert.equal(l.type, "group");
  assert.deepEqual(ids(l), [["a", "b"]]);
});

test("removeTab collassa, appiattisce e ritorna null se vuoto", () => {
  let l: Layout | null = addTab(addTab(addTab(null, "a"), "b"), "c");
  l = moveTab(l, "c", groupOf(l, "a")!.id, "right"); // row [a,b] | [c]
  l = moveTab(l, "b", groupOf(l, "c")!.id, "bottom"); // row [a] | col([c],[b])
  l = moveTab(l, "a", groupOf(l, "c")!.id, "right"); // il gruppo di a sparisce
  assert.deepEqual(ids(l), [["c"], ["a"], ["b"]]);
  l = removeTab(l, "b"); // col collassato in row [c] | [a] (appiattito)
  assert.equal((l as Split).dir, "row");
  assert.deepEqual(ids(l), [["c"], ["a"]]);
  assert.ok(Math.abs((l as Split).sizes.reduce((x, y) => x + y) - 1) < 1e-9);
  l = removeTab(removeTab(l, "c"), "a");
  assert.equal(l, null);
});

test("removeTab sceglie la scheda attiva successiva", () => {
  let l: Layout | null = addTab(addTab(addTab(null, "a"), "b"), "c");
  groupOf(l, "b")!.active = "b";
  l = removeTab(l, "b");
  assert.equal(groupOf(l, "a")!.active, "c");
});

test("resize rispetta il minimo e rects calcola gruppi e separatori", () => {
  let l = addTab(addTab(null, "a"), "b");
  l = moveTab(l, "b", groupOf(l, "a")!.id, "right");
  l = resize(l, [], 0, 0.2);
  assert.deepEqual((l as Split).sizes.map((s) => +s.toFixed(3)), [0.7, 0.3]);
  l = resize(l, [], 0, 5);
  assert.deepEqual((l as Split).sizes.map((s) => +s.toFixed(3)), [0.9, 0.1]);
  const r = rects(l);
  assert.equal(r.groups.length, 2);
  assert.equal(+r.groups[1].x.toFixed(3), 0.9);
  assert.equal(r.seps.length, 1);
  assert.equal(r.seps[0].dir, "row");
  assert.equal(+r.seps[0].x.toFixed(3), 0.9);
});
