import { test } from "node:test";
import assert from "node:assert/strict";
import type { Item, VNode } from "./api.ts";
import { nodePath, parentOptions, searchItems, subtree } from "./search.ts";

const nodes: VNode[] = [
  { id: "g", parent_id: null, kind: "group", name: "dylog", description: "" },
  { id: "c", parent_id: "g", kind: "client", name: "sender", description: "" },
  { id: "p", parent_id: "c", kind: "project", name: "scontrini ssw", description: "" },
  { id: "x", parent_id: null, kind: "group", name: "altro", description: "" },
];
const base = { description: "", url: "", key: null, server: null, content: "", file: null, updated_at: 0 };
const items: Item[] = [
  { ...base, id: "1", node_id: "p", kind: "credential", title: "Netbird", tags: ["vpn"], fields: [{ name: "password", value: "TOPSECRET", secret: true }] },
  { ...base, id: "2", node_id: "x", kind: "server", title: "srv", tags: [], fields: [], server: { host: "188.15.15.10", port: 22, username: "root", password: "", key_item_id: null, host_key: "" } },
  { ...base, id: "3", node_id: null, kind: "document", title: "Note", tags: ["vpnx"], fields: [] },
];

test("albero: discendenti e percorso", () => {
  assert.deepEqual([...subtree(nodes, "g")].sort(), ["c", "g", "p"]);
  assert.deepEqual(nodePath(nodes, "p"), ["dylog", "sender", "scontrini ssw"]);
});

test("ricerca per percorso, tag esatto, host e ambito", () => {
  assert.deepEqual(searchItems(items, nodes, "sender netbird", null).map((i) => i.id), ["1"]);
  assert.deepEqual(searchItems(items, nodes, "#vpn", null).map((i) => i.id), ["1"]);
  assert.deepEqual(searchItems(items, nodes, "188.15", null).map((i) => i.id), ["2"]);
  assert.deepEqual(searchItems(items, nodes, "", "g").map((i) => i.id), ["1"]);
  assert.equal(searchItems(items, nodes, "topsecret", null).length, 0);
});

test("genitori possibili: niente progetti, niente sé stesso o discendenti", () => {
  assert.deepEqual(parentOptions(nodes, null).map((o) => o.label), ["altro", "dylog", "dylog › sender"]);
  assert.deepEqual(parentOptions(nodes, "g").map((o) => o.id), ["x"]);
});
