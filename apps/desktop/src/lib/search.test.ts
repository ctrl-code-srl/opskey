import { test } from "node:test";
import assert from "node:assert/strict";
import type { Item, VNode } from "./api.ts";
import { childrenOf, groupItems, nodePath, osStale, parentOptions, searchItems, secretExpired, subtree } from "./search.ts";

const nodes: VNode[] = [
  { id: "g", parent_id: null, kind: "group", name: "dylog", description: "", folders: [] },
  { id: "c", parent_id: "g", kind: "client", name: "sender", description: "", folders: [] },
  { id: "p", parent_id: "c", kind: "project", name: "scontrini ssw", description: "", folders: [] },
  { id: "x", parent_id: null, kind: "group", name: "altro", description: "", folders: [] },
];
const base = { folder: "", description: "", url: "", key: null, server: null, content: "", file: null, updated_at: 0, secret_changed_at: 0 };
const items: Item[] = [
  { ...base, id: "1", node_id: "p", kind: "credential", title: "Netbird", tags: ["vpn"], fields: [{ name: "password", value: "TOPSECRET", secret: true }] },
  { ...base, id: "2", node_id: "x", kind: "server", title: "srv", tags: [], fields: [], server: { host: "188.15.15.10", port: 22, username: "root", password: "", key_item_id: null, host_key: "" } },
  { ...base, id: "3", node_id: null, kind: "document", title: "Note", tags: ["vpnx"], fields: [] },
];

test("albero: discendenti e percorso", () => {
  assert.deepEqual([...subtree(nodes, "g")].sort(), ["c", "g", "p"]);
  assert.deepEqual(nodePath(nodes, "p"), ["dylog", "sender", "scontrini ssw"]);
});

test("ricerca: gli id dal backend (testo dei documenti) si uniscono ai risultati, ambito incluso", () => {
  assert.deepEqual(searchItems(items, nodes, "nginx", null, new Set(["3"])).map((i) => i.id), ["3"]);
  assert.deepEqual(searchItems(items, nodes, "nginx", "g", new Set(["3"])).map((i) => i.id), []);
});

test("albero: un nodo senza più il genitore si vede in cima", () => {
  const list: VNode[] = [...nodes, { id: "o", parent_id: "eliminato", kind: "project", name: "zz", description: "", folders: [] }];
  assert.deepEqual(childrenOf(list, null).map((n) => n.id), ["x", "g", "o"]);
  assert.deepEqual(childrenOf(list, "g").map((n) => n.id), ["c"]);
});

test("ricerca dei codici 2FA per emittente e account", () => {
  const totp = { secret: "", algorithm: "sha1", digits: 6, period: 30, issuer: "Acme", account: "mario@example.com", credential_id: "assente" } as const;
  const list: Item[] = [...items, { ...base, id: "4", node_id: null, kind: "totp", title: "mfa", tags: [], fields: [], totp }];
  assert.deepEqual(searchItems(list, nodes, "acme mario", null).map((i) => i.id), ["4"]);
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

test("raggruppamento per cartella, tipologia e nome; ricerca nel nome cartella", () => {
  const f = [
    { ...items[0], folder: "vpn" },
    { ...items[1], folder: "" },
    { ...items[2], folder: "Archivio" },
  ];
  const g = (mode: "folder" | "kind" | "name") => groupItems(f, mode, ["server", "credential", "document"]).map((x) => [x.key, x.items.map((i) => i.id)]);
  assert.deepEqual(g("folder"), [["Archivio", ["3"]], ["vpn", ["1"]], ["", ["2"]]]);
  // cartelle esplicite vuote compaiono; "senza cartella" c'è sempre per poterci trascinare
  const e = (its: Item[]) => groupItems(its, "folder", [], ["vuota", "vpn", ""]).map((x) => [x.key, x.items.map((i) => i.id)]);
  assert.deepEqual(e(f.slice(0, 1)), [["vpn", ["1"]], ["vuota", []], ["", []]]);
  assert.deepEqual(e([]), [["vpn", []], ["vuota", []], ["", []]]);
  assert.deepEqual(groupItems([], "folder", []), []);
  // tree: per cartella, dentro per tipologia (ordine kindOrder) e poi per nome
  const t = [
    { ...items[0], id: "a", title: "zeta", kind: "credential" as const, folder: "vpn" },
    { ...items[0], id: "b", title: "alfa", kind: "credential" as const, folder: "vpn" },
    { ...items[0], id: "c", title: "mid", kind: "server" as const, folder: "vpn" },
  ];
  assert.deepEqual(groupItems(t, "tree", ["server", "credential"]).map((x) => [x.key, x.items.map((i) => i.id)]), [["vpn", ["c", "b", "a"]], ["", []]]);
  assert.deepEqual(g("kind"), [["server", ["2"]], ["credential", ["1"]], ["document", ["3"]]]);
  assert.deepEqual(g("name"), [["", ["1", "3", "2"]]]);
  assert.deepEqual(searchItems(f, nodes, "archivio", null).map((i) => i.id), ["3"]);
});

test("segreti da ruotare e OS da verificare", () => {
  const now = 1_000 * 86_400;
  const it = (changed: number): Item => ({ ...items[0]!, secret_changed_at: changed });
  assert.equal(secretExpired(it(now - 180 * 86_400), 180, now), true);
  assert.equal(secretExpired(it(now - 179 * 86_400), 180, now), false);
  assert.equal(secretExpired(it(now - 999 * 86_400), 0, now), false, "0 = disattivato");
  assert.equal(secretExpired(it(0), 180, now), false, "senza segreti");
  assert.equal(secretExpired({ ...it(now - 999 * 86_400), kind: "totp" }, 180, now), false, "chiave 2FA");
  const srv = (checked: number | null): Item => ({ ...items[1]!, server: { ...items[1]!.server!, os: checked === null ? null : { pretty_name: "Debian 12", kernel: "", checked_at: checked } } });
  assert.equal(osStale(srv(null), now), true);
  assert.equal(osStale(srv(now - 31 * 86_400), now), true);
  assert.equal(osStale(srv(now - 86_400), now), false);
  assert.equal(osStale(items[0]!, now), false, "non è un server");
});

test("per tipologia i server sono ordinati per OS", () => {
  const s = (id: string, title: string, os: string | null): Item => ({
    ...items[1]!, id, title, server: { ...items[1]!.server!, os: os === null ? null : { pretty_name: os, kernel: "", checked_at: 0 } },
  });
  const list = [s("a", "a", "Ubuntu 24.04"), s("b", "b", "Debian 12"), s("c", "c", null)];
  assert.deepEqual(groupItems(list, "kind", ["server"])[0]!.items.map((i) => i.id), ["c", "b", "a"]);
  assert.deepEqual(groupItems(list, "name", [])[0]!.items.map((i) => i.id), ["a", "b", "c"]);
});
