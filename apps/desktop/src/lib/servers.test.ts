import { test } from "node:test";
import assert from "node:assert/strict";
import type { Alert, Item, ServerInventory, Severity, VNode } from "./api.ts";
import { alertCounts, filterRows, nearestOfKind, securityStale, serverRows, severityWeight, shortCpu, sortRows } from "./servers.ts";

const nodes: VNode[] = [
  { id: "g", parent_id: null, kind: "group", name: "dylog", description: "", folders: [] },
  { id: "c", parent_id: "g", kind: "client", name: "sender", description: "", folders: [] },
  { id: "b", parent_id: "c", kind: "brand", name: "ssw", description: "", folders: [] },
  { id: "p", parent_id: "b", kind: "project", name: "scontrini", description: "", folders: [] },
];
const NOW = 1_700_000_000;
const DAY = 86_400;
const base = { folder: "", description: "", url: "", key: null, content: "", file: null, updated_at: 0, tags: [], fields: [] };
const inv = {
  hostname: "web1", kernel: "Linux 6.1 x86_64", os: "Debian 12", uptime: "up 3 days", cpus: 8, cpu_model: "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", cpu_cores: 4,
  mem_total_mb: 8000, mem_used_mb: 2000, swap_total_mb: 0, swap_used_mb: 0, arch: "x86_64", load: "1.50 0.30 0.25", virt: "kvm", boot: "",
  disks: [{ mount: "/boot", fs_type: "ext4", size: "1G", used: "100M", use_pct: "10%" }, { mount: "/", fs_type: "ext4", size: "50G", used: "40G", use_pct: "80%" }],
  addresses: [{ iface: "eth0", state: "UP", addrs: ["10.0.0.5/24", "fe80::1/64", "1.2.3.4/32"] }],
  ports: [], components: [], containers: [],
} as unknown as ServerInventory;
const srv = (id: string, title: string, node_id: string | null, extra: Partial<Item> = {}, scanned = true): Item => ({
  ...base, id, title, node_id, kind: "server", secret_changed_at: 0,
  server: { host: "1.2.3.4", port: 22, username: "root", password: "", key_item_id: null, host_key: "", os: { pretty_name: "Debian 12", kernel: "6.1", checked_at: NOW - DAY }, scan: scanned ? { scanned_at: NOW - DAY, inventory: inv, graph: null, notes: "" } : null },
  ...extra,
});
const items: Item[] = [
  srv("1", "web", "p"),
  srv("2", "db", "c", { secret_changed_at: NOW - 400 * DAY }, false),
  { ...base, id: "3", title: "note", node_id: null, kind: "document", server: null, secret_changed_at: 0 },
];

test("antenato più vicino per tipo, anche attraverso un brand", () => {
  assert.equal(nearestOfKind(nodes, "p", "client")?.name, "sender");
  assert.equal(nearestOfKind(nodes, "c", "project"), null);
  assert.equal(nearestOfKind(nodes, null, "client"), null);
});

test("righe: solo server, cliente/progetto, IP, risorse e stati", () => {
  const rows = serverRows(items, nodes, 180, NOW);
  assert.deepEqual(rows.map((r) => r.id), ["1", "2"]);
  const [web, db] = rows;
  assert.deepEqual([web.client, web.project, web.path], ["sender", "scontrini", "dylog › sender › ssw › scontrini"]);
  assert.deepEqual(web.ips, ["10.0.0.5"]); // host escluso, link-local escluso
  assert.deepEqual([web.cpu, web.threads, web.cores, web.ramPct, web.diskPct, web.disk, web.uptime], ["Intel Xeon E5-2680 v4", 8, 4, 25, 80, "/ 40G/50G", "3 days"]);
  assert.deepEqual([web.noScan, web.secretExpired, web.osStale], [false, false, false]);
  assert.deepEqual([db.client, db.project, db.noScan, db.secretExpired, db.ramPct, db.diskPct], ["sender", "", true, true, -1, -1]);
});

test("ordinamento: mancanti in fondo in entrambe le direzioni", () => {
  const rows = serverRows(items, nodes, 180, NOW);
  assert.deepEqual(sortRows(rows, "ram").map((r) => r.id), ["1", "2"]);
  assert.deepEqual(sortRows(rows, "ram", true).map((r) => r.id), ["1", "2"]);
  assert.deepEqual(sortRows(rows, "title").map((r) => r.id), ["2", "1"]);
  assert.deepEqual(sortRows(rows, "status", true).map((r) => r.id), ["2", "1"]);
});

test("filtro su percorso, IP e OS", () => {
  const rows = serverRows(items, nodes, 180, NOW);
  assert.deepEqual(filterRows(rows, "scontrini 10.0.0").map((r) => r.id), ["1"]);
  assert.equal(filterRows(rows, "debian").length, 2);
  assert.equal(shortCpu("AMD EPYC 7B13 64-Core Processor"), "AMD EPYC 7B13 64-Core");
});

test("alert: conteggi, peso per gravità e analisi vecchia", () => {
  const a = (severity: Severity) => ({ severity }) as Alert;
  const c = alertCounts([a("critical"), a("warning"), a("warning"), a("info")]);
  assert.deepEqual(c, { critical: 1, high: 0, warning: 2, info: 1 });
  assert.ok(severityWeight(c) > severityWeight({ critical: 0, high: 99, warning: 99, info: 99 }), "un critical batte tutto il resto");
  const report = { analyzed_at: NOW - 10, provider_model: "", alerts: [] };
  assert.equal(securityStale(report, NOW), true);
  assert.equal(securityStale(report, NOW - 20), false);
  assert.equal(securityStale(null, NOW), false);

  const withAlerts = items.map((it) => (it.id === "2" ? { ...it, server: { ...it.server!, security: { analyzed_at: NOW, provider_model: "", alerts: [a("high")] } } } : it));
  const rows = serverRows(withAlerts, nodes, 180, NOW);
  assert.deepEqual(rows.map((r) => r.alerts), [null, { critical: 0, high: 1, warning: 0, info: 0 }]);
  assert.equal(rows[1].alertsStale, false, "nessuna scansione: non vecchia");
  assert.deepEqual(sortRows(rows, "alerts", true).map((r) => r.id), ["2", "1"]);
  assert.deepEqual(sortRows(rows, "alerts").map((r) => r.id), ["2", "1"], "senza analisi in fondo");
});
