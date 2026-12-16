import { test } from "node:test";
import assert from "node:assert/strict";
import type { InvComponent, InvContainer, ServerInventory } from "./api.ts";
import { buildMap, containerKind, publishedPorts } from "./archmap.ts";

const comp = (id: string, kind: InvComponent["kind"], ports: number[] = [], version = "1.0"): InvComponent => ({ id, name: id, version, kind, ports, source: "binary" });
const ct = (name: string, image: string, ports = "", project = ""): InvContainer => ({ id: `ct:${name}`, name, image, ports, status: "Up", project, engine: "docker" });
const inv: ServerInventory = {
  hostname: "web1", os: "Debian 12", kernel: "Linux", uptime: "", cpus: 4, mem_total_mb: 8192, mem_used_mb: 2048,
  disks: [], addresses: [], ports: [], services: [],
  components: [comp("nginx", "web", [80, 443]), comp("php-fpm", "app", [9000]), comp("python", "runtime"), comp("postgres", "data", [5432]), comp("openssh", "security", [22])],
  containers: [ct("shop-web", "ghcr.io/acme/shop:2", "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp", "shop"), ct("shop-db", "postgres:16-alpine", "", "shop"), ct("solo", "redis:7")],
};

test("porte pubblicate e tipo dei container", () => {
  assert.deepEqual(publishedPorts("0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 9000/tcp"), [8080]);
  assert.equal(containerKind(ct("a", "docker.io/library/postgres:16")), "data");
  assert.equal(containerKind(ct("a", "traefik:v3")), "web");
  assert.equal(containerKind(ct("a", "registry:5000/app@sha256:abc")), "app");
});

test("gruppi per tipo e per progetto compose, nodi dentro il gruppo", () => {
  const { nodes } = buildMap(inv);
  const groups = nodes.filter((n) => n.type === "group").map((n) => n.data.title);
  assert.deepEqual(groups, ["Web / Ingress", "Applicazioni / Runtime", "Dati", "Container", "Compose: shop", "Rete / Sicurezza", "Sistema"]);
  const php = nodes.find((n) => n.id === "php-fpm")!;
  assert.equal(php.parentId, "group:app");
  assert.equal(php.data.value, ":9000");
  assert.equal(nodes.find((n) => n.id === "ct:solo")!.parentId, "group:container");
  assert.equal(nodes.find((n) => n.id === "host")!.data.value, "4 CPU · RAM 2.0/8.0 GB");
  // nodi fratelli impilati senza sovrapporsi
  const ys = nodes.filter((n) => n.parentId === "group:app").map((n) => n.position.y);
  assert.equal(new Set(ys).size, ys.length);
});

test("archi dedotti: ingresso → app con porte, app → dati, dentro il progetto compose", () => {
  const { edges } = buildMap(inv);
  const ids = edges.map((e) => e.id).sort();
  assert.deepEqual(ids, ["ct:shop-web->ct:shop-db", "nginx->ct:shop-web", "nginx->php-fpm", "php-fpm->ct:solo", "php-fpm->postgres"]);
  const e = edges.find((e) => e.id === "nginx->php-fpm")!;
  assert.deepEqual([e.label, e.sourceHandle, e.targetHandle], [":9000", "s-right", "t-left"]);
  const inner = edges.find((e) => e.id === "ct:shop-web->ct:shop-db")!;
  assert.deepEqual([inner.sourceHandle, inner.targetHandle], ["s-bottom", "t-top"], "stesso gruppo: verticale");
});

test("mappa AI: gruppi e archi suoi, id sconosciuti scartati, il resto nei gruppi predefiniti", () => {
  const { nodes, edges } = buildMap(inv, {
    groups: [{ id: "g1", label: "Frontend", kind: "web" }],
    nodes: [{ id: "nginx", group: "g1", role: "reverse proxy" }, { id: "fantasma", group: "g1", role: "" }],
    edges: [{ source: "nginx", target: "postgres", label: "x" }, { source: "nginx", target: "fantasma", label: "" }],
  });
  assert.equal(nodes[0]!.data.title, "Frontend", "i gruppi AI vengono per primi");
  assert.equal(nodes.find((n) => n.id === "nginx")!.data.role, "reverse proxy");
  assert.ok(!nodes.some((n) => n.id === "fantasma"));
  assert.ok(!nodes.some((n) => n.id === "group:web"), "gruppo predefinito vuoto non mostrato");
  assert.deepEqual(edges.map((e) => e.id), ["nginx->postgres"]);
});
