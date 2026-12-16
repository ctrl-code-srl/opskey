/**
 * Mappa dell'architettura di un server per Vue Flow, costruita in modo
 * deterministico dall'inventario della scansione (o dalla mappa AI già validata
 * dal backend, se c'è). Solo dati: niente import di Vue Flow.
 */
import type { AiGraph, ComponentKind, InvContainer, ServerInventory } from "./api.ts";

// type, non interface: @xyflow/vue vuole `data` assegnabile a Record<string, unknown>
export type MapNodeData = {
  badge: string;
  title: string;
  subtitle: string;
  value: string;
  color: string;
  role?: string;
};
export interface MapNode {
  id: string;
  type: "infra" | "group";
  position: { x: number; y: number };
  parentId?: string;
  extent?: "parent";
  selected?: boolean;
  style?: Record<string, string>;
  data: MapNodeData;
}
export interface MapEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  sourceHandle: string;
  targetHandle: string;
  style: Record<string, string>;
}

export const KIND_INFO: Record<ComponentKind, { badge: string; color: string; group: string }> = {
  web: { badge: "WEB", color: "var(--cat-1)", group: "Web / Ingress" },
  app: { badge: "APP", color: "var(--cat-2)", group: "Applicazioni / Runtime" },
  runtime: { badge: "RUN", color: "var(--cat-2)", group: "Applicazioni / Runtime" },
  data: { badge: "DATA", color: "var(--cat-3)", group: "Dati" },
  container: { badge: "CTR", color: "var(--cat-4)", group: "Container" },
  network: { badge: "NET", color: "var(--blue)", group: "Rete / Sicurezza" },
  security: { badge: "SEC", color: "var(--cat-5)", group: "Rete / Sicurezza" },
  system: { badge: "SYS", color: "var(--idle)", group: "Sistema" },
};

/** Immagini di container che sono archivi dati (per gli archi app → dati). */
const DATA_IMAGE = /(^|\/)(postgres|postgis|mysql|mariadb|redis|valkey|keydb|mongo|rabbitmq|elasticsearch|opensearch|memcached|clickhouse|influxdb|minio|timescale)[^/]*$/i;
const WEB_IMAGE = /(^|\/)(nginx|traefik|caddy|haproxy|httpd|envoy)[^/]*$/i;

export function containerKind(c: InvContainer): ComponentKind {
  const image = c.image.split("@")[0]!.replace(/:[^/:]*$/, "");
  return DATA_IMAGE.test(image) ? "data" : WEB_IMAGE.test(image) ? "web" : "app";
}

/** Porte pubbliche di un container: `0.0.0.0:8080->80/tcp, [::]:8080->80/tcp` → `[8080]`. */
export function publishedPorts(ports: string): number[] {
  const out = new Set<number>();
  for (const m of ports.matchAll(/:(\d+)->/g)) out.add(Number(m[1]));
  return [...out];
}

const fmtPorts = (ports: number[]) => ports.map((p) => `:${p}`).join(" ");

interface Entry {
  id: string;
  kind: ComponentKind;
  /** Gruppo predefinito (per tipo o per progetto compose). */
  group: string;
  ports: number[];
  project: string;
  data: MapNodeData;
}

function entries(inv: ServerInventory): Entry[] {
  const out: Entry[] = [];
  out.push({
    id: "host",
    kind: "system",
    group: "system",
    ports: [],
    project: "",
    data: {
      badge: "HOST",
      title: inv.hostname || "server",
      subtitle: inv.os || inv.kernel,
      value: [inv.cpus ? `${inv.cpus} CPU` : "", inv.mem_total_mb ? `RAM ${(inv.mem_used_mb / 1024).toFixed(1)}/${(inv.mem_total_mb / 1024).toFixed(1)} GB` : ""].filter(Boolean).join(" · "),
      color: KIND_INFO.system.color,
    },
  });
  for (const c of inv.components) {
    const k = KIND_INFO[c.kind] ?? KIND_INFO.system;
    out.push({ id: c.id, kind: c.kind, group: c.kind === "runtime" ? "app" : c.kind === "security" ? "network" : c.kind, ports: c.ports, project: "", data: { badge: k.badge, title: c.name, subtitle: c.version || "versione n.d.", value: fmtPorts(c.ports), color: k.color } });
  }
  for (const c of inv.containers) {
    const kind = containerKind(c);
    const ports = publishedPorts(c.ports);
    out.push({
      id: c.id,
      kind,
      group: c.project ? `compose:${c.project}` : "container",
      ports,
      project: c.project,
      data: { badge: KIND_INFO[kind].badge, title: c.name, subtitle: c.image, value: fmtPorts(ports) || c.status, color: KIND_INFO[kind].color },
    });
  }
  return out;
}

/** Archi dedotti: ingresso → applicazioni con porte, applicazioni → dati, e lo stesso dentro ogni progetto compose. */
function inferEdges(list: Entry[]): { source: string; target: string; label: string }[] {
  const edges: { source: string; target: string; label: string }[] = [];
  const host = list.filter((e) => !e.project && e.id !== "host");
  const isApp = (e: Entry) => (e.kind === "app" || e.kind === "runtime") && e.ports.length > 0;
  const web = host.filter((e) => e.kind === "web");
  // il proxy dell'host serve app dell'host e container con porte pubblicate (non i dati)
  const backends = list.filter((e) => e.id !== "host" && (isApp(e) || (e.id.startsWith("ct:") && e.kind === "app" && e.ports.length > 0)));
  for (const w of web) for (const b of backends) edges.push({ source: w.id, target: b.id, label: fmtPorts(b.ports) });
  const hostData = host.filter((e) => e.kind === "data");
  for (const a of host.filter(isApp)) for (const d of hostData) edges.push({ source: a.id, target: d.id, label: fmtPorts(d.ports) });
  const projects = new Set(list.map((e) => e.project).filter(Boolean));
  for (const p of projects) {
    const members = list.filter((e) => e.project === p);
    const data = members.filter((e) => e.kind === "data");
    const front = members.filter((e) => e.kind === "web");
    const apps = members.filter((e) => e.kind === "app");
    for (const f of front) for (const a of apps) edges.push({ source: f.id, target: a.id, label: "" });
    for (const a of apps.length ? apps : front) for (const d of data) edges.push({ source: a.id, target: d.id, label: "" });
  }
  return edges;
}

const GROUP_ORDER = ["web", "app", "data", "container", "network", "system"];
const NODE_W = 220;
const NODE_H = 76;
const PAD = 14;
const HEAD = 34;
const GAP_X = 70;

/** Nodi e archi per Vue Flow. Con `ai` usa i suoi gruppi e archi (id già validati dal backend). */
export function buildMap(inv: ServerInventory, ai?: AiGraph | null): { nodes: MapNode[]; edges: MapEdge[] } {
  const list = entries(inv);
  const ids = new Set(list.map((e) => e.id));
  const groupLabel = new Map<string, { label: string; kind: ComponentKind }>();
  for (const g of GROUP_ORDER) groupLabel.set(g, { label: KIND_INFO[g as ComponentKind].group, kind: g as ComponentKind });
  for (const e of list) if (e.project) groupLabel.set(e.group, { label: `Compose: ${e.project}`, kind: "container" });

  const assign = new Map(list.map((e) => [e.id, e.group]));
  const roles = new Map<string, string>();
  let rawEdges = inferEdges(list);
  if (ai) {
    for (const g of ai.groups) groupLabel.set(`ai:${g.id}`, { label: g.label || g.id, kind: g.kind });
    for (const n of ai.nodes) {
      if (!ids.has(n.id)) continue;
      if (n.group && groupLabel.has(`ai:${n.group}`)) assign.set(n.id, `ai:${n.group}`);
      if (n.role) roles.set(n.id, n.role);
    }
    rawEdges = ai.edges.filter((e) => ids.has(e.source) && ids.has(e.target));
  }

  // colonne: gruppi AI nell'ordine dato, poi quelli predefiniti; solo quelli non vuoti
  const order = [...groupLabel.keys()].sort((a, b) => rank(a) - rank(b));
  function rank(g: string) {
    if (g.startsWith("ai:")) return ai!.groups.findIndex((x) => `ai:${x.id}` === g);
    if (g.startsWith("compose:")) return 100 + GROUP_ORDER.indexOf("container");
    return 100 + GROUP_ORDER.indexOf(g) - (g === "container" ? 0.5 : 0);
  }
  const nodes: MapNode[] = [];
  let col = 0;
  for (const g of order) {
    const members = list.filter((e) => assign.get(e.id) === g);
    if (!members.length) continue;
    const info = groupLabel.get(g)!;
    const gid = `group:${g}`;
    nodes.push({
      id: gid,
      type: "group",
      position: { x: col * (NODE_W + 2 * PAD + GAP_X), y: 0 },
      style: { width: `${NODE_W + 2 * PAD}px`, height: `${HEAD + members.length * (NODE_H + PAD) + PAD / 2}px` },
      data: { badge: "", title: info.label, subtitle: `${members.length} element${members.length === 1 ? "o" : "i"}`, value: "", color: KIND_INFO[info.kind]?.color ?? KIND_INFO.system.color },
    });
    members.forEach((e, i) => {
      nodes.push({ id: e.id, type: "infra", parentId: gid, extent: "parent", position: { x: PAD, y: HEAD + i * (NODE_H + PAD) }, data: { ...e.data, role: roles.get(e.id) } });
    });
    col++;
  }
  // posizione assoluta per scegliere i lati: stessa colonna in verticale, altrimenti in orizzontale
  const abs = new Map<string, { x: number; y: number }>();
  for (const n of nodes) {
    const p = n.parentId ? nodes.find((g) => g.id === n.parentId)!.position : { x: 0, y: 0 };
    abs.set(n.id, { x: p.x + n.position.x, y: p.y + n.position.y });
  }
  const sides = (a: { x: number; y: number }, b: { x: number; y: number }): [string, string] =>
    a.x === b.x ? (b.y > a.y ? ["s-bottom", "t-top"] : ["s-top", "t-bottom"]) : b.x > a.x ? ["s-right", "t-left"] : ["s-left", "t-right"];
  const seen = new Set<string>();
  const color = new Map(list.map((e) => [e.id, e.data.color]));
  const edges: MapEdge[] = [];
  for (const e of rawEdges) {
    const id = `${e.source}->${e.target}`;
    if (e.source === e.target || seen.has(id)) continue;
    seen.add(id);
    const [sourceHandle, targetHandle] = sides(abs.get(e.source)!, abs.get(e.target)!);
    edges.push({ id, source: e.source, target: e.target, label: e.label || undefined, sourceHandle, targetHandle, style: { stroke: color.get(e.source)!, strokeDasharray: "6 4" } });
  }
  return { nodes, edges };
}
