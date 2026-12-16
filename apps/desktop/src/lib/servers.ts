/** Righe della tabella Server: dati dell'albero, dell'OS rilevato e dell'ultima scansione. */
import type { Alert, Item, NodeKind, SecurityReport, Severity, VNode } from "./api.ts";
import { nodePath, osStale, secretExpired } from "./search.ts";

export interface ServerRow {
  id: string;
  title: string;
  client: string;
  project: string;
  /** Percorso completo nell'albero, per il tooltip. */
  path: string;
  host: string;
  /** IP principali dalla scansione (senza loopback e link-local). */
  ips: string[];
  user: string;
  os: string;
  kernel: string;
  cpu: string;
  /** Thread (`nproc`), 0 = sconosciuto. */
  threads: number;
  cores: number;
  ramMb: number;
  /** Percentuali 0-100, -1 = sconosciuto. */
  ramPct: number;
  diskPct: number;
  disk: string;
  uptime: string;
  load: string;
  /** Unix secondi, 0 = mai. */
  scannedAt: number;
  osCheckedAt: number;
  osStale: boolean;
  secretExpired: boolean;
  noScan: boolean;
  alerts: AlertCounts | null;
  /** Analisi precedente all'ultima scansione. */
  alertsStale: boolean;
}

export const SEVERITIES: readonly Severity[] = ["critical", "high", "warning", "info"];
export type AlertCounts = Record<Severity, number>;
/** Etichetta, sigla per la tabella e colore (token del tema) per gravità. */
export const SEVERITY_INFO: Record<Severity, { label: string; short: string; color: string }> = {
  critical: { label: "Critico", short: "C", color: "var(--danger)" },
  high: { label: "Alto", short: "H", color: "var(--cat-2)" },
  warning: { label: "Attenzione", short: "W", color: "var(--warning)" },
  info: { label: "Info", short: "I", color: "var(--blue)" },
};

export function alertCounts(alerts: readonly Alert[]): AlertCounts {
  const c: AlertCounts = { critical: 0, high: 0, warning: 0, info: 0 };
  for (const a of alerts) c[a.severity]++;
  return c;
}

/** Peso per ordinare: un critical pesa più di qualsiasi numero realistico di high, e così via. */
export const severityWeight = (c: AlertCounts) => c.critical * 1e6 + c.high * 1e4 + c.warning * 100 + c.info;

/** Analisi fatta prima dell'ultima scansione (gli alert possono non valere più). */
export const securityStale = (report: SecurityReport | null | undefined, scannedAt: number) => !!report && report.analyzed_at < scannedAt;

/** Il nodo stesso o l'antenato più vicino del tipo dato. */
export function nearestOfKind(nodes: readonly VNode[], id: string | null, kind: NodeKind): VNode | null {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  for (let n = id ? byId.get(id) : undefined, guard = 0; n && guard < 100; n = n.parent_id ? byId.get(n.parent_id) : undefined, guard++) {
    if (n.kind === kind) return n;
  }
  return null;
}

/** "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz" → "Intel Xeon E5-2680 v4". */
export const shortCpu = (model: string) =>
  model.replace(/\((R|TM|tm)\)/g, "").replace(/@.*$/, "").replace(/\b(CPU|Processor)\b/g, "").replace(/\s+/g, " ").trim();

const ip = (a: string) => a.split("/")[0] ?? a;
const mainIp = (a: string) => !/^(127\.|::1$|fe80:)/i.test(ip(a));

export function serverRow(it: Item, nodes: readonly VNode[], secretMaxDays: number, now?: number): ServerRow {
  const s = it.server;
  const inv = s?.scan?.inventory;
  const pct = (a: number, b: number) => (b > 0 ? Math.round((a / b) * 100) : -1);
  const root = inv?.disks.find((d) => d.mount === "/") ?? inv?.disks[0];
  const host = s?.host ?? "";
  return {
    id: it.id,
    title: it.title,
    client: nearestOfKind(nodes, it.node_id, "client")?.name ?? "",
    project: nearestOfKind(nodes, it.node_id, "project")?.name ?? "",
    path: nodePath(nodes, it.node_id).join(" › "),
    host,
    ips: [...new Set(inv?.addresses.flatMap((a) => a.addrs).filter(mainIp).map(ip) ?? [])].filter((a) => a !== host).slice(0, 4),
    user: s?.username ?? "",
    os: s?.os?.pretty_name || inv?.os || "",
    kernel: s?.os?.kernel || inv?.kernel || "",
    cpu: shortCpu(inv?.cpu_model ?? ""),
    threads: inv?.cpus ?? 0,
    cores: inv?.cpu_cores ?? 0,
    ramMb: inv?.mem_total_mb ?? 0,
    ramPct: pct(inv?.mem_used_mb ?? 0, inv?.mem_total_mb ?? 0),
    diskPct: root ? parseInt(root.use_pct) || 0 : -1,
    disk: root ? `${root.mount} ${root.used}/${root.size}` : "",
    uptime: inv?.uptime.replace(/^up\s+/, "") ?? "",
    load: inv?.load ?? "",
    scannedAt: s?.scan?.scanned_at ?? 0,
    osCheckedAt: s?.os?.checked_at ?? 0,
    osStale: osStale(it, now),
    secretExpired: secretExpired(it, secretMaxDays, now),
    noScan: !s?.scan,
    alerts: s?.security ? alertCounts(s.security.alerts) : null,
    alertsStale: securityStale(s?.security, s?.scan?.scanned_at ?? 0),
  };
}

export function serverRows(items: readonly Item[], nodes: readonly VNode[], secretMaxDays: number, now?: number): ServerRow[] {
  return items.filter((i) => i.kind === "server").map((i) => serverRow(i, nodes, secretMaxDays, now));
}

/** Ogni parola deve comparire in uno dei campi testuali della riga. */
export function filterRows(rows: readonly ServerRow[], query: string): ServerRow[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter((r) => {
    const h = [r.title, r.path, r.host, ...r.ips, r.user, r.os, r.kernel, r.cpu].join(" ").toLowerCase();
    return terms.every((t) => h.includes(t));
  });
}

export type SortKey = "client" | "project" | "title" | "host" | "user" | "os" | "cpu" | "ram" | "disk" | "load" | "scan" | "alerts" | "status";

const sortValue: Record<SortKey, (r: ServerRow) => string | number> = {
  client: (r) => r.client,
  project: (r) => r.project,
  title: (r) => r.title,
  host: (r) => r.host,
  user: (r) => r.user,
  os: (r) => r.os,
  cpu: (r) => r.threads || -1,
  ram: (r) => r.ramMb || -1,
  disk: (r) => r.diskPct,
  load: (r) => (r.load ? parseFloat(r.load) : -1),
  scan: (r) => r.scannedAt || -1,
  alerts: (r) => (r.alerts ? severityWeight(r.alerts) : -1),
  status: (r) => Number(r.osStale) + Number(r.secretExpired) + Number(r.noScan),
};

/** Ordina per colonna; i valori mancanti ("" o -1) vanno sempre in fondo, a parità vince il nome. */
export function sortRows(rows: readonly ServerRow[], key: SortKey, desc = false): ServerRow[] {
  const get = sortValue[key];
  const missing = (v: string | number) => v === "" || v === -1;
  return [...rows].sort((a, b) => {
    const [va, vb] = [get(a), get(b)];
    if (missing(va) !== missing(vb)) return missing(va) ? 1 : -1;
    const c = typeof va === "number" ? va - (vb as number) : va.localeCompare(vb as string, "it", { numeric: true });
    return (desc ? -c : c) || a.title.localeCompare(b.title, "it");
  });
}
