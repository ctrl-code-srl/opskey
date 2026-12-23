/** Logica della vista del registro dei riscontri (stati mostrati, azioni possibili, filtri). */
import type { FindingState, RegisterEvent, RegisterEventKind, SecurityRegister, Severity } from "./api";

export type ViewStatus = "open" | "reopened" | "declared" | "verified" | "accepted" | "false_positive";

export const STATUS_LABEL: Record<ViewStatus, string> = {
  open: "Aperto",
  reopened: "Riaperto",
  declared: "Corretto dichiarato",
  verified: "Verificato",
  accepted: "Accettato",
  false_positive: "Falso positivo",
};

export const EVENT_LABEL: Record<RegisterEventKind, string> = {
  detected: "Rilevato",
  fix_not_confirmed: "Correzione non confermata",
  fix_verified: "Corretto, confermato dalla scansione",
  not_verifiable: "Non verificabile",
  regressed: "Ricomparso",
  waiver_void: "Eccezione annullata",
  waiver_expired: "Accettazione scaduta",
  fix_declared: "Correzione dichiarata",
  accepted: "Rischio accettato",
  false_positive: "Segnato falso positivo",
  reopened: "Riaperto",
  verified: "Verifica",
  legacy: "Importato",
};

export const OUTCOME_LABEL = { resolved: "risolto", still_present: "ancora presente", undetermined: "non determinabile" } as const;

const SEV_ORDER: Severity[] = ["critical", "high", "warning", "info"];
const REOPENING: RegisterEventKind[] = ["regressed", "reopened", "waiver_void", "waiver_expired"];

/** `events`: quelli del riscontro, dal più vecchio. `fixed` lo imposta solo la scansione. */
export function viewStatus(state: FindingState, events: RegisterEvent[]): ViewStatus {
  if (state.status === "fixed") return "verified";
  if (state.status !== "open") return state.status;
  if (state.fix_declared) return "declared";
  const last = [...events].reverse().find((e) => e.before !== e.after);
  return last && REOPENING.includes(last.kind) ? "reopened" : "open";
}

/** Porta e protocollo dei riscontri che hanno un controllo automatico (specchio di `verify::target`). */
export function checkTarget(finding: string): { port: number; udp: boolean } | null {
  const m = /^net\.[^:]+:(\d+)(\/udp)?$/.exec(finding);
  return m ? { port: Number(m[1]), udp: !!m[2] } : null;
}

export interface Row {
  id: string;
  state: FindingState;
  events: RegisterEvent[];
  status: ViewStatus;
  /** Ultima verifica "risolto" successiva all'ultima scansione: va confermata da una nuova. */
  rescan: boolean;
}

/** Riscontri che vengono dal pacchetto dati CVE: li chiude solo una nuova scansione. */
export const isCve = (finding: string) => finding.startsWith("cve:") || finding === "kernel.reboot-fixes-cves";

/** Pagina pubblica della CVE (solo testo: l'app non la apre). */
export const cveUrl = (finding: string) => (finding.startsWith("cve:") ? `https://osv.dev/vulnerability/${finding.split(":")[1]}` : null);

/** Righe del registro: prima le non chiuse, poi KEV, gravità ed EPSS. */
export function registerRows(reg: SecurityRegister | null): Row[] {
  if (!reg) return [];
  const scanned = reg.scan?.scanned_at ?? 0;
  const closed = (r: Row) => (r.status === "verified" || r.status === "accepted" || r.status === "false_positive" ? 1 : 0);
  return Object.entries(reg.findings)
    .map(([id, state]): Row => {
      const events = reg.events.filter((e) => e.finding === id).sort((a, b) => a.at - b.at);
      const check = [...events].reverse().find((e) => e.kind === "verified");
      const rescan = state.status !== "fixed" && check?.verification?.outcome === "resolved" && check.at >= scanned;
      return { id, state, events, status: viewStatus(state, events), rescan };
    })
    .sort((a, b) => closed(a) - closed(b) || Number(b.state.kev ?? false) - Number(a.state.kev ?? false) || SEV_ORDER.indexOf(a.state.severity) - SEV_ORDER.indexOf(b.state.severity) || (b.state.cve?.epss ?? 0) - (a.state.cve?.epss ?? 0) || a.id.localeCompare(b.id));
}
