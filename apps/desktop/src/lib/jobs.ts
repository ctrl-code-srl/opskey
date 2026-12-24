/**
 * Lavori sui server (scansione, mappa AI, analisi, revisione AI). Lo stato vive
 * qui e non nei componenti: cambiando sezione il lavoro continua e si rivede.
 */
import { reactive } from "vue";

export type JobKind = "scan" | "ai" | "security" | "review" | "verify" | "research";

export interface Batch {
  id: number;
  label: string;
  /** Azione di massa (anche su un solo server): ServersView ne mostra l'avanzamento. */
  bulk: boolean;
  done: number;
  total: number;
  current: string;
  stop: boolean;
  finished: boolean;
  errors: { id: string; title: string; msg: string }[];
}

export const jobs = reactive({
  batches: [] as Batch[],
  /** Lavori in corso per server. */
  running: new Map<string, Set<JobKind>>(),
  /** Errore dell'ultima operazione per server: in un'azione su più server un solo banner perderebbe i precedenti. */
  failed: new Map<string, { label: string; msg: string }>(),
});

/** Il primo lavoro in corso sul server, "" se è libero. */
export const busyKind = (serverId: string): JobKind | "" => jobs.running.get(serverId)?.values().next().value ?? "";

const inFlight = new Map<string, Promise<unknown>>();

/** Lo stesso lavoro sullo stesso server non parte due volte: chi lo richiede riceve quello in corso. */
function once<T>(kind: JobKind, serverId: string, step: () => Promise<T>): Promise<T> {
  const key = `${kind}:${serverId}`;
  const old = inFlight.get(key);
  if (old) return old as Promise<T>;
  if (!jobs.running.has(serverId)) jobs.running.set(serverId, new Set());
  jobs.running.get(serverId)!.add(kind);
  jobs.failed.delete(serverId);
  const p = Promise.resolve()
    .then(step)
    .finally(() => {
      inFlight.delete(key);
      const kinds = jobs.running.get(serverId)!;
      kinds.delete(kind);
      if (!kinds.size) jobs.running.delete(serverId);
    });
  inFlight.set(key, p);
  return p;
}

export function dismiss(batch: Batch) {
  const i = jobs.batches.findIndex((b) => b.id === batch.id);
  if (i >= 0) jobs.batches.splice(i, 1);
}

let seq = 0;

/**
 * Esegue `step` in sequenza sui server; "Ferma" (`stop`) agisce dopo quello in corso.
 * Gli errori non interrompono la serie. `after` rilegge i dati dopo ogni server.
 */
export async function runBatch<T>(o: {
  kind: JobKind;
  label: string;
  errorLabel: string;
  bulk?: boolean;
  targets: { id: string; title: string }[];
  step: (serverId: string) => Promise<T>;
  after: () => Promise<unknown>;
}) {
  jobs.batches.push({ id: ++seq, label: o.label, bulk: !!o.bulk, done: 0, total: o.targets.length, current: "", stop: false, finished: false, errors: [] });
  const batch = jobs.batches[jobs.batches.length - 1]!; // il proxy reattivo, non l'oggetto originale
  const results = new Map<string, T>();
  const failed = new Map<string, string>();
  for (const { id, title } of o.targets) {
    if (batch.stop) break;
    batch.current = title;
    try {
      results.set(id, await once(o.kind, id, () => o.step(id)));
    } catch (e) {
      const msg = String(e);
      failed.set(id, msg);
      jobs.failed.set(id, { label: o.errorLabel, msg });
      batch.errors.push({ id, title, msg });
    }
    await o.after();
    batch.done++;
  }
  batch.finished = true;
  // l'esito resta poco a schermo, di più se ci sono errori da leggere
  setTimeout(() => dismiss(batch), batch.errors.length ? 15_000 : 4_000);
  return { stopped: batch.stop, results, failed };
}
