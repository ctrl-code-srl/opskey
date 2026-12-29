/**
 * Albero libero (gruppo, cliente, brand, progetto) e ricerca sulle voci del vault.
 * La ricerca guarda titolo, descrizione, tag, URL, host, nomi dei campi e il
 * percorso nell'albero, mai i valori segreti (che il frontend non ha).
 */
import type { Item, NodeKind, VNode } from "./api.ts";

/** Solo il progetto è una foglia (stessa regola di `NodeKind::is_container` in Rust). */
export const isContainer = (kind: NodeKind) => kind !== "project";

/** Tipo proposto per un nuovo figlio; l'utente può cambiarlo. */
export function suggestedChild(parent: NodeKind | null): NodeKind {
  return parent === null ? "group" : parent === "group" ? "client" : "project";
}

/** Figli di un nodo; in cima (`null`) anche quelli il cui genitore non c'è più, altrimenti non si vedrebbero. */
export function childrenOf(nodes: readonly VNode[], parentId: string | null): VNode[] {
  const top = (n: VNode) => n.parent_id === null || !nodes.some((p) => p.id === n.parent_id);
  return nodes.filter((n) => (parentId === null ? top(n) : n.parent_id === parentId)).sort((a, b) => a.name.localeCompare(b.name, "it"));
}

/** Id del nodo e di tutti i discendenti. */
export function subtree(nodes: readonly VNode[], id: string): Set<string> {
  const out = new Set([id]);
  for (let grew = true; grew; ) {
    grew = false;
    for (const n of nodes) {
      if (n.parent_id && out.has(n.parent_id) && !out.has(n.id)) {
        out.add(n.id);
        grew = true;
      }
    }
  }
  return out;
}

/** Nomi dalla radice al nodo, es. ["dylog", "sender", "scontrini ssw"]. */
export function nodePath(nodes: readonly VNode[], id: string | null): string[] {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const out: string[] = [];
  for (let n = id ? byId.get(id) : undefined; n && out.length < 10; n = n.parent_id ? byId.get(n.parent_id) : undefined) out.unshift(n.name);
  return out;
}

function haystack(item: Item, path: string[]): string {
  return [
    item.title,
    item.description,
    item.url,
    item.folder,
    item.kind,
    ...item.tags.map((t) => `#${t}`),
    ...item.fields.map((f) => f.name + (f.secret ? "" : ` ${f.value}`)),
    item.server ? `${item.server.username}@${item.server.host}` : "",
    item.file?.name ?? "",
    item.totp ? `2fa ${item.totp.issuer} ${item.totp.account}` : "",
    ...path,
  ]
    .join(" ")
    .toLowerCase();
}

/** Ogni parola della query deve comparire; `#tag` cerca il tag esatto. `contentIds`: voci trovate dal backend nel testo. */
export function searchItems(items: readonly Item[], nodes: readonly VNode[], query: string, scope: string | null, contentIds: ReadonlySet<string> = new Set()): Item[] {
  const inScope = scope ? subtree(nodes, scope) : null;
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return items
    .filter((it) => !inScope || (it.node_id !== null && inScope.has(it.node_id)))
    .filter((it) => {
      if (!terms.length) return true;
      const h = haystack(it, nodePath(nodes, it.node_id));
      // il testo dei documenti non è nel frontend: il backend dà gli id che corrispondono
      return contentIds.has(it.id) || terms.every((t) => (t.startsWith("#") && t.length > 1 ? it.tags.includes(t.slice(1)) : h.includes(t)));
    })
    .sort((a, b) => a.title.localeCompare(b.title, "it"));
}

/** Genitori possibili per `selfId`: contenitori, escluso il nodo stesso e i suoi discendenti. */
export function parentOptions(nodes: readonly VNode[], selfId: string | null): { id: string; label: string }[] {
  const banned = selfId ? subtree(nodes, selfId) : new Set<string>();
  return nodes
    .filter((n) => isContainer(n.kind) && !banned.has(n.id))
    .map((n) => ({ id: n.id, label: nodePath(nodes, n.id).join(" › ") }))
    .sort((a, b) => a.label.localeCompare(b.label, "it"));
}

const DAY = 86_400;
/** Giorni interi trascorsi da un timestamp unix in secondi. */
export const daysSince = (ts: number, now = Date.now() / 1000) => Math.floor((now - ts) / DAY);
/** Segreti più vecchi della soglia (giorni, 0 = avviso disattivato); senza segreti `secret_changed_at` è 0.
 *  Le chiavi 2FA non si ruotano a scadenza: cambiarle vuol dire riattivare il 2FA sul servizio. */
export const secretExpired = (it: Item, maxDays: number, now?: number) =>
  it.kind !== "totp" && maxDays > 0 && it.secret_changed_at > 0 && daysSince(it.secret_changed_at, now) >= maxDays;
/** OS del server mai rilevato o rilevato da più di 30 giorni: da ricontrollare collegandosi. */
export const OS_STALE_DAYS = 30;
export const osStale = (it: Item, now?: number) => !!it.server && (!it.server.os || daysSince(it.server.os.checked_at, now) >= OS_STALE_DAYS);

export type ListMode = "tree" | "folder" | "kind" | "name";

/**
 * Raggruppa le voci per l'elenco: per cartella ("" = senza cartella, in fondo),
 * per tipologia (nell'ordine di `kindOrder`) o un solo gruppo ordinato per nome.
 * "tree" raggruppa come "folder" ma dentro la cartella ordina per tipologia e poi per nome.
 * In modalità cartella compaiono anche le cartelle note vuote (`folders`) e, se
 * c'è almeno una cartella, sempre "senza cartella" (vi si trascina per toglierla).
 */
export function groupItems(items: readonly Item[], mode: ListMode, kindOrder: readonly string[], folders: readonly string[] = []): { key: string; items: Item[] }[] {
  // per tipologia i server stanno in ordine di OS (gli altri hanno "" e restano per titolo)
  const os = (it: Item) => (mode === "kind" && it.server?.os?.pretty_name) || "";
  const kindRank = (it: Item) => (mode === "tree" ? kindOrder.indexOf(it.kind) : 0);
  const sorted = [...items].sort((a, b) => kindRank(a) - kindRank(b) || os(a).localeCompare(os(b), "it") || a.title.localeCompare(b.title, "it"));
  if (mode === "name") return [{ key: "", items: sorted }];
  const byFolder = mode === "folder" || mode === "tree";
  const keyOf = (it: Item) => (mode === "kind" ? it.kind : it.folder ?? "");
  const map = new Map<string, Item[]>();
  if (byFolder) for (const f of folders) if (f) map.set(f, []);
  for (const it of sorted) map.set(keyOf(it), [...(map.get(keyOf(it)) ?? []), it]);
  if (byFolder && map.size && !map.has("")) map.set("", []);
  const rank = (k: string) => (mode === "kind" ? kindOrder.indexOf(k) : k ? 0 : 1);
  return [...map]
    .map(([key, items]) => ({ key, items }))
    .sort((a, b) => rank(a.key) - rank(b.key) || a.key.localeCompare(b.key, "it"));
}
