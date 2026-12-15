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

export function childrenOf(nodes: readonly VNode[], parentId: string | null): VNode[] {
  return nodes.filter((n) => n.parent_id === parentId).sort((a, b) => a.name.localeCompare(b.name, "it"));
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
    item.kind,
    ...item.tags.map((t) => `#${t}`),
    ...item.fields.map((f) => f.name + (f.secret ? "" : ` ${f.value}`)),
    item.server ? `${item.server.username}@${item.server.host}` : "",
    item.file?.name ?? "",
    ...path,
  ]
    .join(" ")
    .toLowerCase();
}

/** Ogni parola della query deve comparire; `#tag` cerca il tag esatto. */
export function searchItems(items: readonly Item[], nodes: readonly VNode[], query: string, scope: string | null): Item[] {
  const inScope = scope ? subtree(nodes, scope) : null;
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return items
    .filter((it) => !inScope || (it.node_id !== null && inScope.has(it.node_id)))
    .filter((it) => {
      if (!terms.length) return true;
      const h = haystack(it, nodePath(nodes, it.node_id));
      return terms.every((t) => (t.startsWith("#") && t.length > 1 ? it.tags.includes(t.slice(1)) : h.includes(t)));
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
