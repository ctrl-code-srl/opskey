/** Albero di disposizione delle schede (gruppi affiancati/sovrapposti come in VS Code). Puro, senza Vue. */

export interface Group {
  type: "group";
  id: string;
  tabs: string[];
  active: string | null;
}
export interface Split {
  type: "split";
  dir: "row" | "col"; // row = figli affiancati, col = figli impilati
  children: Layout[];
  sizes: number[]; // frazioni, somma 1
}
export type Layout = Group | Split;
export type Zone = "center" | "left" | "right" | "top" | "bottom";

export const MIN = 0.1;
let gseq = 0;
const newGroup = (tab: string): Group => ({ type: "group", id: `g${++gseq}`, tabs: [tab], active: tab });
// clone profondo; JSON funziona anche sui proxy reattivi di Vue (structuredClone no)
const clone = (l: Layout): Layout => JSON.parse(JSON.stringify(l));

export function groups(l: Layout | null): Group[] {
  if (!l) return [];
  return l.type === "group" ? [l] : l.children.flatMap(groups);
}

export function groupOf(l: Layout | null, tabId: string): Group | null {
  return groups(l).find((g) => g.tabs.includes(tabId)) ?? null;
}

/** Trova il nodo del gruppo con il suo split genitore. */
function locate(l: Layout, groupId: string, parent: Split | null = null, index = 0): { node: Group; parent: Split | null; index: number } | null {
  if (l.type === "group") return l.id === groupId ? { node: l, parent, index } : null;
  for (let i = 0; i < l.children.length; i++) {
    const r = locate(l.children[i]!, groupId, l, i);
    if (r) return r;
  }
  return null;
}

/** Rimuove gruppi vuoti, collassa split con un figlio, appiattisce split annidati con la stessa direzione. */
function prune(l: Layout): Layout | null {
  if (l.type === "group") return l.tabs.length ? l : null;
  const children: Layout[] = [];
  const sizes: number[] = [];
  l.children.forEach((c, i) => {
    const p = prune(c);
    if (!p) return;
    if (p.type === "split" && p.dir === l.dir) {
      children.push(...p.children);
      sizes.push(...p.sizes.map((s) => s * l.sizes[i]!));
    } else {
      children.push(p);
      sizes.push(l.sizes[i]!);
    }
  });
  if (!children.length) return null;
  if (children.length === 1) return children[0]!;
  const tot = sizes.reduce((a, b) => a + b, 0);
  return { ...l, children, sizes: sizes.map((s) => s / tot) };
}

function detach(g: Group, tabId: string) {
  const i = g.tabs.indexOf(tabId);
  g.tabs.splice(i, 1);
  if (g.active === tabId) g.active = g.tabs[Math.min(i, g.tabs.length - 1)] ?? null;
}

export function addTab(l: Layout | null, tabId: string, groupId?: string): Layout {
  if (!l) return newGroup(tabId);
  const root = clone(l);
  const g = groups(root).find((x) => x.id === groupId) ?? groups(root)[0]!;
  g.tabs.push(tabId);
  g.active = tabId;
  return root;
}

export function removeTab(l: Layout | null, tabId: string): Layout | null {
  if (!l) return null;
  const root = clone(l);
  const g = groupOf(root, tabId);
  if (!g) return l;
  detach(g, tabId);
  return prune(root);
}

export function moveTab(l: Layout, tabId: string, targetGroupId: string, zone: Zone): Layout {
  const src0 = groupOf(l, tabId);
  if (!src0 || !locate(l, targetGroupId)) return l;
  if (src0.id === targetGroupId && (zone === "center" || src0.tabs.length === 1)) {
    if (src0.active === tabId) return l;
    const root = clone(l);
    groupOf(root, tabId)!.active = tabId;
    return root;
  }
  const root = clone(l);
  detach(groupOf(root, tabId)!, tabId);
  const { node: target, parent, index } = locate(root, targetGroupId)!;
  if (zone === "center") {
    target.tabs.push(tabId);
    target.active = tabId;
    return prune(root)!;
  }
  const dir = zone === "left" || zone === "right" ? "row" : "col";
  const after = zone === "right" || zone === "bottom";
  const ng = newGroup(tabId);
  if (parent && parent.dir === dir) {
    const half = parent.sizes[index]! / 2;
    parent.sizes[index] = half;
    parent.children.splice(index + (after ? 1 : 0), 0, ng);
    parent.sizes.splice(index + (after ? 1 : 0), 0, half);
    return prune(root)!;
  }
  const split: Split = { type: "split", dir, children: after ? [target, ng] : [ng, target], sizes: [0.5, 0.5] };
  if (!parent) return prune(split)!;
  parent.children[index] = split;
  return prune(root)!;
}

/** Sposta il separatore `index` (tra figlio index e index+1) dello split in `path` di `delta` (frazione dello split). */
export function resize(l: Layout, path: number[], index: number, delta: number): Layout {
  const root = clone(l);
  let s: Layout = root;
  for (const i of path) {
    if (s.type !== "split") return l;
    s = s.children[i]!;
  }
  if (s.type !== "split" || index < 0 || index >= s.children.length - 1) return l;
  const tot = s.sizes[index]! + s.sizes[index + 1]!;
  if (tot < 2 * MIN) return l;
  const a = Math.min(Math.max(s.sizes[index]! + delta, MIN), tot - MIN);
  s.sizes[index] = a;
  s.sizes[index + 1] = tot - a;
  return root;
}

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}
export interface GroupRect extends Rect {
  group: Group;
}
export interface SepRect extends Rect {
  path: number[]; // percorso dello split dalla radice
  index: number;
  dir: "row" | "col";
  extent: number; // larghezza (row) o altezza (col) dello split, per convertire pixel in frazione
  value: number; // dimensione del figlio prima del separatore
}

/** Rettangoli in frazioni 0..1 di gruppi e separatori (per i separatori: linea a spessore zero). */
export function rects(l: Layout | null): { groups: GroupRect[]; seps: SepRect[] } {
  const out = { groups: [] as GroupRect[], seps: [] as SepRect[] };
  const walk = (n: Layout, r: Rect, path: number[]) => {
    if (n.type === "group") return void out.groups.push({ group: n, ...r });
    let off = 0;
    n.children.forEach((c, i) => {
      const s = n.sizes[i]!;
      const cr = n.dir === "row" ? { x: r.x + off * r.w, y: r.y, w: s * r.w, h: r.h } : { x: r.x, y: r.y + off * r.h, w: r.w, h: s * r.h };
      walk(c, cr, [...path, i]);
      off += s;
      if (i < n.children.length - 1) {
        const sep = n.dir === "row" ? { x: cr.x + cr.w, y: r.y, w: 0, h: r.h } : { x: r.x, y: cr.y + cr.h, w: r.w, h: 0 };
        out.seps.push({ ...sep, path, index: i, dir: n.dir, extent: n.dir === "row" ? r.w : r.h, value: s });
      }
    });
  };
  if (l) walk(l, { x: 0, y: 0, w: 1, h: 1 }, []);
  return out;
}
