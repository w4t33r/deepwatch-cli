import type { DepGraphData, Entry, LockfileData } from './collect.ts';

/** At most this many direct dependencies are named per package. */
export const INTRODUCED_MAX = 5;

/** The direct dependencies a package comes through: how many, and the first of them by name. */
export interface Introduced {
  names: string[];
  count: number;
}

/**
 * For each of `wanted` (`name@version`), the project's direct dependencies (`name@version`) it is
 * reachable from; a direct dependency lists itself. Empty when the lockfile gives no
 * graph. `extraRoots` are `name@spec` pairs from package.json, for Yarn 1, whose lockfile
 * records no roots.
 */
export function introducedBy(
  data: Pick<LockfileData, 'entries' | 'graph'>,
  wanted: Iterable<string>,
  extraRoots: ReadonlyArray<{ name: string; spec: string }> = [],
): Map<string, Introduced> {
  const out = new Map<string, Introduced>();
  const graph = data.graph;
  if (!graph) return out;
  const idOf = ids(data);
  const numbers = new Map<string, number>();
  const nodes: string[] = [];
  const numberOf = (node: string): number => {
    const known = numbers.get(node);
    if (known !== undefined) return known;
    numbers.set(node, nodes.length);
    return nodes.push(node) - 1;
  };
  const rootsById = new Map<string, number[]>();
  for (const root of rootsOf(graph, extraRoots)) {
    const id = idOf.get(root);
    if (id !== undefined) rootsById.set(id, [...(rootsById.get(id) ?? []), numberOf(root)]);
  }
  const edges: number[][] = [];
  for (let i = 0; i < nodes.length; i++) edges.push((graph.edges.get(nodes[i] as string) ?? []).map(numberOf));
  const wantedIds = [...new Set(wanted)];
  const placeOf = new Map(wantedIds.map((id, i) => [id, i]));
  // The nodes of each wanted id, as pairs of numbers.
  const targets = nodes.flatMap((node, i) => {
    const place = placeOf.get(idOf.get(node) ?? '');
    return place === undefined ? [] : [[place, i] as const];
  });

  // 32 roots at a time, one bit each: from every root alone, a large lockfile takes minutes.
  const roots = [...rootsById].sort(([a], [b]) => (a < b ? -1 : 1));
  const reached = new Int32Array(nodes.length);
  // The bits that a node has and did not pass on yet.
  const fresh = new Int32Array(nodes.length);
  const reachedIds = new Int32Array(wantedIds.length);
  const found = wantedIds.map((): Introduced => ({ names: [], count: 0 }));
  for (let from = 0; from < roots.length && targets.length > 0; from += 32) {
    reached.fill(0);
    reachedIds.fill(0);
    const queue: number[] = [];
    const pass = (node: number, bits: number) => {
      const added = bits & ~(reached[node] as number);
      if (added === 0) return;
      reached[node] = (reached[node] as number) | added;
      if (fresh[node] === 0) queue.push(node);
      fresh[node] = (fresh[node] as number) | added;
    };
    for (const [bit, [, starts]] of roots.slice(from, from + 32).entries()) for (const node of starts) pass(node, 1 << bit);
    for (let i = 0; i < queue.length; i++) {
      const node = queue[i] as number;
      const bits = fresh[node] as number;
      fresh[node] = 0;
      for (const to of edges[node] as number[]) pass(to, bits);
    }
    for (const [place, node] of targets) reachedIds[place] = (reachedIds[place] as number) | (reached[node] as number);
    for (const [place, one] of found.entries()) {
      // The lowest bit that is left, until none is.
      for (let bits = reachedIds[place] as number; bits !== 0; bits &= bits - 1) {
        if (one.names.length < INTRODUCED_MAX) one.names.push((roots[from + 31 - Math.clz32(bits & -bits)] as [string, number[]])[0]);
        one.count++;
      }
    }
  }
  for (const [i, one] of found.entries()) if (one.count > 0) out.set(wantedIds[i] as string, one);
  return out;
}

/**
 * For each of `wanted` (`name@version`), the shortest chain that brings it in: from a
 * direct dependency down to the package itself, so a direct dependency is alone in its
 * chain. A package the graph does not reach is left out. `extraRoots` as in `introducedBy`.
 */
export function shortestPaths(
  data: Pick<LockfileData, 'entries' | 'graph'>,
  wanted: Iterable<string>,
  extraRoots: ReadonlyArray<{ name: string; spec: string }> = [],
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const missing = new Set(wanted);
  const graph = data.graph;
  if (!graph || missing.size === 0) return out;
  const idOf = ids(data);
  // Breadth first from all roots at once: the first copy reached is the closest one.
  const queue = [...rootsOf(graph, extraRoots)];
  const from = new Map<string, string | undefined>(queue.map((root) => [root, undefined]));
  for (let i = 0; i < queue.length && missing.size > 0; i++) {
    const node = queue[i] as string;
    const id = idOf.get(node);
    if (id !== undefined && missing.delete(id)) {
      const chain: string[] = [];
      for (let at: string | undefined = node; at !== undefined; at = from.get(at)) {
        const step = idOf.get(at);
        if (step !== undefined) chain.push(step);
      }
      out.set(id, chain.reverse());
    }
    for (const next of graph.edges.get(node) ?? []) {
      if (from.has(next)) continue;
      from.set(next, node);
      queue.push(next);
    }
  }
  return out;
}

/** `name@version` by the entry's path in the lockfile. */
function ids(data: { entries: readonly Entry[] }): Map<string, string> {
  return new Map(data.entries.map((e) => [e.path, `${e.name}@${e.version}`]));
}

function rootsOf(graph: DepGraphData, extraRoots: ReadonlyArray<{ name: string; spec: string }>): Set<string> {
  const roots = new Set(graph.roots);
  for (const { name, spec } of extraRoots) {
    const path = graph.bySpec?.get(`${name}@${spec}`);
    if (path !== undefined) roots.add(path);
  }
  return roots;
}
