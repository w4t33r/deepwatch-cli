import { withoutCredentials } from '../text.ts';

/** What to look for: an entry by its install path or key, or better, by one of its URLs. */
export interface Place {
  path?: string | undefined;
  urls?: readonly string[];
}

/** One text to look for, and the first lines that have it. */
interface Wanted {
  text: string;
  /** Anywhere in a line. */
  first?: number;
  /** As a whole word, and the same from the `packages` section on. */
  word?: number;
  wordInPackages?: number;
}

/**
 * Line numbers in a lockfile, best effort, for annotations on a pull request's diff.
 * Parsers read JSON and YAML without positions, so this searches the text instead: once for
 * all places, because a lockfile can have as many findings as lines.
 *
 * A place is the line with one of its `urls` (the copy a lockfile signal is about, which is the
 * line a pull request changed), else the line that opens its entry, found by its install path
 * or key (`node_modules/a`, `a@1.0.0`, a Yarn 1 header spec).
 */
export function findLines(text: string, places: readonly Place[]): Array<number | undefined> {
  const wanted = new Map<string, Wanted>();
  const want = (t: string): Wanted | undefined => {
    if (t !== '' && !wanted.has(t)) wanted.set(t, { text: t });
    return wanted.get(t);
  };
  const looked = places.map(({ path, urls }) => ({
    urls: (urls ?? []).map(want),
    // A Yarn 1 path lists every spec of the entry; the header has them in the same order.
    key: want((path ?? '').split(', ')[0] as string),
  }));
  search(text, [...wanted.values()]);
  return looked.map(({ urls, key }) => urls.find((w) => w?.first !== undefined)?.first ?? key?.wordInPackages ?? key?.word);
}

/**
 * Finds all of `wanted` in one pass (Aho and Corasick): the texts are a tree of characters, and
 * `back` leads from each node to the longest end of it that begins another text.
 */
function search(text: string, wanted: readonly Wanted[]): void {
  if (wanted.length === 0) return;
  const next: Array<Map<string, number>> = [new Map()];
  const ends: Array<Wanted | undefined> = [undefined];
  for (const w of wanted) {
    let node = 0;
    for (let i = 0; i < w.text.length; i++) {
      const c = w.text[i] as string;
      let to = next[node]?.get(c);
      if (to === undefined) {
        to = next.length;
        next.push(new Map());
        ends.push(undefined);
        next[node]?.set(c, to);
      }
      node = to;
    }
    ends[node] = w;
  }
  const back = new Int32Array(next.length);
  // The nearest node on the way back where a text ends; 0 for none.
  const shorter = new Int32Array(next.length);
  const step = (from: number, c: string): number => {
    for (let node = from; ; node = back[node] as number) {
      const to = next[node]?.get(c);
      if (to !== undefined) return to;
      if (node === 0) return 0;
    }
  };
  const queue = [0];
  for (let i = 0; i < queue.length; i++) {
    const node = queue[i] as number;
    for (const [c, to] of next[node] as Map<string, number>) {
      const end = node === 0 ? 0 : step(back[node] as number, c);
      back[to] = end;
      shorter[to] = ends[end] === undefined ? (shorter[end] as number) : end;
      queue.push(to);
    }
  }

  let isInPackages = false;
  for (const [i, raw] of text.split(/\r?\n/).entries()) {
    // As the URLs of the findings are.
    const line = withoutCredentials(raw);
    isInPackages ||= /^\s*"?packages"?\s*:/.test(line);
    let node = 0;
    for (let at = 0; at < line.length; at++) {
      node = step(node, line[at] as string);
      for (let n = ends[node] === undefined ? (shorter[node] as number) : node; n !== 0; n = shorter[n] as number) {
        const w = ends[n] as Wanted;
        w.first ??= i + 1;
        if (w.wordInPackages !== undefined || (w.word !== undefined && !isInPackages)) continue;
        // The key as a whole word: `a@1.0.0` must not match inside `ba@1.0.0`.
        const start = at - w.text.length;
        if ((start >= 0 && !/[\s"']/.test(line[start] as string)) || (at + 1 < line.length && !/["'\s:(,]/.test(line[at + 1] as string))) continue;
        w.word ??= i + 1;
        if (isInPackages) w.wordInPackages = i + 1;
      }
    }
  }
}
