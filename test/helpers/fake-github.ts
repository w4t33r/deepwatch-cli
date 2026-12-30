import { createHash } from 'node:crypto';

import type { Call, Reply } from './fake-fetch.ts';

/** A file, or what git keeps in the place of one. */
export type Kept = string | { link: string } | { submodule: true } | { lfs: true } | { size: number };

export const COMMIT = 'c0'.repeat(20);

const hashOf = (text: string) => createHash('sha1').update(`blob ${Buffer.byteLength(text)}\0${text}`).digest('hex');
const LFS = `version https://git-lfs.github.com/spec/v1\noid sha256:${'0'.repeat(64)}\nsize 12\n`;
const textOf = (kept: Kept): string => (typeof kept === 'string' ? kept : 'link' in kept ? kept.link : 'lfs' in kept ? LFS : '');

/** GitHub's list of files, folders included. */
export function treeOf(files: Record<string, Kept>): unknown[] {
  const folders = new Set(Object.keys(files).flatMap((path) => path.split('/').slice(0, -1).map((_, i, all) => all.slice(0, i + 1).join('/'))));
  return [
    ...[...folders].map((path) => ({ path, mode: '040000', type: 'tree', sha: hashOf(path) })),
    ...Object.entries(files).map(([path, kept]) => {
      if (typeof kept === 'object' && 'submodule' in kept) return { path, mode: '160000', type: 'commit', sha: COMMIT };
      const text = textOf(kept);
      const size = typeof kept === 'object' && 'size' in kept ? kept.size : Buffer.byteLength(text);
      return { path, mode: typeof kept === 'object' && 'link' in kept ? '120000' : '100644', type: 'blob', size, sha: hashOf(text) };
    }),
  ];
}

/** Answers for the public repository `o/r`; undefined for a request to somebody else. */
export function fakeGithub(files: Record<string, Kept>, over: (call: Call) => Reply | undefined = () => undefined): (call: Call) => Reply | undefined {
  return (call) => {
    const { origin, pathname, href } = new URL(call.url);
    if (origin !== 'https://api.github.com' && origin !== 'https://raw.githubusercontent.com') return undefined;
    const special = over(call);
    if (special) return special;
    if (href === 'https://api.github.com/repos/o/r/commits/HEAD') return { raw: COMMIT };
    if (href === `https://api.github.com/repos/o/r/git/trees/${COMMIT}?recursive=1`) return { body: { sha: COMMIT, tree: treeOf(files), truncated: false } };
    const start = `/o/r/${COMMIT}/`;
    if (origin === 'https://raw.githubusercontent.com' && pathname.startsWith(start)) {
      const kept = files[decodeURIComponent(pathname.slice(start.length))];
      if (kept !== undefined) return { raw: textOf(kept) };
    }
    return { status: 404 };
  };
}
