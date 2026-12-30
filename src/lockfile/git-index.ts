import { createHash } from 'node:crypto';

/** One entry of git's index: a tracked file, link (120000), submodule (160000) or, in a sparse index, folder (040000). */
export interface IndexEntry {
  mode: number;
  /** From the top of the checkout, with `/`. */
  path: string;
}

/** An index in a form that is not read here, or a broken one. */
export class UnreadableIndex extends Error {}

const STAT = 40;
const HASH = 20;
/** Longer than any path that git can check out. It also bounds the work for the paths of format 4. */
const MAX_PATH = 32_768;

/**
 * Calls `visit` for every entry of a `.git/index`, formats 2 to 4 with SHA-1. Anything else is an
 * `UnreadableIndex`, also after some entries were visited: a split index, which keeps most of them
 * in another file, a SHA-256 repository, an extension that must be understood. Returns whether
 * the index is sparse, that is, has folders in place of the files in them.
 */
export function readIndex(data: Buffer, visit: (entry: IndexEntry) => void): { sparse: boolean } {
  const end = data.length - HASH;
  const need = (at: number, bytes: number) => {
    if (at + bytes > end) throw new UnreadableIndex('cut off');
  };
  need(0, 12);
  if (data.toString('latin1', 0, 4) !== 'DIRC') throw new UnreadableIndex('no index');
  const version = data.readUInt32BE(4);
  if (version < 2 || version > 4) throw new UnreadableIndex('another format');
  const sum = data.subarray(end);
  // git leaves it at zero with `index.skipHash`.
  if (sum.some((byte) => byte !== 0) && !createHash('sha1').update(data.subarray(0, end)).digest().equals(sum)) {
    throw new UnreadableIndex('wrong checksum');
  }

  let at = 12;
  let previous = '';
  for (let left = data.readUInt32BE(8); left > 0; left--) {
    const start = at;
    need(at, STAT + HASH + 2);
    const mode = data.readUInt32BE(at + 24);
    const flags = data.readUInt16BE(at + STAT + HASH);
    at += STAT + HASH + 2;
    if (flags & 0x4000) {
      if (version === 2) throw new UnreadableIndex('flags of another format');
      need(at, 2);
      at += 2;
    }
    let kept = '';
    if (version === 4) {
      let byte = 0x80;
      let strip = -1;
      while (byte & 0x80) {
        need(at, 1);
        byte = data[at++] as number;
        strip = (strip + 1) * 128 + (byte & 0x7f);
        if (strip > previous.length) throw new UnreadableIndex('wrong path');
      }
      kept = previous.slice(0, previous.length - strip);
    }
    const nul = data.indexOf(0, at);
    if (nul === -1 || nul >= end || nul - at + kept.length > MAX_PATH) throw new UnreadableIndex('wrong path');
    // One character for each byte, so that the lengths are those of git.
    const path = kept + data.toString('latin1', at, nul);
    const length = flags & 0xfff;
    if (path === '' || (length === 0xfff ? path.length < length : path.length !== length) || path < previous) {
      throw new UnreadableIndex('wrong path');
    }
    // Up to format 3 an entry is filled up with zeros to a multiple of 8.
    at = version === 4 ? nul + 1 : start + ((nul - start + 8) & ~7);
    need(at, 0);
    previous = path;
    visit({ mode, path: /[\x80-\xff]/.test(path) ? Buffer.from(path, 'latin1').toString('utf8') : path });
  }

  let sparse = false;
  while (at < end) {
    need(at, 8);
    const name = data.toString('latin1', at, at + 4);
    if (name === 'sdir') sparse = true;
    // git may ignore the ones that begin with a capital letter.
    else if (!/^[A-Z]/.test(name)) throw new UnreadableIndex(name === 'link' ? 'a split index' : 'an unknown extension');
    const size = data.readUInt32BE(at + 4);
    need(at + 8, size);
    at += 8 + size;
  }
  return { sparse };
}
