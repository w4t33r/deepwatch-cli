import { gunzipSync } from 'node:zlib';

import { foldName } from './modules.ts';

/**
 * A reader for npm package tarballs (gzipped ustar, with pax and GNU long names). It only
 * reads: nothing is written to disk, and paths are kept as strings, never resolved
 * against a real folder. Limits keep a hostile archive (a gzip bomb, millions of
 * entries) from exhausting memory.
 *
 * It follows the `tar` package that npm extracts with, its leniency included: a stricter
 * reader sees other files than npm installs. Whatever another package manager may read
 * differently, and no packer writes, is listed in `odd`.
 */

export interface TarLimits {
  /** Bytes after gunzip. */
  maxUnpacked: number;
  maxEntries: number;
}

export const DEFAULT_LIMITS: TarLimits = { maxUnpacked: 128 * 1024 * 1024, maxEntries: 20_000 };

/** A tarball deepwatch refuses to read: too big, too many entries, or not an archive. */
export class TarError extends Error {
  override name = 'TarError';
  /** An archive no packer writes, which another reader may still install. */
  readonly malformed: boolean;
  /** It ends too early, as a download that broke off does. */
  readonly cutOff: boolean;
  constructor(message: string, kind?: 'malformed' | 'cut off') {
    super(message);
    this.malformed = kind !== undefined;
    this.cutOff = kind === 'cut off';
  }
}

export interface TarContents {
  /** Regular files by path, as npm would install them. */
  files: Map<string, Uint8Array>;
  /** What in the archive may be read in more than one way, each kind once. */
  odd: string[];
  /**
   * Different files whose names differ in case only, two and two. Windows and macOS keep one of
   * them, the later one; Linux keeps both, so unlike what is in `odd` it can be meant.
   */
  sameNames: Array<[string, string]>;
}

/** Longer pax headers and long names are skipped by npm. */
const MAX_META = 1024 * 1024;
const FILE = new Set(['0', '7']);
const LINK = new Set(['1', '2']);
const META = new Set(['x', 'X', 'g', 'L', 'N', 'K']);
/** Types the `tar` package knows. Others are skipped with their data. */
const KNOWN = new Set([...FILE, ...LINK, ...META, '3', '4', '5', '6', 'A', 'D', 'I', 'M', 'S', 'V']);

/** The values of pax headers that matter here. The `tar` package makes a number of digits. */
interface Pax {
  path?: string | number;
  size?: string | number;
}

/** {@link readTar} without the remarks. */
export function readTgz(bytes: Uint8Array, limits: TarLimits = DEFAULT_LIMITS): Map<string, Uint8Array> {
  return readTar(bytes, limits).files;
}

/**
 * The files of a package tarball, with the first path segment dropped as npm does
 * (`package/`). Later entries of the same path win, as when extracting. Links are left
 * out, as npm does.
 */
export function readTar(bytes: Uint8Array, limits: TarLimits = DEFAULT_LIMITS): TarContents {
  const tar = unpack(bytes, limits);
  const files = new Map<string, Uint8Array>();
  const odd = new Set<string>();
  if (!isGzip(bytes)) odd.add('no compression');
  let entries = 0;
  // Pax values wait for the next entry that is not metadata; npm merges several headers.
  let next: Pax | undefined;
  let global: Pax | undefined;
  let zeros = 0;
  let at = 0;
  while (at + 512 <= tar.length) {
    const block = tar.subarray(at, at + 512);
    at += 512;
    const header = readHeader(block, next, global);
    if (header === 'null') {
      // Two in a row end the archive; one alone does so only for some readers.
      if (++zeros === 2) break;
      continue;
    }
    if (zeros > 0) odd.add('entries after an empty block');
    zeros = 0;
    if (++entries > limits.maxEntries) throw new TarError(`more than ${limits.maxEntries} entries`);
    if (typeof header === 'string') {
      // npm goes on with the block after it.
      odd.add(header);
      continue;
    }

    const { type, size } = header;
    if (!Number.isSafeInteger(size) || size < 0) throw new TarError('an entry with an impossible size', 'malformed');
    // npm refuses these too.
    if (at + size > tar.length) throw new TarError('truncated archive', 'cut off');
    const data = tar.subarray(at, at + size);
    at += Math.ceil(size / 512) * 512;
    for (const remark of header.odd) odd.add(remark);

    if (META.has(type)) {
      if (size > MAX_META) odd.add('a very long header');
      else if (size > 0) {
        if (type === 'g') global = readPax(data, global, odd);
        else if (type === 'x' || type === 'X') next = readPax(data, next, odd);
        else if (type !== 'K') {
          if (next?.path !== undefined) odd.add('several headers for one file');
          next = { ...next, path: text(data) };
        }
      }
      if (type === 'N' || type === 'X' || type === 'K') odd.add(`an entry of type ${type}`);
      if (type === 'g' && global?.size !== undefined) odd.add('a size for every file');
      if (type === 'g' && global?.path !== undefined) odd.add('a name for every file');
      continue;
    }
    next = undefined;
    if (type !== '5' && !FILE.has(type)) {
      if (size > 0 || !KNOWN.has(type)) odd.add(LINK.has(type) ? 'a link with data' : 'an entry of an unusual type');
      continue;
    }
    if (type === '5') continue;

    const path = installPath(header.path, odd);
    if (path === undefined) continue;
    // pnpm drops one at the end on Windows. The icon of a macOS folder is an empty file `Icon\r`.
    if (/[\0-\x1f\x7f]/.test(path) && !(size === 0 && /(?:^|\/)Icon\r$/.test(path))) odd.add('a control character in a name');
    const before = files.get(path);
    if (before !== undefined && Buffer.compare(before, data) !== 0) odd.add('two different files of one name');
    files.set(path, data);
  }
  if (zeros === 2 && tar.subarray(at).some((b) => b !== 0)) odd.add('data after the end');
  return { files, odd: [...odd], sameNames: sameNames(files) };
}

function sameNames(files: ReadonlyMap<string, Uint8Array>): Array<[string, string]> {
  const known = new Map<string, string>();
  const out: Array<[string, string]> = [];
  for (const [path, data] of files) {
    const name = foldName(path);
    const other = known.get(name);
    if (other === undefined) known.set(name, path);
    else if (Buffer.compare(files.get(other) as Uint8Array, data) !== 0) out.push([other, path]);
  }
  return out;
}

const isGzip = (bytes: Uint8Array) => bytes[0] === 0x1f && bytes[1] === 0x8b;

function unpack(bytes: Uint8Array, limits: TarLimits): Buffer {
  if (!isGzip(bytes)) {
    // npm installs a plain tar too. Anything else, such as a proxy's web page, is no archive.
    const tar = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (tar.length > limits.maxUnpacked) throw tooBig(limits);
    if (tar.length < 512 || typeof readHeader(tar.subarray(0, 512), undefined, undefined) === 'string') {
      throw new TarError('not a gzip file');
    }
    return tar;
  }
  try {
    return gunzipSync(bytes, { maxOutputLength: limits.maxUnpacked });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ERR_BUFFER_TOO_LARGE' || err instanceof RangeError) throw tooBig(limits);
    throw new TarError(`a broken gzip file: ${(err as Error).message}`, 'cut off');
  }
}

const tooBig = (limits: TarLimits) => new TarError(`more than ${Math.round(limits.maxUnpacked / 1024 / 1024)} MB unpacked`);

interface Header {
  type: string;
  size: number;
  path: string;
  odd: string[];
}

/** A header block, `null` for an empty one, or why npm passes over it and reads the next block. */
function readHeader(block: Buffer, next: Pax | undefined, global: Pax | undefined): Header | 'null' | string {
  const odd: string[] = [];
  let size: number | undefined;
  let stored: number | undefined;
  const ustar = block.toString('latin1', 257, 265) === 'ustar\u000000';
  try {
    size = number(block, 124, 12);
    stored = number(block, 148, 12);
    for (const [from, length] of [[100, 8], [108, 8], [116, 8], [136, 12], ...(ustar ? [[329, 8], [337, 8]] : [])] as Array<[number, number]>) {
      number(block, from, length);
    }
    if (ustar && block[475] === 0) for (const from of [476, 488]) number(block, from, 12);
  } catch {
    return 'a header with a broken number';
  }
  let sum = 256;
  for (let i = 0; i < 512; i++) if (i < 148 || i >= 156) sum += block[i] as number;
  if (stored === undefined && sum === 256) return 'null';
  if (stored !== sum) return 'a header with a wrong checksum';

  const own = text(block.subarray(0, 100));
  const path = next?.path ?? own;
  // npm fails on these two: a name of digits only is a number to it.
  if (typeof path === 'number') return 'a name of digits only';
  // Read by some programs whatever the magic says.
  const prefix = text(block.subarray(345, ustar && block[475] !== 0 ? 500 : 475));
  if (!ustar && block.toString('latin1', 257, 262) === 'ustar' && prefix !== '') odd.push('a folder in an old format');
  const folder = ustar && (prefix !== '' || block[475] !== 0) ? `${prefix}/` : '';
  if (folder + path === '') return 'an entry without a name';
  let type = text(block.subarray(156, 157)) || '0';
  // Older tar programs wrote a folder as a file with a slash at the end. It has no data.
  if (type === '0' && path.endsWith('/')) type = '5';
  const linkTo = text(block.subarray(157, 257)) !== '';
  if (LINK.has(type) ? !linkTo : linkTo && type !== 'x' && type !== 'g') return 'a link target in the wrong place';

  const written = size ?? 0;
  const declared = next?.size ?? global?.size;
  size = Number(declared ?? written);
  if (type === '5') {
    if (size !== 0) odd.push('a folder with data');
    size = 0;
  }
  return { type, size, path: next?.path === undefined ? folder + own : path, odd };
}

/**
 * Pax records, `<length> <key>=<value>\n`, line by line as the `tar` package reads them. Others
 * go by the length, and a value may hold any bytes (macOS writes file attributes so): that is
 * odd only when the two ways give another name or size, or when the lengths lead nowhere.
 */
function readPax(data: Buffer, before: Pax | undefined, odd: Set<string>): Pax {
  if (before !== undefined) odd.add('several headers for one file');
  const lines: Pax = {};
  for (const line of data.toString('utf8').replace(/\n$/, '').split('\n')) {
    const length = parseInt(line, 10);
    if (length === Buffer.byteLength(line) + 1) takeRecord(line.slice(`${length} `.length), lines);
  }
  const records = paxByLength(data);
  if (records === undefined) odd.add('a header record with a wrong length');
  else if (records.isUnclear || records.path !== lines.path || records.size !== lines.size) odd.add('header records that can be read in two ways');
  return { ...before, ...lines };
}

/**
 * The records one after the other, each as long as it says; undefined when one is not.
 * `isUnclear`: package managers take a name or a size from them in different ways.
 */
function paxByLength(data: Buffer): (Pax & { isUnclear: boolean }) | undefined {
  const out: Pax & { isUnclear: boolean } = { isUnclear: false };
  const seen = new Set<string>();
  for (let at = 0; at < data.length; ) {
    const digits = /^[1-9][0-9]*(?= )/.exec(data.toString('latin1', at, at + 20))?.[0];
    const end = at + Number(digits);
    // The shortest record is `<length> =\n`.
    if (digits === undefined || end < at + digits.length + 3 || end > data.length || data[end - 1] !== 0x0a) return undefined;
    const record = data.toString('utf8', at + digits.length + 1, end - 1);
    const key = /^(?:path|size|linkpath)(?==)/.exec(record)?.[0];
    if (key !== undefined) {
      if (seen.has(key) || record.includes('\0') || record === 'path=') out.isUnclear = true;
      seen.add(key);
    }
    takeRecord(record, out);
    at = end;
  }
  return out;
}

function takeRecord(record: string, out: Pax): void {
  const at = record.indexOf('=');
  const key = at === -1 ? record : record.slice(0, at);
  if (key !== 'path' && key !== 'size') return;
  const value = at === -1 ? '' : record.slice(at + 1);
  out[key] = /^[0-9]+$/.test(value) ? Number(value) : value;
}

/** Where npm puts a file, below the package's folder; undefined when it leaves it out. */
function installPath(path: string, odd: Set<string>): string | undefined {
  // npm turns `\` into `/` on Windows only.
  if (path.includes('\\')) odd.add('a name with a backslash');
  const parts = path.replaceAll('\\', '/').split('/');
  if (parts[0] === '' || parts[0] === '.') odd.add('a name that starts at another place');
  // An absolute name loses its first slash, and with it what npm drops as the first segment.
  const rest = parts.slice(1);
  if (rest.includes('..')) {
    odd.add('a name that goes up');
    return undefined;
  }
  const inPackage = rest.filter((p) => p !== '' && p !== '.').join('/');
  return inPackage === '' ? undefined : inPackage;
}

/** Text up to the first NUL, and after it from the next line on: so does the `tar` package. */
function text(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8').replace(/\0.*/, '');
}

/**
 * A number field: octal digits, as many as there are, or base 256 after a byte 0x80 or
 * 0xff. Undefined without a digit; throws for what the `tar` package refuses.
 */
function number(block: Buffer, from: number, length: number): number | undefined {
  const field = block.subarray(from, from + length);
  const first = field[0] as number;
  if ((first & 0x80) === 0) {
    const n = parseInt(field.toString('utf8').replace(/\0.*$/, '').trim(), 8);
    return Number.isNaN(n) ? undefined : n;
  }
  if (first !== 0x80 && first !== 0xff) throw new TarError('invalid base 256 number');
  let n = 0;
  for (const byte of field.subarray(1)) n = n * 256 + (first === 0xff ? 255 - byte : byte);
  if (!Number.isSafeInteger(n)) throw new TarError('number out of range');
  return first === 0xff ? -n - 1 : n;
}
