import { InputError } from '../errors.ts';
import { jsonProblem } from '../text.ts';
import type { LockedPackage, PackageSource } from '../types.ts';
import { binCommands } from './bin.ts';
import { PackageCollector, readIntegrity, type LockfileData } from './collect.ts';
import { classify } from './graph.ts';
import { isGitSpec, splitNameSpec, tarballPath } from './spec.ts';

type Obj = Record<string, unknown>;
const SUPPORTED_VERSIONS = new Set([0, 1, 2, 3]);

/**
 * Parse Bun's text lockfile `bun.lock` (JSONC, lockfileVersion 0-3).
 *
 * `packages` is keyed by install path: `name`, an alias, or `parent/child` for a nested
 * copy. Each value is a tuple whose first item is the real `name@version` (or
 * `name@github:...`, `name@file:...`). Dev and optional are derived by walking from the
 * workspaces' dependencies, resolving each dependency the way the installer does:
 * the nested path first, then one level up, up to the root.
 */
export function parseBunLockfile(text: string): LockedPackage[] {
  return readBunLockfile(text).packages;
}

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/** The packages, every copy of each, and the project's dependency specs (its workspaces), from a bun.lock. */
export function readBunLockfile(text: string): LockfileData {
  const doc = parseJsonc(text, 'bun.lock');
  if (!isObj(doc)) throw new InputError('bun.lock: top level is not an object');
  const version = doc['lockfileVersion'];
  if (typeof version !== 'number' || !SUPPORTED_VERSIONS.has(version)) {
    throw new InputError(`bun.lock: lockfileVersion ${String(version)} is not supported (need 0-3)`);
  }
  const packages = isObj(doc['packages']) ? doc['packages'] : {};
  const workspaces = isObj(doc['workspaces']) ? doc['workspaces'] : {};

  const resolve = (from: string[], dep: string): string | undefined => {
    for (let depth = from.length; depth >= 0; depth--) {
      const key = [...from.slice(0, depth), dep].join('/');
      if (key in packages) return key;
    }
    return undefined;
  };

  const out = new PackageCollector();
  const roots = { prod: [] as string[], dev: [] as string[], optional: [] as string[] };
  for (const ws of Object.values(workspaces)) {
    if (!isObj(ws)) continue;
    const scope = typeof ws['name'] === 'string' ? [ws['name']] : [];
    const add = (field: string, into: string[]) => {
      for (const [dep, spec] of Object.entries(isObj(ws[field]) ? ws[field] : {})) {
        const key = resolve(scope, dep);
        out.directEntry(dep, spec, key);
        if (key) into.push(key);
      }
    };
    add('dependencies', roots.prod);
    add('peerDependencies', roots.prod);
    add('devDependencies', roots.dev);
    add('optionalDependencies', roots.optional);
  }

  const edges = (key: string) => {
    const info = tupleInfo(packages[key]);
    const path = splitPath(key);
    const pick = (field: string) =>
      Object.keys(isObj(info[field]) ? info[field] : {}).flatMap((dep) => {
        const found = resolve(path, dep);
        return found ? [found] : [];
      });
    return { deps: [...pick('dependencies'), ...pick('peerDependencies')], optional: pick('optionalDependencies') };
  };

  const keys = Object.keys(packages);
  const reach = classify({ roots, edges }, keys);
  out.graph({
    roots: [...new Set([...roots.prod, ...roots.dev, ...roots.optional])],
    edges: new Map(keys.map((key) => {
      const e = edges(key);
      return [key, [...e.deps, ...e.optional]];
    })),
  });
  for (const field of ['overrides', 'catalog']) {
    for (const spec of Object.values(isObj(doc[field]) ? doc[field] : {})) out.spec(spec);
  }
  for (const [folder, ws] of Object.entries(workspaces)) {
    out.folder(folder);
    if (isObj(ws)) for (const field of DEP_FIELDS) out.specsOf(ws[field]);
  }
  for (const key of keys) {
    const tuple = packages[key];
    if (!Array.isArray(tuple) || typeof tuple[0] !== 'string') {
      throw new InputError(`bun.lock: package "${key}" is not a [name@version, ...] tuple`);
    }
    const id = splitNameSpec(tuple[0]);
    if (!id) throw new InputError(`bun.lock: cannot read "${tuple[0]}"`);
    const kind = specKind(id.spec);
    if (kind === undefined) continue;
    const r = reach.get(key) ?? { dev: false, optional: false };
    // Empty for npmjs, else the tarball's URL, whatever it ends in.
    const url = typeof tuple[1] === 'string' ? tuple[1] : '';
    // A tarball by its URL or path has no second place for one: [id, info, integrity].
    const hash = kind === 'registry' ? tuple[3] : (kind === 'remote' || kind === 'file') && typeof tuple[2] === 'string' ? tuple[2] : undefined;
    const integrity = readIntegrity(hash, `bun.lock: package "${key}"`);
    const bin = binCommands(id.name, tupleInfo(tuple)['bin']);
    out.add({
      name: id.name,
      version: kind === 'registry' ? id.spec : (versionFromInfo(tuple) ?? id.spec),
      source: kind,
      path: key,
      dev: r.dev,
      optional: r.optional,
      ...(kind === 'registry' && url !== '' && { resolved: url }),
      // Without a scheme, `vendor/a.tgz` would be a path on the registry, as Yarn 1 and pnpm read it.
      ...(kind !== 'registry' && { resolved: kind === 'file' && !/^(?:file|link):/.test(id.spec) ? `file:${id.spec}` : id.spec }),
      ...(integrity && { integrity }),
      ...(bin.length > 0 && { bin }),
    });
  }
  return out.data();
}

/** The kind of a resolved spec; undefined for workspace and root entries (local code). */
function specKind(spec: string): PackageSource | undefined {
  if (/^(workspace|root):/.test(spec)) return undefined;
  if (isGitSpec(spec)) return 'git';
  if (/^(file|link):/.test(spec)) return 'file';
  if (/^https?:/.test(spec)) return 'remote';
  // Seen (Bun 1.5): a tarball on disk is written without `file:`, in a folder `1.0.0` too. With a `#`
  // it is a GitHub repository or refused.
  if (!/[#:%\\]|^\/\//.test(spec) && tarballPath(spec) !== undefined) return 'file';
  if (/^\d[\w.+-]*$/.test(spec)) return 'registry';
  throw new InputError(`bun.lock: unknown resolution "${spec}"`);
}

/** The info object sits at index 2 for npm tuples ([id, registry, info, integrity]), else 1. */
function tupleInfo(tuple: unknown): Obj {
  if (!Array.isArray(tuple)) return {};
  const info = typeof tuple[1] === 'string' ? tuple[2] : tuple[1];
  return isObj(info) ? info : {};
}

function versionFromInfo(tuple: unknown[]): string | undefined {
  const v = tupleInfo(tuple)['version'];
  return typeof v === 'string' ? v : undefined;
}

/** `@types/node/undici-types` -> ['@types/node', 'undici-types']. */
function splitPath(key: string): string[] {
  const parts = key.split('/');
  const names: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i] as string;
    if (p.startsWith('@') && i + 1 < parts.length) names.push(`${p}/${parts[++i]}`);
    else names.push(p);
  }
  return names;
}

/** JSON with comments and trailing commas, as Bun reads it, or an InputError. */
export function parseJsonc(text: string, what: string): unknown {
  // To Bun each of these ends a line, and with it a comment; editors and git show one line.
  if (/\r(?!\n)|[\u2028\u2029]/.test(text)) throw new InputError(`${what} has a line break that is not LF or CRLF`);
  const json = jsoncToJson(text);
  let doc: unknown;
  try {
    doc = JSON.parse(json);
  } catch (err) {
    throw new InputError(`${what} is not valid JSONC: ${jsonProblem(err)}`);
  }
  // JSON.parse keeps the last of two equal keys, Bun the first.
  const twice = duplicateKey(json);
  if (twice !== undefined) throw new InputError(`${what}: duplicate key "${twice}"`);
  return doc;
}

/** Drop comments and trailing commas outside strings, so JSON.parse can read JSONC. */
export function jsoncToJson(text: string): string {
  let out = '';
  // Whether a comma was read and not written yet: it goes when a bracket closes next.
  let comma = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    const isComment = c === '/' && (text[i + 1] === '/' || text[i + 1] === '*');
    if (comma && !isComment && !/\s/.test(c)) {
      if (c !== '}' && c !== ']') out += ',';
      comma = false;
    }
    if (c === '"') {
      const start = i;
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++;
      out += text.slice(start, i + 1);
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
    } else if (c === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      i = end === -1 ? text.length : end + 1;
    } else if (c === ',') {
      comma = true;
    } else {
      out += c;
    }
  }
  return comma ? `${out},` : out;
}

/** The first key that an object of this valid JSON text has twice, or undefined. */
export function duplicateKey(json: string): string | undefined {
  // The keys of each open object; undefined for a list.
  const open: Array<Set<string> | undefined> = [];
  for (let i = 0; i < json.length; i++) {
    const c = json[i] as string;
    if (c === '{') open.push(new Set());
    else if (c === '[') open.push(undefined);
    else if (c === '}' || c === ']') open.pop();
    else if (c === '"') {
      const start = i;
      for (i++; json[i] !== '"'; i++) if (json[i] === '\\') i++;
      let next = i + 1;
      while (/\s/.test(json[next] ?? '')) next++;
      const keys = open.at(-1);
      if (json[next] !== ':' || keys === undefined) continue;
      const key = JSON.parse(json.slice(start, i + 1)) as string;
      if (keys.has(key)) return key;
      keys.add(key);
    }
  }
  return undefined;
}

function isObj(value: unknown): value is Obj {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
