import { createHash } from 'node:crypto';
import { isAbsolute, posix, relative, resolve, sep } from 'node:path';

import { InputError, ServiceError } from './errors.ts';
import { readFrom, type FileEntry, type Files } from './files.ts';
import { fetchBytes, fetchJson, TooLargeError, type HttpOptions } from './http.ts';
import { mapLimit } from './pool.ts';
import { clean, foldName, withoutEnd } from './text.ts';

/**
 * A public repository on GitHub in place of a folder on this disk (`deepwatch scan
 * https://github.com/owner/name`). One commit is asked for, then the list of all its files, then
 * the files that a check opens and every .gitattributes, each compared with its hash in the list.
 * Nothing is written to disk.
 *
 * Only a name that is not in the list does not exist. Whatever else keeps a file from being read
 * ends the scan with an error, also when the check that asked for it would have gone on. So does a
 * place outside of the repository, which only its settings can name: it may lead back into a clone.
 */

const API = 'https://api.github.com';
const RAW = 'https://raw.githubusercontent.com';
/** GitHub refuses requests without a user agent. No token is ever sent. */
const HEADERS = { 'user-agent': 'deepwatch', 'x-github-api-version': '2026-03-10' };

/** The largest file, all files together, and how many: a hostile repository could go on for ever. */
const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const MAX_FILES = 3000;
/** Linux opens no longer one. */
const MAX_PATH = 4096;
const CONCURRENCY = 16;

const LINK = '120000';
const SUBMODULE = '160000';
/** In every pointer of Git LFS, whichever of its names the first line has. It reads no further than this. */
const LFS_OID = 'oid sha256:';
const LFS_POINTER_BYTES = 1024;

const CLONE = 'clone the repository and scan the folder';

export interface RepositoryName {
  owner: string;
  name: string;
}

/** The repository that an address names, undefined for a path. Any other address is an InputError. */
export function repositoryName(text: string): RepositoryName | undefined {
  if (!/^[a-z][a-z0-9+.-]+:\/\//i.test(text)) return undefined;
  const m = /^https:\/\/github\.com\/([\w-]+)\/([\w.-]+?)(?:\.git)?\/?$/i.exec(text);
  const [, owner, name] = (m ?? []) as Array<string | undefined>;
  if (owner === undefined || name === undefined || /^\.+(?:git)?$/i.test(name)) {
    // Not quoted: it may hold a password.
    throw new InputError(
      `the only address that can be scanned is https://github.com/<owner>/<repository>, which stands for its default branch; for anything else, ${CLONE}`,
    );
  }
  return { owner, name };
}

interface TreeEntry {
  path: string;
  mode: string;
  type: 'blob' | 'tree' | 'commit';
  sha: string;
  size: number;
}

/** Names that Windows or macOS take for one. A backslash is a part of a name on Linux only. */
const folded = (path: string) => foldName(path.replaceAll('\\', '/'));

export class Repository implements Files {
  /** Stands for the top folder. Nothing is ever there. */
  readonly root: string;
  readonly commit: string;
  readonly #address: string;
  readonly #raw: string;
  readonly #http: HttpOptions;
  readonly #entries = new Map<string, TreeEntry>();
  readonly #folded = new Map<string, string[]>();
  readonly #folders = new Map<string, TreeEntry[]>([['', []]]);
  readonly #blobs = new Map<string, Promise<Buffer>>();
  #bytes = 0;
  #fillsInIds = false;
  #failure: Error | undefined;

  constructor({ owner, name }: RepositoryName, commit: string, entries: readonly TreeEntry[], http: HttpOptions = {}) {
    this.root = resolve(`/github.com/${owner}/${name}`);
    this.commit = commit;
    this.#address = `https://github.com/${owner}/${name}`;
    this.#raw = `${RAW}/${owner}/${name}/${commit}`;
    this.#http = http;
    for (const e of entries) this.#add(e);
    // What tells a check where the project ends. Git lets no repository have one of its own.
    this.#add({ path: '.git', mode: '040000', type: 'tree', sha: '', size: 0 });
  }

  /** Runs a scan of these files. */
  async run<T>(fn: () => Promise<T>): Promise<T> {
    try {
      await this.#readAttributes();
      const result = await readFrom(this, fn);
      if (this.#failure) throw this.#failure;
      return result;
    } catch (err) {
      throw this.#failure ?? err;
    }
  }

  /** The page of a file at this commit. */
  urlOf(path: string): string {
    return `${this.#address}/blob/${this.commit}/${encoded(this.#relative(path) ?? '')}`;
  }

  /** A message with paths as the repository has them. */
  readable(text: string): string {
    return text.replaceAll(`${this.root}${sep}`, '').replaceAll(this.root, this.#address);
  }

  async readFile(path: string): Promise<Buffer> {
    const entry = this.#find(path);
    if (entry.type !== 'blob') throw failed('EISDIR', path);
    return this.#blob(entry);
  }

  async stat(path: string): Promise<{ isFile(): boolean; isDirectory(): boolean; size: number }> {
    const { type, size } = this.#find(path);
    return { isFile: () => type === 'blob', isDirectory: () => type === 'tree', size };
  }

  async readdir(path: string): Promise<FileEntry[]> {
    const entry = this.#find(path);
    if (entry.type !== 'tree') throw failed('ENOTDIR', path);
    return (this.#folders.get(entry.path) ?? []).map((e) => ({
      name: posix.basename(e.path),
      isFile: () => e.type === 'blob' && e.mode !== LINK,
    }));
  }

  *tracked(): Generator<string> {
    for (const e of this.#entries.values()) if (e.type !== 'tree') yield e.path;
  }

  /** There are no links on the way: `#find` refuses them. */
  async realpath(path: string): Promise<string> {
    this.#find(path);
    return path;
  }

  async prefetch(paths: readonly string[]): Promise<void> {
    // What fails is kept in #failure, or is not there.
    await mapLimit(paths, CONCURRENCY, (path) => this.readFile(path).catch(() => {}));
  }

  /** As `glob` of Node on Linux. The last part of `pattern` is a plain name. */
  async glob(pattern: string, { cwd, exclude }: { cwd: string; exclude: (path: string) => boolean }): Promise<string[]> {
    if (this.#relative(cwd) !== '') throw failed('ENOENT', cwd);
    const parts = pattern.split('/').filter((p) => p !== '' && p !== '.');
    const text = parts.join('/');
    if (text.includes('[:')) this.#refuse(`a workspace pattern of the project cannot be read here: ${CLONE}`);
    const last = parts.at(-1) as string;
    const isExcluded = (path: string) => path.split('/').some((_, i, all) => exclude(all.slice(0, i + 1).join('/')));
    const isMatch = (e: TreeEntry) => posix.basename(e.path) === last && matches(e.path, text) && !isExcluded(e.path);
    const all = [...this.#entries.values()];
    const links = all.filter((e) => e.mode === LINK || e.type === 'commit');
    await mapLimit(links, CONCURRENCY, async (e) => {
      if (isMatch(e) || (mayLeadTo(e.path, parts) && !isExcluded(e.path) && (await this.#isFolder(e)))) this.#refuseEntry(e);
    });
    return all.filter((e) => e.type === 'blob' && e.mode !== LINK && isMatch(e)).map((e) => e.path);
  }

  /** What makes git write another text into a clone than the repository has. Which files it is for is not worked out. */
  async #readAttributes(): Promise<void> {
    const files = [...this.#entries.values()].filter((e) => e.type !== 'tree' && folded(posix.basename(e.path)) === '.gitattributes');
    await mapLimit(files, CONCURRENCY, async (e) => {
      // Older versions of git follow a link.
      if (e.mode === LINK || e.type === 'commit') this.#refuseEntry(e);
      const text = (await this.#blob(e)).toString('latin1');
      if (text.includes('working-tree-encoding')) {
        this.#refuse(`${clean(e.path, 120)} sets working-tree-encoding, with which a clone has other text in its files than GitHub: ${CLONE}`);
      }
      if (/(?:^|\s)ident(?:\s|$)/.test(text)) this.#fillsInIds = true;
    });
  }

  #add(e: TreeEntry): void {
    if (this.#entries.has(e.path)) return;
    this.#entries.set(e.path, e);
    const key = folded(e.path);
    const same = this.#folded.get(key);
    if (same) same.push(e.path);
    else this.#folded.set(key, [e.path]);
    const at = e.path.lastIndexOf('/');
    const parent = at === -1 ? '' : e.path.slice(0, at);
    if (parent !== '' && !this.#entries.has(parent)) this.#add({ path: parent, mode: '040000', type: 'tree', sha: '', size: 0 });
    const siblings = this.#folders.get(parent);
    if (siblings) siblings.push(e);
    else this.#folders.set(parent, [e]);
  }

  /** Below the top folder, with `/`; undefined for what is not in the repository. */
  #relative(path: string): string | undefined {
    const rel = relative(this.root, path);
    return isAbsolute(rel) || /^\.\.(?:[\\/]|$)/.test(rel) ? undefined : rel.replaceAll('\\', '/');
  }

  /** What the list has at a path. It throws ENOENT for nothing, and refuses what a clone may have more of. */
  #find(path: string): TreeEntry {
    const rel = this.#relative(path);
    if (rel === undefined) {
      this.#refuse(`the settings or the lockfile of the repository name a place outside of it (${clean(path, 120)}), and what is there depends on the computer: ${CLONE}`);
    }
    let entry: TreeEntry = { path: '', mode: '040000', type: 'tree', sha: '', size: 0 };
    if (rel === '') return entry;
    const parts = rel.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const name = parts.slice(0, i).join('/');
      const other = (this.#folded.get(folded(name)) ?? []).find((p) => p !== name);
      if (other !== undefined) {
        this.#refuse(
          `the repository has ${clean(other, 120)}, which Windows and macOS take for ${clean(name, 120)}: what gets installed depends on the system. If you trust that, ${CLONE}`,
        );
      }
      const next = this.#entries.get(name);
      if (next === undefined || entry.type === 'blob') throw failed('ENOENT', path);
      if (next.mode === LINK || next.type === 'commit') this.#refuseEntry(next);
      entry = next;
    }
    return entry;
  }

  /** Whether a link or a submodule can hold files. A link to a file, or to nothing, cannot. */
  async #isFolder(e: TreeEntry): Promise<boolean> {
    if (e.type === 'commit') return true;
    const target = (await this.#blob(e)).toString('utf8');
    const path = withoutEnd(posix.join(posix.dirname(e.path), target), '/');
    if (posix.isAbsolute(target) || /^\.\.(?:\/|$)/.test(path)) return true;
    const parts = path.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const at = this.#entries.get(parts.slice(0, i).join('/'));
      if (at === undefined) return path === '.';
      if (at.mode === LINK || at.type === 'commit') return true;
      if (at.type === 'blob') return false;
    }
    return true;
  }

  #blob(e: TreeEntry): Promise<Buffer> {
    let blob = this.#blobs.get(e.path);
    if (blob === undefined) {
      blob = this.#download(e).catch((err: unknown) => {
        this.#failure ??= err as Error;
        throw err;
      });
      this.#blobs.set(e.path, blob);
    }
    return blob;
  }

  async #download(e: TreeEntry): Promise<Buffer> {
    const name = clean(e.path, 120);
    if (e.size > MAX_FILE_BYTES) throw new InputError(`${name} is too large to be read from GitHub (${e.size} bytes): ${CLONE}`);
    this.#bytes += e.size;
    if (this.#blobs.size >= MAX_FILES || this.#bytes > MAX_TOTAL_BYTES) {
      throw new InputError(`the project has more settings and package.json files than are read from GitHub: ${CLONE}`);
    }
    let data: Buffer;
    try {
      // Some room: the announced length is that of the compressed body.
      data = Buffer.from(await fetchBytes(`${this.#raw}/${encoded(e.path)}`, this.#http, e.size + 4096, { headers: HEADERS, redirect: 'manual' }));
    } catch (err) {
      if (err instanceof TooLargeError) throw new ServiceError(`GitHub sent another file than its list has for ${name}`);
      if (err instanceof ServiceError && (err.status === 429 || err.status === 403)) {
        throw new ServiceError(`GitHub refused to send ${name} (HTTP ${err.status}): try again later, or ${CLONE}`, err.status);
      }
      throw err;
    }
    const hash = createHash(e.sha.length === 64 ? 'sha256' : 'sha1').update(`blob ${data.length}\0`).update(data).digest('hex');
    if (hash !== e.sha) throw new ServiceError(`GitHub sent another file than its list has for ${name}`);
    if (data.toString('latin1', 0, LFS_POINTER_BYTES).includes(LFS_OID)) {
      throw new InputError(`${name} is kept in Git LFS, and the repository only has a pointer to it: ${CLONE}`);
    }
    if (this.#fillsInIds && data.includes('$Id')) {
      throw new InputError(`${name} has an $Id$ that git fills in, so a clone has other text in it than GitHub: ${CLONE}`);
    }
    return data;
  }

  #refuseEntry(e: TreeEntry): never {
    return this.#refuse(`${clean(e.path, 120)} is ${e.type === 'commit' ? 'a submodule' : 'a link'}, which is not followed on GitHub: ${CLONE}`);
  }

  #refuse(problem: string): never {
    const err = new InputError(problem);
    this.#failure ??= err;
    throw err;
  }
}

/** The files of the last commit of the default branch. */
export async function openRepository(repo: RepositoryName, http: HttpOptions = {}): Promise<Repository> {
  const { owner, name } = repo;
  const api = `${API}/repos/${owner}/${name}`;
  let commit: string;
  let answer: unknown;
  try {
    const init = { headers: { ...HEADERS, accept: 'application/vnd.github.sha' }, redirect: 'manual' as const };
    commit = Buffer.from(await fetchBytes(`${api}/commits/HEAD`, http, 1024, init)).toString('latin1').trim();
    if (!isHash(commit)) throw new ServiceError('GitHub did not answer with a commit');
    answer = await fetchJson(`${api}/git/trees/${commit}?recursive=1`, { headers: HEADERS, redirect: 'manual' }, http);
  } catch (err) {
    if (err instanceof TooLargeError) throw new ServiceError('GitHub did not answer with a commit');
    if (err instanceof ServiceError) throw apiProblem(err, repo);
    throw err;
  }
  return new Repository(repo, commit, readList(answer), http);
}

function apiProblem(err: ServiceError, { owner, name }: RepositoryName): Error {
  const repo = `https://github.com/${owner}/${name}`;
  const { status } = err;
  if (status === 404) return new InputError(`there is no public repository ${repo}. If it is private, ${CLONE}`);
  if (status === 409) return new InputError(`${repo} has no commit`);
  if (status !== undefined && status >= 300 && status < 400) return new InputError(`${repo} has moved: open it in a browser, and pass the address that it has now`);
  if (status === 403 || status === 429) return new ServiceError(limitText(status), status);
  return err;
}

function limitText(status: number): string {
  return `GitHub refused to answer (HTTP ${status}). Without a login it answers about 60 questions an hour, and a scan has two: try again later, or ${CLONE}`;
}

/** The list of files, complete and in the shape that the documentation gives it, or an error. */
function readList(answer: unknown): TreeEntry[] {
  const odd = (): never => {
    throw new ServiceError("GitHub's list of files is not in the shape that is documented");
  };
  if (!isObject(answer) || !Array.isArray(answer['tree']) || typeof answer['truncated'] !== 'boolean') return odd();
  if (answer['truncated']) throw new InputError(`the repository has more files than GitHub lists: ${CLONE}`);
  const seen = new Set<string>();
  return answer['tree'].map((e: unknown): TreeEntry => {
    if (!isObject(e)) return odd();
    const { path, mode, type, sha, size } = e;
    if (typeof path !== 'string' || typeof mode !== 'string' || !isHash(sha) || seen.has(path)) return odd();
    if (path.includes('\0') || path.split('/').some((p) => p === '' || p === '.' || p === '..')) return odd();
    if (type !== 'blob' && type !== 'tree' && type !== 'commit') return odd();
    if ((mode === '040000') !== (type === 'tree') || (mode === SUBMODULE) !== (type === 'commit')) return odd();
    if (type === 'blob' && !(Number.isSafeInteger(size) && (size as number) >= 0)) return odd();
    if (path.length > MAX_PATH) throw new InputError(`the repository has a path that is too long to be read from GitHub: ${CLONE}`);
    seen.add(path);
    return { path, mode, type, sha, size: type === 'blob' ? (size as number) : 0 };
  });
}

/** `posix.matchesGlob` that tells capitals apart on every system: there is no option for it, so they become other letters. */
function matches(path: string, pattern: string): boolean {
  const plain = (text: string) => text.replace(/[A-Z]/g, (c) => String.fromCharCode(0xe000 + c.charCodeAt(0)));
  return posix.matchesGlob(plain(path), plain(pattern));
}

/** Whether something below `path` may match the pattern. When that is hard to tell, it may. */
function mayLeadTo(path: string, parts: readonly string[]): boolean {
  const pattern = parts.join('/');
  if (/[[{(]/.test(pattern)) {
    const plain = pattern.slice(0, pattern.search(/[*?[{(!+@]/));
    const folder = plain.slice(0, plain.lastIndexOf('/') + 1);
    return path.startsWith(folder) || folder.startsWith(`${path}/`);
  }
  // A star matches a star: the end of the pattern stands for what is below.
  return parts.some((_, i) => i > 0 && matches(`${path}/${parts.slice(i).join('/')}`, pattern));
}

function encoded(path: string): string {
  return path.split('/').map(encodeURIComponent).join('/');
}

function failed(code: string, path: string): Error {
  return Object.assign(new Error(`${code}: ${path}`), { code });
}

function isHash(value: unknown): value is string {
  return typeof value === 'string' && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(value);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
