import { foldName } from '../text.ts';

export { foldName };

/**
 * How a package's files refer to each other, read as text: which file a name leads to.
 * Shared by what runs at install (install-code.ts) and what runs on import.
 */

/** One version's files, from readTgz. */
export interface Contents {
  version: string;
  files: ReadonlyMap<string, Uint8Array>;
  /** Nothing is followed: every file counts as code that runs at install, or on import (`analyzeContents`). */
  all?: { install: boolean; loaded: boolean };
}

/** How much of one file is read as text: all that a tarball may unpack to (tar.ts), so that nothing is hidden behind a long filler. */
export const MAX_TEXT = 128 * 1024 * 1024;
/** Code that starts other processes: strings naming the package's own scripts are followed too. */
export const STARTS_PROCESSES = /\bchild_process\b|\bexecSync\s*\(|\bspawnSync\s*\(|\bworker_threads\b/;

/**
 * What looking up names may cost per walk through a package: one step for each lookup, and
 * one more per 32 characters of a path. A package of 20,000 files that each load ten others
 * takes less than half a million. Hostile text makes every step long, which costs seconds at most.
 */
const MAX_STEPS = 5_000_000;
/** A longer name made from a pattern with `*` is no file of a package, and may be too long for a string. */
const MAX_PATH = 100_000;

/** Keys with a `*` looked at per package.json; loaded.ts says so when there are more. */
export const MAX_PATTERNS = 200;

/** For `unread`, when the steps ran out. */
export const TOO_MANY_NAMES = 'its code and package.json name too many files to follow them all';

/**
 * What only Windows takes for another file: a backslash, a stream (`x::$DATA`), a short name
 * (`PAYLOA~1.TXT`). One colon alone (`./node:assert`) names a stream that is there only if the
 * package has a file of that name, which is found like any other.
 */
const WINDOWS_NAME = /\\|:[^\\/]*:|~\d/;

type Json = Record<string, unknown>;

/**
 * Finds the files that a package's code names, each different name once per folder. After
 * MAX_STEPS it finds nothing more, and `spent` is set: whoever uses it has to say so.
 *
 * Every name is looked up twice: as Linux does, and in any case, as Windows and macOS do.
 * Both answers count, or a file with the exact name could hide what runs elsewhere.
 */
export class Resolver {
  readonly files: ReadonlyMap<string, Uint8Array>;
  /** Files that are asked for with an extension in another case, by which Node chooses how to read them. */
  readonly misnamed: Set<string>;
  /** Shared by both views, like `hasWindowsName`. */
  readonly #budget: { steps: number; readonly max: number; spent: boolean; hasWindowsName: boolean };
  /** Finds names in any case; only the outer one has it. */
  readonly #anyCase?: Resolver;
  /** The files by foldName; only the inner one has it. */
  readonly #folded?: ReadonlyMap<string, string>;
  readonly #byName = new Map<string, Map<string, string[]>>();
  readonly #byPath = new Map<string, string | undefined>();
  readonly #manifests = new Map<string, Json | undefined>();
  readonly #nearest = new Map<string, string>();
  readonly #patterns = new WeakMap<object, Array<[string, unknown]>>();
  readonly #targets = new WeakMap<object, Target[]>();
  /** Type declarations found only under the condition `types`, which Node takes only when told to (`-C types`). */
  readonly declarations: Set<string>;

  constructor(files: ReadonlyMap<string, Uint8Array>, maxSteps = MAX_STEPS, outer?: Resolver) {
    this.files = files;
    this.misnamed = outer?.misnamed ?? new Set();
    this.declarations = outer?.declarations ?? new Set();
    this.#budget = outer ? outer.#budget : { steps: 0, max: maxSteps, spent: false, hasWindowsName: false };
    if (outer) this.#folded = new Map([...files.keys()].map((path) => [foldName(path), path]));
    else this.#anyCase = new Resolver(files, maxSteps, this);
  }

  get spent(): boolean {
    return this.#budget.spent;
  }

  /** A name was seen that leads to a file on Windows only, and nothing here says to which. */
  get hasWindowsName(): boolean {
    return this.#budget.hasWindowsName;
  }

  get #views(): readonly Resolver[] {
    return this.#anyCase ? [this, this.#anyCase] : [this];
  }

  /** The file with this very name, or in any case the one that has it there. */
  #find(path: string): string | undefined {
    if (this.files.has(path)) return path;
    const found = this.#folded?.get(foldName(path));
    if (found !== undefined && found.slice(found.lastIndexOf('.')) !== path.slice(path.lastIndexOf('.'))) this.misnamed.add(found);
    return found;
  }

  /** The files that `path` names, on one system or the other. */
  filesNamed(path: string): string[] {
    return unique(this.#views.map((view) => view.#find(path)));
  }

  /** Counts one lookup in text of this length; false when the budget is used up. */
  step(length: number): boolean {
    const budget = this.#budget;
    budget.steps += 1 + Math.floor(length / 32);
    if (budget.steps > budget.max) budget.spent = true;
    return !budget.spent;
  }

  /** The package's own files that `text`, running in or loaded from `dir`, loads or starts. */
  loadedBy(text: string, dir: string): Set<string> {
    const found = new Set<string>();
    const add = (paths: readonly string[]) => {
      for (const path of paths) if (!isProgram(this.files.get(path))) found.add(path);
    };
    // No two `\s*` in a row: a file of spaces would take quadratic time.
    for (const m of text.matchAll(/(?:\b(?:require|register)\s*\(\s*|\bfrom\s*|\bimport(?:\s*\(\s*|\s*))['"`]([^'"`]+)['"`]/g)) {
      for (const name of readings(m[1] as string)) {
        for (const view of this.#views) add(view.#named(dir, name));
        // The text of an escape has a backslash, its meaning may have none.
        // What `${...}` holds is no name.
        if (name.includes('${') && m[0].at(-(m[1] as string).length - 2) === '`') continue;
        if (/^\.{1,2}[\\/]/.test(name) && (name !== m[1] || !name.includes('\\'))) this.noteName(dir, name);
      }
    }
    // `require(path.join(__dirname, 'x'))`, `require(__dirname + '/x')`, `new Worker(...)` alike.
    for (const m of text.matchAll(/\b(?:require|import|fork|Worker)\s*\(\s*(?:(?:\w{1,40}\.)?(?:join|resolve)\s*\(\s*)?__dirname\s*[,+]\s*['"`]([^'"`]+)['"`]/g)) {
      add(this.resolve(dir, m[1] as string));
      this.noteName(dir, unescapeText(m[1] as string));
    }
    // `spawn('node', [path.join(__dirname, 'worker.js')])`: a script named in a string.
    if (STARTS_PROCESSES.test(text)) {
      const names = new Set<string>();
      for (const m of text.matchAll(/['"`]([\w@.][\w@./-]*\.(?:c|m)?js)['"`]/gi)) names.add(m[1] as string);
      for (const name of names) for (const view of this.#views) add(unique([view.#resolve(dir, name) ?? view.#resolve('', name)]));
    }
    return found;
  }

  /** The files that a name after `--import`, `--require` and the like leads to from the folder `dir`. */
  preloaded(dir: string, name: string): string[] {
    this.noteName(dir, name);
    const isPath = !/^[\\/]|:/.test(name);
    return unique(readings(name).flatMap((n) => this.#views.flatMap((view) => [...view.#named(dir, n), isPath ? view.#resolve(dir, n) : undefined])));
  }

  /** The files Node would load for `path` from `dir`, on one system or the other. */
  resolve(dir: string, path: string): string[] {
    return unique(this.#views.map((view) => view.#resolve(dir, path)));
  }

  /** As is, with an extension, or a folder's main. */
  #resolve(dir: string, path: string): string | undefined {
    const base = this.join(dir, path);
    if (base === undefined) return undefined;
    if (!this.#byPath.has(base)) this.#byPath.set(base, this.#fileAt(base));
    return this.#byPath.get(base);
  }

  /** Sees to `hasWindowsName` for a name that code or package.json gives for a file. */
  noteName(dir: string, name: string): void {
    if (!WINDOWS_NAME.test(name)) return;
    // A file that really has such a short name is that file on Windows too.
    if (/[\\:]/.test(name) || this.filesNamed(this.join(dir, name) ?? '').length === 0) this.#budget.hasWindowsName = true;
  }

  /** joinPath, while there are steps left. */
  join(dir: string, path: string): string | undefined {
    return this.step(dir.length + path.length) ? joinPath(dir, path) : undefined;
  }

  /** The package.json at `path`, parsed once. */
  manifest(path: string): Json | undefined {
    if (!this.#manifests.has(path)) this.#manifests.set(path, readJson(this.files.get(this.#find(path) ?? path)));
    return this.#manifests.get(path);
  }

  /** What `name` in a `require` or an `import` leads to. */
  #named(dir: string, name: string): readonly string[] {
    let names = this.#byName.get(dir);
    if (!names) this.#byName.set(dir, (names = new Map()));
    let found = names.get(name);
    if (!found) {
      const file = /^\.{1,2}(?:\/|$)/.test(name) ? this.#resolve(dir, name) : undefined;
      found = file !== undefined ? [file] : name.startsWith('.') ? [] : this.#ownFiles(dir, name);
      names.set(name, found);
    }
    return found;
  }

  #fileAt(base: string): string | undefined {
    if (base !== '') {
      for (const candidate of [base, `${base}.js`, `${base}.cjs`, `${base}.mjs`]) {
        const found = this.#find(candidate);
        if (found !== undefined) return found;
      }
    }
    const main = this.manifest(base === '' ? 'package.json' : `${base}/package.json`)?.['main'];
    const mains = typeof main === 'string' ? [main, `${main}.js`, `${main}/index.js`] : [];
    for (const candidate of [...mains, 'index.js', 'index.cjs', 'index.mjs']) {
      const full = this.join(base, candidate);
      const found = full === undefined ? undefined : this.#find(full);
      if (found !== undefined) return found;
    }
    return undefined;
  }

  /** The folder of the nearest package.json at or above `dir`; '' is the package itself. */
  #nearestManifest(dir: string): string {
    const passed: string[] = [];
    let at = dir;
    while (at !== '' && !this.#nearest.has(at) && this.step(at.length)) {
      passed.push(at);
      if (this.#find(`${at}/package.json`) !== undefined) this.#nearest.set(at, at);
      else at = folderOf(at);
    }
    const found = this.#nearest.get(at) ?? '';
    for (const folder of passed) this.#nearest.set(folder, found);
    return found;
  }

  /**
   * What a package calls its own files by: `#name` from `imports`, or its own name from
   * `exports`, both of the nearest package.json. Every condition counts. The name of the package
   * itself also leads from the `node_modules` it is installed in back to it.
   */
  #ownFiles(dir: string, name: string): string[] {
    const at = this.#nearestManifest(dir);
    const found = this.#filesIn(at, name);
    return found.length > 0 || at === '' || name.startsWith('#') ? found : this.#filesIn('', name);
  }

  #filesIn(at: string, name: string): string[] {
    if (!this.step(name.length)) return [];
    const doc = this.manifest(at === '' ? 'package.json' : `${at}/package.json`);
    const own = doc?.['name'];
    let table: unknown;
    let key = name;
    if (name.startsWith('#')) table = doc?.['imports'];
    else if (typeof own === 'string' && own !== '' && (name === own || name.startsWith(`${own}/`))) {
      table = doc?.['exports'];
      key = `.${name.slice(own.length)}`;
      if (at === '' && (table === undefined || table === null)) return unique([this.#resolve('', key)]);
      // Without subpaths, `exports` is the package itself.
      if (key === '.' && !(isObject(table) && '.' in table)) return this.#targetsIn(at, table);
    }
    if (!isObject(table)) return [];
    if (Object.hasOwn(table, key)) return this.#targetsIn(at, table[key]);
    for (const [pattern, value] of this.#patternsOf(table)) {
      if (!this.step(Math.min(key.length, pattern.length))) return [];
      const star = pattern.indexOf('*');
      const end = pattern.slice(star + 1);
      if (key.length < pattern.length - 1 || !key.startsWith(pattern.slice(0, star)) || !key.endsWith(end)) continue;
      const found = this.#targetsIn(at, value, key.slice(star, key.length - end.length));
      if (found.length > 0) return found;
    }
    return [];
  }

  #patternsOf(table: Json): Array<[string, unknown]> {
    let found = this.#patterns.get(table);
    if (!found) this.#patterns.set(table, (found = Object.entries(table).filter(([k]) => k.includes('*')).slice(0, MAX_PATTERNS)));
    return found;
  }

  #targetsIn(dir: string, value: unknown, star?: string): string[] {
    const out: string[] = [];
    for (const { path: target, isType } of this.#targetsOf(value)) {
      // Each `*` becomes the whole name: count before the text is built.
      const stars = star === undefined ? 0 : target.split('*').length - 1;
      const length = target.length + stars * (star?.length ?? 0);
      if (length > MAX_PATH) this.#budget.spent = true;
      if (!this.step(length)) break;
      const path = this.join(dir, star === undefined ? target : target.replaceAll('*', () => star));
      // The name that stands for `*` may be written with percent signs as well.
      if (path === undefined) continue;
      this.noteName('', path);
      for (const name of readings(path)) {
        const p = this.#find(name);
        if (p === undefined) continue;
        if (isType && DECLARATION.test(p)) this.declarations.add(p);
        else out.push(p);
      }
    }
    return out;
  }

  #targetsOf(value: unknown): Target[] {
    if (typeof value !== 'object' || value === null) return targetsOf(value);
    let found = this.#targets.get(value);
    if (!found) this.#targets.set(value, (found = targetsOf(value)));
    return found;
  }
}

/**
 * What a name in code or in package.json can stand for: as written, and as JavaScript and then
 * Node read it. `import` and `exports` take a URL, so `./d%61ta?1` is `./data`. Both count: the
 * file with the odd name may exist as well.
 */
function readings(name: string): string[] {
  if (!/[%?#\\]/.test(name)) return [name];
  const out = new Set([name]);
  const literal = name.includes('\\') ? unescapeText(name) : name;
  out.add(literal);
  // A `#` in front is a name from `imports`.
  const path = literal.slice(0, 1) + literal.slice(1).replace(/[?#].*$/s, '');
  try {
    out.add(decodeURIComponent(path));
  } catch {
    out.add(path);
  }
  return [...out];
}

/** The code in a `data:` URL, as Node reads it; `undefined` for another URL and for WebAssembly. */
export function dataCode(name: string): string | undefined {
  if (!URL.canParse(name)) return undefined;
  const { protocol, pathname } = new URL(name);
  const comma = pathname.indexOf(',');
  const type = pathname.slice(0, Math.max(0, comma));
  if (protocol !== 'data:' || comma === -1 || /wasm/i.test(type)) return undefined;
  let body = pathname.slice(comma + 1);
  try {
    body = decodeURIComponent(body);
  } catch {
    // Node refuses it; the text is searched as it is.
  }
  return /;\s{0,20}base64\s{0,20}$/i.test(type) ? Buffer.from(body, 'base64').toString() : body;
}

/** The scripts in `data:` URLs that the strings of `text` hold. */
export function dataScripts(text: string): string[] {
  const out: string[] = [];
  const start = /(['"`])\s{0,20}(?=data:[^,'"`]{0,100}(?:java|ecma)script)/gi;
  for (let m = start.exec(text); m; m = start.exec(text)) {
    const from = start.lastIndex;
    let end = text.indexOf(m[1] as string, from);
    // Only a quote after an even number of backslashes closes the string.
    for (let at = end; at !== -1; at = end) {
      while (text[at - 1] === '\\') at--;
      if ((end - at) % 2 === 0) break;
      end = text.indexOf(m[1] as string, end + 1);
    }
    if (end === -1) end = text.length;
    const code = dataCode(unescapeText(text.slice(from, end)));
    if (code !== undefined) out.push(code);
    start.lastIndex = end + 1;
  }
  return out;
}

/** The text that a string literal with this source has. */
export function unescapeText(source: string): string {
  return source.replace(
    /\\(?:x([\da-f]{2})|u([\da-f]{4})|u\{([\da-f]{1,6})\}|([0-7]{1,3})|(\r\n|[\s\S]))/gi,
    (_, x?: string, u?: string, long?: string, octal?: string, other?: string) => {
      const code = octal !== undefined ? parseInt(octal, 8) : parseInt(x ?? u ?? long ?? '', 16);
      if (code <= 0x10ffff) return String.fromCodePoint(code);
      return other === undefined || /[\r\n\u2028\u2029]/.test(other) ? '' : (ESCAPES[other] ?? other);
    },
  );
}

const ESCAPES: Record<string, string> = Object.assign(Object.create(null), { b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' });

interface Target {
  path: string;
  /** Under the condition `types`, or `types@<range>`. */
  isType: boolean;
}

const DECLARATION = /\.d\.[cm]?ts$/;

function unique(paths: ReadonlyArray<string | undefined>): string[] {
  return [...new Set(paths)].filter((path) => path !== undefined);
}

/** The files that a value of `exports` or `imports` names, under any condition. */
export function packageTargets(value: unknown): string[] {
  return targetsOf(value).map((target) => target.path);
}

function targetsOf(value: unknown): Target[] {
  const out: Target[] = [];
  const open = [{ value, isType: false }];
  for (let next = open.pop(); next !== undefined; next = open.pop()) {
    const { value: at, isType } = next;
    if (typeof at === 'string') {
      if (at.startsWith('./')) for (const path of readings(at)) out.push({ path, isType });
    } else if (Array.isArray(at)) for (const v of at) open.push({ value: v, isType });
    else if (isObject(at)) for (const [key, v] of Object.entries(at)) open.push({ value: v, isType: isType || /^types(?:@|$)/.test(key) });
  }
  return out;
}

/**
 * `dir` + `path` inside the package; `..` never leaves it. `dir` is a folder of the package
 * or came from here, so it has no `.` or `..` and is not taken apart: it may be very deep.
 */
export function joinPath(dir: string, path: string): string {
  let base = dir;
  const out: string[] = [];
  for (const p of path.split('/')) {
    if (p === '' || p === '.') continue;
    if (p !== '..') out.push(p);
    else if (out.length > 0) out.pop();
    else base = folderOf(base);
  }
  return base === '' || out.length === 0 ? base + out.join('/') : `${base}/${out.join('/')}`;
}

export function folderOf(path: string): string {
  return path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '';
}

/** A file as UTF-8 text, whatever it holds: a NUL byte in a comment must not hide a script. */
export function readText(data: Uint8Array, max = MAX_TEXT): string {
  return Buffer.from(data.buffer, data.byteOffset, Math.min(data.length, max)).toString('utf8');
}

export function executableKind(data: Uint8Array | undefined): string | undefined {
  if (!data || data.length < 4) return undefined;
  const [a, b, c, d] = data as unknown as [number, number, number, number];
  if (a === 0x7f && b === 0x45 && c === 0x4c && d === 0x46) return 'ELF';
  if (a === 0x4d && b === 0x5a) return 'Windows PE';
  const magic = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return 'Mach-O';
  return undefined;
}

/**
 * Whether a file is a compiled program that no interpreter runs. A script can begin with `MZ`
 * too (`MZ=1`); a program has a zero as the fourth byte, which JavaScript allows only in a
 * string or a comment, and one byte before it can only begin a template.
 */
export function isProgram(data: Uint8Array | undefined): boolean {
  const kind = executableKind(data);
  return kind !== undefined && (kind !== 'Windows PE' || (data?.[3] === 0 && data[2] !== 0x60));
}

export function readJson(data: Uint8Array | undefined): Record<string, unknown> | undefined {
  if (!data) return undefined;
  try {
    const doc: unknown = JSON.parse(readText(data).replace(/^\uFEFF/, ''));
    return isObject(doc) ? doc : undefined;
  } catch {
    return undefined;
  }
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
