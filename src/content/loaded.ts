import { foldName, folderOf, isProgram, MAX_PATTERNS, packageTargets, readText, Resolver, TOO_MANY_NAMES, type Contents } from './modules.ts';

/**
 * Which files of a package run when it is loaded. Every `.js`, `.cjs` and `.mjs` file is
 * taken for code, whoever loads it. Node runs a file under any other name as well, once an
 * entry point or a `require` names it: those are followed here.
 */
export interface LoadedCode {
  /** Files that Node runs though their name does not say so. */
  files: ReadonlySet<string>;
  /** Files in a folder of tests or examples that other code of the package, or its package.json, loads. */
  usedTests: ReadonlySet<string>;
  /**
   * When some code loads a file by a name that cannot be read (`require(x)`): the files that
   * could be it. Nothing says that they run, so they count only for what is hardly ever honest.
   */
  maybe: ReadonlySet<string>;
  /** What could not be followed, safe to print. */
  unread: string[];
  /** A limit was hit, so more files than these may run. */
  isCutShort: boolean;
}

export const CODE = /\.(?:c|m)?js$/i;
/** Documentation, unless the package loads it: Node runs a file of any name. */
const DOCS = /(?:^|\/)(?:readme|licen[cs]e|changelog)[^/]*$|\.md$/i;
/**
 * Parsed or linked, never run as JavaScript; and types, which nothing loads. For Node, a file
 * that is only called `.json` has no extension, and it runs it.
 */
const NOT_RUN = /[^/]\.(?:json|node|d\.[cm]?ts)$/;
/** Tests and examples: hidden and new addresses are ordinary there, as long as nothing loads them. */
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures|examples?)\/|\.(?:test|spec)\.\w+$/;
/** A load whose name is no plain string: put together, in a variable, or by another function than `require`. */
const UNREADABLE_LOAD =
  /\b(?:require|import)\s{0,20}\(\s{0,20}(?:[^\s'"`)]|`[^`\n]{0,300}\$\{|(['"`])[^'"`\n]{0,300}\1\s{0,20}[^\s),'"`])|\bcreateRequire\b|\b_load\b|=\s{0,20}require\s{0,20}[;,\n)]|\brequire\s{0,20}(?:\)\s{0,20}\(|\?\.\s{0,20}\()|\[\s{0,20}(['"`])require\2\s{0,20}\]/;
/** How no JavaScript begins: a heading, markup, the first key of a JSON object, or a block of Terraform (`output "x" {`). */
const NOT_JS = /^\uFEFF?\s{0,1000}(?:#(?!!)|<(?!!--)|\{\s{0,1000}"[^"\\\n]{0,1000}"\s{0,20}:|[a-z_]{1,40}(?:[ \t]{1,20}"[^"\\\n]{0,200}"){1,2}[ \t]{0,20}\{)/;
/** Files of other names followed per version. */
const MAX_FILES = 2000;

const known = new WeakMap<Contents, LoadedCode>();

export function loadedCode(contents: Contents): LoadedCode {
  let code = known.get(contents);
  if (!code) known.set(contents, (code = contents.all?.loaded ? everyFile(contents.files) : follow(contents.files)));
  return code;
}

/** Whether `path` is a file of `contents` that runs as JavaScript. */
export function isCode(contents: Contents, path: string): boolean {
  return CODE.test(path) || loadedCode(contents).files.has(path);
}

/** Whether `path` is documentation by its name, and the package loads it nowhere. */
export function isDocumentation(contents: Contents, path: string): boolean {
  const loaded = loadedCode(contents);
  return DOCS.test(path) && !CODE.test(path) && !loaded.files.has(path) && !loaded.isCutShort;
}

/** Whether `path` is a test or an example that nothing else in the package loads. */
export function isOnlyTest(contents: Contents, path: string): boolean {
  return TEST_FILE.test(path) && !loadedCode(contents).usedTests.has(path);
}

function everyFile(files: ReadonlyMap<string, Uint8Array>): LoadedCode {
  const found = [...files].filter(([path, data]) => !CODE.test(path) && !NOT_RUN.test(path) && !isProgram(data));
  return { files: new Set(found.map(([path]) => path)), usedTests: new Set(files.keys()), maybe: new Set(), unread: [], isCutShort: false };
}

function follow(files: ReadonlyMap<string, Uint8Array>): LoadedCode {
  const names = new Resolver(files);
  const found = new Set<string>();
  const unread = new Set<string>();
  const patterns = new Set<string>();
  const usedTests = new Set<string>();
  const testLoads = new Map<string, ReadonlySet<string>>();
  let isUnreadable = false;
  const add = (path: string) => {
    // Asked for as `x.JSON`, `x.json` runs too, where that finds it.
    if (CODE.test(path) || (NOT_RUN.test(path) && !names.misnamed.has(path))) return;
    // A program that `bin` names: `new-binary` is about those.
    if (isProgram(files.get(path))) return;
    if (found.size < MAX_FILES) found.add(path);
    else if (!found.has(path)) unread.add(`it loads more than ${MAX_FILES} files that are not named .js`);
  };

  const read = (path: string, data: Uint8Array) => {
    const text = readText(data);
    isUnreadable ||= UNREADABLE_LOAD.test(text);
    const loads = names.loadedBy(text, folderOf(path));
    if (TEST_FILE.test(path)) testLoads.set(path, loads);
    for (const f of loads) {
      add(f);
      if (!TEST_FILE.test(path) && TEST_FILE.test(f)) usedTests.add(f);
    }
  };
  const entry = (path: string) => {
    add(path);
    if (TEST_FILE.test(path)) usedTests.add(path);
  };

  for (const [path, data] of files) {
    if (CODE.test(path)) {
      read(path, data);
    } else if (/(?:^|\/)package\.json$/.test(foldName(path))) {
      const doc = names.manifest(path);
      if (!doc) continue;
      // Below the root: a folder that is loaded by its name, or a bundled dependency.
      const dir = folderOf(path);
      const bins = typeof doc['bin'] === 'string' ? [doc['bin']] : Object.values(doc['bin'] ?? {});
      // One that is not in the package cannot run: Node takes index.js then, which is read anyway.
      for (const name of [doc['main'], ...bins]) {
        if (typeof name !== 'string') continue;
        names.resolve(dir, name).forEach(entry);
        names.noteName(dir, name);
      }
      for (const target of [...packageTargets(doc['exports']), ...packageTargets(doc['imports'])]) {
        const full = names.join(dir, target);
        if (full === undefined) break;
        names.noteName('', full);
        if (!full.includes('*')) names.filesNamed(full).forEach(entry);
        else if (patterns.size < MAX_PATTERNS) patterns.add(full);
        else unread.add(`its package.json has more than ${MAX_PATTERNS} targets with *`);
      }
    }
  }
  if (patterns.size > 0) for (const path of matching(names, patterns)) add(path);
  // A set also visits what is added while it is walked.
  for (const path of found) read(path, files.get(path) as Uint8Array);
  for (const path of usedTests) for (const f of testLoads.get(path) ?? []) if (TEST_FILE.test(f)) usedTests.add(f);
  if (names.spent) unread.add(TOO_MANY_NAMES);
  const isCutShort = unread.size > 0;
  // On Windows Node also runs a .json file that is asked for under such a name.
  const { hasWindowsName } = names;
  if (hasWindowsName) unread.add('it loads a file by a name that only Windows can find');
  const maybe = new Set<string>();
  if (isUnreadable || hasWindowsName) {
    for (const [path, data] of files) {
      if (CODE.test(path) || (NOT_RUN.test(path) && !hasWindowsName) || found.has(path) || isProgram(data)) continue;
      if (!NOT_JS.test(readText(data.subarray(0, 4000)))) maybe.add(path);
    }
  }
  return { files: found, usedTests, maybe, unread: [...unread], isCutShort };
}

/** Files that a `*` target of `exports` can lead to: with the extension it has, or with none. */
function* matching(names: Resolver, patterns: ReadonlySet<string>): Generator<string> {
  const written = [...patterns].map((p) => [p.slice(0, p.indexOf('*')), p.slice(p.lastIndexOf('*') + 1)] as [string, string]);
  // In any case as well, as in Resolver.
  const parts = [...written, ...written.map(([start, end]) => [foldName(start), foldName(end)] as [string, string])];
  for (const path of names.files.keys()) {
    if (CODE.test(path)) continue;
    const notRun = NOT_RUN.test(path);
    const bare = !/[^/]\.[^/]*$/.test(path);
    const folded = foldName(path);
    const fits = ([start, end]: [string, string], i: number) => {
      const name = i < written.length ? path : folded;
      // `./*.JSON` asks for x.json with an extension that Node does not know, so it runs it.
      if (notRun && path.endsWith(extensionOf((written[i % written.length] as [string, string])[1]))) return false;
      return names.step(Math.min(start.length, name.length)) && (end === '' ? bare : name.endsWith(end)) && name.startsWith(start);
    };
    if (!parts.some(fits)) continue;
    if (notRun) names.misnamed.add(path);
    yield path;
  }
}

function extensionOf(end: string): string {
  return end.slice(Math.max(0, end.lastIndexOf('.')));
}
