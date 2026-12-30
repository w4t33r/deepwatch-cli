import { isBuiltin } from 'node:module';
import { clean } from '../text.ts';
import { withoutComments } from './comments.ts';
import { MAX_GYP, readGyp } from './gyp.ts';
import { dataCode, dataScripts, foldName, folderOf, isObject, isProgram, joinPath, readJson, readText, Resolver, STARTS_PROCESSES, TOO_MANY_NAMES, type Contents } from './modules.ts';
import { namedWords, shellLines, shellTokens, type Named } from './words.ts';

export type { Contents };

/**
 * The code a package runs when it is installed: what its install hooks name, and the
 * package's own files that code loads or starts, all the way down. Read as text, never
 * run. What cannot be followed is reported, so an unread hook never looks like a clean one.
 */

export interface Manifest {
  /** `preinstall`, `install` and `postinstall`. */
  hooks: Record<string, string>;
  /** Every script, for hooks that run another one (`npm run setup`). */
  scripts: Record<string, string>;
  main?: string;
  /** `binding.gyp` with no install hook: npm runs `node-gyp rebuild`. */
  implicitBuild: boolean;
  dependencies: string[];
}

export interface Source {
  /** The file, `postinstall (inline)`, or `postinstall (command)` for the command itself. */
  name: string;
  text: string;
  shell: boolean;
  /** Only Node runs it, and nothing at install starts other programs, so it is surely JavaScript. */
  node: boolean;
}

export interface InstallCode {
  sources: Source[];
  /** What could not be read, safe to print, e.g. `postinstall runs setup.js, which is not in the package`. */
  unread: string[];
  /** Build files that look like a payload, with the reason (see gyp.ts). */
  riskyBuild: Array<{ file: string; why: string }>;
  /** A limit was hit, so more files than these may run. */
  isCutShort: boolean;
}

/** What one part of a command runs. `dir` is where a `cd` before it went, if anywhere. */
export interface Target {
  file?: string;
  /** What runs the file; absent when it is started directly (`./setup`). */
  runner?: 'node' | 'bun' | 'shell' | 'other';
  inline?: string;
  /** What an option loads that is no plain path: a name from package.json, a package, a URL. */
  module?: { name: string; option: string };
  /** A script of the same package.json; with `file`, that file if there is no such script. */
  script?: string;
  /** The package's test files, which `node --test` and `bun test` look for themselves. */
  tests?: boolean;
  /** An interpreter that gets its code from somewhere else than a file or a word of the command. */
  unseen?: string;
  /** Commands were left out here: every file of the package counts then. */
  isCut?: boolean;
  dir?: string;
}

/** What is left to follow: a target, a script of package.json by its name, or a text whose words may name files, after its targets. */
type Step = Target | { only: string; folder?: string } | { named: string; folder?: string };

/** A package.json in a folder of the package. */
interface Inner {
  folder: string;
  name?: string;
  scripts: Record<string, string>;
}

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
/** What npm runs for a package in a folder: `prepare` too, as for the project itself. */
const INNER_HOOKS = [...INSTALL_HOOKS, 'prepublish', 'preprepare', 'prepare', 'postprepare'];
const PACKAGE_MANAGER = /^(?:p?npm|p?npx|yarn|yarnpkg|bunx?|node-gyp|--run)$/;
/** The commands of package managers that run install hooks, with npm's many spellings of `install`. */
const INSTALLS = /^(?:i|ins?|inst|insta|instal|isnt?|isnta|isntal|isntall|install(?:-\w+)?|c?it?|ci|ic|clean-install(?:-test)?|a|add|link|ln|rebuild|rb|up|update|upgrade|udpate)$/;
/** Files followed per version. */
const MAX_FILES = 2000;
/** How much of one of them is read: taking a script apart needs many times its size in memory. */
const MAX_FOLLOWED = 32 * 1024 * 1024;
/** `data:` URLs in the code of each other. */
const MAX_DATA_DEPTH = 10;
/** No system opens a longer name than 4096 bytes. */
const MAX_PATH = 5000;
const JS = /\.(?:c|m)?js$/i;
/** Files that a program named next to them runs: `spawn('sh', ['./x.sh'])`, `execSync('python x.py')`. */
const SCRIPT = /\.(?:(?:c|m)?js|(?:ba|z|da)?sh|py|pl|rb|php|ps1|bat|cmd|vbs)$/i;
const SHELL_FILE = /\.(?:ba|z|da)?sh$/i;
const SHELL = /^(?:ba|z|da)?sh$/;
/** Words before the command itself: `cross-env A=1 node x.js`. */
const WRAPPERS = new Set(['env', 'cross-env', 'cross-env-shell', 'exec', 'command', 'time', 'sudo', 'nohup']);
/** Words of the shell that come before a command. */
const KEYWORDS = /^(?:if|then|elif|else|do|while|until|!|\{)$/;
/** Programs that start another one, named after their own options. */
const LAUNCHERS = /^(?:timeout|nice|ionice|setsid|stdbuf|chrt|doas|busybox|winpty)$/;
/** The same, but these hand it the names of files, or code, while they run. */
const FEEDS = /^(?:xargs|find|parallel)$/;
/** Languages deepwatch has no rules for: their scripts are read as text, and named when that is not possible. */
const OTHER_RUNNERS = /^(?:python[\d.]*|py|perl|ruby|php|deno|osascript|cscript|wscript)$/;
/**
 * Code that can start another program, which may run a file of the package as something
 * else than JavaScript. A word too many only means that comments are read as code.
 */
const STARTS_PROGRAMS = /child_process|spawn|\bexecSync\b|\bexeca\b|\bshelljs\b|\bzx\b|\bprocess\.binding\b/;
/** Node's option for the conditions of `exports` and `imports`, on a command line or in NODE_OPTIONS. */
const SETS_CONDITIONS = /(?:^|[\s'"`])-C|conditions/;
const manifests = new WeakMap<Contents, { manifest: Manifest | undefined }>();
const codes = new WeakMap<Contents, InstallCode>();

export function readManifest(contents: Contents): Manifest | undefined {
  const known = manifests.get(contents);
  if (known) return known.manifest;
  const manifest = parseManifest(contents.files);
  manifests.set(contents, { manifest });
  return manifest;
}

function parseManifest(files: ReadonlyMap<string, Uint8Array>): Manifest | undefined {
  const named = new Map([...files.keys()].filter((path) => !path.includes('/')).map((path) => [foldName(path), path]));
  const doc = readJson(files.get('package.json') ?? files.get(named.get('package.json') ?? ''));
  if (!doc) return undefined;
  const scripts = scriptsOf(doc);
  const hooks: Record<string, string> = {};
  for (const hook of INSTALL_HOOKS) if (scripts[hook] !== undefined) hooks[hook] = scripts[hook];
  const dependencies = [doc['dependencies'], doc['optionalDependencies']].flatMap((d) =>
    isObject(d) ? Object.keys(d) : [],
  );
  return {
    hooks,
    scripts,
    ...(typeof doc['main'] === 'string' && { main: doc['main'] }),
    // `"gypfile": false` tells npm not to build (better-sqlite3 has prebuilt binaries).
    implicitBuild:
      named.has('binding.gyp') && doc['gypfile'] !== false && hooks['install'] === undefined && hooks['preinstall'] === undefined,
    dependencies: [...new Set(dependencies)].sort(),
  };
}

function scriptsOf(doc: Readonly<Record<string, unknown>>): Record<string, string> {
  const scripts: Record<string, string> = Object.create(null);
  if (isObject(doc['scripts'])) {
    for (const [name, command] of Object.entries(doc['scripts'])) if (typeof command === 'string') scripts[name] = command;
  }
  return scripts;
}

/** The packages in the folders of this one, which npm installs or runs scripts of when it is told to. By folder, in one case. */
function innerPackages(files: ReadonlyMap<string, Uint8Array>): Map<string, Inner[]> {
  const out = new Map<string, Inner[]>();
  for (const [path, data] of files) {
    if (!/\/package\.json$/i.test(path) || /(?:^|\/)node_modules\//.test(path)) continue;
    const doc = readJson(data);
    if (!doc) continue;
    const folder = folderOf(path);
    const inner = { folder, scripts: scriptsOf(doc), ...(typeof doc['name'] === 'string' && { name: doc['name'] }) };
    out.set(foldName(folder), [...(out.get(foldName(folder)) ?? []), inner]);
  }
  return out;
}

/** Everything the install hooks run, as far as it can be followed. */
export function installCode(contents: Contents): InstallCode {
  const known = codes.get(contents);
  if (known) return known;
  const manifest = readManifest(contents);
  const code = contents.all?.install ? everyFile(contents.files, manifest) : follow(contents.files, manifest);
  codes.set(contents, code);
  return code;
}

/** For a package that installs something: all of it, by what the names say. */
function everyFile(files: ReadonlyMap<string, Uint8Array>, manifest: Manifest | undefined): InstallCode {
  const installs = manifest !== undefined && (manifest.implicitBuild || Object.keys(manifest.hooks).length > 0);
  const sources = [...(installs ? files : [])]
    .filter(([, data]) => !isProgram(data))
    .map(([path, data]) => ({ name: path, text: readText(data), shell: isShell(path, data), node: false }));
  return { sources, unread: [], riskyBuild: [], isCutShort: false };
}

function follow(files: ReadonlyMap<string, Uint8Array>, manifest: Manifest | undefined): InstallCode {
  const names = new Resolver(files);
  const inner = innerPackages(files);
  const innerNamed = new Map([...inner.values()].flat().flatMap((p) => (p.name === undefined ? [] : [[p.name, p.folder] as const])));
  const withScript = new Map<string, Inner[]>();
  const noteScripts = (p: Inner) => {
    for (const script of Object.keys(p.scripts)) withScript.set(script, withScript.get(script) ?? []).get(script)?.push(p);
  };
  [...inner.values()].flat().forEach(noteScripts);
  /** Folders whose package.json a command replaces. */
  const replaced = new Set<string>();
  const addInner = (p: Inner) => {
    const key = foldName(p.folder);
    replaced.add(key);
    inner.set(key, [...(inner.get(key) ?? []), p]);
    noteScripts(p);
  };
  const sources: Source[] = [];
  const unread = new Set<string>();
  const riskyBuild: InstallCode['riskyBuild'] = [];
  /** Each binding.gyp and .gypi that a build reads. */
  const builds: string[] = [];
  const addBuild = (path: string) => {
    if (builds.includes(path)) return;
    if (builds.length < MAX_FILES) builds.push(path);
    else unread.add(`its build reads more than ${MAX_FILES} files`);
  };
  const seenFiles = new Set<string>();
  const seenWays = new Set<string>();
  const seenScripts = new Set<string>();
  /** The same for the packages in folders, and the names that a command said to all of them. */
  const seenInner = new Set<string>();
  const saidToAll = new Set<string>();
  const queue: Array<{ path: string; shell: boolean }> = [];
  /** Files that something else than Node runs as well: the same text can mean another thing there. */
  const notNode = new Set<string>();
  /** What each file loads, which is run by whatever runs the file. */
  const loadedFrom = new Map<string, Set<string>>();
  /** Files whose comments were left out: Node alone runs them, as far as is known yet. */
  let commented: Array<{ path: string; text: string }> = [];
  /** Something at install can hand any file of the package to another program. */
  let startsPrograms = false;
  let isCutShort = false;
  let runsTests = false;

  /** The files that something runs; the others are only named. */
  const ran = new Set<string>();
  /** The files that a command writes, by their names in one case, with the files of the package it copies there. */
  const written = new Map<string, { hook: string; path: string; from: Set<string>; isUnknown: boolean }>();
  /** The folders that a command copies, by the name of the new one. */
  const folderCopies = new Map<string, { hook: string; from: Set<string> }>();
  let allFolders: Set<string> | undefined;
  const folders = () => {
    if (!allFolders) {
      allFolders = new Set(['']);
      for (const path of files.keys()) for (let at = folderOf(path); !allFolders.has(foldName(at)); at = folderOf(at)) allFolders.add(foldName(at));
    }
    return allFolders;
  };
  const ranByShell = new Set<string>();
  /** What to say about the files that a command runs and the package does not have, unless a command makes them. */
  const missing = new Map<string, { path: string; shell: boolean }>();
  let startsManager = false;
  let startsBun = false;
  let startsTsx = false;

  const enqueue = (path: string, shell: boolean, node: boolean, isNamedOnly = false) => {
    if (!isNamedOnly) ran.add(path);
    if (!isNamedOnly && shell) ranByShell.add(path);
    if (!node || !JS.test(path)) notNode.add(path);
    // `./x.sh; sh x.sh`: what a shell reads is another program than what Node reads.
    const way = `${shell}\0${path}`;
    if (seenWays.has(way)) return;
    if (seenFiles.size >= MAX_FILES && !seenFiles.has(path)) {
      unread.add(`its install code loads more than ${MAX_FILES} files`);
      isCutShort = true;
      return;
    }
    seenFiles.add(path);
    seenWays.add(way);
    queue.push({ path, shell });
  };
  const seenData = new Set<string>();
  let dataLength = 0;
  const loads = (name: string, text: string, dir: string, depth = 0) => {
    const found = names.loadedBy(text, dir);
    for (const code of dataScripts(text)) {
      if (seenData.has(code)) continue;
      seenData.add(code);
      dataLength += code.length;
      if (depth >= MAX_DATA_DEPTH || dataLength > MAX_FOLLOWED) {
        unread.add('its install code has too much code in data: URLs');
        isCutShort = true;
        break;
      }
      sources.push({ name: `${name} (data: URL)`, text: code, shell: false, node: false });
      loads(name, code, dir, depth + 1);
    }
    for (const path of found) enqueue(path, false, true);
    if (STARTS_PROCESSES.test(text)) for (const path of started(names, text, dir)) enqueue(path, isShell(path, files.get(path)), false);
    return found;
  };
  const isCommand = (hook: string, text: string) => sources.push({ name: `${hook} (command)`, text, shell: true, node: false });
  /**
   * What a shell runs is not always what `commandTargets` makes of the text (an escaped quote, a
   * quoted text over lines, `$(...)`). So every script that a word of the text names counts as run,
   * and so does the file after an interpreter, whatever its name. Returns the scripts of package.json.
   */
  const mentions = (hook: string, text: string, folder: string): Step[] => {
    const only = new Set<string>();
    const words = namedWords(text);
    startsBun ||= words.some(({ word }) => /^bunx?$/.test(programName(word)));
    startsTsx ||= words.some(({ word }) => programName(word) === 'tsx');
    startsManager ||= words.some(({ word }) => /^(?:p?npm|yarn|bun|--run)$/.test(programName(word)));
    const steps = inner.size > 0 && words.some(({ word }) => PACKAGE_MANAGER.test(programName(word))) ? innerSteps(words, text, folder) : [];
    for (const { word, after, dir } of words) {
      const runner = after === undefined ? undefined : programName(after);
      if (runner !== undefined && RUNS_SCRIPTS.test(runner)) {
        for (const name of [`pre${word}`, word, `post${word}`]) if (manifest?.scripts[word] !== undefined) only.add(name);
      }
      const isRun = runner !== undefined && (READS_INPUT.test(runner) || OTHER_RUNNERS.test(runner));
      const name = word.replace(/^\/+/, '');
      if (name === '' || !(isRun || SCRIPT.test(name) || word.includes('/')) || /(?:^|\/)node_modules\//.test(name)) continue;
      for (const from of new Set(['', dir, folder])) {
        const base = names.join(from, name);
        if (base === undefined) break;
        const found = isRun ? [...names.resolve(from, name), ...(runner === 'bun' ? bunFiles(names, base) : [])] : names.filesNamed(base);
        for (const path of new Set(found)) {
          const data = files.get(path) as Uint8Array;
          if (isProgram(data)) {
            if (!unread.has(`${hook} runs ${clean(word, 80)}, a compiled program`)) unread.add(`${hook} names ${clean(path, 80)}, a compiled program`);
          } else if (isRun) {
            enqueue(path, SHELL.test(runner), /^node(?:js)?$/.test(runner));
            if (OTHER_RUNNERS.test(runner)) startsPrograms = true;
          } else if (!seenFiles.has(path) && (SCRIPT.test(path) || readText(data.subarray(0, 2)) === '#!')) {
            // For a file already known to run (`test -f x.js && node x.js`), its name alone says nothing new.
            enqueue(path, isShell(path, data), false, true);
          }
        }
      }
    }
    // Code for `node -e` in a place that was not seen as such.
    loads(hook, text, folder);
    return [...steps, ...[...only].map((name) => ({ only: name }))];
  };
  /**
   * What a command with a package manager in it runs of the packages in folders that it names
   * (`cd d && npm run x`, `npm --prefix d run x`, `npm i ./d`): every script that a word names, and the
   * install hooks when something is installed.
   */
  const innerSteps = (words: readonly Named[], text: string, folder: string): Step[] => {
    const named = new Set<string>(folder === '' ? replaced : [...replaced, foldName(folder)]);
    for (const { word, dir } of words) {
      const path = word.replace(/^(?:file|link|portal):/, '');
      for (const from of new Set(['', dir, folder])) {
        const base = names.join(from, path);
        if (base !== undefined) named.add(foldName(base));
      }
      const byName = innerNamed.get(word);
      if (byName !== undefined) named.add(foldName(byName));
    }
    const said = new Set(words.map(({ word }) => word));
    const isAll = /\s(?:--workspaces|-ws|--recursive)(?![\w-])/.test(text);
    const isYarn = words.some(({ word }) => programName(word) === 'yarn') && !said.has('run');
    const hooks = isYarn || words.some(({ word }) => INSTALLS.test(word)) ? INNER_HOOKS : [];
    const steps: Step[] = [];
    const run = (p: Inner, script: string) => {
      const key = `${p.folder}\0${script}\0${p.scripts[script]}`;
      if (p.scripts[script] === undefined || seenInner.has(key)) return;
      seenInner.add(key);
      steps.push({ only: script, folder: p.folder });
    };
    const around = (p: Inner, script: string) => [`pre${script}`, script, `post${script}`].forEach((name) => run(p, name));
    const builtHere = (p: Inner) => {
      for (const path of names.filesNamed(`${p.folder}/binding.gyp`)) addBuild(path);
    };
    if (isAll) {
      // Each name once: thousands of scripts can name all of thousands of folders.
      for (const name of [...said, ...hooks]) {
        if (saidToAll.has(name)) continue;
        saidToAll.add(name);
        for (const p of withScript.get(name) ?? []) around(p, name);
      }
      if (!saidToAll.has('')) for (const p of [...inner.values()].flat()) builtHere(p);
      saidToAll.add('');
    }
    for (const p of [...named].flatMap((key) => inner.get(key) ?? [])) {
      for (const script of Object.keys(p.scripts)) if (said.has(script)) around(p, script);
      for (const hook of hooks) run(p, hook);
      // It is built like the package itself.
      builtHere(p);
    }
    return steps;
  };
  const writes = (hook: string, text: string, folder: string) => {
    for (const { file, from, dir } of writtenFiles(text, folder)) {
      if (dir.length > MAX_PATH || file.length > MAX_PATH || (from?.length ?? 0) > MAX_PATH) continue;
      const to = names.join(dir, file);
      const source = from === undefined ? undefined : names.join(dir, from.replace(/(?:^|\/)\*$/, '/.'));
      if (to === undefined) return;
      const copied = source === undefined ? [] : names.filesNamed(source);
      if (copied.length === 0 && source !== undefined && folders().has(foldName(source))) {
        // A folder with all that is in it: looked into when a file there is run.
        const key = foldName(to);
        const known = folderCopies.get(key) ?? { hook, from: new Set() };
        folderCopies.set(key, known);
        known.from.add(source);
        const other = joinPath(source, 'package.json');
        if (names.filesNamed(other).length > 0) isWritten(hook, joinPath(to, 'package.json'), names.filesNamed(other));
        continue;
      }
      isWritten(hook, to, copied);
      // For a script under another name it is enough to be made.
      if (SCRIPT.test(to)) for (const f of copied) if (!isProgram(files.get(f))) enqueue(f, isShell(to, files.get(f)), false, true);
    }
  };
  const isWritten = (hook: string, path: string, from: readonly string[]) => {
    const key = foldName(path);
    const known = written.get(key) ?? { hook, path, from: new Set(), isUnknown: false };
    written.set(key, known);
    if (from.length === 0) known.isUnknown = true;
    for (const f of from) {
      if (f === path || known.from.has(f)) continue;
      known.from.add(f);
      // Another package.json has other scripts.
      const doc = /(?:^|\/)package\.json$/.test(key) ? readJson(files.get(f)) : undefined;
      if (doc) addInner({ folder: folderOf(path), scripts: scriptsOf(doc) });
    }
  };
  /** The files that a copy of a whole folder puts at `path`. */
  const fromFolders = (path: string) => {
    const from = new Set<string>();
    let hook = '';
    if (folderCopies.size === 0 || path.length > MAX_PATH) return undefined;
    for (let at = path.length; at > 0; ) {
      at = path.lastIndexOf('/', at - 1);
      const known = folderCopies.get(foldName(path.slice(0, Math.max(0, at))));
      if (!known) continue;
      hook = known.hook;
      for (const source of known.from) {
        const file = names.join(source, path.slice(at + 1));
        for (const f of file === undefined ? [] : names.filesNamed(file)) if (f !== path) from.add(f);
      }
    }
    return from.size > 0 ? { hook, from } : undefined;
  };
  /** What a command puts in the place of a file is what runs, and not the file in the package. */
  const readWritten = () => {
    const follow = ({ hook, from }: { hook: string; from: ReadonlySet<string> }, path: string, shell: boolean) => {
      for (const f of from) {
        if (isProgram(files.get(f))) unread.add(`${hook} runs ${clean(f, 80)}, a compiled program`);
        else enqueue(f, shell || isShell(path, files.get(f)), false);
      }
    };
    for (const path of ran) {
      const copy = fromFolders(path);
      if (copy) follow(copy, path, ranByShell.has(path));
      const known = written.get(foldName(path));
      if (!known) continue;
      if (known.isUnknown) unread.add(`${known.hook} writes ${clean(path, 80)} and runs it`);
      follow(known, path, ranByShell.has(path));
    }
    for (const [said, { path, shell }] of missing) {
      for (const name of [path, `${path}.js`, `${path}/index.js`]) {
        const copy = fromFolders(name);
        if (copy) {
          follow(copy, name, shell);
          missing.delete(said);
        }
        const known = written.get(foldName(name));
        if (!known || known.from.size === 0) continue;
        follow(known, name, shell);
        if (!known.isUnknown) missing.delete(said);
      }
    }
  };
  /** Whether a name that is no file here is one of Node or of a package that this one depends on. */
  const isElsewhere = (name: string, option: string) => {
    if (isBuiltin(name) || name.startsWith('node:') || (option === '--test-reporter' && /^(?:spec|tap|dot|junit|lcov)$/.test(name))) return true;
    const known = names.manifest('package.json')?.['peerDependencies'];
    const of = /^(?:@[^/]*\/)?[^/]*/.exec(name)?.[0] as string;
    return manifest?.dependencies.includes(of) || (isObject(known) && Object.hasOwn(known, of));
  };
  const runs = (hook: string, command: string, more: Step[] = []) => {
    // A list of what is left instead of a call for each script: they can form a chain of thousands.
    const left: Step[] = [];
    const next = (list: Step[]) => {
      for (const t of list.reverse()) left.push(t);
    };
    next([...commandTargets(command), ...more]);
    for (let target = left.pop(); target !== undefined; target = left.pop()) {
      if ('only' in target) {
        const { only, folder = '' } = target;
        const from = [...(folder === '' ? [manifest] : []), ...(inner.get(foldName(folder)) ?? [])];
        for (const { scripts } of from.filter((m) => m !== undefined)) {
          const script = scripts[only];
          const key = scripts === manifest?.scripts ? only : `${folder}\0${only}\0${script}`;
          if (script === undefined || seenScripts.has(key)) continue;
          seenScripts.add(key);
          isCommand(hook, script);
          next([...targetsByLine(script, folder), { named: script, folder }]);
        }
        continue;
      }
      if ('named' in target) {
        writes(hook, target.named, target.folder ?? '');
        next(mentions(hook, target.named, target.folder ?? ''));
        continue;
      }
      const dir = target.dir ?? '';
      if (target.isCut) isCutShort = true;
      if (target.unseen !== undefined) {
        unread.add(`${hook} runs code with ${clean(target.unseen, 40)} that could not be read`);
      } else if (target.inline !== undefined) {
        sources.push({ name: `${hook} (inline)`, text: target.inline, shell: false, node: false });
        loads(hook, target.inline, dir);
      } else if (target.module !== undefined) {
        const { name, option } = target.module;
        const others = target.runner === 'bun' ? bunFiles(names, names.join(dir, name)) : [];
        const paths = new Set([...names.preloaded(dir, name), ...others]);
        if (target.runner === 'other') startsPrograms = true;
        for (const path of paths) {
          if (isProgram(files.get(path))) unread.add(`${hook} runs ${clean(path, 80)}, a compiled program`);
          else enqueue(path, false, target.runner === 'node');
        }
        // Another package is checked by itself.
        if (paths.size === 0 && !isElsewhere(name, option)) unread.add(`${hook} runs code with ${clean(option, 40)} that could not be read`);
      } else if (target.tests) {
        // Those of the whole package, wherever it starts: looked for once, not for each command.
        if (!runsTests) for (const path of files.keys()) if (isTest(path)) enqueue(path, false, false);
        runsTests = true;
      } else if (target.script !== undefined && (target.file === undefined || manifest?.scripts[target.script] !== undefined)) {
        // npm runs `pre<name>` and `post<name>` around a script.
        next([`pre${target.script}`, target.script, `post${target.script}`].map((only) => ({ only })));
      } else if (target.file !== undefined) {
        if (target.runner === 'other') startsPrograms = true;
        const others = target.runner === 'bun' ? bunFiles(names, names.join(dir, target.file)) : [];
        for (const path of others) enqueue(path, false, false);
        const paths = names.resolve(dir, target.file);
        // Of another package, when Bun is given a name that is neither.
        if (paths.length === 0 && (others.length > 0 || target.script !== undefined)) continue;
        const shown = `${hook} runs ${clean(target.file, 80)}`;
        // A dependency's own files: that package is checked by itself.
        if (/(?:^|\/)node_modules\//.test(target.file)) continue;
        if (paths.length === 0) missing.set(`${shown}, which is not in the package`, { path: joinPath(dir, target.file), shell: target.runner === 'shell' });
        for (const path of paths) {
          if (isProgram(files.get(path))) unread.add(`${shown}, a compiled program`);
          // What an interpreter is told to run, it runs: a shell goes on after a first line it cannot read.
          if (target.runner) enqueue(path, target.runner === 'shell', target.runner === 'node');
          else if (!isProgram(files.get(path))) {
            const isScript = !JS.test(path) && isShellScript(files.get(path));
            enqueue(path, isScript, false);
            // Its first line names something else, but Windows goes by the name.
            if (!isScript && SHELL_FILE.test(path)) enqueue(path, true, false);
          }
        }
      }
    }
  };

  /** A command of package.json or binding.gyp is itself a shell script of one line. */
  const runsCommand = (hook: string, command: string) => {
    isCommand(hook, command);
    runs(hook, '', [...targetsByLine(command), { named: command }]);
  };

  const drain = (hook: string) => {
    for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
      const data = files.get(next.path) as Uint8Array;
      const text = readText(data, MAX_FOLLOWED);
      if (data.length > MAX_FOLLOWED) unread.add(`only the first ${MAX_FOLLOWED / 1024 / 1024} MB of ${clean(next.path, 80)} were read`);
      sources.push({ name: next.path, text, shell: next.shell, node: true });
      // The system runs what the first line names.
      const first = firstLine(text, next.path);
      if (first !== undefined) runs(hook, first, [{ named: first, folder: folderOf(next.path) }]);
      if (next.shell) {
        const script = text.replace(/^#![^\n]*/, '');
        for (const line of new Set(shellLines(script).flat())) runs(hook, line);
        runs(hook, '', [{ named: script, folder: folderOf(next.path) }]);
      } else {
        // A comment that mentions `require('x')` loads nothing.
        const code = startsPrograms || notNode.has(next.path) ? text : withoutComments(text);
        if (code !== text) commented.push({ path: next.path, text });
        loadedFrom.set(next.path, loads(next.path, code, folderOf(next.path)));
      }
    }
  };

  for (const [hook, command] of Object.entries(manifest?.hooks ?? {})) {
    seenScripts.add(hook);
    runsCommand(hook, command);
    drain(hook);
  }
  // Whether npm builds it by itself or a hook does: with a binding.gyp there is a build.
  if (manifest && (manifest.implicitBuild || Object.keys(manifest.hooks).length > 0)) builds.push(...names.filesNamed('binding.gyp'));
  let built = 0;
  const build = () => {
    for (; built < builds.length; built++) {
      const path = builds[built] as string;
      const data = files.get(path) as Uint8Array;
      if (data.length > MAX_GYP) unread.add(`only the first ${MAX_GYP / 1024 / 1024} MB of ${clean(path, 80)} were read`);
      const gyp = readGyp(readText(data));
      for (const why of gyp.risks) riskyBuild.push({ file: path, why });
      for (const why of gyp.unread) unread.add(`${clean(path, 80)} ${why}`);
      for (const command of gyp.commands) {
        // gyp runs a command in the folder of the file.
        const dir = folderOf(path);
        runsCommand(path, dir === '' ? command : `cd ${dir} && ${command}`);
      }
      drain(path);
      for (const include of gyp.includes) {
        for (const found of names.filesNamed(joinPath(folderOf(path), include))) {
          addBuild(found);
        }
      }
    }
  };
  build();
  /** Settings of npm, Bun and tsx in the package, which they read in the folder where a command starts. */
  let settingFiles = [...files.keys()].filter((path) => /(?:^|\/)(?:\.npmrc|bunfig\.toml|[jt]sconfig\.json)$/i.test(path) && !/(?:^|\/)node_modules\//.test(path));
  const readSettings = () => {
    const isRead = (path: string) => (/\.npmrc$/i.test(path) ? startsManager : startsBun || (startsTsx && /\.json$/i.test(path)));
    const ready = settingFiles.filter(isRead);
    settingFiles = settingFiles.filter((path) => !isRead(path));
    for (const path of ready) {
      const data = files.get(path) as Uint8Array;
      if (data.length > MAX_GYP) unread.add(`only the first ${MAX_GYP / 1024 / 1024} MB of ${clean(path, 80)} were read`);
      const text = readText(data, MAX_GYP);
      const dir = folderOf(path);
      if (/\.npmrc$/i.test(path)) {
        for (const [, key, value] of text.matchAll(/^[ \t]*((?:node[-_]options|script[-_]shell))[ \t]*=([^\r\n]*)/gim)) {
          runs(clean(path, 80), '', settingsIn([`--${(key as string).toLowerCase().replace('_', '-')}=${(value as string).trim()}`]).map((t) => ({ ...t, dir })));
        }
        // `paths` gives a file to a name that code loads.
      } else if (/\.json$/i.test(path) ? /paths|\\u/.test(text) : /preload|\\/i.test(text)) {
        const named = [...text.matchAll(/"([^"\r\n]*)"|'([^'\r\n]*)'/g)].map((m) => m[1] ?? (m[2] as string));
        const found = named.flatMap((name) => [...names.preloaded(dir, name), ...bunFiles(names, names.join(dir, name))]);
        for (const file of new Set(found)) enqueue(file, false, false);
        if (found.length === 0) unread.add(`${clean(path, 80)} names code that could not be read`);
      }
    }
  };
  let setsConditions = Object.values(manifest?.hooks ?? {}).some((command) => SETS_CONDITIONS.test(command));
  // What is found last can change how the files before it are read, until nothing new is found.
  for (let again = true, tested = 0; again; ) {
    const known = [sources.length, notNode.size, commented.length];
    for (; tested < sources.length; tested++) {
      const { text } = sources[tested] as Source;
      startsPrograms ||= STARTS_PROGRAMS.test(text);
      setsConditions ||= SETS_CONDITIONS.test(text);
    }
    // A set also visits what is added while it is walked.
    for (const path of notNode) for (const f of loadedFrom.get(path) ?? []) notNode.add(f);
    const isCode = ({ path }: { path: string }) => startsPrograms || notNode.has(path);
    for (const { path, text } of commented.filter(isCode)) {
      loadedFrom.set(path, new Set([...(loadedFrom.get(path) ?? []), ...loads(path, text, folderOf(path))]));
    }
    commented = commented.filter((file) => !isCode(file));
    // Code can tell Node to take the declarations, for itself or for a process it starts.
    if (setsConditions) for (const path of names.declarations) enqueue(path, false, true);
    readWritten();
    readSettings();
    drain('install');
    build();
    again = [sources.length, notNode.size, commented.length].some((n, i) => n !== known[i]);
  }
  for (const said of missing.keys()) unread.add(said);
  for (const { hook, path, isUnknown } of written.values()) {
    if (isUnknown && startsManager && /(?:^|\/)package\.json$/i.test(path)) unread.add(`${hook} writes ${clean(path, 80)} and starts a package manager`);
  }
  if (names.spent) unread.add(TOO_MANY_NAMES);
  if (names.hasWindowsName) unread.add('its install code loads a file by a name that only Windows can find');
  for (const source of sources) if (startsPrograms || notNode.has(source.name)) source.node = false;
  return { sources, unread: [...unread], riskyBuild, isCutShort: isCutShort || names.spent };
}

/**
 * What a command runs: `node x.js`, `node -r ./a.js b.js`, `node -e "..."`, `sh x.sh`,
 * `./x.sh`, `npm run setup`, each after any `cd`. Commands of other packages
 * (`node-gyp rebuild`) are left out.
 */
export function commandTargets(command: string, from = '', depth = 0): Target[] {
  const out: Target[] = [];
  let dir = from;
  const add = (t: Target) => out.push(dir === '' ? t : { ...t, dir });
  // Quote-aware words first, so `node -e "a; b"` stays whole; then split at operators.
  const parts: Array<{ words: string[]; input: string[]; isPiped: boolean; expands: boolean }> = [
    { words: [], input: [], isPiped: false, expands: false },
  ];
  let redirect: string | undefined;
  for (const token of shellTokens(command.replace(/\d{0,3}>&[\d-]/g, ' '))) {
    const part = parts.at(-1) as (typeof parts)[number];
    if (token.kind === 'operator') parts.push({ words: [], input: [], isPiped: token.text === '|', expands: false });
    // The word after `<<` is only a mark; `<@(list)` is of gyp.
    else if (token.kind === 'word' && !redirect?.startsWith('<<')) {
      // `0<x.js` is `<x.js`; the other numbers are not the input.
      if (!token.isInputNumber) (redirect === '<' ? part.input : part.words).push(token.text.replace(IN_THIS_FOLDER, '$1./'));
      part.expands ||= token.expands;
    }
    redirect = token.kind === 'input' ? token.text : undefined;
  }
  for (const [i, { words, input, isPiped, expands }] of parts.entries()) {
    const settings = settingsIn(words);
    const feeder = toCommand(words);
    const head = words[0] ?? '';
    const name = programName(head);
    // What comes in through `<` or from `cat x.js |` is the script when no other is given.
    const before = isPiped ? parts[i - 1]?.words : undefined;
    const piped = before !== undefined && /^(?:cat|type)$/i.test(before[0] ?? '') ? before.slice(1).filter((w) => !w.startsWith('-')) : [];
    const inputs = READS_INPUT.test(name) ? [...input, ...piped].filter((file) => !file.startsWith('/dev/')) : [];
    if (inputs.length > 0) {
      if (words.includes('-')) words.splice(words.indexOf('-'));
      words.push(INPUT);
    }
    settings.forEach(add);
    if (expands && settings.some((t) => t.inline !== undefined)) add({ unseen: 'NODE_OPTIONS' });
    const known = out.length;
    if (feeder) add({ unseen: name });
    if (name === 'cd') {
      if (words[1] !== undefined) dir = joinPath(dir, words[1]);
    } else if (name === 'node' || name === 'nodejs') {
      nodeTargets(words).forEach(add);
    } else if (name === 'tsx' || name === 'ts-node') {
      const rest = name === 'tsx' && words[1] === 'watch' ? words.slice(1) : words;
      nodeTargets(rest, name === 'tsx' ? TSX_TAKES_VALUE : TS_NODE_TAKES_VALUE, 'other').forEach(add);
    } else if (SHELL.test(name)) {
      const inline = words.findIndex((w) => /^-[a-z]*c$/.test(w));
      const file = words.slice(1).find((w) => !w.startsWith('-'));
      if (inline > 0) {
        const code = words[inline + 1] ?? '';
        const isUnseen = expands && /^\s*[$`]/.test(code);
        if (isUnseen) add({ unseen: name });
        // Said once: the command in it begins with the same variable.
        for (const t of nested(code, dir, depth)) if (!isUnseen || t.unseen === undefined || t.isCut) out.push(t);
      } else if (file !== undefined) add({ file, runner: 'shell' });
      else if (!words.some((w) => /^--(?:version|help)$/.test(w))) add({ unseen: name });
    } else if (name === 'eval') {
      for (const t of nested(words.slice(1).join(' '), dir, depth)) out.push(t);
      if (expands) add({ unseen: name });
    } else if ((name === 'source' || head === '.') && words[1] !== undefined) {
      add({ file: words[1], runner: 'shell' });
    } else if (name === 'bun') {
      for (const t of bunTargets(words, dir, depth)) out.push(t);
    } else if (/^(?:npm|pnpm|yarn)$/.test(name)) {
      const args = words.slice(1).filter((w) => !w.startsWith('-'));
      const run = args[0] === 'run' || args[0] === 'run-script';
      const what = run ? args[1] : args[0];
      if (what === undefined) continue;
      if (run || name !== 'npm' || /^(?:test|start|stop|restart)$/.test(what)) add({ script: what });
    } else if (OTHER_RUNNERS.test(name)) {
      const file = words.slice(1).find((w) => /\.\w+$/.test(w) && !w.startsWith('-') && !w.includes('://'));
      if (file !== undefined) add({ file, runner: 'other' });
      else if (words.includes('-') || (words.slice(1).every((w) => w.startsWith('-')) && !words.some((w) => PRINTS.test(w)))) add({ unseen: name });
    } else if (/^\.{1,2}\/|\.(?:c|m)?js$|\.sh$/i.test(head)) {
      add({ file: head });
    } else if (expands && /^(?:\$\{?\w*\}?|`.*)$/s.test(head)) {
      // The command itself is what the shell puts in.
      add({ unseen: head });
    }
    // What the shell puts into the code is not in the command.
    if (expands && out.slice(known).some((t) => t.inline !== undefined)) add({ unseen: name });
    if (inputs.length > 0) {
      const found = out.splice(known);
      for (const t of found) {
        if (t.file === INPUT) for (const file of inputs) out.push({ ...t, file });
        else out.push(t.inline === undefined ? t : { ...t, inline: t.inline.replace(` ${INPUT}`, '') });
      }
    } else if (input.length > 0 && input.every((file) => file === '/dev/null')) {
      // No code at all.
      for (const t of out.splice(known)) if (t.unseen === undefined) out.push(t);
    }
  }
  return out;
}

/** Programs that write what they are given to the last file named, or into that folder. */
const COPIES = /^(?:cp|mv|ln|install|copy|move|xcopy|ncp|cpy|cpx|rsync)$/;
/** The option after which a program names the file it writes. */
const WRITES_TO: Readonly<Record<string, RegExp>> = { curl: /^(?:-\w*o|--output)$/, wget: /^(?:-\w*O|--output-document)$/, openssl: /^-out$/, base64: /^(?:-o|--output)$/, sort: /^(?:-o|--output)$/ };

/** The files that a command or a shell script writes, and the file each is a copy of. By the words alone: the shell is not run. */
function writtenFiles(text: string, folder: string, depth = 0): Array<{ file: string; from?: string; dir: string }> {
  const out: Array<{ file: string; from?: string; dir: string }> = [];
  let dir = folder;
  const command = (words: string[]) => {
    const rest: string[] = [];
    const into: string[] = [];
    for (let i = 0; i < words.length; i++) {
      const word = words[i] as string;
      const at = word.lastIndexOf('>');
      if (at === -1) rest.push(word);
      else {
        const file = word.slice(at + 1) || words[++i];
        const before = word.slice(0, at).replace(/>$/, '');
        if (!/^\d*$/.test(before)) rest.push(before);
        if (file !== undefined) into.push(file);
      }
    }
    toCommand(rest);
    const starts = rest.findIndex((w) => !/^(?:shx|npx|bunx)$/.test(programName(w)));
    rest.splice(0, Math.max(0, starts));
    const name = programName(rest[0] ?? '');
    const args = rest.slice(1).filter((w) => !w.startsWith('-') && !/^\/\w$/.test(w));
    // The output goes to the last one, the others are only emptied.
    const last = into.pop();
    for (const file of into) out.push({ file, dir });
    const copied = /^(?:cat|type)$/.test(name) && args.length > 0 ? args : [undefined];
    if (last !== undefined) for (const from of copied) out.push({ file: last, dir, ...(from !== undefined && { from }) });
    if (name === 'cd') {
      if (rest[1] !== undefined) dir = joinPath(dir, rest[1]);
    } else if ((SHELL.test(name) || name === 'eval') && depth < 10) {
      const inline = name === 'eval' ? 0 : rest.findIndex((w) => /^-[a-z]*c$/.test(w));
      if (inline !== -1) for (const w of writtenFiles(name === 'eval' ? rest.slice(1).join(' ') : (rest[inline + 1] ?? ''), dir, depth + 1)) out.push(w);
    } else if (COPIES.test(name)) {
      const option = rest.findIndex((w) => /^(?:-t|--target-directory)$/.test(w));
      const to = option === -1 ? args.pop() : rest[option + 1];
      // The last one may be a folder.
      if (to !== undefined) for (const from of args) out.push({ file: to, from, dir }, { file: `${to}/${baseName(from)}`, from, dir });
    } else if (name === 'tee' || (name === 'sed' && rest.some((w) => /^(?:-\w*i|--in-place)/.test(w)))) {
      for (const file of args) out.push({ file, dir });
    } else if (name === 'dd') {
      for (const w of rest) if (w.startsWith('of=')) out.push({ file: w.slice(3), dir });
    } else {
      const option = WRITES_TO[name];
      const i = option === undefined ? -1 : rest.findIndex((w) => option.test(w));
      if (i !== -1 && rest[i + 1] !== undefined) out.push({ file: rest[i + 1] as string, dir });
    }
  };
  for (const [i, line] of shellLines(text).flatMap((lines) => [...lines.entries()])) {
    if (i === 0) dir = folder;
    let words: string[] = [];
    for (const token of shellTokens(line.replace(/\d{0,3}>&[\d-]|>\s{0,20}\/dev\/null/g, ' '))) {
      if (token.kind === 'word') words.push(token.text);
      else if (token.kind === 'operator') {
        // `>|x` writes like `>x`.
        if (token.text === '|' && words.at(-1)?.endsWith('>')) continue;
        command(words);
        words = [];
      }
    }
    command(words);
  }
  return out;
}

/** A command of package.json, which may have several lines: as a whole, for a quoted text over lines, and each of them. */
function targetsByLine(command: string, from = ''): Target[] {
  const lines = command.includes('\n') ? shellLines(command).flat() : [];
  return [...new Set([command, ...lines])].flatMap((text) => commandTargets(text, from));
}

/** `$PWD/x.js` is `./x.js`, also as the value of an option. */
const IN_THIS_FOLDER = /(^|=)\$(?:PWD|\{PWD\})\//g;
/** Variables, and options of npm, that hold options of Node. */
const HOLDS_NODE_OPTIONS = /^(?:NODE_OPTIONS|npm_config_node_options|--node-options)=/i;
/** A script that a shell reads first, and the program that npm takes for the shell. */
const NAMES_SCRIPT = /^(?:BASH_ENV|ENV|npm_config_script_shell|--script-shell)=/i;

/** What a command loads through its variables and npm's options, before the script it names. */
function settingsIn(words: readonly string[]): Target[] {
  const out: Target[] = [];
  words.forEach((word, i) => {
    // npm takes the value as the next word too.
    const w = /^--(?:node-options|script-shell)$/.test(word) ? `${word}=${words[i + 1] ?? ''}` : word;
    const value = w.slice(w.indexOf('=') + 1);
    if (NAMES_SCRIPT.test(w)) {
      // `ENV` is what many scripts call something else.
      if (value.includes('$') && !w.startsWith('ENV=')) out.push({ unseen: w.slice(0, w.indexOf('=')) });
      else if (/^\.{0,2}[^/]*\//.test(value) && !value.startsWith('/')) out.push({ file: value, runner: 'shell' });
    }
    const isBun = w.startsWith('BUN_OPTIONS=');
    if (!isBun && !HOLDS_NODE_OPTIONS.test(w)) return;
    // Quotes in the value are for Node, the shell has taken its own. Code is only right as Node splits it.
    const options = value.replace(/["'\\]/g, '').replace(IN_THIS_FOLDER, '$1./').split(/\s+/).filter((w) => w !== '');
    const said = new Set<string>();
    for (const list of [options, optionsOf(value)]) {
      // Without the script, which is a word of the command: only what is loaded before it.
      for (const t of isBun ? bunTargets(['bun', ...list], '', 0) : nodeTargets(['node', ...list])) {
        const key = JSON.stringify(t);
        if (said.has(key) || (t.unseen !== undefined && /^(?:node|bun)$/.test(t.unseen)) || t.script !== undefined || t.tests) continue;
        said.add(key);
        out.push(t);
      }
    }
  });
  return out;
}

/** The options in NODE_OPTIONS: split at spaces, except in double quotes, where a backslash keeps the next character. */
function optionsOf(value: string): string[] {
  const out: string[] = [];
  let word = '';
  let isQuoted = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i] as string;
    if (ch === '"') isQuoted = !isQuoted;
    else if (ch === ' ' && !isQuoted) {
      if (word !== '') out.push(word);
      word = '';
    } else word += ch === '\\' && isQuoted ? (value[++i] ?? '') : ch;
  }
  return word === '' ? out : [...out, word];
}

/** The command that a first line `#!...` makes the system run, without the `-S` of `env`: the file itself is its last word. */
function firstLine(text: string, path: string): string | undefined {
  const line = /^#!([^\n]*)/.exec(text)?.[1];
  if (line === undefined) return undefined;
  const command = line.replace(/(^|\s)(?:-[a-z0]*S|--split-string(?:=|(?=\s)))/gi, '$1 ');
  return `${command} './${path.replaceAll("'", `'"'"'`)}'`;
}

/** The command that another one runs. Nobody puts more than a few into each other. */
function nested(command: string, dir: string, depth: number): Target[] {
  return depth < 10 ? commandTargets(command, dir, depth + 1) : [{ unseen: 'a command in another one', isCut: true }];
}

/**
 * Leaves in `words` the command that is run in the end: without variables, words of the shell,
 * redirections, and the programs that only start another one. Returns whether that one gets
 * more words while it runs, as `xargs node` does.
 */
function toCommand(words: string[]): boolean {
  const isRunner = (w: string) => READS_INPUT.test(programName(w)) || OTHER_RUNNERS.test(programName(w));
  let feeder = false;
  let at = 0;
  for (; at < words.length; ) {
    const word = words[at] as string;
    const after = words[at + 1] ?? '';
    const name = programName(word);
    if (/^\w+=/.test(word) || KEYWORDS.test(word)) at++;
    else if (/^\d{0,3}>/.test(word)) at += /^\d{0,3}>+$/.test(word) ? 2 : 1;
    else if (name === 'command' && /^-[vV]$/.test(after)) break;
    else if (WRAPPERS.has(name) && !after.startsWith('-')) at++;
    else if (WRAPPERS.has(name) || LAUNCHERS.test(name) || FEEDS.test(name) || /^(?:npx|bunx)$/.test(name)) {
      const found = words.findIndex((w, i) => i > at && isRunner(w));
      if (found < 0) break;
      feeder ||= FEEDS.test(name);
      at = found;
    } else break;
  }
  // Once: taking the words away one by one takes hours for a million of them.
  words.splice(0, at);
  return feeder;
}

/** Options with which an interpreter prints something and runs nothing. */
const PRINTS = /^(?:-V|-v|-h|--?version|--help|--v8-options|--completion-bash|--revision)$/;

/**
 * Node's options that take the next word for their value (`internal/options` of Node 24), and
 * Bun's. Of an option that is not here, the word after it counts as the script.
 */
const TAKES_VALUE = new Set(
  `C allow-fs-read allow-fs-write build-snapshot-config conditions cpu-prof-dir cpu-prof-interval cpu-prof-name debug-port
  diagnostic-dir disable-proto disable-warning dns-result-order enable-network-family-autoselection-attempt-timeout env-file
  env-file-if-exists experimental-config-file experimental-default-type experimental-sea-config
  experimental-test-isolation heap-prof-dir heap-prof-interval heap-prof-name
  heapsnapshot-near-heap-limit heapsnapshot-signal icu-data-dir input-type inspect-port inspect-publish-uid localstorage-file
  max-http-header-size max-old-space-size-percentage network-family-autoselection-attempt-timeout openssl-config
  redirect-warnings report-dir report-directory report-filename report-signal secure-heap secure-heap-min security-revert
  snapshot-blob stack-trace-limit test-concurrency test-coverage-branches test-coverage-exclude test-coverage-functions
  test-coverage-include test-coverage-lines test-isolation test-name-pattern
  test-reporter-destination test-rerun-failures test-shard test-skip-pattern test-timeout title tls-cipher-list tls-keylog
  trace-event-categories trace-event-file-pattern trace-require-module unhandled-rejections use-largepages v8-pool-size
  watch-kill-signal watch-path`.split(/\s+/),
);
const TSX_TAKES_VALUE = new Set([...TAKES_VALUE, 'tsconfig']);
const TS_NODE_TAKES_VALUE = new Set(
  'C D I O P compiler compiler-options cwd ignore ignore-diagnostics project compilerOptions ignoreDiagnostics'.split(' '),
);
const BUN_TAKES_VALUE = new Set(
  `conditions console-depth d define disable-warning drop elide-lines env-file extension-order external F feature filter install jsx-factory jsx-fragment
  jsx-import-source jsx-runtime l loader main-fields max-http-header-size port redirect-warnings shell title
  unhandled-rejections user-agent watch-kill-signal dns-result-order`.split(/\s+/),
);
/** Commands of Bun, which it does not take for a file. */
const BUN_COMMAND =
  /^(?:install|i|ci|add|a|remove|rm|update|outdated|link|unlink|publish|patch|patch-commit|pm|build|init|create|c|upgrade|x|repl|audit|info|why|completions|discord|help)$/;
const BUN_EXTENSIONS = ['.js', '.ts', '.tsx', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
/** Stands for the input where a command would have its script. */
const INPUT = '\0input.js';
/** After these words comes the name of a script of package.json: `npm run x`, `yarn x`, `node --run x`. */
const RUNS_SCRIPTS = /^(?:run|run-script|--run|yarn|pnpm|bun)$/;
/** What runs code from its input. */
const READS_INPUT = /^(?:node|nodejs|bun|tsx|ts-node|python[\d.]*|(?:ba|z|da)?sh)$/;

/**
 * The files that Bun may run for the path `base`. Which one it takes first depends on the
 * extension, so every one that is there counts.
 */
function bunFiles(names: Resolver, base: string | undefined): string[] {
  if (base === undefined) return [];
  // `./x.js` finds x.ts as well.
  const stem = base.replace(/\.[cm]?jsx?$/i, '');
  const starts = [...new Set([base, stem, base === '' ? 'index' : `${base}/index`])];
  const found = starts.flatMap((start) => BUN_EXTENSIONS.flatMap((end) => names.filesNamed(start + end)));
  return [...new Set(/\.[cm]?[jt]sx?$/i.test(base) ? [...found, ...names.filesNamed(base)] : found)];
}

/** By the patterns of Node and Bun together. */
function isTest(path: string): boolean {
  return /\.[cm]?[jt]sx?$/i.test(path) && /(?:^|\/)(?:tests?\/|test[-.])|[._-](?:test|spec)\.\w+$/i.test(path);
}

/** What is a file for Bun by its name, not a script. */
const BUN_FILE = /\.[cm]?[jt]sx?$|^\.{0,2}\/|^\.{1,2}$/i;

/** Whether the word after the option `word` is its value. */
function takesNext(word: string, options: ReadonlySet<string>): boolean {
  return word.startsWith('-') && options.has(word.replace(/^--?/, '').replaceAll('_', '-'));
}

/** Options of Node that take more options from a file, or a program in a form that is not read here. */
const NODE_SETTINGS = /^--(?:env-file|env-file-if-exists|experimental-config-file|experimental-default-config-file|snapshot-blob|build-snapshot-config)(?:=|$)/;

/** What an option loads before the script: a file, code in a `data:` URL, or a name to look up. */
function preloadTarget(name: string | undefined, option: string, runner: 'node' | 'bun' | 'other'): Target[] {
  // An option without a value is an error.
  if (name === undefined || name === '') return [];
  if (/^\s*data:/i.test(name)) {
    const inline = dataCode(name);
    return [inline === undefined ? { unseen: option } : { inline }];
  }
  if (/[$`]/.test(name)) return [{ unseen: option }];
  return [/^\.{1,2}\/[^%?#\\]*$/.test(name) ? { file: name, runner } : { module: { name, option }, runner }];
}

/** `node [options] [file]`: preloaded modules count as well as the main one. */
function nodeTargets(words: readonly string[], options = TAKES_VALUE, runner: 'node' | 'other' = 'node'): Target[] {
  const out: Target[] = [];
  const isTests = words.includes('--test');
  const isUrl = words.some((w) => /^--entry[-_]url$/.test(w));
  for (let i = 1; i < words.length; i++) {
    const word = words[i] as string;
    // Node takes `_` for `-` in the name of an option.
    const w = word.replace(/^--[^=]*/, (name) => name.replaceAll('_', '-'));
    const preload = /^(-r|--require|--import|--loader|--experimental-loader|--test-reporter|--test-global-setup)(?:=(.*))?$/s.exec(w) ?? /^(-r)(.+)$/s.exec(w);
    const inline = /^(?:-e|--eval|-p|--print|-pe)(?:=(.*))?$/s.exec(w);
    const script = /^--run(?:=(.*))?$/.exec(w);
    if (script) {
      const name = script[1] ?? words[i + 1];
      return name === undefined ? out : [...out, { script: name }];
    }
    if (preload) {
      out.push(...preloadTarget(preload[2] ?? words[++i], preload[1] as string, runner));
    } else if (inline) {
      out.push({ inline: [...(inline[1] !== undefined ? [inline[1]] : []), ...words.slice(i + 1)].join(' ') });
      return out;
    } else if (NODE_SETTINGS.test(w)) {
      // The file can hold NODE_OPTIONS, or name files to load.
      out.push({ unseen: w.replace(/=.*$/s, '') });
      if (takesNext(w, options)) i++;
    } else if (takesNext(w, options)) {
      i++;
    } else if (PRINTS.test(w)) {
      return out;
    } else if (w === '-') {
      break;
    } else if (!w.startsWith('-')) {
      out.push(...(isUrl ? preloadTarget(w, '--entry-url', runner) : [{ file: w, runner }]));
      // Each is a file or a pattern then.
      if (!isTests) return out;
    }
  }
  return [...out, isTests ? { tests: true } : { unseen: baseName(words[0] as string) }];
}

/** `bun [options] [run] [file or script]`. Its other commands (`bun build`) are looked up as scripts. */
function bunTargets(words: readonly string[], dir: string, depth: number): Target[] {
  const out: Target[] = [];
  let at = dir;
  let isRun = false;
  const add = (t: Target) => out.push(at === '' ? t : { ...t, dir: at });
  for (let i = 1; i < words.length; i++) {
    const w = words[i] as string;
    const preload = /^(-r(?==|$)|--preload|--require|--import)(?:=(.*))?$/s.exec(w) ?? /^(-r)(.+)$/s.exec(w);
    const inline = /^(?:-e|--eval|-p|--print)(?:=(.*))?$/s.exec(w);
    const cwd = /^--cwd(?:=(.*))?$/.exec(w);
    if (preload) {
      preloadTarget(preload[2] ?? words[++i], preload[1] as string, 'bun').forEach(add);
    } else if (w === '--tsconfig-override') {
      add({ unseen: w });
      i++;
    } else if (/^(?:-c|--config|--tsconfig-override)=/.test(w)) {
      // A file that can name others to load.
      add({ unseen: w.replace(/=.*$/s, '') });
    } else if (inline && isRun) {
      // Not evaluated after `run`: the script still runs.
      if (inline[1] === undefined) i++;
    } else if (inline) {
      add({ inline: [...(inline[1] !== undefined ? [inline[1]] : []), ...words.slice(i + 1)].join(' ') });
      return out;
    } else if (cwd) {
      at = joinPath(dir, cwd[1] ?? words[++i] ?? '');
    } else if (takesNext(w, BUN_TAKES_VALUE)) {
      i++;
    } else if (PRINTS.test(w)) {
      return out;
    } else if (w === 'run' && !isRun) {
      isRun = true;
    } else if (!w.startsWith('-')) {
      if (/\.sh$/i.test(w)) add({ file: w, runner: 'shell' });
      else if (BUN_FILE.test(w)) add({ file: w, runner: 'bun' });
      else if (w === 'exec' && !isRun) {
        // `bun exec bun exec ...` is one of them, however long.
        let next = i + 1;
        while (words[next] === 'bun' && words[next + 1] === 'exec') next += 2;
        for (const t of nested(words.slice(next).join(' '), at, depth)) out.push(t);
      }
      else if (w === 'test' && !isRun) {
        // A path is run whatever its name; a plain word only narrows the choice.
        for (const file of words.slice(i + 1)) if (/^\.{0,2}\//.test(file)) add({ file, runner: 'bun' });
        add({ tests: true });
      }
      else add(!isRun && BUN_COMMAND.test(w) ? { script: w } : { script: w, file: w, runner: 'bun' });
      return out;
    }
  }
  add({ unseen: 'bun' });
  return out;
}

/** The program a word names: Windows and macOS find `NODE` as well. */
function programName(word: string): string {
  return baseName(word).toLowerCase().replace(/\.(?:exe|cmd)$/, '');
}

function baseName(path: string): string {
  return path.slice(path.lastIndexOf('/') + 1);
}

function isShell(path: string, data: Uint8Array | undefined): boolean {
  return SHELL_FILE.test(path) || (!SCRIPT.test(path) && isShellScript(data));
}

/**
 * The package's scripts that a string of `text` names, alone or in a command. The name is
 * taken from the file's folder and from the package's: the code can start it from either.
 */
function started(names: Resolver, text: string, dir: string): Set<string> {
  const words = new Set<string>();
  for (const m of text.matchAll(/['"`]([^'"`\r\n]{1,300})(?=['"`])/g)) {
    // `${__dirname}/x.sh`, and `/x.sh` after `__dirname +`.
    for (const word of (m[1] as string).split(/\$\{[^{}]*\}|[\s;|&()<>=]+/)) {
      const name = word.replace(/^\/+/, '');
      if (SCRIPT.test(name) || (name.startsWith('./') && name.length > 2)) words.add(name);
    }
  }
  const found = new Set<string>();
  for (const word of words) {
    for (const from of new Set([dir, ''])) {
      const name = names.join(from, word);
      for (const path of name === undefined ? [] : names.filesNamed(name)) {
        const data = names.files.get(path) as Uint8Array;
        // Whatever a script begins with; without the extension of one, only a file that says what runs it.
        if (SCRIPT.test(word) || readText(data.subarray(0, 2)) === '#!') found.add(path);
      }
    }
  }
  return found;
}

function isShellScript(data: Uint8Array | undefined): boolean {
  if (!data) return false;
  const first = readText(data.subarray(0, 200)).split('\n')[0] as string;
  return !first.startsWith('#!') || !/\bnode\b/.test(first);
}
