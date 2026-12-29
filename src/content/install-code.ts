import { clean } from '../text.ts';
import { withoutComments } from './comments.ts';
import { MAX_GYP, readGyp } from './gyp.ts';
import { foldName, folderOf, isObject, isProgram, joinPath, MAX_TEXT, readJson, readText, Resolver, STARTS_PROCESSES, TOO_MANY_NAMES, type Contents } from './modules.ts';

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
  /** The file, or `postinstall (inline)`. */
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
  /** A script of the same package.json. */
  script?: string;
  dir?: string;
}

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
/** Files followed per version. */
const MAX_FILES = 2000;
const JS = /\.(?:c|m)?js$/i;
/** Files that a program named next to them runs: `spawn('sh', ['./x.sh'])`, `execSync('python x.py')`. */
const SCRIPT = /\.(?:(?:c|m)?js|(?:ba|z|da)?sh|py|pl|rb|php|ps1|bat|cmd|vbs)$/i;
const SHELL_FILE = /\.(?:ba|z|da)?sh$/i;
const SHELL = /^(?:ba|z|da)?sh$/;
/** Words before the command itself: `cross-env A=1 node x.js`. */
const WRAPPERS = new Set(['env', 'cross-env', 'cross-env-shell', 'exec', 'command', 'time', 'sudo', 'nohup']);
/** Languages deepwatch has no rules for: their scripts are read as text, and named when that is not possible. */
const OTHER_RUNNERS = /^(?:python[\d.]*|py|perl|ruby|php|deno|tsx|ts-node|osascript|cscript|wscript)$/;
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
  const scripts: Record<string, string> = Object.create(null);
  if (isObject(doc['scripts'])) {
    for (const [name, command] of Object.entries(doc['scripts'])) if (typeof command === 'string') scripts[name] = command;
  }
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
  const sources: Source[] = [];
  const unread = new Set<string>();
  const riskyBuild: InstallCode['riskyBuild'] = [];
  const seenFiles = new Set<string>();
  const seenScripts = new Set<string>();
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

  const enqueue = (path: string, shell: boolean, node: boolean) => {
    if (!node || !JS.test(path)) notNode.add(path);
    if (seenFiles.has(path)) return;
    if (seenFiles.size >= MAX_FILES) {
      unread.add(`its install code loads more than ${MAX_FILES} files`);
      isCutShort = true;
      return;
    }
    seenFiles.add(path);
    queue.push({ path, shell });
  };
  const loads = (text: string, dir: string) => {
    const found = names.loadedBy(text, dir);
    for (const path of found) enqueue(path, false, true);
    if (STARTS_PROCESSES.test(text)) for (const path of started(names, text, dir)) enqueue(path, isShell(path, files.get(path)), false);
    return found;
  };
  const runs = (hook: string, command: string) => {
    for (const target of commandTargets(command)) {
      const dir = target.dir ?? '';
      if (target.inline !== undefined) {
        sources.push({ name: `${hook} (inline)`, text: target.inline, shell: false, node: false });
        loads(target.inline, dir);
      } else if (target.script !== undefined) {
        // npm runs `pre<name>` and `post<name>` around a script.
        for (const name of [`pre${target.script}`, target.script, `post${target.script}`]) {
          const script = manifest?.scripts[name];
          if (script === undefined || seenScripts.has(name)) continue;
          seenScripts.add(name);
          runs(hook, script);
        }
      } else if (target.file !== undefined) {
        if (target.runner === 'other') startsPrograms = true;
        const paths = names.resolve(dir, target.file);
        const shown = `${hook} runs ${clean(target.file, 80)}`;
        // A dependency's own files: that package is checked by itself.
        if (/(?:^|\/)node_modules\//.test(target.file)) continue;
        if (paths.length === 0) unread.add(`${shown}, which is not in the package`);
        for (const path of paths) {
          if (isProgram(files.get(path))) unread.add(`${shown}, a compiled program`);
          // What an interpreter is told to run, it runs: a shell goes on after a first line it cannot read.
          if (target.runner) enqueue(path, target.runner === 'shell', target.runner === 'node');
          else if (!isProgram(files.get(path))) enqueue(path, !JS.test(path) && isShellScript(files.get(path)), false);
        }
      }
    }
  };

  const drain = (hook: string) => {
    for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
      const data = files.get(next.path) as Uint8Array;
      const text = readText(data);
      if (data.length > MAX_TEXT) unread.add(`only the first ${MAX_TEXT / 1024 / 1024} MB of ${clean(next.path, 80)} were read`);
      sources.push({ name: next.path, text, shell: next.shell, node: true });
      if (next.shell) for (const line of text.split('\n')) runs(hook, line);
      else {
        // A comment that mentions `require('x')` loads nothing.
        const code = startsPrograms || notNode.has(next.path) ? text : withoutComments(text);
        if (code !== text) commented.push({ path: next.path, text });
        loadedFrom.set(next.path, loads(code, folderOf(next.path)));
      }
    }
  };

  for (const [hook, command] of Object.entries(manifest?.hooks ?? {})) {
    seenScripts.add(hook);
    runs(hook, command);
    drain(hook);
  }
  // Whether npm builds it by itself or a hook does: with a binding.gyp there is a build.
  if (manifest && (manifest.implicitBuild || Object.keys(manifest.hooks).length > 0)) {
    const builds = names.filesNamed('binding.gyp');
    for (const path of builds) {
      const data = files.get(path) as Uint8Array;
      if (data.length > MAX_GYP) unread.add(`only the first ${MAX_GYP / 1024 / 1024} MB of ${clean(path, 80)} were read`);
      const gyp = readGyp(readText(data));
      for (const why of gyp.risks) riskyBuild.push({ file: path, why });
      for (const command of gyp.commands) {
        // gyp runs a command in the folder of the file.
        const dir = folderOf(path);
        runs(path, dir === '' ? command : `cd ${dir} && ${command}`);
      }
      drain(path);
      for (const include of gyp.includes) {
        for (const found of names.filesNamed(joinPath(folderOf(path), include))) {
          if (!builds.includes(found) && builds.length < MAX_FILES) builds.push(found);
        }
      }
    }
  }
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
      loadedFrom.set(path, new Set([...(loadedFrom.get(path) ?? []), ...loads(text, folderOf(path))]));
    }
    commented = commented.filter((file) => !isCode(file));
    // Code can tell Node to take the declarations, for itself or for a process it starts.
    if (setsConditions) for (const path of names.declarations) enqueue(path, false, true);
    drain('install');
    again = [sources.length, notNode.size, commented.length].some((n, i) => n !== known[i]);
  }
  if (names.spent) unread.add(TOO_MANY_NAMES);
  for (const source of sources) if (startsPrograms || notNode.has(source.name)) source.node = false;
  return { sources, unread: [...unread], riskyBuild, isCutShort: isCutShort || names.spent };
}

/**
 * What a command runs: `node x.js`, `node -r ./a.js b.js`, `node -e "..."`, `sh x.sh`,
 * `./x.sh`, `npm run setup`, each after any `cd`. Commands of other packages
 * (`node-gyp rebuild`) are left out.
 */
export function commandTargets(command: string, from = ''): Target[] {
  const out: Target[] = [];
  let dir = from;
  const add = (t: Target) => out.push(dir === '' ? t : { ...t, dir });
  // Quote-aware words first, so `node -e "a; b"` stays whole; then split at operators.
  const tokens = [...command.matchAll(/((?:"(?:[^"\\]|\\.)*"|'[^']*'|[^\s;|&"'()])+)|(&&|\|\||[;|&()])/g)];
  const parts: string[][] = [[]];
  for (const m of tokens) {
    if (m[2] !== undefined) parts.push([]);
    else (parts.at(-1) as string[]).push(unquote(m[1] as string));
  }
  for (const words of parts) {
    while (words[0] !== undefined && (/^\w+=/.test(words[0]) || WRAPPERS.has(baseName(words[0]).toLowerCase()))) words.shift();
    const head = words[0] ?? '';
    // Windows and macOS find `NODE` as well.
    const name = baseName(head).toLowerCase().replace(/\.(?:exe|cmd)$/, '');
    if (name === 'cd') {
      if (words[1] !== undefined) dir = joinPath(dir, words[1]);
    } else if (name === 'node' || name === 'nodejs') {
      nodeTargets(words).forEach(add);
    } else if (SHELL.test(name)) {
      const inline = words.findIndex((w) => /^-[a-z]*c$/.test(w));
      const file = words.slice(1).find((w) => !w.startsWith('-'));
      if (inline > 0) out.push(...commandTargets(words[inline + 1] ?? '', dir));
      else if (file !== undefined) add({ file, runner: 'shell' });
    } else if (/^(?:npm|pnpm|yarn|bun)$/.test(name)) {
      const args = words.slice(1).filter((w) => !w.startsWith('-'));
      const run = args[0] === 'run' || args[0] === 'run-script';
      const what = run ? args[1] : args[0];
      if (what === undefined) continue;
      if (name === 'bun' && /\.(?:[cm]?[jt]s)$/.test(what)) add({ file: what, runner: 'bun' });
      else if (run || name !== 'npm' || /^(?:test|start|stop|restart)$/.test(what)) add({ script: what });
    } else if (OTHER_RUNNERS.test(name)) {
      const file = words.slice(1).find((w) => /\.\w+$/.test(w) && !w.startsWith('-') && !w.includes('://'));
      if (file !== undefined) add({ file, runner: 'other' });
    } else if (/^\.{1,2}\/|\.(?:c|m)?js$|\.sh$/i.test(head)) {
      add({ file: head });
    }
  }
  return out;
}

/** `node [options] [file]`: preloaded modules count as well as the main one. */
function nodeTargets(words: readonly string[]): Target[] {
  const out: Target[] = [];
  for (let i = 1; i < words.length; i++) {
    const w = words[i] as string;
    const preload = /^(?:-r|--require|--import|--loader|--experimental-loader)(?:=(.*))?$/.exec(w);
    const inline = /^(?:-e|--eval|-p|--print|-pe)(?:=(.*))?$/s.exec(w);
    if (preload) {
      const file = preload[1] ?? words[++i];
      if (file !== undefined && /^\.{1,2}\//.test(file)) out.push({ file, runner: 'node' });
    } else if (inline) {
      out.push({ inline: [...(inline[1] !== undefined ? [inline[1]] : []), ...words.slice(i + 1)].join(' ') });
      return out;
    } else if (!w.startsWith('-')) {
      out.push({ file: w, runner: 'node' });
      return out;
    }
  }
  return out;
}

function baseName(path: string): string {
  return path.slice(path.lastIndexOf('/') + 1);
}

/** A shell word without its quotes: `"a b"` -> `a b`, `./"x".js` -> `./x.js`. */
function unquote(word: string): string {
  return word.replace(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g, (_, a: string | undefined, b: string | undefined) => a ?? b ?? '');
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
