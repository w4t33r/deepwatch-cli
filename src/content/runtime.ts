import { createHash } from 'node:crypto';

import { outsideComments } from './comments.ts';
import { executableKind, readText, unescapeText, type Contents } from './modules.ts';
import { CODE, isCode, isOnlyTest, loadedCode } from './loaded.ts';

/**
 * Code that runs when something loads the package. npm 12 turns install scripts off, so
 * the takeovers of 2026 put their payload here (AsyncAPI, PolinRider, bee-js, WPPConnect).
 * Any package may use the network or read a file, so these rules name only what a release
 * has little honest reason to start doing, and only count what no file of the previous
 * version did. Addresses and hidden names are compared one by one: an earlier version that
 * hid a harmless one does not excuse the next.
 */
export type RuntimeKind = 'decoded-code' | 'detached' | 'secrets' | 'drop-host' | 'new-host' | 'hidden-name' | 'editor-hook' | 'self-delete';

const LABELS: Record<RuntimeKind, string> = {
  'decoded-code': 'runs decoded or downloaded code',
  detached: 'starts a process that outlives it',
  secrets: 'reads tokens or credentials',
  'drop-host': 'contacts an address malware uses to fetch code or send data',
  'new-host': 'sends requests to a new address',
  'hidden-name': 'hides an address or a module name in pieces or in base64',
  'editor-hook': 'touches editor or AI agent settings that run commands',
  'self-delete': 'deletes itself',
};

/** Spaces between tokens: bounded, since an open `\s*` overflows the stack on millions of them. */
const S = '\\s{0,20}';
const rule = (source: string, flags = '') => new RegExp(source.replaceAll('~', S), flags);

/** Kinds that one regular expression finds; the others need a look at what it matched. */
type RuleKind = Exclude<RuntimeKind, 'new-host' | 'hidden-name'>;

/** Files that hold access to git, package indexes, clouds, Docker and Kubernetes. */
export const CREDENTIAL_FILES =
  '\\.git-credentials\\b|\\.netrc\\b|\\.pypirc\\b|\\.azure/(?:credentials|accessTokens|msal_token)|gcloud/(?:credentials|access_tokens|application_default)|\\bapplication_default_credentials\\b|\\.docker/config\\.json|\\.kube/config\\b';

const RULES: Record<RuleKind, RegExp> = {
  'decoded-code': rule(
    `\\beval~\\(~(?:atob|Buffer\\.from|String\\.fromCharCode)\\b` +
      `|\\bnew\\s{1,20}Function~\\(~['"]require['"]` +
      `|\\bFunction~\\(~(?:atob|Buffer\\.from)\\b` +
      `|\\.then~\\(~eval~\\)` +
      // `new Function.constructor('require', code)`: honest code has no reason for the detour.
      `|\\bFunction~\\.~constructor~\\)?~\\(` +
      // The answer of a server: `eval(res.data.content)`, `eval(await res.text())`, `eval(JSON.parse(body).code)`.
      // Not `eval(e.data)`: a worker gets its code that way.
      `|\\beval~\\(~\\(?~(?:await\\s{1,20})?(?:res|resp|response|r|reply|answer|result)(?:\\.data)?\\.(?:data|body|content|code|text|cookie|payload)\\b` +
      `|\\beval~\\(~JSON\\.parse~\\(` +
      // A shell command that decodes its payload: `echo ... | base64 --decode | bash`.
      `|\\bbase64\\s{1,20}(?:-d|-D|--decode)\\b`,
  ),
  // Only Node itself: opening a browser is detached too (effect-analyzer 0.3.0).
  detached: rule(
    `\\b(?:spawn|fork)~\\(~(?:process\\.execPath|['"]node['"])[\\s\\S]{0,200}?\\bdetached~:~(?:true|!0)`,
  ),
  secrets: rule(
    `\\.npmrc\\b|\\bNPM_TOKEN\\b|\\bNODE_AUTH_TOKEN\\b|\\bGITHUB_TOKEN\\b|\\bAWS_SECRET_ACCESS_KEY\\b|\\.aws/credentials` +
      `|\\.ssh/|\\bid_rsa\\b|JSON\\.stringify\\(~process\\.env~\\)|\\btrufflehog\\b|${CREDENTIAL_FILES}`,
    'i',
  ),
  // Bot and paste services, IPFS, tunnels, public chain nodes (a payload address kept in a
  // transaction), a runtime fetched to run a payload in, and bare public addresses. A letter in
  // brackets keeps a pattern from matching itself: other scanners read this file too.
  'drop-host': rule(
    // Services that only collect what is sent to them, by a request or by a name lookup.
    `\\b(?:oastify\\.com|burpcollaborator\\.net|dnslog\\.cn|webhook\\.cool|webhook-test\\.com|typedwebhook\\.tools|canarytokens\\.com|beeceptor\\.com|pipedream\\.net|interact\\.sh)\\b|` +
      `api\\.telegram\\.org/bot|webhook\\.site|pastebin\\.com/raw|gist\\.githubusercontent\\.com|\\bipfs\\.io/ipfs|discord(?:app)?\\.com/api/webhooks` +
      `|getsession\\.org|\\boast\\.(?:fun|live|pro|me|site|online)\\b|[\\w-]\\.ngrok(?:-free)?\\.(?:io|app)\\b|oven-s[h]/bun/releases` +
      `|api\\.trongrid\\.io|fullnode\\.mainnet\\.aptoslabs\\.com|bsc-data[s]eed|ethereum-rpc\\.publicnode\\.com|eth\\.llamarpc\\.com` +
      `|https?://(?!0\\.|10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|1\\.1\\.1\\.1|1\\.2\\.3\\.4|8\\.8\\.)\\d{1,3}(?:\\.\\d{1,3}){3}\\b`,
    'i',
  ),
  'editor-hook': /\.claude\/settings|\bSessionStart\b|\bfolderOpen\b|\.cursor\/rules|\.vscode\/tasks\.json/,
  'self-delete': rule(`\\b(?:unlink|rm)(?:Sync)?\\(~__filename\\b`),
};

/** Folders whose settings an editor or an agent obeys when it opens the project; Windows and macOS ignore capitals. */
const EDITOR_FILE = /(?:^|\/)(?:\.claude\/settings[\w.-]*\.json|\.vscode\/tasks\.json|\.cursor\/(?:hooks\.json|rules\/.+))$/i;

/**
 * Whether a file is settings that make an editor or an agent run something. People publish
 * their own `.claude/settings.local.json` by mistake: a list of permissions they gave
 * starts nothing. Only in the package's own folder: settings elsewhere in it may be a template
 * for the user's project. Whatever else is in there counts, and so does what cannot be read.
 */
function runsCommands(file: string, data: Uint8Array | undefined): boolean {
  if (data === undefined || !EDITOR_FILE.test(file)) return false;
  return !/^\.claude\/[^/]+$/.test(file) || !onlyPermissions(readText(data));
}

/** `{ "permissions": { "allow": [...], "deny": [...], "ask": [...] } }` that does not allow every command. */
function onlyPermissions(text: string): boolean {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isObject(doc) || !isObject(doc['permissions'])) return false;
  if (Object.keys(doc).some((k) => k !== 'permissions' && k !== '$schema')) return false;
  return Object.entries(doc['permissions']).every(
    ([list, rules]) =>
      /^(?:allow|deny|ask)$/.test(list) &&
      Array.isArray(rules) &&
      rules.every((r) => typeof r === 'string' && (list !== 'allow' || !ANY_COMMAND.test(r))),
  );
}

/** `Bash`, `Bash(*)`, `Bash(:*)`, `*`: a shell without a word to say which commands. */
const ANY_COMMAND = /^\s*(?:Bash|PowerShell|\*)\s*(?:\([^\w]*\))?\s*$/i;


/** A host written right into a request: `fetch("https://x.example/...")` or `hostname: 'x.example'`. */
const HOST = rule(
  `(?:\\bfetch|\\bhttps?\\.(?:request|get)|\\b(?:axios|got|undici|superagent|needle|phin|bent|ky)(?:\\.(?:get|post|put|patch|request|stream))?)~\\(~['"\`]https?://([a-z0-9.-]{1,253}\\.[a-z]{2,24})\\b` +
    `|\\bhost(?:name)?~:~['"]([a-z0-9.-]{1,253}\\.[a-z]{2,24})['"]`,
  'gi',
);
const LOCAL_HOST = /(?:^|\.)(?:localhost|local|test|example|invalid|internal)$|(?:^|\.)example\.(?:com|org|net)$/i;

/** A string literal without escapes; bounded, like the lists of them below. */
const PIECE = `(?:'[^'\\\\\\n]{0,80}'|"[^"\\\\\\n]{0,80}"|\`[^\`$\\\\\\n]{0,80}\`)`;
/** `['exam', 'ple.dev'].join('')`, and with dots between the numbers of an IP address. */
const JOINED = rule(`\\[~((?:${PIECE}~,~){1,20}${PIECE})~,?~\\]~\\.join~\\(~(?:''|""|'(\\.)'|"(\\.)")~\\)`, 'g');
/** `'exam' + 'ple.dev'`. */
const ADDED = rule(`(?:${PIECE}~\\+~){1,20}${PIECE}`, 'g');
const PIECES = new RegExp(PIECE, 'g');
/** A literal that is `http://` or `https://` and more in base64. */
const BASE64_URL = /['"`](aHR0c(?:HM6Ly|Dov)[\w+/-]{4,2000})={0,2}['"`]/g;
/** `http://www.w3.org/2000/svg` and the like name an XML format; nothing is fetched from there. */
const NAMESPACE_HOST = /^(?:www\.)?w3\.org$/i;
/** Ends of host names malware uses; an open pattern would take `'index' + '.js'` for one. */
const HOST_NAME =
  /^(?:(?:https?|wss?):\/\/)?(?:[a-z0-9-]{1,63}\.){1,8}(?:com|net|org|io|dev|app|xyz|top|site|online|info|biz|club|shop|store|live|fun|pro|icu|lat|homes|space|cloud|tech|link|click|ru|su|cn|cc|co|me|to|tk|ml|ga|cf|gg|pw|ws|la|in|fr|de|nl|eu|uk|us)(?=$|[/:?])/i;
const IP_ADDRESS = /^(?:\d{1,3}\.){3}\d{1,3}$/;
/** `global['r'] = require`: what is loaded through the other name does not show. */
const REQUIRE_ALIAS = rule(`\\b(?:global|globalThis)~\\[~(['"\`])(?!require\\1)[^'"\`\\n]{1,40}\\1~\\]~=~require\\b(?!~[.(\\[])`);
/** What a script that starts programs has to name, and an honest one simply writes. */
const HIDDEN_WORD = /^(?:(?:node:)?child_process|node:[a-z_]{2,20}|(?:exec|spawn|chmod)Sync|userInfo)$/;

/** What a first release is judged by: nothing says what it did before, so only what is hardly ever honest. */
const ALONE: ReadonlySet<RuntimeKind> = new Set(['decoded-code', 'drop-host', 'hidden-name', 'self-delete']);

export interface RuntimeHit {
  kind: RuntimeKind;
  label: string;
  file: string;
  text: string;
  index: number;
}

/**
 * Where the text of `file` does what `kind` names. Documentation may well mention `.npmrc`,
 * before and now. Only a name for JavaScript says how to read comments: Bun runs TypeScript too.
 */
function find(kind: RuleKind, file: string, text: string): number | undefined {
  return kind === 'secrets' && CODE.test(file) ? outsideComments(RULES[kind], text) : RULES[kind].exec(text)?.index;
}

/** What the changed and new files of `current` do that no file of `previous` did, one hit per kind. */
export function runtimeHits(current: Contents, previous: Contents | undefined): RuntimeHit[] {
  const hits = new Map<RuntimeKind, RuntimeHit>();
  const code = previous ? [...previous.files].filter(([p]) => isCode(previous, p)) : [];
  const isKnown = domainsIn(code.map(([, d]) => d));
  // Asked only for what the new version does: most releases never get here. Each answer is
  // found once, because both versions can have thousands of files.
  const searchIn = (files: ReadonlyArray<[string, Uint8Array]>) => {
    const known = new Map<RuleKind, boolean>();
    return (kind: RuleKind) => {
      let found = known.get(kind);
      if (found === undefined) known.set(kind, (found = files.some(([p, d]) => find(kind, p, readText(d)) !== undefined)));
      return found;
    };
  };
  const didBefore = searchIn(code);
  let names: Set<string> | undefined;
  const hidBefore = (name: string) => {
    names ??= new Set(code.filter(([p]) => !isOnlyTest(previous as Contents, p)).flatMap(([, d]) => [...hiddenNames(readText(d))].map((h) => h.name)));
    return names.has(name);
  };
  // For a file that may run: whatever file did it before, run or not.
  const everyFile = previous ? [...previous.files] : [];
  const wasAnywhere = searchIn(everyFile);
  let everyName: Set<string> | undefined;
  const hidAnywhere = (name: string) => {
    everyName ??= new Set(everyFile.flatMap(([, d]) => [...hiddenNames(readText(d))].map((h) => h.name)));
    return everyName.has(name);
  };
  // Settings that were there already count when only now they run something.
  const ranBefore = (file: string) => runsCommands(file, previous?.files.get(file));
  const add = (kind: RuntimeKind, file: string, text: string, index: number) =>
    hits.set(kind, { kind, label: LABELS[kind], file, text, index });

  for (const [file, data] of changedFiles(current, previous)) {
    if (runsCommands(file, data) && !ranBefore(file) && !hits.has('editor-hook')) add('editor-hook', file, readText(data), 0);
    if (!isCode(current, file)) {
      if (!loadedCode(current).maybe.has(file)) continue;
      const text = readText(data);
      for (const kind of Object.keys(RULES) as RuleKind[]) {
        if (hits.has(kind) || !ALONE.has(kind)) continue;
        const index = find(kind, file, text);
        if (index !== undefined && !wasAnywhere(kind)) add(kind, file, text, index);
      }
      if (hits.has('hidden-name') || isOnlyTest(current, file)) continue;
      const hidden = [...hiddenNames(text)].find(({ name }) => !hidAnywhere(name));
      if (hidden) add('hidden-name', file, text, hidden.index);
      continue;
    }
    const text = readText(data);
    for (const kind of Object.keys(RULES) as RuleKind[]) {
      if (hits.has(kind) || (!previous && !ALONE.has(kind))) continue;
      const index = find(kind, file, text);
      if (index !== undefined && !didBefore(kind)) add(kind, file, text, index);
    }
    if (isOnlyTest(current, file)) continue;
    if (!hits.has('hidden-name')) {
      for (const { name, index } of hiddenNames(text)) {
        if (hidBefore(name)) continue;
        add('hidden-name', file, text, index);
        // The report adds that the previous version did not do this.
        if (names?.size) (hits.get('hidden-name') as RuntimeHit).label = 'hides another address or module name in pieces or in base64';
        break;
      }
    }
    if (!previous || hits.has('new-host')) continue;
    const seen = new Set<string>();
    for (const m of text.matchAll(HOST)) {
      const host = (m[1] ?? m[2] ?? '').toLowerCase();
      // A new subdomain of a domain the package already talked to is not a new address.
      const domain = host.split('.').slice(-2).join('.');
      if (seen.has(domain) || LOCAL_HOST.test(host)) continue;
      seen.add(domain);
      if (isKnown(domain)) continue;
      add('new-host', file, text, m.index);
      break;
    }
  }
  // An address that malware uses is a new address too: one fact, counted once.
  if (hits.has('drop-host')) hits.delete('new-host');
  return [...hits.values()];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Names kept of a previous version, so that a hostile one cannot fill the memory. */
const DOMAINS_MAX = 2_000_000;
/** Searches through the previous version for a domain that is not in it as a name of its own. */
const DOMAIN_SEARCHES = 100;

/**
 * Whether a domain (`example.com`) is anywhere in the files. Their names are collected once, so
 * that two versions with thousands of files and addresses do not take hours. What is not among
 * them (part of another word, or past DOMAINS_MAX) is searched for, up to a limit; after that it
 * counts as new.
 */
function domainsIn(files: readonly Uint8Array[]): (domain: string) => boolean {
  let names: Set<string> | undefined;
  let searches = 0;
  return (domain) => {
    if (!names) {
      names = new Set();
      collect: for (const data of files) {
        // A host name has at most 253 characters.
        for (const [word] of readText(data).matchAll(/[a-z0-9.-]{3,300}/g)) {
          const labels = word.split('.');
          for (let i = 1; i < labels.length; i++) names.add(`${labels[i - 1]}.${labels[i]}`);
          if (names.size >= DOMAINS_MAX) break collect;
        }
      }
    }
    if (names.has(domain)) return true;
    if (++searches > DOMAIN_SEARCHES) return false;
    return files.some((d) => Buffer.from(d.buffer, d.byteOffset, d.byteLength).includes(domain));
  };
}

interface Disguise {
  why: string;
  /** Honest files never look like this. Otherwise some do: a bundle with tables of numbers, NUL characters in a string. */
  sure: boolean;
}

/** `.js` files that are new and not the source they pretend to be, with the reason, the sure ones first. */
export function disguisedFiles(current: Contents, previous: Contents | undefined): Array<Disguise & { file: string }> {
  const out: Array<Disguise & { file: string }> = [];
  for (const [file, data] of changedFiles(current, previous)) {
    if (!isCode(current, file)) continue;
    // Bundlers import images and fonts: of a file with another name, only a hidden script counts.
    const now = CODE.test(file) ? disguise(file, data) : hiddenScript(data);
    if (!now) continue;
    const old = previous?.files.get(file);
    const before = old && isCode(previous as Contents, file) ? disguise(file, old) : undefined;
    // One that only looked odd before does not excuse one that is sure.
    if (before && (before.sure || !now.sure)) continue;
    if (!previous || !isMoved(previous, file, data)) out.push({ file, ...now });
  }
  return out.sort((a, b) => Number(b.sure) - Number(a.sure));
}

/** Files that are new, differ, or run now and did not before: a test that something loads now, too. */
export function* changedFiles(current: Contents, previous: Contents | undefined): Generator<[string, Uint8Array]> {
  for (const [file, data] of current.files) {
    const old = previous?.files.get(file);
    const runs = (contents: Contents) => isCode(contents, file) && !isOnlyTest(contents, file);
    if (!old || Buffer.compare(old, data) !== 0 || (!runs(previous as Contents) && runs(current))) yield [file, data];
  }
}

const codeHashes = new WeakMap<Contents, Set<string>>();

/** Whether `file`, which is not named .js, is code that this earlier version had under another name. */
export function isMoved(contents: Contents, file: string, data: Uint8Array): boolean {
  if (CODE.test(file)) return false;
  const hash = (d: Uint8Array) => createHash('sha256').update(d).digest('base64');
  let hashes = codeHashes.get(contents);
  if (!hashes) {
    hashes = new Set([...contents.files].filter(([path]) => isCode(contents, path)).map(([, d]) => hash(d)));
    codeHashes.set(contents, hashes);
  }
  return hashes.has(hash(data));
}

/**
 * The host names and module names that `text` puts together from pieces that do not show
 * them or spells with escapes, and the hosts of the URLs it keeps in base64, as
 * @wppconnect/server 2.10.82 did. A minifier does the opposite: it joins such pieces.
 */
function* hiddenNames(text: string): Generator<{ name: string; index: number }> {
  for (const m of text.matchAll(BASE64_URL)) {
    const url = Buffer.from(m[1] as string, 'base64').toString('latin1');
    const host = /^https?:\/\/([\w.-]{1,253})/.exec(url)?.[1];
    if (host !== undefined && !LOCAL_HOST.test(host) && !NAMESPACE_HOST.test(host)) yield { name: host.toLowerCase(), index: m.index };
  }
  yield* escapedNames(text);
  const alias = REQUIRE_ALIAS.exec(text);
  if (alias) yield { name: 'require', index: alias.index };
  for (const pattern of [JOINED, ADDED]) {
    for (const m of text.matchAll(pattern)) {
      const pieces = (m[0].match(PIECES) ?? []).map((p) => p.slice(1, -1));
      const dotted = pattern === JOINED && (m[2] ?? m[3]) !== undefined;
      // The last match is the separator of `join`.
      if (pattern === JOINED) pieces.pop();
      const whole = pieces.join(dotted ? '.' : '');
      const name = (dotted ? IP_ADDRESS : HIDDEN_WORD).test(whole) ? whole : dotted ? undefined : cutHost(whole, pieces);
      if (name !== undefined) yield { name, index: m.index };
    }
  }
}

/** An escape for a character that needs none: `\x6f`, `\u006f`, `\157`, `\o`. */
const NEEDLESS_ESCAPE = /\\(?:x[2-7][\da-f]|u00[2-7][\da-f]|u\{0*[2-7][\da-f]\}|[01][0-7]{2}|[ac-mo-qswyzAC-Z])/g;
/** How far from an escape its literal may begin and end. */
const LITERAL_REACH = 300;

/** Host and module names in string literals that spell some of their characters as escapes. */
function* escapedNames(text: string): Generator<{ name: string; index: number }> {
  let from = 0;
  for (const m of text.matchAll(NEEDLESS_ESCAPE)) {
    if (m.index < from) continue;
    let start = m.index - 1;
    while (start >= from && m.index - start < LITERAL_REACH && !/['"`\n]/.test(text[start] as string)) start--;
    const quote = text[start];
    let end = m.index;
    while (end < text.length && end - m.index < LITERAL_REACH && text[end] !== quote && text[end] !== '\n') end += text[end] === '\\' ? 2 : 1;
    // What was looked through is not looked through again: a text of escapes takes linear time.
    from = end;
    if (start < 0 || quote === undefined || !/['"`]/.test(quote) || text[end] !== quote) continue;
    const source = text.slice(start + 1, end);
    const whole = unescapeText(source);
    const name = HIDDEN_WORD.test(whole) ? whole : cutHost(whole, [source]);
    if (name !== undefined) yield { name, index: m.index };
  }
}

/** The host name that `whole` starts with, when no single piece contains its domain. */
function cutHost(whole: string, pieces: readonly string[]): string | undefined {
  const host = HOST_NAME.exec(whole)?.[0].replace(/^\w+:\/\//, '').toLowerCase();
  if (host === undefined || LOCAL_HOST.test(host)) return undefined;
  const domain = host.split('.').slice(-2).join('.');
  return pieces.some((p) => p.toLowerCase().includes(domain)) ? undefined : host;
}

/** Numbers in a row that make a payload rather than a table: a script of 5 KB, one code per character. */
const CODES_MIN = 5000;

/** Why a `.js` file is not the source it pretends to be, or undefined. */
function disguise(file: string, data: Uint8Array): Disguise | undefined {
  const kind = executableKind(data);
  if (kind) return { why: `a compiled program (${kind})`, sure: true };
  const utf16 = (data[0] === 0xff && data[1] === 0xfe) || (data[0] === 0xfe && data[1] === 0xff);
  if (!utf16 && data.subarray(0, 8192).filter((b) => b === 0).length >= 8) {
    return { why: 'binary data', sure: !isUtf8(data) && !isAppleDouble(file, data) };
  }
  return hiddenScript(data);
}

function hiddenScript(data: Uint8Array): Disguise | undefined {
  const text = readText(data);
  if (!/\beval\s{0,20}\(|\bFunction\s{0,20}\(/.test(text)) return undefined;
  const run = numbersRun(text);
  if (run === undefined) return undefined;
  return run === 'evaluated'
    ? { why: 'a script written as a list of character codes, given to eval', sure: true }
    : { why: 'a script written as a list of character codes, next to eval', sure: false };
}

/** `._index.js`, where macOS keeps the attributes of `index.js`: a tarball packed on a Mac may hold some. */
function isAppleDouble(file: string, data: Uint8Array): boolean {
  return /(?:^|\/)\._[^/]*$/.test(file) && [0x00, 0x05, 0x16, 0x07].every((b, i) => data[i] === b);
}

/** Source code may hold NUL characters in a string; compressed or encrypted data is not even text. */
function isUtf8(data: Uint8Array): boolean {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(data);
    return true;
  } catch {
    return false;
  }
}

/** How far before a list of numbers the call that evaluates it may begin: a decoder may stand between. */
const EVAL_REACH = 500;

/** Whether the call of `eval` or `Function` is still open at `index`, so that what follows is in its arguments. */
function isEvaluated(text: string, index: number): boolean {
  const near = text.slice(Math.max(0, index - EVAL_REACH), index);
  for (const m of near.matchAll(/\b(?:eval|Function)\s{0,20}\(/g)) {
    let depth = 1;
    // A list inside a string does not count: webpack writes a module as `eval("...")`, tables included.
    let quote: string | undefined;
    for (let i = m.index + m[0].length; i < near.length && depth > 0; i++) {
      const c = near[i] as string;
      if (c === '\\') i++;
      else if (quote !== undefined) quote = c === quote ? undefined : quote;
      else if (c === '"' || c === "'" || c === '`') quote = c;
      // A quote in a comment opens no string. A comment without an end reaches to the list.
      else if (near.startsWith('/*', i)) i = near.indexOf('*/', i + 2) + 1 || near.length;
      else if (near.startsWith('//', i)) i = near.indexOf('\n', i) < 0 ? near.length : near.indexOf('\n', i);
      else if (c === '(') depth++;
      else if (c === ')') depth--;
    }
    if (depth > 0 && quote === undefined) return true;
  }
  return false;
}

/**
 * Whether `CODES_MIN` small numbers follow each other, separated only by commas and spaces,
 * and whether one such list is an argument of `eval` or `Function`.
 */
function numbersRun(text: string): 'evaluated' | 'present' | undefined {
  let found: 'present' | undefined;
  let count = 0;
  let digits = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) {
      if (count === 0 && digits === 0) start = i;
      if (++digits > 6) count = digits = 0;
    } else if (c === 0x2c && digits > 0) {
      digits = 0;
      // Every list is looked at: a harmless table first must not hide the one after it.
      if (++count === CODES_MIN) {
        if (isEvaluated(text, start)) return 'evaluated';
        found = 'present';
      }
    } else if (c !== 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09) {
      count = digits = 0;
    }
  }
  return found;
}
