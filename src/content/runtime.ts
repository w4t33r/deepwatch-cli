import { executableKind, readText, type Contents } from './install-code.ts';

/**
 * Code that runs when something loads the package. npm 12 turns install scripts off, so
 * the takeovers of 2026 put their payload here (AsyncAPI, PolinRider, bee-js, WPPConnect).
 * Any package may use the network or read a file, so these rules name only what a release
 * has little honest reason to start doing, and only count what no file of the previous
 * version did.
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
      `|\\.ssh/|\\bid_rsa\\b|JSON\\.stringify\\(~process\\.env~\\)|\\btrufflehog\\b`,
    'i',
  ),
  // Bot and paste services, IPFS, tunnels, public chain nodes (a payload address kept in a
  // transaction), a runtime fetched to run a payload in, and bare public addresses.
  'drop-host': rule(
    `api\\.telegram\\.org/bot|webhook\\.site|pastebin\\.com/raw|gist\\.githubusercontent\\.com|\\bipfs\\.io/ipfs|discord(?:app)?\\.com/api/webhooks` +
      `|getsession\\.org|\\boast\\.(?:fun|live|pro|me|site)\\b|[\\w-]\\.ngrok(?:-free)?\\.(?:io|app)\\b|oven-sh/bun/releases` +
      `|api\\.trongrid\\.io|fullnode\\.mainnet\\.aptoslabs\\.com|bsc-dataseed|ethereum-rpc\\.publicnode\\.com|eth\\.llamarpc\\.com` +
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

const CODE = /\.(?:c|m)?js$/;

/** A host written right into a request: `fetch("https://x.example/...")` or `hostname: 'x.example'`. */
const HOST = rule(
  `(?:\\bfetch|\\bhttps?\\.(?:request|get)|\\baxios(?:\\.(?:get|post))?)~\\(~['"\`]https?://([a-z0-9.-]{1,253}\\.[a-z]{2,24})\\b` +
    `|\\bhost(?:name)?~:~['"]([a-z0-9.-]{1,253}\\.[a-z]{2,24})['"]`,
  'gi',
);
const LOCAL_HOST = /(?:^|\.)(?:localhost|local|test|example|invalid|internal)$|(?:^|\.)example\.(?:com|org|net)$/i;
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures|examples?)\/|\.(?:test|spec)\.\w+$/;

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

/** What the changed and new files of `current` do that no file of `previous` did, one hit per kind. */
export function runtimeHits(current: Contents, previous: Contents | undefined): RuntimeHit[] {
  const hits = new Map<RuntimeKind, RuntimeHit>();
  const before = previous ? [...previous.files].filter(([p]) => CODE.test(p)).map(([, d]) => d) : [];
  const known = new Map<RuntimeKind, boolean>();
  // Asked only for what the new version does: most releases never get here.
  const didBefore = (kind: Exclude<RuntimeKind, 'new-host'>) => {
    const does = kind === 'hidden-name' ? (t: string) => hiddenName(t) !== undefined : (t: string) => RULES[kind].test(t);
    let found = known.get(kind);
    if (found === undefined) known.set(kind, (found = before.some((d) => does(readText(d)))));
    return found;
  };
  // Settings that were there already count when only now they run something.
  const ranBefore = (file: string) => runsCommands(file, previous?.files.get(file));
  const add = (kind: RuntimeKind, file: string, text: string, index: number) =>
    hits.set(kind, { kind, label: LABELS[kind], file, text, index });

  for (const [file, data] of changedFiles(current, previous)) {
    if (runsCommands(file, data) && !ranBefore(file) && !hits.has('editor-hook')) add('editor-hook', file, readText(data), 0);
    if (!CODE.test(file)) continue;
    const text = readText(data);
    for (const [kind, pattern] of Object.entries(RULES) as Array<[RuleKind, RegExp]>) {
      if (hits.has(kind) || (!previous && !ALONE.has(kind))) continue;
      const index = kind === 'secrets' ? outsideComments(pattern, text) : pattern.exec(text)?.index;
      if (index !== undefined && !didBefore(kind)) add(kind, file, text, index);
    }
    if (TEST_FILE.test(file)) continue;
    const hidden = hits.has('hidden-name') ? undefined : hiddenName(text);
    if (hidden !== undefined && !didBefore('hidden-name')) add('hidden-name', file, text, hidden);
    if (!previous || hits.has('new-host')) continue;
    const seen = new Set<string>();
    for (const m of text.matchAll(HOST)) {
      const host = (m[1] ?? m[2] ?? '').toLowerCase();
      // A new subdomain of a domain the package already talked to is not a new address.
      const domain = host.split('.').slice(-2).join('.');
      if (seen.has(domain) || LOCAL_HOST.test(host)) continue;
      seen.add(domain);
      if (seen.size > HOSTS_MAX) break;
      if (before.some((d) => Buffer.from(d.buffer, d.byteOffset, d.byteLength).includes(domain))) continue;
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

/** Different domains looked up per file: each is a search through the previous version. */
const HOSTS_MAX = 50;

/** `.js` files that are new and not the source they pretend to be, with the reason. */
export function disguisedFiles(current: Contents, previous: Contents | undefined): Array<{ file: string; why: string }> {
  const out: Array<{ file: string; why: string }> = [];
  for (const [file, data] of changedFiles(current, previous)) {
    if (!CODE.test(file)) continue;
    const why = disguise(data);
    const old = previous?.files.get(file);
    if (why !== undefined && (old === undefined || disguise(old) === undefined)) out.push({ file, why });
  }
  return out;
}

function* changedFiles(current: Contents, previous: Contents | undefined): Generator<[string, Uint8Array]> {
  for (const [file, data] of current.files) {
    const old = previous?.files.get(file);
    if (!old || Buffer.compare(old, data) !== 0) yield [file, data];
  }
}

/**
 * Where `text` puts together a host name or a module name that none of the pieces shows, or
 * keeps a URL in base64. In August 2026 over a thousand packages hid their server this way,
 * and @wppconnect/server 2.10.82 did. A minifier does the opposite: it joins such pieces.
 */
function hiddenName(text: string): number | undefined {
  for (const m of text.matchAll(BASE64_URL)) {
    const url = Buffer.from(m[1] as string, 'base64').toString('latin1');
    const host = /^https?:\/\/([\w.-]{1,253})/.exec(url)?.[1];
    if (host !== undefined && !LOCAL_HOST.test(host) && !NAMESPACE_HOST.test(host)) return m.index;
  }
  for (const pattern of [JOINED, ADDED]) {
    for (const m of text.matchAll(pattern)) {
      const pieces = (m[0].match(PIECES) ?? []).map((p) => p.slice(1, -1));
      const dotted = pattern === JOINED && (m[2] ?? m[3]) !== undefined;
      // The last match is the separator of `join`.
      if (pattern === JOINED) pieces.pop();
      const whole = pieces.join(dotted ? '.' : '');
      if (dotted ? IP_ADDRESS.test(whole) : HIDDEN_WORD.test(whole) || cutHost(whole, pieces)) return m.index;
    }
  }
  return undefined;
}

/** Whether `whole` starts with a host name whose domain no single piece contains. */
function cutHost(whole: string, pieces: readonly string[]): boolean {
  const host = HOST_NAME.exec(whole)?.[0].replace(/^\w+:\/\//, '').toLowerCase();
  if (host === undefined || LOCAL_HOST.test(host)) return false;
  const domain = host.split('.').slice(-2).join('.');
  return !pieces.some((p) => p.toLowerCase().includes(domain));
}

/** The first match on a line that is not a comment: documentation may well mention `.npmrc`. */
function outsideComments(pattern: RegExp, text: string): number | undefined {
  const all = new RegExp(pattern.source, `${pattern.flags}g`);
  for (let m = all.exec(text), tries = 0; m && tries < 100; m = all.exec(text), tries++) {
    const line = text.lastIndexOf('\n', m.index - 1) + 1;
    if (!/^\s{0,200}(?:\*|\/\/|\/\*)/.test(text.slice(line, Math.min(line + 210, m.index)))) return m.index;
  }
  return undefined;
}

/** Numbers in a row that make a payload rather than a table: a script of 5 KB, one code per character. */
const CODES_MIN = 5000;

/** Why a `.js` file is not the source it pretends to be, or undefined. */
function disguise(data: Uint8Array): string | undefined {
  const kind = executableKind(data);
  if (kind) return `a compiled program (${kind})`;
  const utf16 = (data[0] === 0xff && data[1] === 0xfe) || (data[0] === 0xfe && data[1] === 0xff);
  if (!utf16 && data.subarray(0, 8192).filter((b) => b === 0).length >= 8) return 'binary data';
  const text = readText(data);
  if (!/\beval\s{0,20}\(|\bFunction\s{0,20}\(/.test(text)) return undefined;
  return hasNumbersRun(text) ? 'a script written as a list of character codes, next to eval' : undefined;
}

/** Whether `CODES_MIN` small numbers follow each other, separated only by commas and spaces. */
function hasNumbersRun(text: string): boolean {
  let count = 0;
  let digits = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) {
      if (++digits > 6) count = digits = 0;
    } else if (c === 0x2c && digits > 0) {
      digits = 0;
      if (++count >= CODES_MIN) return true;
    } else if (c !== 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09) {
      count = digits = 0;
    }
  }
  return false;
}
