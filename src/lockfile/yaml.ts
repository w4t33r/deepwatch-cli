import { InputError } from '../errors.ts';
import { withoutEnd } from '../text.ts';

export type YamlValue = string | boolean | null | YamlValue[] | { [key: string]: YamlValue };

interface Line {
  /** 1-based, for error messages. */
  no: number;
  indent: number;
  text: string;
  /** Lines before it that start with `#` were left out: comments, but not inside quotes. */
  isAfterComment: boolean;
}

/**
 * A strict parser for the YAML that pnpm and Yarn write into lockfiles: block mappings
 * and sequences, quoted keys, one-line flow collections, quoted and block scalars, and
 * plain scalars continued on deeper lines. Scalars stay strings except true, false and
 * null. Anchors, aliases, tags, merge keys, tabs outside of text, lone carriage returns and
 * duplicate keys are rejected with an InputError: a lockfile that parses differently than the package manager
 * reads it could hide a package, so anything unexpected stops the scan.
 */
export function parseYaml(source: string, what = 'YAML'): YamlValue {
  const docs = parseYamlDocuments(source, what);
  if (docs.length > 1) throw new InputError(`${what}: expected one YAML document, found ${docs.length}`);
  return docs[0] ?? null;
}

/** A line that ends one document of a YAML stream (`---`, `...`), maybe with a comment. */
export const DOCUMENT_MARKER = /^(---|\.\.\.)(\s+#.*)?\s*$/;

/**
 * Every document of a YAML stream: `---` at column 0 starts a new one, `...` ends
 * one. Documents with no content are left out.
 */
export function parseYamlDocuments(source: string, what = 'YAML'): YamlValue[] {
  const docs: Line[][] = [[]];
  // A line break to YAML, also inside what looks like one comment line in most editors.
  const lone = /\r(?!\n)/.exec(source);
  if (lone) {
    throw new InputError(`${what}: line ${source.slice(0, lone.index).split('\n').length}: carriage return without a line feed`);
  }
  let isAfterComment = false;
  source.split(/\r?\n/).forEach((raw, i) => {
    if (DOCUMENT_MARKER.test(raw)) {
      if (docs.at(-1)!.length > 0) docs.push([]);
      return;
    }
    if (raw.startsWith('---') || raw.startsWith('...')) {
      throw new InputError(`${what}: line ${i + 1}: content after a document marker is not supported`);
    }
    const body = raw.replace(/^ */, '');
    if (body.startsWith('#')) isAfterComment = true;
    if (body === '' || body.startsWith('#')) return;
    if (body.startsWith('\t')) throw new InputError(`${what}: line ${i + 1}: tab in indentation`);
    docs.at(-1)!.push({ no: i + 1, indent: raw.length - body.length, text: withoutEnd(body, ' \t'), isAfterComment });
    isAfterComment = false;
  });
  return docs.filter((lines) => lines.length > 0).map((lines) => new YamlParser(lines, what).parse());
}

class YamlParser {
  readonly #lines: Line[];
  readonly #what: string;
  #at = 0;

  constructor(lines: Line[], what: string) {
    this.#lines = lines;
    this.#what = what;
  }

  parse(): YamlValue {
    if (this.#lines.length === 0) return null;
    const value = this.#block(this.#lines[0]!.indent);
    const extra = this.#lines[this.#at];
    if (extra) this.#fail(extra.no, 'unexpected indentation');
    return value;
  }

  #block(indent: number): YamlValue {
    const line = this.#lines[this.#at]!;
    return isSeqItem(line.text) ? this.#sequence(indent) : this.#mapping(indent);
  }

  #mapping(indent: number): { [key: string]: YamlValue } {
    const out: { [key: string]: YamlValue } = {};
    for (let line = this.#peek(); line && line.indent === indent; line = this.#peek()) {
      if (isSeqItem(line.text)) break;
      const { key, rest } = this.#splitKey(line);
      if (Object.hasOwn(out, key)) this.#fail(line.no, `duplicate key "${key}"`);
      this.#checkKey(key, line.no);
      this.#at++;
      out[key] = this.#valueAfterKey(rest, indent, line);
    }
    const next = this.#peek();
    if (next && next.indent > indent) this.#fail(next.no, 'unexpected indentation');
    return out;
  }

  #sequence(indent: number): YamlValue[] {
    const out: YamlValue[] = [];
    for (let line = this.#peek(); line && line.indent === indent && isSeqItem(line.text); line = this.#peek()) {
      const rest = line.text.slice(1).replace(/^ +/, '');
      if (rest === '' || rest.startsWith('#')) {
        this.#at++;
        const next = this.#peek();
        out.push(next && next.indent > indent ? this.#block(next.indent) : null);
        continue;
      }
      if (isSeqItem(rest)) this.#fail(line.no, 'a sequence that starts on the line of another is not supported');
      // "- key: value" opens a mapping whose keys line up with "key".
      if (this.#looksLikeKey(rest)) {
        line.indent += line.text.length - rest.length;
        line.text = rest;
        out.push(this.#mapping(line.indent));
        continue;
      }
      this.#at++;
      out.push(this.#inline(rest, indent, line));
    }
    return out;
  }

  #valueAfterKey(rest: string, indent: number, line: Line): YamlValue {
    // `key: # comment`: the value is on the lines below, or there is none.
    if (rest !== '' && !rest.startsWith('#')) return this.#inline(rest, indent, line);
    const next = this.#peek();
    if (next && next.indent > indent) return this.#block(next.indent);
    if (next && next.indent === indent && isSeqItem(next.text)) return this.#sequence(indent);
    return null;
  }

  /** A value written after "key:" or "- "; may continue on lines deeper than `indent`. */
  #inline(text: string, indent: number, line: Line): YamlValue {
    const first = text[0];
    if (first === '&' || first === '*' || first === '!') {
      this.#fail(line.no, 'anchors, aliases and tags are not supported');
    }
    if (first === '\t') this.#fail(line.no, 'tab before a value');
    if (/^\?(?:\s|$)/.test(text)) this.#fail(line.no, 'explicit keys are not supported');
    if (first === '|' || first === '>') return this.#blockScalar(text, indent, line);
    let full = text;
    if (first === '{' || first === '[' || first === '"' || first === "'") {
      const open = new Balance(full);
      while (!open.closed && this.#peek() && this.#peek()!.indent > indent) {
        const next = this.#lines[this.#at++]!;
        if (open.inQuotes && next.isAfterComment) this.#fail(next.no, 'a line that starts with # inside quotes is not supported');
        const more = ' ' + next.text;
        open.add(more);
        full += more;
      }
      return new FlowParser(full, (msg) => this.#fail(line.no, msg)).parseAll();
    }
    full = this.#plainText(full, line);
    while (this.#peek() && this.#peek()!.indent > indent) {
      const next = this.#lines[this.#at]!;
      // A deeper "key: value" here is a mis-indented entry, not more text: swallowing
      // it into a string would hide whatever it describes.
      if (this.#looksLikeKey(next.text)) this.#fail(next.no, 'unexpected indentation');
      full += ' ' + this.#plainText(next.text, next);
      this.#at++;
    }
    return plainScalar(full);
  }

  /** Plain text without its comment. To YAML a tab also separates; writers quote text that has one. */
  #plainText(text: string, line: Line): string {
    const at = text.indexOf(' #');
    const out = at === -1 ? text : text.slice(0, at);
    if (out.includes('\t')) this.#fail(line.no, 'tab in unquoted text');
    return withoutEnd(out, ' ');
  }

  #blockScalar(header: string, indent: number, line: Line): string {
    const m = /^([|>])([+-]?)$/.exec(header);
    if (!m) this.#fail(line.no, `unsupported block scalar header "${header}"`);
    const parts: string[] = [];
    while (this.#peek() && this.#peek()!.indent > indent) parts.push(this.#lines[this.#at++]!.text);
    const text = m![1] === '|' ? parts.join('\n') : parts.join(' ');
    return m![2] === '-' ? text : `${text}\n`;
  }

  #splitKey(line: Line): { key: string; rest: string } {
    const t = line.text;
    if (t[0] === '"' || t[0] === "'") {
      const end = quotedEnd(t, 0);
      if (end === -1 || t[end + 1] !== ':') this.#fail(line.no, 'bad quoted key');
      const key = new FlowParser(t.slice(0, end + 1), (msg) => this.#fail(line.no, msg)).parseAll();
      return { key: String(key), rest: t.slice(end + 2).replace(/^ +/, '') };
    }
    const sep = t.indexOf(': ');
    if (sep === -1 && !t.endsWith(':')) this.#fail(line.no, `expected "key: value", got "${t.slice(0, 40)}"`);
    const key = sep === -1 ? t.slice(0, -1) : t.slice(0, sep);
    // Other readers would end the key earlier, trim it, or read a collection or a comment here.
    if (!PLAIN_KEY.test(key)) this.#fail(line.no, `cannot read the key "${key.slice(0, 40)}"`);
    return { key, rest: sep === -1 ? '' : t.slice(sep + 2).replace(/^ +/, '') };
  }

  #checkKey(key: string, no: number): void {
    const why = badKey(key);
    if (why !== undefined) this.#fail(no, why);
  }

  #looksLikeKey(text: string): boolean {
    if (text[0] === '"' || text[0] === "'") {
      const end = quotedEnd(text, 0);
      return end !== -1 && text[end + 1] === ':';
    }
    if (text[0] === '{' || text[0] === '[') return false;
    const comment = text.indexOf(' #');
    const plain = comment === -1 ? text : withoutEnd(text.slice(0, comment), ' ');
    return plain.includes(': ') || plain.endsWith(':');
  }

  #peek(): Line | undefined {
    return this.#lines[this.#at];
  }

  #fail(no: number, message: string): never {
    throw new InputError(`${this.#what}: line ${no}: ${message}`);
  }
}

/** Not a YAML indicator first, no space or tab at the ends or before `#`, no tab after a colon. */
const PLAIN_KEY = /^(?![-?:](?:\s|$)|[\s,[\]{}#&*!|>'"%@`])(?!.*(?:\s#|:\s))(?:.*\S)$/;

/** Keys that mean more than their text, to YAML (`<<` merges) or to JavaScript. */
function badKey(key: string): string | undefined {
  if (key === '<<') return 'merge keys are not supported';
  if (key === '~') return 'a key without a name';
  if (key === '__proto__') return 'unexpected key "__proto__"';
  return undefined;
}

/** Flow collections and quoted scalars on one (joined) line. */
class FlowParser {
  #i = 0;
  readonly #s: string;
  readonly #fail: (msg: string) => never;

  constructor(s: string, fail: (msg: string) => never) {
    this.#s = s;
    this.#fail = fail;
  }

  parseAll(): YamlValue {
    const v = this.#value(false);
    this.#space();
    const tail = this.#s.slice(this.#i);
    if (tail !== '' && !tail.startsWith('#')) this.#fail(`unexpected "${tail.slice(0, 20)}"`);
    return v;
  }

  #value(inFlow: boolean): YamlValue {
    this.#space();
    const c = this.#s[this.#i];
    if (c === '{') return this.#map();
    if (c === '[') return this.#list();
    if (c === '"' || c === "'") return this.#quoted();
    if (c === '&' || c === '*' || c === '!') this.#fail('anchors, aliases and tags are not supported');
    const start = this.#i;
    if (inFlow && c === '?') this.#fail('explicit keys are not supported');
    // Between two values, others take it for a comment also without a space before it.
    if (inFlow && c === '#') this.#fail('a tab or a comment inside a flow collection is not supported');
    while (this.#i < this.#s.length) {
      const ch = this.#s[this.#i]!;
      if (inFlow && (ch === ',' || ch === '}' || ch === ']')) break;
      if (inFlow && ch === ':' && this.#s[this.#i + 1] === ' ') {
        if (this.#s[this.#i - 1] === ' ') this.#fail('a space before ":" is not supported');
        break;
      }
      if (inFlow && ch === ':' && /^[,[\]{}]?$/.test(this.#s[this.#i + 1] ?? '')) {
        this.#fail('a key without a space after ":" is not supported');
      }
      if (inFlow && (ch === '\t' || (ch === '#' && /\s/.test(this.#s[this.#i - 1] ?? '')))) {
        this.#fail('a tab or a comment inside a flow collection is not supported');
      }
      this.#i++;
    }
    return plainScalar(withoutEnd(this.#s.slice(start, this.#i), ' '));
  }

  #map(): { [key: string]: YamlValue } {
    const out: { [key: string]: YamlValue } = {};
    this.#i++;
    for (;;) {
      this.#space();
      if (this.#s[this.#i] === '}') {
        this.#i++;
        return out;
      }
      const key = String(this.#value(true));
      if (this.#s[this.#i] !== ':') this.#fail('expected ":" in flow mapping');
      this.#i++;
      if (Object.hasOwn(out, key)) this.#fail(`duplicate key "${key}"`);
      const why = badKey(key);
      if (why !== undefined) this.#fail(why);
      out[key] = this.#value(true);
      this.#space();
      if (this.#s[this.#i] === ',') this.#i++;
      else if (this.#s[this.#i] !== '}') this.#fail('expected "," or "}"');
    }
  }

  #list(): YamlValue[] {
    const out: YamlValue[] = [];
    this.#i++;
    for (;;) {
      this.#space();
      if (this.#s[this.#i] === ']') {
        this.#i++;
        return out;
      }
      out.push(this.#value(true));
      this.#space();
      if (this.#s[this.#i] === ',') this.#i++;
      else if (this.#s[this.#i] !== ']') this.#fail('expected "," or "]"');
    }
  }

  #quoted(): string {
    const end = quotedEnd(this.#s, this.#i);
    if (end === -1) this.#fail('unterminated quoted string');
    const body = this.#s.slice(this.#i + 1, end);
    const single = this.#s[this.#i] === "'";
    this.#i = end + 1;
    return single ? body.replaceAll("''", "'") : unescapeDouble(body, this.#fail);
  }

  #space(): void {
    while (this.#s[this.#i] === ' ') this.#i++;
  }
}

/** Index of the closing quote of the string opening at `start`, or -1. */
function quotedEnd(s: string, start: number): number {
  const q = s[start];
  for (let i = start + 1; i < s.length; i++) {
    if (q === '"' && s[i] === '\\') {
      i++;
      continue;
    }
    if (s[i] === q) {
      if (q === "'" && s[i + 1] === "'") {
        i++;
        continue;
      }
      return i;
    }
  }
  return -1;
}

/**
 * Whether quotes and brackets are closed, so a flow value is complete. It goes on where it
 * stopped: reading a value of many lines from its start for each of them takes minutes.
 */
class Balance {
  #depth = 0;
  #quote = '';
  #escaped = false;

  constructor(text: string) {
    this.add(text);
  }

  get closed(): boolean {
    return this.#quote === '' && this.#depth <= 0;
  }

  get inQuotes(): boolean {
    return this.#quote !== '';
  }

  add(text: string): void {
    for (let i = 0; i < text.length; i++) {
      const c = text[i] as string;
      if (this.#escaped) this.#escaped = false;
      else if (this.#quote !== '') {
        if (this.#quote === '"' && c === '\\') this.#escaped = true;
        else if (c === this.#quote) {
          if (c === "'" && text[i + 1] === "'") i++;
          else this.#quote = '';
        }
      } else if (c === '"' || c === "'") this.#quote = c;
      else if (c === '{' || c === '[') this.#depth++;
      else if (c === '}' || c === ']') this.#depth--;
    }
  }
}

const ESCAPES: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', n: '\n', t: '\t', r: '\r', '0': '\0' };

function unescapeDouble(body: string, fail: (msg: string) => never): string {
  return body.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_, e: string) => {
    if (e.length > 1) return String.fromCharCode(parseInt(e.slice(1), 16));
    const v = ESCAPES[e];
    return v ?? fail(`unsupported escape "\\${e}"`);
  });
}

function plainScalar(text: string): YamlValue {
  if (text === 'true') return true;
  if (text === 'false') return false;
  if (text === 'null' || text === '~' || text === '') return null;
  return text;
}

function isSeqItem(text: string): boolean {
  return text === '-' || text.startsWith('- ');
}

/**
 * What to say about a settings file that parseYaml refused: only where. Its message quotes the
 * line, and settings such as .yarnrc.yml can hold tokens.
 */
export function whereUnreadable(err: unknown): string {
  const line = /: line (\d+): /.exec((err as Error).message)?.[1];
  return `${line === undefined ? '' : `line ${line}: `}YAML that deepwatch does not read`;
}
