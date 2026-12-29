import { InputError } from '../errors.ts';

/** `null` stands for a number or a date: nothing here needs their value. */
export type TomlValue = string | boolean | null | TomlValue[] | TomlTable;
export type TomlTable = Map<string, TomlValue>;

/** How a table came to be, which decides what may still be added to it. */
type Origin = 'header' | 'implied' | 'dotted' | 'closed';

const DEPTH_MAX = 50;
const NUMBER_OR_DATE =
  /[+-]?(?:inf|nan)|0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|\d{4}-\d\d-\d\d(?:[Tt ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:[Zz]|[+-]\d\d:\d\d)?)?|\d\d:\d\d(?::\d\d(?:\.\d+)?)?|[+-]?\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?/y;
const ESCAPES: Readonly<Record<string, string>> = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };

/**
 * A strict TOML parser for settings that decide where packages come from (bunfig.toml).
 * What it cannot read for sure is an InputError and never left out: a table written twice, a
 * key set twice, an unknown escape. Messages give the line, not its text, which may hold a token.
 */
export function parseToml(source: string, what = 'TOML'): TomlTable {
  return new TomlParser(source.replace(/^\uFEFF/, ''), what).parse();
}

class TomlParser {
  readonly #text: string;
  readonly #what: string;
  readonly #origin = new Map<TomlTable, Origin>();
  readonly #tableArrays = new Set<TomlValue[]>();
  #at = 0;

  constructor(text: string, what: string) {
    this.#text = text;
    this.#what = what;
  }

  parse(): TomlTable {
    // Only a tab and line breaks may stand unescaped.
    const control = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufffd]|\r(?!\n)/.exec(this.#text);
    if (control) this.#fail('a character that TOML does not allow', control.index);
    const root = this.#table('header');
    let table = root;
    for (;;) {
      this.#blank(true);
      if (this.#at >= this.#text.length) return root;
      if (this.#take('[[')) {
        const path = this.#key();
        if (!this.#take(']]')) this.#fail('expected "]]"');
        table = this.#open(root, path, true);
      } else if (this.#take('[')) {
        const path = this.#key();
        if (!this.#take(']')) this.#fail('expected "]"');
        table = this.#open(root, path, false);
      } else {
        this.#assign(table, 0);
      }
      this.#blank(false);
      if (this.#at < this.#text.length && !this.#lineEnd()) this.#fail('expected the end of the line');
    }
  }

  #fail(problem: string, at = this.#at): never {
    throw new InputError(`${this.#what}: line ${this.#text.slice(0, at).split('\n').length}: ${problem}`);
  }

  #table(origin: Origin): TomlTable {
    const table: TomlTable = new Map();
    this.#origin.set(table, origin);
    return table;
  }

  #take(token: string): boolean {
    if (!this.#text.startsWith(token, this.#at)) return false;
    this.#at += token.length;
    return true;
  }

  #match(pattern: RegExp): string | undefined {
    pattern.lastIndex = this.#at;
    const found = pattern.exec(this.#text)?.[0];
    if (found !== undefined) this.#at += found.length;
    return found;
  }

  #lineEnd(): boolean {
    return this.#match(/\r?\n/y) !== undefined;
  }

  /** Skips spaces and a comment, with `lines` also line breaks. */
  #blank(lines: boolean): void {
    do {
      this.#match(/[ \t]+/y);
      this.#match(/#[^\r\n]*/y);
    } while (lines && this.#lineEnd());
  }

  /** The table of a `[header]`, or a new one of a `[[header]]`. */
  #open(root: TomlTable, path: string[], array: boolean): TomlTable {
    let table = root;
    for (const name of path.slice(0, -1)) {
      let next = table.get(name);
      if (Array.isArray(next) && this.#tableArrays.has(next)) next = next.at(-1);
      if (next === undefined) {
        next = this.#table('implied');
        table.set(name, next);
      }
      if (!(next instanceof Map) || !['header', 'implied'].includes(this.#origin.get(next) as Origin)) {
        this.#fail('a table inside something that is not one');
      }
      table = next as TomlTable;
    }
    const last = path.at(-1) as string;
    const known = table.get(last);
    if (array) {
      if (known !== undefined && !(Array.isArray(known) && this.#tableArrays.has(known))) this.#fail('a name that is used twice');
      const list = (known as TomlValue[] | undefined) ?? [];
      this.#tableArrays.add(list);
      table.set(last, list);
      const item = this.#table('header');
      list.push(item);
      return item;
    }
    if (known === undefined) {
      const fresh = this.#table('header');
      table.set(last, fresh);
      return fresh;
    }
    if (!(known instanceof Map) || this.#origin.get(known) !== 'implied') this.#fail('a table that is written twice');
    this.#origin.set(known as TomlTable, 'header');
    return known as TomlTable;
  }

  /** `key = value`, also `a.b = value`. */
  #assign(table: TomlTable, depth: number): void {
    const path = this.#key();
    if (!this.#take('=')) this.#fail('expected "="');
    for (const name of path.slice(0, -1)) {
      let next = table.get(name);
      if (next === undefined) {
        next = this.#table('dotted');
        table.set(name, next);
      }
      if (!(next instanceof Map) || this.#origin.get(next) !== 'dotted') this.#fail('a key inside something else');
      table = next as TomlTable;
    }
    const last = path.at(-1) as string;
    if (table.has(last)) this.#fail('a key that is set twice');
    this.#blank(false);
    table.set(last, this.#value(depth));
  }

  /** A key with its spaces, split at the dots outside quotes. */
  #key(): string[] {
    const path: string[] = [];
    do {
      this.#match(/[ \t]+/y);
      if (this.#take('"')) path.push(this.#basic());
      else if (this.#take("'")) path.push(this.#literal());
      else path.push(this.#match(/[A-Za-z0-9_-]+/y) ?? this.#fail('expected a key'));
      this.#match(/[ \t]+/y);
    } while (this.#take('.'));
    return path;
  }

  #value(depth: number): TomlValue {
    if (depth > DEPTH_MAX) this.#fail('nested too deep');
    if (this.#take('"""')) return this.#basic(true);
    if (this.#take("'''")) return this.#literal(true);
    if (this.#take('"')) return this.#basic();
    if (this.#take("'")) return this.#literal();
    if (this.#take('[')) return this.#array(depth);
    if (this.#take('{')) return this.#inline(depth);
    const word = this.#match(/(?:true|false)(?![\w-])/y);
    if (word !== undefined) return word === 'true';
    if (this.#match(NUMBER_OR_DATE) === undefined) this.#fail('expected a value');
    return null;
  }

  #array(depth: number): TomlValue[] {
    const out: TomlValue[] = [];
    for (;;) {
      this.#blank(true);
      if (this.#take(']')) return out;
      out.push(this.#value(depth + 1));
      this.#blank(true);
      if (this.#take(']')) return out;
      if (!this.#take(',')) this.#fail('expected "," or "]"');
    }
  }

  #inline(depth: number): TomlTable {
    const table = this.#table('closed');
    // Line breaks and a last comma are TOML 1.1, and mean the same to every reader that takes them.
    for (;;) {
      this.#blank(true);
      if (this.#take('}')) return table;
      this.#assign(table, depth + 1);
      this.#blank(true);
      if (this.#take('}')) return table;
      if (!this.#take(',')) this.#fail('expected "," or "}"');
    }
  }

  #literal(multiline = false): string {
    if (!multiline) {
      const text = this.#match(/[^'\r\n]*/y) as string;
      return this.#take("'") ? text : this.#fail('a string without an end');
    }
    this.#lineEnd();
    const end = this.#text.indexOf("'''", this.#at);
    if (end === -1) this.#fail('a string without an end');
    const text = this.#text.slice(this.#at, end);
    this.#at = end + 3;
    // Up to two quotes may stand right before the closing three.
    return text + (this.#match(/'{1,2}/y) ?? '');
  }

  #basic(multiline = false): string {
    if (multiline) this.#lineEnd();
    let out = '';
    for (;;) {
      out += this.#match(multiline ? /[^"\\]+/y : /[^"\\\r\n]+/y) ?? '';
      if (multiline && this.#take('"""')) return out + (this.#match(/"{1,2}/y) ?? '');
      if (this.#take('"')) {
        if (!multiline) return out;
        out += '"';
      } else if (this.#take('\\')) {
        // A backslash at the end of a line joins it with the next text.
        if (multiline && this.#match(/[ \t]*\r?\n[ \t\r\n]*/y) !== undefined) continue;
        const code = this.#match(/u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}/y);
        if (code !== undefined) {
          const point = Number.parseInt(code.slice(1), 16);
          if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) this.#fail('an escape for no character');
          out += String.fromCodePoint(point);
        } else {
          out += ESCAPES[this.#match(/[btnfr"\\]/y) ?? this.#fail('an unknown escape')] as string;
        }
      } else {
        this.#fail('a string without an end');
      }
    }
  }
}
