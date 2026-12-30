/**
 * `binding.gyp`: npm builds a package that has one with node-gyp, without any install
 * script in package.json, and reading the file already runs the commands in it. The
 * "Phantom Gyp" worm (June 2026) needed 157 bytes:
 *
 *     "sources": ["<!(node index.js > /dev/null 2>&1 && echo stub.c)"]
 *
 * gyp gives the file to Python's `eval`. Here its strings are read as Python reads them, and
 * nothing is evaluated: what is more than a literal is named in `unread`.
 */

export interface GypFile {
  /** Commands it runs: `<!(...)`, `<!@(...)`, the same with `>` and `^`, and `action` lists. */
  commands: string[];
  /** Other build files it names, relative to its own folder. */
  includes: string[];
  /** Why it looks like a payload, e.g. "hides the output of a command"; empty for a normal build. */
  risks: string[];
  /** What a reader cannot tell without running it, e.g. "computes its text". */
  unread: string[];
}

/** More than this is no build description; the rest is reported as unread. */
export const MAX_GYP = 1024 * 1024;

/** Words of one `action` list: a build step has a handful. */
const MAX_WORDS = 50;
/** Commands followed per file; canvas, the busiest known addon, has about twenty. */
const MAX_COMMANDS = 500;
/** Python that climbs from a literal to the builtins: `().__class__.__base__.__subclasses__()`. */
const PYTHON_ESCAPE = /__(?:class|bases?|subclasses|mro|globals|builtins|import)__|\bos\.(?:system|popen)\b|\bsubprocess\b/;
const DISCARDS_OUTPUT = /(?:>|&>)\s*(?:\/dev\/null|nul)\b/i;
const FAKES_OUTPUT = /(?:&&|\|\||;|&)\s*echo\s/;

/** What starts a command in a string: gyp expands `<`, then `>`, then `^`. */
const RUNS = /[<>^]!@?([-\w.]*)\(/g;
/** A command, or its mark, that comes from a variable of gyp: `<!(<(name))`, `<(name)!(...)`. */
const FROM_VARIABLE = /[<>^]!@?\(\s{0,20}[<>^]@?\([^()<>^]{1,200}\)\s{0,20}\)|[<>^]@?\([^()<>^]{1,200}\)!@?[-\w.]{0,40}\(/;

interface Text {
  value: string;
  /** The code between it and the string before. */
  before: string;
  /** A list ends there. `['a'] + ['b']` is one list for Python. */
  isBehindList: boolean;
}

const isBehindList = (before: string) => before.replace(/\][\s\\)]*\+[\s\\(]*\[/g, '').includes(']');

export function readGyp(text: string): GypFile {
  const { strings, escaped, isComputed } = pythonStrings(text.slice(0, MAX_GYP));
  const found: string[] = [];
  const includes = new Set<string>();
  const risks = new Set<string>();
  const unread = new Set<string>(isComputed ? ['computes its text'] : []);
  strings.forEach(({ value, before }, i) => {
    for (const command of commandsIn(value)) found.push(command);
    if (FROM_VARIABLE.test(value)) unread.add('runs a command that it takes from a variable');
    if (/\.gypi?(?::[\w-]+)?$/i.test(value) && !value.includes('<')) includes.add(value.replace(/:[\w-]+$/, ''));
    // Whatever the name: gyp reads each file of this list.
    if (value === 'includes') {
      const files = includes.size < MAX_COMMANDS ? listAfter(strings, i, MAX_COMMANDS) : [];
      for (const { value: file } of files) if (file !== '' && !file.includes('<')) includes.add(file);
      if (files.length === MAX_COMMANDS || includes.size >= MAX_COMMANDS) unread.add(`includes more than ${MAX_COMMANDS} files`);
    }
    // `'action': ['node', 'x.js']`: the strings up to the end of the list.
    if (value === 'action' && found.length < MAX_COMMANDS) {
      const words = listAfter(strings, i);
      if (words.length > 0) found.push(inWords(words));
    }
    if (PYTHON_ESCAPE.test(value)) risks.add('runs Python code');
    // An expression can also stand outside quotes, between two strings.
    if (PYTHON_ESCAPE.test(before)) risks.add('runs Python code');
  });
  if (found.length >= MAX_COMMANDS) risks.add(`runs more than ${MAX_COMMANDS} commands`);
  const commands = [...new Set(found)].slice(0, MAX_COMMANDS);
  for (const c of commands) {
    if (DISCARDS_OUTPUT.test(c) && FAKES_OUTPUT.test(c)) risks.add('hides the output of a command and prints a made-up file name');
  }
  if (escaped >= 8) risks.add('spells its text in character codes');
  return { commands, includes: [...includes], risks: [...risks], unread: [...unread] };
}

/** The commands that gyp runs for a string. */
function commandsIn(value: string): string[] {
  const out: string[] = [];
  // On from the end of each command: one inside another is part of its text, and going
  // over the same text again for each would take quadratic time.
  RUNS.lastIndex = 0;
  for (let m = RUNS.exec(value); m; m = RUNS.exec(value)) {
    const open = RUNS.lastIndex - 1;
    const end = closing(value, open);
    const command = value.slice(open + 1, end);
    // `<!pymod_do_main(x a)` loads x.py, and `<!(["node", "x.js"])` is a list of words.
    if (m[1] !== '') out.push(`python ${command.trim().replace(/^[^\s'"]+/, '$&.py')}`);
    else out.push(/^\s*\[/.test(command) ? inWords(pythonStrings(command).strings.slice(0, -1)) : command);
    RUNS.lastIndex = end;
  }
  return out;
}

/** The strings of the list after the key at `i`, or the one string there. */
function listAfter(strings: readonly Text[], i: number, max = MAX_WORDS): Text[] {
  const words: Text[] = [];
  for (let k = i + 1; k < Math.min(strings.length, i + 1 + max); k++) {
    const s = strings[k] as Text;
    if (s.isBehindList) break;
    words.push(s);
  }
  return words;
}

function inWords(words: readonly Text[]): string {
  return words.map(({ value }) => (/[\s"']/.test(value) ? `'${value.replaceAll("'", '')}'` : value)).join(' ');
}

/** The parenthesis that closes the one at `open`, or the end of the text. */
function closing(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return text.length;
}

/** What a letter after a backslash stands for; before any other character the backslash stays. */
const ESCAPES: Readonly<Record<string, string>> = { '\n': '', '\\': '\\', "'": "'", '"': '"', a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' };
const CODE = /\\(?:x([\da-fA-F]{2})|([0-7]{1,3})|u([\da-fA-F]{4})|U([\da-fA-F]{8}))/y;
const CHARACTER_NAME = /\\N\{[^}]{0,100}\}/y;
const PREFIX = /(?:^|[^\w$])((?:[rbuft]|[bft]r|r[bft])?)$/i;
/** What may stand outside of strings in a literal. */
const LITERAL = /[\s\\{}[\](),:+-]|(?:\d+(?:\.\d+)?|0x[\da-f]+|True|False|None)(?![\w.])/y;

/**
 * The string literals of a Python file with comments left out, each with the code before
 * it, and how many plain characters were written as codes (`\x6e`, `\156`). Strings next to each
 * other, or with a `+` between them, are one. By hand, not with a regular expression: a long
 * literal would overflow its stack.
 */
function pythonStrings(source: string): { strings: Text[]; escaped: number; isComputed: boolean } {
  // Python takes a lone `\r` for the end of a line as well, and so of a comment.
  const text = source.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  const strings: Text[] = [];
  let escaped = 0;
  let isComputed = false;
  let before = '';
  /** Of the string that may go on in the next literal. */
  let pieces: string[] | undefined;
  const finish = () => {
    if (pieces) (strings.at(-1) as Text).value = pieces.join('');
    pieces = undefined;
  };
  let i = 0;
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch === '#') {
      const end = text.indexOf('\n', i);
      i = end < 0 ? text.length : end;
      continue;
    }
    if (ch !== '"' && ch !== "'") {
      before += ch;
      i++;
      continue;
    }
    const prefix = (PREFIX.exec(before.slice(-3))?.[1] ?? '').toLowerCase();
    const between = before.slice(0, before.length - prefix.length);
    const isJoined = /^(?:[\s\\]*|[\s\\)]*\+[\s\\(]*)$/.test(between);
    // `('a') + 'b'` adds strings, `('a', 'b') + ('c',)` tuples: not told apart here.
    const mayBeTuple = isJoined && between.includes(')');
    if (pieces && (!isJoined || mayBeTuple)) finish();
    if (mayBeTuple) isComputed = true;
    if (!pieces) {
      isComputed ||= !isLiteral(between, strings.length > 0);
      strings.push({ value: '', before: between, isBehindList: isBehindList(between) });
      pieces = [];
    }
    before = '';
    const quote = text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
    i += quote.length;
    let from = i;
    while (i < text.length && !text.startsWith(quote, i)) {
      if (text[i] !== '\\') {
        // `f"{x}"` puts in what x is.
        if (text[i] === '{' && /[ft]/.test(prefix) && text[i + 1] !== '{') isComputed = true;
        if (/[{}]/.test(text[i] as string) && /[ft]/.test(prefix) && text[i + 1] === text[i]) {
          pieces.push(text.slice(from, i));
          from = ++i;
        }
        i++;
        continue;
      }
      // A brace is one also after a backslash, which stays then.
      if (/[ft]/.test(prefix) && /[{}]/.test(text[i + 1] ?? '')) {
        i++;
        continue;
      }
      if (prefix.includes('r')) {
        i += 2;
        continue;
      }
      pieces.push(text.slice(from, i));
      // `b"\u003c"` has a backslash and a `u`.
      const isKnown = !(prefix.includes('b') && /[uUN]/.test(text[i + 1] ?? ''));
      CODE.lastIndex = CHARACTER_NAME.lastIndex = i;
      const code = isKnown ? CODE.exec(text) : null;
      const name = isKnown ? CHARACTER_NAME.exec(text)?.[0] : undefined;
      if (code) {
        const point = code[2] !== undefined ? parseInt(code[2], 8) & (prefix.includes('b') ? 0xff : 0x1ff) : parseInt((code[1] ?? code[3] ?? code[4]) as string, 16);
        if (point >= 0x20 && point < 0x7f) escaped++;
        pieces.push(point <= 0x10ffff ? String.fromCodePoint(point) : '');
        i += code[0].length;
      } else if (name !== undefined) {
        // `\N{LESS-THAN SIGN}`: Python has a table of names for that.
        isComputed = true;
        pieces.push(name);
        i += name.length;
      } else {
        const next = text[i + 1] ?? '';
        pieces.push(ESCAPES[next] ?? `\\${next}`);
        i += 2;
      }
      from = i;
    }
    pieces.push(text.slice(from, i));
    i += quote.length;
  }
  finish();
  // What follows the last string counts as well.
  isComputed ||= !isLiteral(before, strings.length > 0);
  strings.push({ value: '', before, isBehindList: isBehindList(before) });
  return { strings, escaped, isComputed };
}

/**
 * Whether the code between two strings only builds lists and dictionaries of them. Names, `%`,
 * `.` and a `[` after a value (`"..."[::-1]`) make another text of a string.
 */
function isLiteral(code: string, isAfterString: boolean): boolean {
  let isAfterValue = isAfterString;
  for (let i = 0; i < code.length; ) {
    LITERAL.lastIndex = i;
    const token = LITERAL.exec(code)?.[0];
    if (token === undefined) return false;
    if ((token === '[' || token === '(') && isAfterValue) return false;
    if (!/[\s\\]/.test(token)) isAfterValue = !/^[[({,:+-]$/.test(token);
    i += token.length;
  }
  return true;
}
