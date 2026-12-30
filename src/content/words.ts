import { joinPath } from './modules.ts';

/**
 * The words and operators of a shell command. Character by character and not by a regular
 * expression, which overflows its stack on a quoted word of some megabytes: a limit on the
 * length would let a package hide what comes after a long filler.
 */
export type Token =
  | { kind: 'word'; text: string; expands: boolean; isInputNumber: boolean }
  | { kind: 'operator'; text: string }
  /** `<`, `<<`, `<<<`, and `<@` of gyp. */
  | { kind: 'input'; text: string };

const SPACE = /\s/;
const OPERATOR = /[;|&()]/;

/**
 * Each token of `command`. A word comes without its quotes (`./"x".js` is `./x.js`), and a quote
 * that nothing closes only ends the word before it.
 */
export function* shellTokens(command: string): Generator<Token> {
  // Behind these places no quote is closed any more, so none is looked for: one search each is linear.
  const lastDouble = lastClosing(command);
  const lastSingle = command.lastIndexOf("'");
  let at = 0;
  while (at < command.length) {
    const c = command[at] as string;
    if (OPERATOR.test(c)) {
      const isDouble = (c === '&' || c === '|') && command[at + 1] === c;
      yield { kind: 'operator', text: isDouble ? c + c : c };
      at += isDouble ? 2 : 1;
      continue;
    }
    if (c === '<') {
      const from = at;
      while (command[at] === '<') at++;
      if (command[at] === '@') at++;
      yield { kind: 'input', text: command.slice(from, at) };
      continue;
    }
    if (SPACE.test(c)) {
      at++;
      continue;
    }
    const start = at;
    const pieces: string[] = [];
    let expands = false;
    let isEscaped = false;
    while (at < command.length) {
      const q = command[at] as string;
      if (q === '"' || q === "'") {
        if (at >= (q === '"' ? lastDouble : lastSingle)) break;
        const end = q === '"' ? closing(command, at) : command.indexOf("'", at + 1);
        pieces.push(command.slice(at + 1, end));
        // After a backslash it is an ordinary character for the shell, and what follows is not quoted.
        expands ||= (q === '"' || isEscaped) && putsIn(command, at + 1, end);
        isEscaped = false;
        at = end + 1;
        continue;
      }
      const from = at;
      for (; at < command.length; at++) {
        const x = command[at] as string;
        if (x === '"' || x === "'" || x === '<' || SPACE.test(x) || OPERATOR.test(x)) break;
        isEscaped = x === '\\' && !isEscaped;
      }
      if (at === from) break;
      pieces.push(command.slice(from, at));
      expands ||= putsIn(command, from, at);
    }
    if (at > start) yield { kind: 'word', text: pieces.join(''), expands, isInputNumber: at === start + 1 && command[at] === '<' && /\d/.test(c) };
    // A quote that nothing closes.
    else at++;
  }
}

/**
 * The text with `_` for each separator inside quotes, where it ends no command: `ssh -o "A=;" x.test`.
 * A comment holds no quotes; one that nothing closes is an ordinary character.
 */
export function withoutQuotedSeparators(text: string): string {
  const lastDouble = lastClosing(text);
  const lastSingle = text.lastIndexOf("'");
  const pieces: string[] = [];
  let from = 0;
  for (let at = 0; at < text.length; at++) {
    const c = text[at];
    if (c === '\\') at++;
    else if (c === '#' && (at === 0 || SPACE.test(text[at - 1] as string))) {
      const end = text.indexOf('\n', at);
      if (end === -1) break;
      at = end;
    } else if ((c === '"' && at < lastDouble) || (c === "'" && at < lastSingle)) {
      const end = c === '"' ? closing(text, at) : text.indexOf("'", at + 1);
      pieces.push(text.slice(from, at), text.slice(at, end).replace(/[\n;|&]/g, '_'));
      from = end;
      at = end;
    }
  }
  return from === 0 ? text : [...pieces, text.slice(from)].join('');
}

/** The last `"` that can close another: with an even number of backslashes before it, wherever that one is. */
function lastClosing(text: string): number {
  for (let last = text.lastIndexOf('"'); last > 0; last = text.lastIndexOf('"', last - 1)) {
    let slashes = 0;
    while (text[last - 1 - slashes] === '\\') slashes++;
    if (slashes % 2 === 0) return last;
  }
  return -1;
}

/** Where the `"` at `at` is closed; only for one before `lastClosing`. */
function closing(text: string, at: number): number {
  let i = at + 1;
  while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
  return i;
}

/** Whether the shell puts something in the place of a part: `$x`, `${x}`, `$(x)`, or the output of a command in backticks. */
function putsIn(text: string, from: number, to: number): boolean {
  for (let i = from; i < to; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '`' || (c === '$' && (i + 1 === to || /[\w{(@*]/.test(text[i + 1] as string)))) return true;
  }
  return false;
}

/**
 * The lines of a shell script, twice when a backslash ends one: joined with the next, and not. The shell
 * does not join them after an escaped backslash or in a comment, and to tell that takes a shell.
 */
export function shellLines(text: string): string[][] {
  const joined = text.replace(/\\\r?\n/g, '');
  return (joined === text ? [text] : [joined, text]).map((t) => t.split('\n'));
}

/** A word of a command that may name a file, wherever it stands. */
export interface Named {
  word: string;
  /** The word before it, options and their values left out: `node` for `x.js` in `node -r y x.js`. */
  after?: string;
  /** Where every `cd` before it went. */
  dir: string;
}

/**
 * The words of a command or a shell script without asking what the shell makes of them: cut at
 * spaces, operators, quotes and everything that puts something in. In several ways, because a quote and
 * a backslash can stand inside a name (`"b".js`), end one, or separate the folders of a Windows path.
 */
export function namedWords(text: string): Named[] {
  const found = new Map<string, Named>();
  // The name of a variable is no part of a file's name, what stands in for it may be: `${x:-b.js}`.
  const plain = text.replace(/\$\{\w+:?[-+=?]?|\$\w+/g, ' ');
  const readings = new Set([plain.replace(/\\\r?\n|[\\'"]/g, ''), plain.replace(/[\\'"]/g, ''), plain.replaceAll('\\', ' '), plain.replaceAll('\\', '/')]);
  for (const [n, reading] of [...readings].entries()) {
    let after: string | undefined;
    let isValue = false;
    let dir = '';
    let moves = 0;
    for (const word of reading.split(/[\s'"`;|&()<>={}$]+/)) {
      if (word === '') continue;
      if (word.startsWith('-') && word !== '--run') {
        isValue = true;
        continue;
      }
      const key = `${word}\0${after ?? ''}\0${moves === 0 ? '' : `${n}:${moves}`}`;
      if (!found.has(key)) found.set(key, { word, ...(after !== undefined && { after }), dir });
      if (after?.toLowerCase() === 'cd') {
        dir = joinPath(dir, word);
        moves++;
      }
      // The word after an option may be its value, and the file comes behind it.
      if (!isValue || after === undefined) after = word;
      isValue = false;
    }
  }
  return [...found.values()];
}
