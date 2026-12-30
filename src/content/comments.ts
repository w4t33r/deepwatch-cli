/**
 * Finds comments in JavaScript, for rules that a mention in the documentation must not
 * meet. The text may be written to mislead: a comment is only what is surely one, and
 * whatever could be read in two ways is code.
 */

/** What can open a comment or a string, or make the reading uncertain. */
const OPENING = /['"`/]|<!--|-->|<<?/g;
/** The same inside `${...}`, where braces say where it ends. */
const IN_TEMPLATE = /['"`/{}]|<!--|-->|<<?/g;
/** After one of these, a `/` opens a regular expression: a value has to follow. */
const BEFORE_VALUE = /[=(,[{:;!&|?~*%^<>]/;
/** Words that a value follows, or may follow: after any other name, a `/` divides. */
const KEYWORD =
  /^(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|await|yield|async|let|get|set|static|default|extends|finally|try|if|while|for|with|switch|catch|break|continue|debugger|export|import|as|function|class|const|var)$/;
/** Of these, the ones that are never a name of their own and have a value after them. */
const VALUE_FOLLOWS = /^(?:return|typeof|instanceof|in|delete|void|throw|case|else)$/;
const LINE_END = /[\r\n\u2028\u2029]/g;
/** The last line break that also ends a string: a string may contain the other two. */
const HARD_LINE_END = /[\r\n]/g;
/** A script that says what runs it must say Node. */
const NODE_SCRIPT = /^#![ \t]{0,20}(?:\/usr\/bin\/env[ \t]{1,20}(?:-S[ \t]{1,20})?|\/[\w/.-]{0,200}\/)node(?=[ \t\r\n]|$)/;

/** Where `pattern` first matches outside a comment of the JavaScript in `text`. */
export function outsideComments(pattern: RegExp, text: string): number | undefined {
  const all = new RegExp(pattern.source, `${pattern.flags.replace('g', '')}g`);
  let m = all.exec(text);
  if (!m) return undefined;
  for (const [start, end] of comments(text)) {
    // A match that is not wholly inside the comment counts.
    while (m && m.index >= start && m.index + m[0].length <= end) m = all.exec(text);
    if (!m || m.index < end) break;
  }
  return m?.index;
}

/** The JavaScript in `text` with a space for each comment. */
export function withoutComments(text: string): string {
  const parts: string[] = [];
  let from = 0;
  for (const [start, end] of comments(text)) {
    parts.push(text.slice(from, start));
    from = end;
  }
  return from === 0 ? text : [...parts, text.slice(from)].join(' ');
}

const BLANKS = /[\s\ufeff]*/y;
const TAG_NAME = /(?:[\p{L}\p{N}\p{M}_$.:-]|\\u)+/uy;

/** After blanks and comments; the end of the text for a comment without an end. */
function afterBlanks(text: string, from: number): number {
  for (let i = from; ; ) {
    BLANKS.lastIndex = i;
    BLANKS.exec(text);
    i = BLANKS.lastIndex;
    const end = text.startsWith('/*', i) ? text.indexOf('*/', i + 2) + 2 : text.startsWith('//', i) ? indexOf(LINE_END, text, i) : i;
    if (end === i) return i;
    if (end < i) return text.length;
    i = end;
  }
}

/**
 * Whether an element of JSX may begin with the `<` before `from`: `>`, or a name and then what
 * no comparison has there (`f() < b && c`, `f() < b.c;`): another name, `/`, `>`, `{` or `<`.
 */
function mayBeTag(text: string, from: number): boolean {
  let i = afterBlanks(text, from);
  if (i >= text.length || text[i] === '>') return true;
  if (!/[\p{L}_$\\]|[\ud800-\udbff]/u.test(text[i] as string)) return false;
  for (;;) {
    TAG_NAME.lastIndex = i;
    if (!TAG_NAME.test(text)) return true;
    i = afterBlanks(text, TAG_NAME.lastIndex);
    if (i >= text.length) return true;
    // `<a . b>` is one name as well.
    if (text[i] !== '.' && text[i] !== ':') return /[\p{L}_$\\/>{<]|[\ud800-\udbff]/u.test(text[i] as string);
  }
}

/**
 * The comments of `text` in order, as `[start, end)`, up to the first place where it is
 * not certain what is one. Goes through the text once.
 */
export function* comments(text: string): Generator<[number, number]> {
  let i = text.startsWith('\ufeff') ? 1 : 0;
  if (text.startsWith('#!', i)) {
    if (!NODE_SCRIPT.test(text.slice(i, i + 300))) return;
    const next = afterUnclearLine(text, i);
    if (next === undefined) return;
    i = next;
  }
  /** From here on every character was understood; before it is a comment or an unclear line. */
  let clear = i;
  /** For each `${` that is open: how many braces are open inside it. */
  const depths: number[] = [];
  const lastTagEnd = text.lastIndexOf('>');
  for (;;) {
    const next = depths.length > 0 ? IN_TEMPLATE : OPENING;
    next.lastIndex = i;
    const at = next.exec(text);
    if (!at) return;
    const start = at.index;
    if (at[0] === '/' && (text[start + 1] === '/' || text[start + 1] === '*')) {
      const end = text[start + 1] === '/' ? indexOf(LINE_END, text, start) : text.indexOf('*/', start + 2) + 2;
      // A block comment without an end.
      if (end < start + 2) return;
      yield [start, end];
      i = clear = end;
    } else if (at[0] === '/') {
      const role = slashAt(text, start, clear);
      if (role === 'divides') {
        i = start + 1;
        continue;
      }
      const end = role === 'opens' ? afterRegExp(text, start) : depths.length > 0 ? undefined : afterUnclearLine(text, start);
      if (end === undefined) return;
      i = end;
      if (role === undefined) clear = end;
    } else if (at[0] === '<' || at[0] === '<<') {
      // Bun reads JSX in a .js file, and the text of an element can hold anything. JavaScript
      // has no `<` where a value begins. After `)` it nearly always compares, so that one passes,
      // unless it looks like a tag: `if (x) <b>`.
      const isAfterParen = /\)[ \t]{0,20}$/.test(text.slice(Math.max(clear, start - 21), start));
      if (slashAt(text, start, clear) !== 'divides' && !(isAfterParen && !(start < lastTagEnd && mayBeTag(text, start + 1)))) return;
      i = start + at[0].length;
    } else if (at[0] === '{') {
      depths.push((depths.pop() as number) + 1);
      i = start + 1;
    } else if (at[0] === '}' && depths.at(-1) !== 0) {
      depths.push((depths.pop() as number) - 1);
      i = start + 1;
    } else if (at[0] === '`' || at[0] === '}') {
      // A template begins, or goes on after what it had in `${...}`.
      if (at[0] === '}') depths.pop();
      const end = afterTemplateText(text, start + 1);
      if (end === undefined) return;
      if (text[end - 1] === '{') depths.push(0);
      i = end;
    } else {
      // `<!--` and `-->` are comments too, but only in some places.
      const end = at[0].length > 1 ? undefined : afterString(text, start);
      if (end === undefined) return;
      i = end;
    }
  }
}

/** What the `/` at `start` does, by what stands before it; undefined when that does not tell. */
function slashAt(text: string, start: number, clear: number): 'divides' | 'opens' | undefined {
  let i = start - 1;
  while (i >= clear && start - i < 200 && (text[i] === ' ' || text[i] === '\n' || text[i] === '\r' || text[i] === '\t')) i--;
  if (i < clear) return undefined;
  const c = text[i] as string;
  if (BEFORE_VALUE.test(c)) return 'opens';
  const word = /[\w$]{1,40}$/.exec(text.slice(Math.max(clear, i - 39), i + 1))?.[0];
  if (word !== undefined && VALUE_FOLLOWS.test(word) && isKeyword(text, i - word.length, clear)) return 'opens';
  // After a line break a new statement may begin: `let x`, `import 'y'`, `break z`.
  if (/[\r\n]/.test(text.slice(i, start))) return undefined;
  if (c === ']' || c === '"' || c === "'" || c === '`') return 'divides';
  // A longer name, one with other letters or an escape in it, or a private one: not looked at.
  if (word === undefined || KEYWORD.test(word)) return undefined;
  const before = i - word.length;
  return before < clear || /[\s=(,[{:;!&|?~*%^<>+.}\])-]/.test(text[before] as string) ? 'divides' : undefined;
}

/**
 * Whether the word after `before` is one of the language: `x.return`, `x. return`, `x.#return`
 * and a longer name are not. Undecided, so false, when a comment or an unclear line is in between,
 * and right after a `}`, which may be the end of an escape in a name (`\u{61}in`).
 */
function isKeyword(text: string, before: number, clear: number): boolean {
  let i = before;
  while (i >= clear && before - i < 200 && (text[i] === ' ' || text[i] === '\n' || text[i] === '\r' || text[i] === '\t')) i--;
  if (i < clear || (i === before && text[i] === '}')) return false;
  return /[=(,[{:;!&|?~*%^<>+}\])-]/.test(text[i] as string) || (i < before && /[\w$"'`]/.test(text[i] as string));
}

/** Past the regular expression that opens at `start`; undefined when its line has no end of it. */
function afterRegExp(text: string, start: number): number | undefined {
  let inClass = false;
  for (let i = start + 1; i < text.length; i++) {
    const c = text[i];
    if (c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029') return undefined;
    if (c === '\\') {
      if (/[\r\n\u2028\u2029]/.test(text[i + 1] ?? '\n')) return undefined;
      i++;
    } else if (c === '[') inClass = true;
    else if (c === ']') inClass = false;
    else if (c === '/' && !inClass) return i + 1;
  }
  return undefined;
}

/**
 * A `/` divides or opens a regular expression, which may contain quotes and what looks
 * like a comment. Neither reaches past the line, so all of that line is code and the next
 * one is certain again, unless something on this line could go on there.
 */
function afterUnclearLine(text: string, from: number): number | undefined {
  const end = indexOf(HARD_LINE_END, text, from);
  const line = text.slice(from, end);
  return line.includes('`') || line.includes('/*') || line.endsWith('\\') ? undefined : end;
}

/** Past the string that opens at `start`; undefined for one with no end. */
function afterString(text: string, start: number): number | undefined {
  for (let i = start + 1; i < text.length; i++) {
    const c = text[i];
    if (c === text[start]) return i + 1;
    if (c === '\\') i++;
    else if (c === '\n' || c === '\r') return undefined;
  }
  return undefined;
}

/** Past the text of a template: its end, or the next `${`. */
function afterTemplateText(text: string, from: number): number | undefined {
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (c === '`') return i + 1;
    if (c === '\\') i++;
    else if (c === '$' && text[i + 1] === '{') return i + 2;
  }
  return undefined;
}

function indexOf(pattern: RegExp, text: string, from: number): number {
  pattern.lastIndex = from;
  return pattern.exec(text)?.index ?? text.length;
}
