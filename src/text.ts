/**
 * C0 and C1 control characters (terminal escape sequences start with one), plus the
 * zero-width, invisible and bidi characters that make text read differently than it is
 * (U+200B-U+200F, U+202A-U+202E, U+2060-U+2069).
 */
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069]/g;

/**
 * Make text from outside (a lockfile, the registry, an advisory) safe to print: unsafe
 * characters become spaces, whitespace collapses, and with `max` it is shortened to at
 * most that many characters.
 */
export function clean(text: string, max?: number): string {
  // Credentials first: cut in the middle, they no longer look like any.
  const out = withoutCredentials(text).replace(UNSAFE, ' ').replace(/\s+/g, ' ').trim();
  return max !== undefined && out.length > max ? `${out.slice(0, Math.max(0, max - 3))}...` : out;
}

/** What stands before the `@` of a URL's host, as far as it can be told in running text. */
const USER_INFO = /(:\/\/)((?:[^\s"<>/?#@]+@)+)/g;
/** The same when the whole text is a URL, or a `name@URL`: then any character may be part of it. */
const USER_INFO_OF_ONE = /^((?:[^\s/:]+\/)?(?:[^\s/:]+@)?[a-z][a-z0-9+.-]*:\/\/)([^/?#\n]*@)/i;
/** The same in a URL that is encoded inside another, as Yarn 2+ writes `__archiveUrl`. */
const ENCODED_USER_INFO = /(%3A%2F%2F)((?:(?:[^\s"<>/?#@%]|%(?!2F|3F|23|40)[0-9A-F]{2})+%40)+)/gi;

/**
 * Text without the `user:password@` of its URLs, whatever their scheme; a bare `git@` stays.
 * For output, never for a file that is still to be parsed: two keys could become one, and
 * hide a package. A single URL goes through `withoutUserInfo` (lockfile/spec.ts), which knows
 * where it begins and ends, and does not change what it points to.
 */
export function withoutCredentials(text: string): string {
  const cut = (all: string, start: string, user: string) => (user === 'git@' ? all : start);
  return text
    .replace(USER_INFO_OF_ONE, cut)
    .replace(USER_INFO, cut)
    .replace(ENCODED_USER_INFO, (all, start: string, user: string) => (user === 'git%40' ? all : start));
}

/**
 * Text for a log that a CI runner reads for commands: `::stop-commands::x` at the start of a line,
 * after spaces too, and `##[add-mask]x` (GitHub), `##vso[task.setvariable ...]x` (Azure Pipelines)
 * or `##teamcity[...]` anywhere in one. A space takes the meaning away and leaves it readable.
 */
export function withoutCommands(text: string): string {
  return text.replace(/(##\w*)\[/g, '$1 [').replace(/(^|[\r\n])((?:[^\S\r\n]|\u0085)*):(?=:)/g, '$1$2: ');
}

/**
 * The same for JSON, which keeps its values: `##` can only be followed by `[` inside a string. What
 * `clean` replaces is written as an escape too, since JSON itself leaves most of it as it is.
 */
export function jsonWithoutCommands(json: string): string {
  return json
    .replace(/(##\w*)\[/g, '$1\\u005b')
    .replace(UNSAFE, (c) => (c === '\n' ? c : `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`));
}

/** Whether `clean` would replace a character of the text. */
export function isUnsafe(text: string): boolean {
  return text.search(UNSAFE) !== -1;
}

/** What JSON.parse complains about, without the piece of the file that Node quotes. */
export function jsonProblem(err: unknown): string {
  const message = (err as Error).message.replace(/, (?:\.\.\.)?".*"(?:\.\.\.)? is not valid JSON$/s, '');
  return message.includes('"') ? 'cannot be parsed' : clean(message);
}

/** Quote one argument for a POSIX shell; names and paths come from outside. */
export function shellQuote(arg: string): string {
  const text = clean(arg);
  return /^[A-Za-z0-9._~:/@%+=-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`;
}

/**
 * The name in the repository of a lockfile that was read from GitHub, for which a report has the
 * page of that commit: `https://github.com/o/r/blob/<commit>/yarn.lock`. Undefined for a path.
 */
export function nameOnGithub(lockfile: string): { file: string; commit: string } | undefined {
  const m = /^https:\/\/github\.com\/[^/]+\/[^/]+\/blob\/([0-9a-f]+)\/(.+)$/.exec(lockfile);
  return m === null ? undefined : { commit: m[1] as string, file: decodeURIComponent(m[2] as string) };
}

/** Without these characters at the end. A pattern with `+$` tries again at each of them, everywhere in the text. */
export function withoutEnd(text: string, chars: string): string {
  let end = text.length;
  while (end > 0 && chars.includes(text[end - 1] as string)) end--;
  return text.slice(0, end);
}

/**
 * A name as file systems compare it that ignore case: those of Windows and macOS, where
 * `require('./x')` finds `X.JS`. Composed and decomposed accents are one name on macOS.
 */
export function foldName(path: string): string {
  if (/^[\x20-\x7e]*$/.test(path)) return path.toLowerCase();
  // Upper case as well: some letters share only that, like the long s.
  return path.normalize('NFC').toLowerCase().toUpperCase().toLowerCase().normalize('NFC');
}

/** What a shell drops from inside a word: quotes, backslashes with the line break they join, and the `^` of cmd. */
const QUOTING = /\\\r?\n|[\\'"^]/g;
/** The same where the line ends all the same: after a backslash that another one escapes, and in a comment. */
const QUOTING_IN_LINES = /[\\'"^]/g;

/** A command as it reads without its quotes: `cu"r"l` is `curl`. For rules that look for names, not for running. */
export function withoutQuotes(command: string, joinsLines = true): string {
  return command.replace(joinsLines ? QUOTING : QUOTING_IN_LINES, '');
}

/** Where the character at `index` of `withoutQuotes(command, joinsLines)` stands in `command`. */
export function placeWithQuotes(command: string, index: number, joinsLines = true): number {
  let place = index;
  for (const m of command.matchAll(joinsLines ? QUOTING : QUOTING_IN_LINES)) {
    if (m.index > place) break;
    place += m[0].length;
  }
  return place;
}
