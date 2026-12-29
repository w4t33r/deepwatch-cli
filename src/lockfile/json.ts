import { InputError } from '../errors.ts';
import type { YamlValue } from './yaml.ts';

/** Deeper nesting than any lockfile has, and the limit of pnpm's own reader. */
const MAX_DEPTH = 128;

/** Each character fits one place only: a string without an end must not take forever to refuse. */
const STRING = /"[^"\\\u0000-\u001f]*(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\u0000-\u001f]*)*"/y;
const LITERAL = /true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const SPACE = /[ \t\r\n]*/y;

/**
 * A strict parser for the JSON that pnpm 12 writes into `pnpm-lock.yaml`: JSON, plus a comma
 * after the last entry of an object or array. Values have the shape `parseYaml` gives (numbers
 * stay text). `JSON.parse` is not enough: of two entries with one key it silently keeps the
 * last, so a lockfile could show the scan another package than the one it installs.
 */
export function parseJson(source: string, what = 'JSON'): YamlValue {
  let at = 0;

  const fail = (message: string): never => {
    throw new InputError(`${what}: line ${source.slice(0, at).split('\n').length}: ${message}`);
  };
  const token = (pattern: RegExp): string | undefined => {
    pattern.lastIndex = at;
    const text = pattern.exec(source)?.[0];
    at += text?.length ?? 0;
    return text;
  };
  const next = (): string | undefined => {
    token(SPACE);
    return source[at];
  };
  const text = (): string => {
    const raw = token(STRING) ?? fail('expected a string in double quotes');
    const value = JSON.parse(raw) as string;
    return /\p{Surrogate}/u.test(value) ? fail('a string is not valid Unicode') : value;
  };

  /** Reads entries up to `close`; a comma may follow the last one, but not stand alone. */
  const entries = (close: string, one: () => void): void => {
    at++;
    while (next() !== close) {
      one();
      if (next() === ',') at++;
      else if (source[at] !== close) fail(`expected "," or "${close}"`);
    }
    at++;
  };

  const value = (depth: number): YamlValue => {
    const first = next();
    if (depth > MAX_DEPTH) fail('nested too deeply');
    if (first === '"') return text();
    if (first === '{') {
      const out: { [key: string]: YamlValue } = {};
      entries('}', () => {
        const key = text();
        if (Object.hasOwn(out, key)) fail(`duplicate key "${key}"`);
        if (key === '__proto__') fail('unexpected key "__proto__"');
        if (next() !== ':') fail(`expected ":" after "${key}"`);
        at++;
        out[key] = value(depth + 1);
      });
      return out;
    }
    if (first === '[') {
      const out: YamlValue[] = [];
      entries(']', () => out.push(value(depth + 1)));
      return out;
    }
    const literal = token(LITERAL);
    if (literal === undefined || /[\w.+-]/.test(source[at] ?? '')) {
      return fail(first === undefined ? 'the JSON ends too early' : 'expected a JSON value');
    }
    return literal === 'null' ? null : literal === 'true' ? true : literal === 'false' ? false : literal;
  };

  const result = value(0);
  if (next() !== undefined) fail('text after the end of the JSON');
  return result;
}
