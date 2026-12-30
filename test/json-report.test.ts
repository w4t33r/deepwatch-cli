import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

/**
 * Compares docs/json-report.md with the types of the JSON output. TypeScript 7 has no API
 * for this, so the types are read here: interfaces and the few kinds of type they use.
 * Anything else throws, so a new kind cannot pass unread.
 */
const root = fileURLToPath(new URL('..', import.meta.url));
const read = (path: string) => readFileSync(`${root}/${path}`, 'utf8').replaceAll('\r\n', '\n');
const doc = read('docs/json-report.md');

type Shape =
  | { kind: 'string' | 'number' | 'boolean' }
  | { kind: 'literals'; values: string[] }
  | { kind: 'map' }
  | { kind: 'array'; of: Shape }
  | { kind: 'object'; name?: string; fields: Field[] };
interface Field { name: string; optional: boolean; shape: Shape }

/** The files that hold the types of the output; a name must be in one of them only. */
const FILES = [
  'scan.ts', 'inspect.ts', 'score.ts', 'types.ts', 'tiers.ts', 'registry/registry.ts',
  'advisories/cvss.ts', 'advisories/types.ts', 'intel/enrich.ts', 'intel/kev.ts', 'intel/epss.ts',
];

/** Source of a declared type, without comments: what is between `{` and the closing `}`, or after `=`. */
function declaration(name: string): string {
  const found = FILES.flatMap((file) => {
    const text = read(`src/${file}`).replace(/\/\*[^]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    const m = new RegExp(`^export (?:interface ${name} (\\{[^]*?^\\})|type ${name} =([^;]*);)`, 'm').exec(text);
    return m ? [(m[1] ?? m[2]) as string] : [];
  });
  assert.equal(found.length, 1, `${name} is declared in ${found.length} of the files that this test reads`);
  return found[0] as string;
}

const known = new Map<string, Shape>();
function shapeOf(name: string): Shape {
  const seen = known.get(name);
  if (seen) return seen;
  const shape = parse(declaration(name));
  if (shape.kind === 'object') shape.name = name;
  known.set(name, shape);
  return shape;
}

function parse(source: string): Shape {
  const tokens = source.match(/'[^']*'|`[^`]*`|[A-Za-z_]\w*|\S/g) ?? [];
  let at = 0;
  const next = () => tokens[at++];
  const accept = (token: string) => tokens[at] === token && ++at > 0;
  const expect = (token: string) => assert.equal(next(), token, `in: ${source}`);

  function union(): Shape {
    accept('|');
    const parts = [one()];
    while (accept('|')) parts.push(one());
    if (parts.length === 1) return parts[0] as Shape;
    return { kind: 'literals', values: parts.flatMap((p) => (p.kind === 'literals' ? p.values : assert.fail(`a union of more than literals: ${source}`))) };
  }

  function one(): Shape {
    let shape = primary();
    while (accept('[')) {
      const key = next() as string;
      if (key === ']') {
        shape = { kind: 'array', of: shape };
        continue;
      }
      expect(']');
      const field = shape.kind === 'object' ? shape.fields.find((f) => `'${f.name}'` === key) : undefined;
      shape = field?.shape ?? assert.fail(`no field ${key}: ${source}`);
    }
    return shape;
  }

  function primary(): Shape {
    const token = next() ?? assert.fail(`ends too early: ${source}`);
    if (token === 'string' || token === 'number' || token === 'boolean') return { kind: token };
    if (token.startsWith("'")) return { kind: 'literals', values: [token.slice(1, -1)] };
    // `cvss:${number}` is written as `cvss:<n>`.
    if (token.startsWith('`')) return { kind: 'literals', values: [token.slice(1, -1).replace('${number}', '<n>')] };
    if (token === '{') return object();
    if (token === 'Array') {
      expect('<');
      const of = union();
      expect('>');
      return { kind: 'array', of };
    }
    if (token === 'Record') {
      for (const t of ['<', 'string', ',', 'string', '>']) expect(t);
      return { kind: 'map' };
    }
    assert.match(token, /^[A-Z]\w*$/, `a kind of type this test does not read: ${source}`);
    return shapeOf(token);
  }

  function object(): Shape {
    const fields: Field[] = [];
    while (!accept('}')) {
      const name = next() as string;
      assert.match(name, /^[A-Za-z]\w*$/, `a field this test does not read: ${source}`);
      const optional = accept('?');
      expect(':');
      fields.push({ name, optional, shape: union() });
      if (!accept(';')) assert.equal(tokens[at], '}', `after ${name} in: ${source}`);
    }
    return { kind: 'object', fields };
  }

  const shape = union();
  assert.equal(at, tokens.length, `not read to the end: ${source}`);
  return shape;
}

/** Types with a table of their own; the fields of all others stand where they are used. */
const TABLES: Record<string, string> = {
  Report: 'Report of a scan',
  Finding: 'Finding',
  RatedAdvisory: 'Advisory',
  Signal: 'Signal',
  Allowed: 'Allowed',
  Inspection: 'Report of inspect',
  ProvenanceSource: 'Build source',
};

interface Row { type: string; always: boolean; values: string[] }

/** The rows that the tables should have. A field in an optional object is not there `always` either. */
function expected(shape: Shape, path = '', always = true): Array<[string, Row]> {
  if (shape.kind !== 'object') assert.fail(`${path} is not an object`);
  return shape.fields.flatMap((f): Array<[string, Row]> => {
    const name = path + f.name;
    const there = always && !f.optional;
    const array = f.shape.kind === 'array';
    const inner = f.shape.kind === 'array' ? f.shape.of : f.shape;
    if (inner.kind === 'object') {
      if (inner.name === undefined || !(inner.name in TABLES)) return expected(inner, `${name}${array ? '[]' : ''}.`, there);
      const title = TABLES[inner.name] as string;
      const link = `[${title.toLowerCase()}](#${title.toLowerCase().replaceAll(' ', '-')})`;
      return [[name, { type: link + (array ? '[]' : ''), always: there, values: [] }]];
    }
    const type = inner.kind === 'literals' ? 'string' : inner.kind === 'map' ? 'object' : inner.kind;
    // The signal codes have tables of their own.
    const values = inner.kind === 'literals' && !inner.values.includes('fresh') ? inner.values : [];
    return [[name, { type: type + (array ? '[]' : ''), always: there, values }]];
  });
}

const section = (title: string) => new RegExp(`^#+ ${title}\\n([^]*?)(?=^#+ |(?![^]))`, 'm').exec(doc)?.[1] ?? assert.fail(`no section "${title}"`);
const rowsOf = (title: string) => [...section(title).matchAll(/^\| `([^`]+)` \| (.+?) \| (.+?) \| (.+) \|$/gm)]
  .map((m) => ({ name: m[1] as string, type: m[2] as string, when: m[3] as string, meaning: m[4] as string }));

/** What is wrong with a value of an example, by path. */
function misfits(value: unknown, shape: Shape, path: string): string[] {
  switch (shape.kind) {
    case 'literals':
      return shape.values.includes(value as string) ? [] : [`${path}: ${JSON.stringify(value)}`];
    case 'map':
      return Object.values(value as object).every((v) => typeof v === 'string') ? [] : [path];
    case 'array':
      return Array.isArray(value) ? value.flatMap((v, i) => misfits(v, shape.of, `${path}[${i}]`)) : [path];
    case 'object': {
      if (typeof value !== 'object' || value === null) return [path];
      const unknown = Object.keys(value).filter((k) => !shape.fields.some((f) => f.name === k)).map((k) => `${path}.${k}: no such field`);
      return [...unknown, ...shape.fields.flatMap((f) => {
        const v = (value as Record<string, unknown>)[f.name];
        if (v === undefined) return f.optional ? [] : [`${path}.${f.name}: missing`];
        return misfits(v, f.shape, `${path}.${f.name}`);
      })];
    }
    default:
      return typeof value === shape.kind ? [] : [path];
  }
}

describe('docs/json-report.md', () => {
  for (const [name, title] of Object.entries(TABLES)) {
    it(`has every field of ${name}, and none that is gone`, () => {
      const want = expected(shapeOf(name));
      const rows = rowsOf(title);
      assert.deepEqual(rows.map((r) => r.name).sort(), want.map(([field]) => field).sort());
      for (const [field, { type, always, values }] of want) {
        const row = rows.find((r) => r.name === field);
        assert.equal(row?.type, type, `type of ${name}.${field}`);
        // In an object that can be absent, a field may be `always` there with its object, but says so.
        if (always) assert.equal(row?.when, 'always', `${name}.${field} is always there`);
        else assert.notEqual(row?.when, 'always', `${name}.${field} can be absent`);
        assert.deepEqual(values.filter((v) => !row?.meaning.includes(`\`${v}\``)), [], `values of ${name}.${field}`);
      }
    });
  }

  it('has every signal code once', () => {
    const codes = shapeOf('SignalCode');
    const rows = [...section('Signal codes').matchAll(/^\| `([^`]+)` \|/gm)].map((m) => m[1] as string);
    assert.deepEqual(rows.sort(), codes.kind === 'literals' ? [...codes.values].sort() : []);
  });

  it('has examples that fit the types', () => {
    const examples = [...doc.matchAll(/^```json\n([^]*?)^```$/gm)].map((m) => JSON.parse(m[1] as string) as unknown);
    assert.equal(examples.length, 2);
    assert.deepEqual(misfits(examples[0], shapeOf('Report'), 'scan'), []);
    assert.deepEqual(misfits(examples[1], shapeOf('Inspection'), 'inspect'), []);
  });

  it('is read by a test that sees a difference', () => {
    const shape = parse("{ a: string; b?: { c: 'x' | 'y' }; d: Array<{ e: number }>; f: Record<string, string> }");
    assert.deepEqual(expected(shape), [
      ['a', { type: 'string', always: true, values: [] }],
      ['b.c', { type: 'string', always: false, values: ['x', 'y'] }],
      ['d[].e', { type: 'number', always: true, values: [] }],
      ['f', { type: 'object', always: true, values: [] }],
    ]);
    assert.deepEqual(misfits({ a: 1, b: { c: 'z' }, d: [{}], f: {}, g: 0 }, shape, 'v'), [
      'v.g: no such field', 'v.a', 'v.b.c: "z"', 'v.d[0].e: missing',
    ]);
    assert.throws(() => parse('{ a: string | number }'), /more than literals/);
    assert.throws(() => parse('{ a: [string] }'), /does not read/);
  });
});
