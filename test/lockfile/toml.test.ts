import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseToml, type TomlValue } from '../../src/lockfile/toml.ts';

const plain = (v: TomlValue): unknown =>
  v instanceof Map ? Object.fromEntries([...v].map(([k, x]) => [k, plain(x)])) : Array.isArray(v) ? v.map(plain) : v;
const read = (text: string) => plain(parseToml(text));

describe('parseToml', () => {
  it('reads tables, dotted keys, inline tables and arrays', () => {
    assert.deepEqual(
      read(`# settings\r\ntop = true\r\n[ install . "scopes" ]\nmyorg = { url = "https://a.test/", token = '$T' } # why\na.b = 'c'\n[install]\nregistry = "https://b.test"\n[[x]]\nn = [1, 2.5, # two\n  [ "a", ], 1979-05-27T07:32:00Z,\n]\n[[x]]\n[x.y]\nz = 0x1F\n`),
      {
        top: true,
        install: { scopes: { myorg: { url: 'https://a.test/', token: '$T' }, a: { b: 'c' } }, registry: 'https://b.test' },
        x: [{ n: [null, null, ['a'], null] }, { y: { z: null } }],
      },
    );
    assert.deepEqual(read(''), {});
    assert.deepEqual(read('\uFEFFa = false'), { a: false });
  });

  it('reads an inline table over several lines', () => {
    assert.deepEqual(read('a = {\n  b = true, # why\n  c.d = "x",\n}\ne = {}'), { a: { b: true, c: { d: 'x' } }, e: {} });
  });

  it('reads every kind of string', () => {
    assert.deepEqual(read('"\\u0072eg" = "\\U0001F600\\t\\"#"\nl = \'C:\\x\'\nm = """\none \\\n   two "quoted" """"\nr = \'\'\'\n\\d\'\'\'\''), {
      reg: '\u{1F600}\t"#',
      l: 'C:\\x',
      m: 'one two "quoted" "',
      r: "\\d'",
    });
  });

  it('refuses what it cannot read for sure, with the line and not its text', () => {
    for (const text of [
      'a = 1\na = 2', '[a]\n[a]', '[a]\nb = 1\n[a.b]', 'a = {b = 1}\n[a.c]', '[a.b]\n[a]\nb.c = 1', '[a]\nb.c = 1\n[a.b]', '[[a]]\n[a]', 'a = []\n[[a]]',
      'a', 'a =', 'a = yes', 'a = "x', 'a = "x\ny"', "a = 'x", 'a = """x', 'a = "\\q"', 'a = "\\ud800"', '[a', '[[a]', 'a = [1 2]', 'a = {,}', 'a = {b = 1 c = 2}',
      'a = 1 b = 2', 'a = "x" y', '= 1', 'a: "x"', 'a = 1\rb = 2', 'a = "\u0000"', 'a = "\ufffd"', `a = ${'['.repeat(60)}`,
    ]) {
      assert.throws(() => parseToml(text), InputError, JSON.stringify(text));
    }
    assert.throws(() => parseToml('ok = 1\ntoken = secret', 'bunfig.toml'), { message: 'bunfig.toml: line 2: expected a value' });
  });

  it('does not take a key for a property of objects', () => {
    assert.deepEqual([...parseToml('__proto__ = "x"\nconstructor = "y"')], [['__proto__', 'x'], ['constructor', 'y']]);
  });

  it('takes linear time on hostile text', () => {
    for (const unit of ['a.', '[', '"', "'", '\\', ' ', '#\n', '{a=', '1_', '"""\\\n', '[a]\n']) {
      const start = performance.now();
      try {
        parseToml(`a = 1\nb = ${unit.repeat(200_000)}`);
      } catch (err) {
        assert.ok(err instanceof InputError);
      }
      assert.ok(performance.now() - start < 3000, JSON.stringify(unit));
    }
  });
});
