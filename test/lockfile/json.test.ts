import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseJson } from '../../src/lockfile/json.ts';

describe('parseJson', () => {
  it('reads JSON with a comma after the last entry, numbers as text', () => {
    const text = '\n{\n\t"a": {"b": [true, false, null, "x\\u0041\\n",],},\n\t"n": -1.5e3, "e": {}, "l": []\n}\n';
    assert.deepEqual(parseJson(text), { a: { b: [true, false, null, 'xA\n'] }, n: '-1.5e3', e: {}, l: [] });
  });

  it('refuses what pnpm refuses, and what would hide an entry', () => {
    const bad: Array<[string, string, RegExp]> = [
      ['a duplicate key', '{\n"a": 1,\n"a": 2}', /x\.yaml: line 3: duplicate key "a"/],
      ['a duplicate key in another spelling', '{"a": 1, "\\u0061": 2}', /duplicate key "a"/],
      ['a key that sets the prototype', '{"__proto__": {}}', /unexpected key "__proto__"/],
      ['two commas', '{"a": 1,,}', /expected a string/],
      ['a comma alone', '[,]', /expected a JSON value/],
      ['no comma', '{"a": 1 "b": 2}', /expected "," or "}"/],
      ['no colon', '{"a" 1}', /expected ":" after "a"/],
      ['a comment', '{"a": 1 // b\n}', /expected "," or "}"/],
      ['a plain key', '{a: 1}', /expected a string/],
      ['a single-quoted string', "{'a': 1}", /expected a string/],
      ['a line break in a string', '{"a": "b\nc"}', /expected a string/],
      ['an unknown escape', '{"a": "\\x41"}', /expected a string/],
      ['half of a surrogate pair', '{"a": "\\ud800"}', /not valid Unicode/],
      ['a word', '{"a": nullx}', /expected a JSON value/],
      ['a number with a leading zero', '[012]', /expected a JSON value/],
      ['an unclosed object', '{"a": 1', /expected "," or "}"/],
      ['nothing after a key', '{"a":', /ends too early/],
      ['text after the end', '{} {}', /text after the end/],
      ['deep nesting', '['.repeat(100_000), /nested too deeply/],
    ];
    for (const [label, text, error] of bad) {
      assert.throws(() => parseJson(text, 'x.yaml'), (err) => err instanceof InputError && error.test(err.message), label);
    }
  });

  it('reads a very long string', () => {
    const long = 'a'.repeat(5_000_000);
    assert.equal(parseJson(`"${long}"`), long);
    assert.equal((parseJson(`"${'\\n'.repeat(200_000)}"`) as string).length, 200_000);
  });

  it('refuses a very long string without an end at once', () => {
    // With a pattern that can split the text in several ways, 40 characters take hours.
    for (const text of ['"' + 'a'.repeat(100_000), `{"a": "${'a'.repeat(100_000)}\n"}`, '"' + 'a\\n'.repeat(100_000)]) {
      assert.throws(() => parseJson(text), /expected a string/);
    }
  });
});
