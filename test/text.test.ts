import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { clean, jsonProblem, jsonWithoutCommands, withoutCommands, withoutCredentials } from '../src/text.ts';

describe('clean', () => {
  it('turns terminal escapes and control characters into spaces', () => {
    assert.equal(clean('\u001b[31mred\u001b[0m\u0007 \u009b2J'), '[31mred [0m 2J');
  });

  it('drops bidi and zero-width characters that make text read differently', () => {
    // "Trojan Source": U+202E reverses what follows on screen.
    assert.equal(clean('lo\u200bdash \u202Eevil\u202C \u2066x\u2069'), 'lo dash evil x');
  });

  it('collapses whitespace and shortens to max', () => {
    assert.equal(clean('  a \n\t b  '), 'a b');
    assert.equal(clean('a'.repeat(10), 6), 'aaa...');
    assert.equal(clean('short', 6), 'short');
    assert.equal(clean('https://user:s3cret@h.example/a', 16), 'https://h.exa...', 'no half of a password');
  });
});

describe('withoutCredentials', () => {
  it('drops user and password of URLs, also encoded ones, and keeps what they fetch', () => {
    const cases: Array<[string, string]> = [
      ['x@https://u:p@h.example/a.tgz#c', 'x@https://h.example/a.tgz#c'],
      ['git+https://t0ken@h.example/o/r.git', 'git+https://h.example/o/r.git'],
      ['https://u%40corp:p@h.example/ http://a@b@h.example/', 'https://h.example/ http://h.example/'],
      ['see ssh://u:p@h.example/r and git://t0ken@h.example/r', 'see ssh://h.example/r and git://h.example/r'],
      [`(https://u:a(,'^|[{\\ä@h.example/)`, '(https://h.example/)'],
      ['x@https://u:a " b@h.example/r', 'x@https://h.example/r'],
      ['::__archiveUrl=https%3A%2F%2Fu%3Ap%40h.example%2Fa.tgz', '::__archiveUrl=https%3A%2F%2Fh.example%2Fa.tgz'],
    ];
    for (const [text, want] of cases) assert.equal(withoutCredentials(text), want);
  });

  it('leaves everything else alone', () => {
    for (const text of [
      'https://h.example/@scope/a@1.0.0', 'https://h.example:8080/a', 'git+ssh://git@github.com/o/r.git', 'see https://h.example or a@b',
      'https%3A%2F%2Fh.example%2F%40scope%2Fa', '"https://h.example", "a@1.0.0"', '@s/a@1.0.0',
    ]) assert.equal(withoutCredentials(text), text);
  });

  it('takes linear time on hostile text', () => {
    const start = performance.now();
    for (const part of ['https://', 'https://a', 'a:', '%3A', 'https%3A%2F%2F', 'https://a@']) withoutCredentials(`https://${part.repeat(200_000)}`);
    assert.ok(performance.now() - start < 2000);
  });
});

describe('withoutCommands', () => {
  it('takes the meaning from what a CI runner reads as a command', () => {
    const cases: Array<[string, string]> = [
      ['a ##[stop-commands]x', 'a ## [stop-commands]x'],
      ['why ##vso[task.setvariable variable=A]x', 'why ##vso [task.setvariable variable=A]x'],
      ['##teamcity[buildStatus]', '##teamcity [buildStatus]'],
      ['###[add-mask]x', '### [add-mask]x'],
      ['::stop-commands::x', ': :stop-commands::x'],
      ['one\n  \u0085\u00a0::error::x\r::notice::y', 'one\n  \u0085\u00a0: :error::x\r: :notice::y'],
    ];
    for (const [text, safe] of cases) {
      assert.equal(withoutCommands(text), safe);
      assert.equal(withoutCommands(safe), safe);
    }
  });

  it('leaves other text alone', () => {
    for (const text of ['## a [link]', '# [x]', 'a ::b:: c', 'a::b', ':', 'arr[0]', '[##]']) assert.equal(withoutCommands(text), text);
  });

  it('keeps the values of JSON', () => {
    const value = { a: ['##[stop-commands]x', '::error::y'], '##vso[task.complete]': '\\##[' };
    const json = jsonWithoutCommands(JSON.stringify(value, null, 2));
    assert.doesNotMatch(json, /##\w*\[/);
    assert.deepEqual(JSON.parse(json), value);
  });

  it('writes the characters of JSON that a terminal acts on as escapes, with the same value', () => {
    const value = { 'k\u009b': ['a\u001b[31m', '\u009b31m', '\u007f', '\u202eevil\u202c', '\u200bx\u2066', '\\\u009b', 'é ü 漢 😀', 'two\nlines'] };
    const json = jsonWithoutCommands(JSON.stringify(value, null, 2));
    assert.doesNotMatch(json, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069]/);
    assert.ok(json.includes('é ü 漢 😀'));
    assert.deepEqual(JSON.parse(json), value);
  });

  it('stays quick on long input', () => {
    const before = process.cpuUsage().user;
    for (const text of ['##'.repeat(5e5), `##${'a'.repeat(1e6)}`, ' '.repeat(1e6), '\n '.repeat(5e5), ':'.repeat(1e6)]) withoutCommands(text);
    assert.ok(process.cpuUsage().user - before < 2e6);
  });
});

describe('jsonProblem', () => {
  it('says what is wrong without quoting the file', () => {
    for (const text of ['{"a": s3cret}', 's3cret', '{"a": "s3cret', '{"s3cret" 1}', `{"a": ${'1,'.repeat(50)} s3cret "x"}`]) {
      let said = '';
      try {
        JSON.parse(text);
      } catch (err) {
        said = jsonProblem(err);
      }
      assert.notEqual(said, '');
      assert.doesNotMatch(said, /s3cret/);
    }
  });
});
