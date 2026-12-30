import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { comments, outsideComments } from '../../src/content/comments.ts';
import { cpuTime } from '../helpers/cpu-time.ts';

const found = (text: string) => [...comments(text)].map(([a, b]) => text.slice(a, b));

describe('comments', () => {
  it('finds line and block comments, and none in strings', () => {
    assert.deepEqual(found(`a // b\n/* c\nd */ e /**/`), ['// b', '/* c\nd */', '/**/']);
    assert.deepEqual(found(`'// a' + "/* b" + \`// c\n/* d\` + 'it\\'s // e' // f`), ['// f']);
    assert.deepEqual(found(`\ufeff#!/usr/bin/env node\n// a`), ['// a']);
    assert.deepEqual(found(`#! /usr/local/bin/node --no-warnings\r\n// a`), ['// a']);
  });

  it('takes a line with a lone slash for code and goes on after it', () => {
    assert.deepEqual(found(`f() / it's / // a\n// b`), ['// b']);
    assert.deepEqual(found(`} / b // a\r\n/* b */`), ['/* b */']);
    // Another statement may begin on a new line, with a regular expression.
    assert.deepEqual(found(`let x\n/[/*]/.test(y)\n// b`), []);
  });

  it('knows a regular expression from a division where the text tells', () => {
    assert.deepEqual(found(`x = /[/*'"]\\/\`/g // a\nreturn_ / b // c`), ['// a', '// c']);
    assert.deepEqual(found("y.replace(/a/g, `$1`) // a\nn = z[0] / 'q'.length / 2 // b"), ['// a', '// b']);
  });

  it('knows that a value follows a word such as return, unless it is the name of a property', () => {
    for (const word of ['return', 'typeof', 'throw', 'a in', 'else', ';\n  void', 'case', 'return\n']) {
      assert.deepEqual(found(`{${word} /[\`'"/*]/.test(x) // a\n// b`), ['// a', '// b'], word);
    }
    // A division by a string. Read as a regular expression, `/'/` would leave a comment behind it.
    for (const name of ['x.return', 'x?.in', 'x. return', 'x.\n return', 'x.#in', 'x./**/return', 'x.// c\nreturn', 'é_return', '\\u0061return', '\\u{61}return', '\\u{61}in']) {
      assert.ok(!found(`y = ${name} /'/ // a'`).includes("// a'"), name);
    }
  });

  it('does not take code for a comment after a name that ends in a word such as in', () => {
    const text = "x = \\u{61}in / 1; x = '//*'; hit = 1; x = '*/';";
    assert.ok(!found(text).some((c) => c.includes('hit')));
    assert.deepEqual(found('if (a) {}\nreturn /[/*]/.test(b) // a'), ['// a']);
  });

  it('takes from for a name', () => {
    assert.deepEqual(found('n = from / 2 + `a` // a\nfor (; from <= to;) x() // b'), ['// a', '// b']);
    assert.deepEqual(found('let from\n/[`/*]/.test(y)\n// b'), []);
  });

  it('follows templates and what they hold', () => {
    assert.deepEqual(found("`a // ${ { b: `/* ${c} */`, d: '}' }.b /* e */ } // f` // g"), ['/* e */', '// g']);
    assert.deepEqual(found("`${ f() / 2 }` // a"), [], 'a division or not');
  });

  it('stops at what may be an element of JSX, not at a comparison', () => {
    assert.deepEqual(found(`if (a < b && f() <c && 1<<2 <= d[0] <e) x() // a`), ['// a']);
    assert.deepEqual(found('if (f() < b) x() // a\n"</p>"'), ['// a']);
    for (const code of ['if (f() <b) x()', 'f() < b.c;', 'f() < b - 1 >c', 'f() < 5 / 2', 'f() < (b) >c']) assert.deepEqual(found(`${code} // a\n">"`), ['// a'], code);
    for (const tag of ['<b>', '< b>', '<\tb x="1">', '<\nb/>', '</**/b>', '<//\nb>', '< >', '<\ufeffb>', '<a . b>', '<a:b {...c}>', '<b<c>>', '<\\u0061>', '<\u{20000}>'])
      assert.deepEqual(found(`if (x) ${tag}// a\n< /b>`), [], tag);
    for (const code of ['x = <p>/*</p>', 'return <p>/*</p>', '() => <>/*</>', '{}\n<p>/*</p>', '`${<p>/*</p>}`']) assert.deepEqual(found(`${code}\ny // */`), [], code);
  });

  it('stops where it cannot be sure', () => {
    const uncertain = [
      '`${`', 'f() /[/*]/', '} /`/', `f() / 'a\\`, 'x = /a', `'a`, `"a\nb"`, '`a', '/* a', '<!-- a', 'x --> 0',
      '#!/bin/sh', '#!/usr/bin/env python\n', '#!/usr/bin/env nodeless\n', '#!/usr/bin/env node /*',
    ];
    for (const code of uncertain) assert.deepEqual(found(`${code}\n// b`), [], code);
  });

  it('counts a match that a comment does not hold whole', () => {
    assert.equal(outsideComments(/a\s*b/, '// a\nb'), 3);
    assert.equal(outsideComments(/a\s*b/, '// a b\n'), undefined);
    assert.equal(outsideComments(/a/g, '/* a */ // a\na'), 13);
  });

  it('reads the text once', () => {
    const n = 300_000;
    const started = cpuTime();
    for (const piece of ['// a\n', '/* a */', '/ a\n', `'b'`, '\\', '/', '`b`', '/*', '"', "'\\'"]) outsideComments(/a|zz/, piece.repeat(n));
    assert.ok(cpuTime() - started < 5000);
  });
});
