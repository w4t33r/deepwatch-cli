import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { withoutUserInfo } from '../../src/lockfile/spec.ts';

describe('withoutUserInfo', () => {
  it('drops user and password, whatever the scheme and the characters', () => {
    for (const user of ['u:p', 't0ken', 'u:a(', 'u:a,b', "u:a'", 'u:a^', 'u:a|', 'u:a[', 'u:ä', 'u:a%28', 'u:a@b', 'u:a"', 'u:a b', 'u:{a}']) {
      for (const scheme of ['https', 'http', 'git+https', 'git+ssh', 'ssh', 'git']) {
        assert.equal(withoutUserInfo(`${scheme}://${user}@h.example/o/r.git#c`), `${scheme}://h.example/o/r.git#c`, `${scheme} ${user}`);
      }
    }
    assert.equal(withoutUserInfo('ssh://t0ken@github.com:o/r.git'), 'ssh://git@github.com:o/r.git');
    assert.equal(withoutUserInfo('https:/u:p@h.example/x'), 'https:/h.example/x');
  });

  it('leaves the rest alone', () => {
    for (const url of [
      'https://h.example/@s/x/-/x-1.0.0.tgz', 'git+ssh://git@github.com/o/r.git#c', 'ssh://git@github.com:o/r.git',
      'git@github.com:o/r.git', 'github:o/r', 'file:../a.tgz', '../a@b',
    ]) assert.equal(withoutUserInfo(url), url);
  });

  it('keeps the white space around a URL, and points where the URL did with some inside', () => {
    assert.equal(withoutUserInfo(' https://u:p@h.example/x '), ' https://h.example/x ');
    assert.equal(withoutUserInfo('\nssh://t0ken@github.com:o/r.git'), '\nssh://git@github.com:o/r.git');
    assert.equal(withoutUserInfo(' https://a.example:p\\@registry.npmjs.org/x'), ' https://[hidden]');
    assert.equal(withoutUserInfo('ht\ttps://u:p@h.example/x'), ' https://h.example/x', 'still not as usual');
  });

  it('never makes a URL point somewhere else', () => {
    assert.equal(new URL(withoutUserInfo('https://a.example\\@registry.npmjs.org/x/-/x-1.0.0.tgz')).host, 'a.example');
    for (const url of ['https://a.example:p\\@registry.npmjs.org/x', 'git+https://a.example\\@github.com/o/r.git']) {
      assert.match(withoutUserInfo(url), /^(?:git\+)?https:\/\/\[hidden\]$/);
    }
  });
});
