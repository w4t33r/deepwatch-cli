import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { findLines } from '../../src/lockfile/locate.ts';

/** The line of one place. */
const lineOf = (text: string) => (path: string, urls: string[] = []) => findLines(text, [{ path, urls }])[0];

describe('findLines', () => {
  it('finds an npm entry by its install path, and a lockfile URL on its own line', () => {
    const text = [
      '{',
      '  "packages": {',
      '    "": { "dependencies": { "a": "^1.0.0" } },',
      '    "node_modules/ab": {',
      '      "version": "1.0.0"',
      '    },',
      '    "node_modules/a": {',
      '      "version": "1.0.0",',
      '      "resolved": "https://registry.npmjs.org/@evil/a/-/a-1.0.0.tgz"',
      '    }',
      '  }',
      '}',
    ].join('\n');
    const line = lineOf(text);
    assert.equal(line('node_modules/a'), 7);
    assert.equal(line('node_modules/a', ['registry.npmjs.org/@evil/a/-/a-1.0.0.tgz']), 9);
    assert.equal(line('node_modules/a', ['not/in/the/file']), 7);
    assert.equal(line('node_modules/missing'), undefined);
  });

  it('matches a pnpm key as a whole word, in the packages section first', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      a:',
      '        version: 1.0.0',
      'packages:',
      '  ba@1.0.0:',
      '    resolution: {integrity: sha512-x}',
      '  a@1.0.0:',
      '    resolution: {integrity: sha512-y}',
    ].join('\n');
    assert.equal(lineOf(text)('a@1.0.0'), 10);
  });

  it('finds a Yarn 1 entry by the first spec of its header, quoted or not', () => {
    const text = [
      '# yarn lockfile v1',
      '',
      '"@s/a@^1.0.0", "@s/a@^1.1.0":',
      '  version "1.1.0"',
      '',
      'b@^2.0.0, b@^2.1.0:',
      '  version "2.1.0"',
    ].join('\n');
    const line = lineOf(text);
    assert.equal(line('@s/a@^1.0.0, @s/a@^1.1.0'), 3);
    assert.equal(line('b@^2.0.0, b@^2.1.0'), 6);
  });

  it('finds a bun.lock entry in packages, not the same name among the workspace dependencies', () => {
    const text = [
      '{',
      '  "workspaces": { "": { "dependencies": { "a": "^1.0.0" } } },',
      '  "packages": {',
      '    "a": ["a@1.0.0", "", {}, "sha512-x"],',
      '  }',
      '}',
    ].join('\n');
    assert.equal(lineOf(text)('a'), 4);
  });

  it('finds many at once, also where one is a part or the end of another', () => {
    const text = ['packages:', '  ba@1.0.0: x/a@1.0.0', '  a@1.0.0:', '    url: "https://x.example/a@1.0.0"', '  "@s/a@1.0.0":', ''].join('\n');
    const paths = ['a@1.0.0', 'ba@1.0.0', '@s/a@1.0.0', 's/a@1.0.0', 'url', ''];
    assert.deepEqual(findLines(text, [...paths.map((path) => ({ path })), { path: 'a@1.0.0', urls: ['none', 'x.example/a@1'] }, {}]), [3, 2, 5, undefined, 4, undefined, 4, undefined]);
  });
});
