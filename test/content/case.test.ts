import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import { analyzeContents } from '../../src/content/analyze.ts';
import { checkContents, type ContentTarget } from '../../src/content/check.ts';
import { installCode } from '../../src/content/install-code.ts';
import { isCode, loadedCode } from '../../src/content/loaded.ts';
import { foldName, type Contents } from '../../src/content/modules.ts';
import { holdsNameOnly } from '../../src/content/name-only.ts';
import { readTar } from '../../src/content/tar.ts';
import type { Signal } from '../../src/types.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';
import { tgz } from '../helpers/tarball.ts';

const NPM = 'https://registry.npmjs.org';
const pack = (doc: object, files: Record<string, string> = {}): Record<string, string> => ({
  'package.json': JSON.stringify({ name: 'lib', ...doc }),
  ...files,
});
const contents = (files: Record<string, string>): Contents => ({
  version: '1.0.1',
  files: new Map(Object.entries(files).map(([k, v]) => [k, Buffer.from(v)])),
});
/** The files that run at install; the command itself is a source as well. */
const installed = (files: Record<string, string>) =>
  installCode(contents(files)).sources.map((s) => s.name).filter((name) => !name.endsWith('(command)')).sort();
const loaded = (files: Record<string, string>) => [...loadedCode(contents(files)).files].sort();
const hook = (postinstall: string) => ({ scripts: { postinstall } });
/** Reads a file with credentials, which the rules know. */
const READS = `require('fs').readFileSync(home + '/.npmrc')`;

/** The signals of 1.0.1 with these files, after a plain 1.0.0. */
async function check(files: Record<string, string>): Promise<Signal[]> {
  const cacheDir = await mkdtemp(join(tmpdir(), 'deepwatch-case-'));
  const { fetch } = fakeFetch(({ url }) => {
    if (url === `${NPM}/lib`) return { body: { versions: { '1.0.0': {}, '1.0.1': {} } } };
    return { bytes: tgz(url.endsWith('1.0.1.tgz') ? files : pack({}, { 'index.js': '1' })) };
  });
  const version = (v: string) => ({ version: v, hasInstallScript: true, provenance: false });
  const tarball = `${NPM}/lib/-/lib-1.0.1.tgz`;
  const target: ContentTarget = {
    pkg: {
      name: 'lib', version: '1.0.1', source: 'registry', paths: ['node_modules/lib'],
      dev: false, optional: false, hasInstallScript: true, resolved: tarball,
    },
    tarball,
    facts: { current: version('1.0.1'), previous: version('1.0.0') },
  };
  try {
    const { signals } = await checkContents([target], { cacheDir, http: { fetch, attempts: 1, backoffMs: 0 } });
    return [...signals.values()].flat();
  } finally {
    await rm(cacheDir, { recursive: true, force: true });
  }
}

describe('foldName', () => {
  it('makes one name of what Windows or macOS takes for one', () => {
    const same = [
      ['Lib/Index.JS', 'lib/index.js'],
      ['caf\u00e9.js', 'cafe\u0301.js'],
      ['CAF\u00c9.js', 'cafe\u0301.js'],
      ['pac\u212aage.json', 'package.json'],
      ['\u017fetup.js', 'setup.js'],
    ] as const;
    for (const [a, b] of same) assert.equal(foldName(a), foldName(b), a);
    assert.notEqual(foldName('a.js'), foldName('b.js'));
  });
});

describe('files whose names differ in case only', () => {
  it('are listed when they are different, also in folders', () => {
    const pairs = (files: Record<string, string>) => readTar(tgz(files)).sameNames;
    assert.deepEqual(pairs({ 'index.js': 'a', 'INDEX.JS': 'b' }), [['index.js', 'INDEX.JS']]);
    assert.deepEqual(pairs({ 'lib/a.js': 'a', 'Lib/a.js': 'b', 'LIB/A.js': 'c' }), [['lib/a.js', 'Lib/a.js'], ['lib/a.js', 'LIB/A.js']]);
    assert.deepEqual(pairs({ 'lib/a.js': 'a', 'LIB/b.js': 'b' }), []);
    assert.deepEqual(pairs({ 'a.js': 'a', 'A.js': 'a' }), [], 'the same contents');
    assert.deepEqual(readTar(tgz({ 'a.js': 'a', 'A.js': 'b' })).odd, []);
  });

  it('are a signal that is enough alone, in either order', async () => {
    const cases: Array<Record<string, string>> = [
      { 'index.js': '1', 'INDEX.JS': '2' },
      { 'INDEX.JS': '2', 'index.js': '1' },
      { 'PACKAGE.JSON': JSON.stringify(hook('node x.js')) },
      { 'data.txt': '1', 'Data.txt': '2' },
    ];
    for (const files of cases) {
      const found = await check(pack({}, files));
      assert.deepEqual(found.map((s) => [s.code, s.strength]), [['ambiguous-archive', 'sufficient']], JSON.stringify(files));
    }
  });

  it('are none when they are documentation that nothing runs', async () => {
    const docs = { 'README.md': 'a', 'readme.md': 'b' };
    assert.deepEqual(await check(pack({}, docs)), []);
    assert.equal((await check(pack({ main: 'readme.md' }, docs)))[0]?.code, 'ambiguous-archive');
    assert.equal((await check(pack(hook('node readme.md'), docs)))[0]?.code, 'ambiguous-archive');
  });

  it('do not make a version that only reserves the name', () => {
    assert.equal(holdsNameOnly(tgz(pack({ version: '0.0.0' }, { 'a.js': '' }))), true);
    assert.equal(holdsNameOnly(tgz(pack({ version: '0.0.0' }, { 'a.js': '', 'A.js': ';' }))), false);
  });
});

describe('a file asked for in another case', () => {
  it('is what an install hook runs, and what that loads', () => {
    assert.deepEqual(installed(pack(hook('node setup.js'), { 'Setup.js': `require('./lib/Go')`, 'LIB/go.JS': '' })), ['LIB/go.JS', 'Setup.js']);
    assert.deepEqual(installed(pack(hook('sh ./Run.sh'), { 'run.SH': 'node a.js', 'A.js': '' })), ['A.js', 'run.SH']);
    assert.deepEqual(installed(pack(hook('NODE x.js && Node.exe y.js'), { 'x.js': '', 'y.js': '' })), ['x.js', 'y.js']);
    const starts = `require('child_process').fork('C.JS'); run('./B.sh')`;
    assert.deepEqual(installed(pack(hook('node a.js'), { 'a.js': starts, 'b.sh': '', 'c.js': '' })), ['a.js', 'b.sh', 'c.js']);
    assert.deepEqual(installed({ 'PACKAGE.JSON': JSON.stringify(hook('node x.js')), 'x.js': '' }), ['x.js']);
  });

  it('is a build file', () => {
    const found = installCode(contents(pack({}, { 'Binding.gyp': `{'includes': ['More.gypi']}`, 'more.gypi': `{'x': '<!(node B.js)'}`, 'b.js': '' })));
    assert.deepEqual(found.sources.map((s) => s.name), ['more.gypi (command)', 'b.js']);
  });

  it('is code that the package loads', () => {
    assert.ok(isCode(contents(pack({}, { 'INDEX.JS': '' })), 'INDEX.JS'));
    assert.deepEqual(loaded(pack({ main: 'Data.txt' }, { 'data.TXT': '' })), ['data.TXT']);
    assert.deepEqual(loaded(pack({ exports: './Data.txt', bin: './A.txt' }, { 'data.txt': '', 'a.TXT': '' })), ['a.TXT', 'data.txt']);
    assert.deepEqual(loaded(pack({ exports: { './*': './Lib/*.Bin' } }, { 'lib/a.bin': '', 'lib/b.txt': '' })), ['lib/a.bin']);
    assert.deepEqual(loaded(pack({}, { 'index.js': `require('./Data.txt')`, 'data.txt': '' })), ['data.txt']);
    assert.deepEqual(loaded(pack({}, { 'index.js': `require('./sub')`, 'Sub/Package.json': '{"main":"A.txt"}', 'Sub/a.txt': '' })), ['Sub/a.txt']);
  });

  it('is read as Node does by the extension that is asked for', () => {
    const files = (name: string) => loaded(pack({}, { 'index.js': `require('./${name}')`, 'x.json': '' }));
    assert.deepEqual(files('x.JSON'), ['x.json']);
    assert.deepEqual(files('X.json'), []);
    const target = (path: string) => loaded(pack({ exports: { './*': path } }, { 'lib/data.json': '' }));
    assert.deepEqual(target('./lib/*.JSON'), ['lib/data.json']);
    assert.deepEqual(target('./Lib/*.json'), []);
    assert.deepEqual(target('./lib/*Ta.json'), []);
    assert.deepEqual(target('./lib/*'), []);
  });

  it('does not hide the file with the exact name, nor the other way round', () => {
    // On Linux `x` is the folder, elsewhere the file `X`; and x/PACKAGE.JSON is no package.json on Linux.
    const files = { X: '', 'x/index.js': `require('#n')`, 'x/PACKAGE.JSON': '{}', 'n.txt': '' };
    assert.deepEqual(loaded(pack({ main: 'x', imports: { '#n': './n.txt' } }, files)), ['X', 'n.txt']);
    assert.deepEqual(installed(pack(hook('node x'), { 'x.js': '', X: '' })), ['X', 'x.js']);
  });

  it('is judged like any other code', () => {
    const before = contents(pack({ main: 'index.js' }, { 'index.js': '1' }));
    const registry = { version: '1.0.1', hasInstallScript: true, provenance: false };
    const codes = (files: Record<string, string>) => analyzeContents(contents(files), before, registry).map((s) => s.code);
    assert.deepEqual(codes(pack({ main: 'index.js' }, { 'INDEX.JS': READS })), ['runtime-capability-added']);
    assert.deepEqual(codes(pack(hook('node x.js'), { 'X.js': READS })), ['install-capability-added']);
    assert.deepEqual(codes(pack(hook('node x.js'), { 'X.js': '1' })), []);
  });
});
