import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseLockfile } from '../../src/lockfile/index.ts';
import { readPnpmLockfile } from '../../src/lockfile/pnpm.ts';
import { DEFAULT_REGISTRIES, lockfileSignals } from '../../src/lockfile/tamper.ts';

const fixture = (name: string) =>
  readFileSync(new URL(`../fixtures/lockfiles/${name}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');

type Json = Record<string, unknown>;
const HASH = { integrity: 'sha512-a' };
/** A lockfile of version 13 with one project. */
const lock = (dependencies: Json, packages: Json, more: Json = {}) =>
  JSON.stringify({ lockfileVersion: '13.0', projects: { '.': { dependencies } }, packages, ...more });
const read = (dependencies: Json, packages: Json, more: Json = {}) => readPnpmLockfile(lock(dependencies, packages, more));
const signals = (data: ReturnType<typeof readPnpmLockfile>) =>
  Object.fromEntries(
    [...lockfileSignals(data.entries, data.specs, DEFAULT_REGISTRIES, data.direct)].map(([id, list]) => [id, list.map((s) => s.code)]),
  );
const refuses = (text: string, error: RegExp) =>
  assert.throws(() => readPnpmLockfile(text), (err) => err instanceof InputError && error.test(err.message), String(error));

// Written by pnpm 12.31 with `lockfile.format: v13`: catalogs, a linked and an injected
// workspace package, an alias, a Node.js runtime, a package with two sets of peers.
describe('pnpm lockfileVersion 13', () => {
  const workspace = readPnpmLockfile(fixture('pnpm-v13-workspace.yaml'));

  it('finds what each project gets, also where only the specifier is written', () => {
    assert.deepEqual(
      workspace.direct.map((d) => `${d.name} ${d.spec} -> ${d.to}`).sort(),
      [
        'debug ^4.3.4 -> debug@4.4.3',
        'is-odd https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz -> is-odd@3.0.1',
        'ms 2.1.3 -> ms@2.1.3',
        'my-ms npm:ms@2.0.0 -> ms@2.0.0',
        'node tool:24.6.0 -> node@tool:24.6.0',
        'react 17.0.2 -> react@17.0.2',
        'react 18.3.1 -> react@18.3.1',
        'use-sync-external-store 1.2.0 -> use-sync-external-store@1.2.0',
        'use-sync-external-store 1.2.0 -> use-sync-external-store@1.2.0',
      ],
    );
  });

  it('takes the graph from the packages, with the peers of every snapshot', () => {
    assert.deepEqual(workspace.graph?.edges.get('use-sync-external-store@1.2.0'), ['react@17.0.2', 'react@18.3.1']);
    assert.deepEqual(workspace.graph?.edges.get('debug@4.4.3'), ['ms@2.1.3'], 'an unbound peer is no dependency');
    const flags = new Map(workspace.packages.map((p) => [`${p.name}@${p.version}`, p.dev]));
    assert.equal(flags.get('debug@4.4.3'), true);
    assert.equal(flags.get('ms@2.1.3'), false, 'debug is dev, but a workspace package needs ms too');
  });

  it('lists a runtime as not from the registry, without a signal for its official downloads', () => {
    assert.equal(workspace.packages.find((p) => p.name === 'node')?.source, 'remote');
    assert.deepEqual(signals(workspace), {});
  });

  it('reads it in either syntax, alone or after the env document', () => {
    const env = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.31.0\n        version: 12.31.0\npackages:\n  pnpm@12.31.0:\n    resolution: {integrity: sha512-p}\nsnapshots:\n  pnpm@12.31.0: {}\n\n---\n";
    const both = parseLockfile('pnpm-lock.yaml', env + fixture('pnpm-v13.yaml'));
    assert.equal(both.packages.length, 41);
    assert.equal(parseLockfile('pnpm-lock.yaml', fixture('pnpm-v13.yaml')).packages.length, 40);
    const yaml = "lockfileVersion: '13.0'\nprojects:\n  .:\n    dependencies:\n      a: 1.0.0\npackages:\n  a@1.0.0:\n    integrity: sha512-a\n";
    assert.deepEqual(readPnpmLockfile(yaml), read({ a: '1.0.0' }, { 'a@1.0.0': HASH }));
  });

  it('keeps line numbers of the file in errors', () => {
    refuses("---\nlockfileVersion: '9.0'\n---\n{\n\"lockfileVersion\": \"13.0\",\n\"packages\": {\"a@1.0.0\": {}, \"a@1.0.0\": {}}}", /line 6: duplicate key "a@1\.0\.0"/);
  });

  it('refuses a third document and a file whose sections do not fit its version', () => {
    const one = lock({}, {});
    refuses(`---\n${one}\n---\n${one}\n---\n${one}`, /at most two documents, found 3/);
    refuses(lock({}, {}, { importers: {} }), /unexpected "importers"/);
    refuses(lock({}, {}, { snapshots: {} }), /unexpected "snapshots"/);
    refuses(JSON.stringify({ lockfileVersion: '9.0', projects: {} }), /unexpected "projects" in lockfileVersion 9\.0/);
    refuses(JSON.stringify({ lockfileVersion: '14.0' }), /"14\.0" is not supported/);
    for (const v of ['13abc', '9x', '13.0-next', ' 13']) refuses(JSON.stringify({ lockfileVersion: v }), /is not supported/);
    refuses(JSON.stringify({ lockfileVersion: '13.0', projects: { '.': { configDependencies: {} } }, packages: {} }), /unexpected "configDependencies" in project "\."/);
  });

  it('refuses what it cannot follow instead of leaving it out', () => {
    refuses(lock({ a: '^1.0.0' }, { 'a@1.0.0': HASH }), /cannot tell the version of "a"/);
    refuses(lock({ a: 'catalog:' }, {}), /cannot tell the version of "a"/);
    refuses(lock({ a: 'workspace:*' }, {}), /cannot tell the version of "a"/);
    refuses(lock({ a: ['1.0.0'] }, {}), /"a" of project "\." has no specifier/);
    refuses(lock({ a: '1.0.0' }, {}), /depends on "a@1\.0\.0", which has no packages entry/);
    refuses(lock({ a: '1.0.0' }, { 'a@1.0.0': { ...HASH, dependencies: { b: '2.0.0' } } }), /"b@2\.0\.0", which has no packages entry/);
    refuses(lock({ a: '1.0.0' }, { 'a@1.0.0': { ...HASH, snapshots: [{ dependencies: { b: '2.0.0' } }] } }), /"b@2\.0\.0"/);
    refuses(lock({ a: '1.0.0' }, { 'a@1.0.0': { ...HASH, dependencies: { b: { with: {} } } } }), /cannot read "b"/);
    refuses(lock({}, { 'a@1.0.0': {} }), /neither a resolution nor an integrity/);
    refuses(lock({}, { 'a@1.0.0': { ...HASH, resolution: { tarball: 'x', integrity: 'sha512-b' } } }), /two different integrities/);
    refuses(lock({}, { 'a@1.0.0': { ...HASH, version: '2.0.0' } }), /says it is version 2\.0\.0/);
    refuses(lock({}, { 'a@1.0.0(b@1.0.0)': HASH }), /unexpected peer suffix/);
    refuses(lock({}, { 'a@1.0.0': 'text' }), /is not a mapping/);
  });

  it('keeps to the rules of version 9 for a resolution and its hash', () => {
    const one = (info: Json, key = 'a@1.0.0') => lock({}, { [key]: info });
    refuses(one({ integrity: 'none' }), /integrity that is no hash/);
    refuses(one({ ...HASH, resolution: { type: 'custom' } }), /cannot tell what the resolution/);
    refuses(one({ ...HASH, resolution: { type: 'crate' } }), /cannot tell what the resolution/);
    refuses(one({ ...HASH, resolution: { type: 'binary', url: 'https://nodejs.org/x', tarball: 'https://evil.example/x' } }), /cannot tell what the resolution/);
    const crate = readPnpmLockfile(one(HASH, 'a@crate:1.0.0')).packages;
    assert.deepEqual(crate.map((p) => [p.name, p.source]), [['a', 'remote']], 'not an npm package: listed as not checked');
  });

  it('follows workspace packages: linked by name, or copied from a folder', () => {
    const linked = { projects: { '.': { dependencies: { b: 'workspace:*', c: 'workspace:b@*' } }, 'packages/b': { name: 'b' } } };
    assert.deepEqual(read({}, {}, linked).packages, []);
    const copied = read({ b: { specifier: 'workspace:*', injected: true } }, { 'b@file:packages/b': { dependencies: { a: '1.0.0' } }, 'a@1.0.0': HASH });
    assert.deepEqual(copied.packages.map((p) => [p.name, p.source]), [['a', 'registry'], ['b', 'file']]);
    // Two projects with one name, or a folder and a project: pnpm cannot tell which either.
    refuses(lock({}, {}, { projects: { '.': { dependencies: { b: 'workspace:*' } }, x: { name: 'b' }, y: { name: 'b' } } }), /cannot tell/);
  });

  it('flags a crate that the project does not ask for', () => {
    const crate = { 'a@crate:1.0.0': HASH };
    assert.deepEqual(signals(read({ a: { specifier: 'crate:^1.0.0', version: 'crate:1.0.0' } }, crate)), {});
    assert.deepEqual(signals(read({ a: { specifier: '^1.0.0', version: 'crate:1.0.0' } }, crate)), { 'a@crate:1.0.0': ['lockfile-undeclared-url'] });
    const nested = read({ b: '1.0.0' }, { 'b@1.0.0': { ...HASH, dependencies: { a: 'crate:1.0.0' } }, ...crate });
    assert.deepEqual(signals(nested), { 'a@crate:1.0.0': ['lockfile-undeclared-url'] });
  });

  it('flags tampered entries as in version 9', () => {
    const evil = 'https://evil.example/a/-/a-1.0.0.tgz';
    const foreign = read({ a: '1.0.0', b: '1.0.0' }, { 'a@1.0.0': { ...HASH, resolution: { tarball: evil } }, 'b@1.0.0': HASH });
    assert.deepEqual(signals(foreign), { 'a@1.0.0': ['lockfile-foreign-host'] });

    const other = read({ a: { specifier: '^1.0.0', version: 'evil@1.0.0' } }, { 'evil@1.0.0': HASH });
    assert.deepEqual(signals(other), { 'evil@1.0.0': ['lockfile-name-mismatch'] });

    // pnpm installs by the key, whatever name the entry claims.
    refuses(lock({ a: { specifier: '^1.0.0', version: 'evil@1.0.0' } }, { 'evil@1.0.0': { ...HASH, name: 'a' } }), /"evil@1\.0\.0" says it is a/);

    // What a dependency declares is no request of the project.
    const url = 'https://evil.example/b.tgz';
    const nested = read({ a: '1.0.0' }, { 'a@1.0.0': { ...HASH, dependencies: { b: url } }, [`b@${url}`]: { ...HASH, resolution: { tarball: url }, version: '1.0.0' } });
    assert.deepEqual(signals(nested), { 'b@1.0.0': ['lockfile-undeclared-url'] });
  });

  it('flags a runtime that is not the official download of that version', () => {
    const runtime = (...urls: string[]) =>
      read({ node: 'runtime:24.6.0' }, {
        'node@tool:24.6.0': {
          resolution: {
            type: 'variations',
            variants: urls.map((u) => ({ ...HASH, targets: [], resolution: { type: 'binary', url: u, archive: 'tarball', bin: 'node' } })),
          },
        },
      });
    const good = 'https://nodejs.org/download/release/v24.6.0/node-v24.6.0-linux-x64.tar.gz';
    assert.deepEqual(signals(runtime(good)), {});
    for (const bad of [
      'https://nodejs.org.evil.example/download/release/v24.6.0/node.tar.gz',
      'https://nodejs.org/download/release/v24.6.0/../v18.0.0/node.tar.gz',
      'https://nodejs.org/download/release/v18.0.0/node-v18.0.0-linux-x64.tar.gz',
    ]) {
      assert.deepEqual(signals(runtime(good, bad)), { 'node@tool:24.6.0': ['lockfile-undeclared-url'] }, bad);
    }
    // A key that is no runtime has no official place, and a prerelease has its own folder.
    const at = (key: string, url: string) => signals(read({}, { [key]: { ...HASH, resolution: { type: 'binary', url } } }));
    assert.deepEqual(at('node@24.6.0', good), { 'node@24.6.0': ['lockfile-undeclared-url'] });
    assert.deepEqual(at('node@runtime:25.0.0-rc.1', 'https://nodejs.org/download/rc/v25.0.0-rc.1/node.tar.gz'), {});
    assert.deepEqual(at('deno@runtime:2.5.0', 'https://github.com/denoland/deno/releases/download/v2.5.0/deno.zip'), {});
    refuses(
      lock({}, { 'node@tool:24.6.0': { resolution: { type: 'variations', variants: [{ resolution: { type: 'binary' } }] } } }),
      /has a download without a URL/,
    );
  });
});
