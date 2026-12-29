import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';

import type { OsvResult } from '../../src/advisories/osv.ts';
import { isEmptyPackage, withoutPlaceholders, type PlaceholderCopy } from '../../src/content/placeholder.ts';
import { inspect } from '../../src/inspect.ts';
import { scan } from '../../src/scan.ts';
import type { LockedPackage } from '../../src/types.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';
import { header, tar, tgz } from '../helpers/tarball.ts';

const VERSION = '0.0.1-security';
const NPM = 'https://registry.npmjs.org';
const URL = `${NPM}/fs/-/fs-${VERSION}.tgz`;
// npm's own text, byte for byte: placeholder.ts knows its hash.
const README = `# Security holding package

This package name is not currently in use, but was formerly occupied
by another package. To avoid malicious use, npm is hanging on to the
package name, but loosely, and we'll probably give it to you if you
want it.

You may adopt this package by contacting support@npmjs.com and
requesting the name.
`;
const manifest = (more: object = {}) => JSON.stringify({ name: 'fs', version: VERSION, repository: 'npm/security-holder', ...more });
const files = (more: object = {}) => ({ 'package.json': manifest(more), 'README.md': README });
const EMPTY = tgz(files({ main: 'index.js', scripts: { test: 'exit 1' } }));
const sri = (bytes: Uint8Array) => `sha512-${createHash('sha512').update(bytes).digest('base64')}`;

/** The same archive with a byte after the data of its first file. */
function padded(archive: Buffer): Buffer {
  const copy = Buffer.from(archive);
  copy[512 + Buffer.byteLength(manifest())] = 1;
  return copy;
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-placeholder-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

describe('isEmptyPackage', () => {
  it('accepts a package.json that does nothing and a README', () => {
    assert.equal(isEmptyPackage(EMPTY, 'fs'), true);
  });

  it('refuses anything that could run, install or hide something', () => {
    const plain = tar(files());
    const entries = plain.subarray(0, plain.length - 1024);
    const bad: Array<[string, Uint8Array]> = [
      ['an install script', tgz(files({ scripts: { postinstall: 'node x' } }))],
      ['a dependency', tgz(files({ dependencies: { a: '1' } }))],
      ['a command', tgz(files({ bin: 'README.md' }))],
      ['an unknown field', tgz(files({ gypfile: true }))],
      ['another name', tgz(files({ name: 'other' }))],
      ['another version', tgz(files({ version: '1.0.0' }))],
      ['a code file', tgz({ ...files(), 'index.js': '' })],
      ['a build file', tgz({ 'package.json': manifest(), 'binding.gyp': '{}' })],
      ['a second package.json', gzipSync(Buffer.concat([entries, tar({ 'package.json': manifest({ scripts: { postinstall: 'node x' } }) })]))],
      ['a second package.json instead of the README', gzipSync(Buffer.concat([tar({ 'package.json': manifest() }).subarray(0, -1024), tar({ 'package.json': manifest() })]))],
      ['a README that node would run as main', tgz(files({ main: 'README.md' }))],
      ['another main', tgz(files({ main: 'package.json' }))],
      ['a README that is not npm\'s', tgz({ ...files(), 'README.md': `${README}x` })],
      ['a README entry that npm takes for a folder', gzipSync(Buffer.concat([
        header('package/README.md/', Buffer.byteLength(README), '0'), Buffer.from(README), Buffer.alloc(512 - (Buffer.byteLength(README) % 512)), tar({ 'package.json': manifest() }),
      ]))],
      ['bytes in the padding', gzipSync(padded(plain))],
      ['another first folder', tgz(files(), { prefix: 'other/' })],
      ['a file of another type', gzipSync(Buffer.concat([
        header('package/README.md', Buffer.byteLength(README), '7'), Buffer.from(README), Buffer.alloc(512 - (Buffer.byteLength(README) % 512)), tar({ 'package.json': manifest() }),
      ]))],
      ['no README', tgz({ 'package.json': manifest() })],
      ['no JSON', tgz({ 'package.json': 'x', 'README.md': README })],
      ['a link', gzipSync(Buffer.concat([entries, header('package/index.js', 0, '2'), Buffer.alloc(1024)]))],
      ['data after the end', gzipSync(Buffer.concat([plain, header('package/index.js', 0, '0')]))],
      ['a second gzip member', Buffer.concat([gzipSync(plain), gzipSync(tar({ 'index.js': 'x' }))])],
    ];
    for (const [label, bytes] of bad) {
      let empty = false;
      try {
        empty = isEmptyPackage(bytes, 'fs');
      } catch (err) {
        assert.equal((err as Error).name, 'TarError', label);
      }
      assert.equal(empty, false, label);
    }
  });
});

describe('a placeholder that OSV calls malware', () => {
  async function both(served: Uint8Array | undefined, over: { integrity?: string; resolved?: string; version?: string; content?: boolean; offline?: boolean; second?: object } = {}) {
    const version = over.version ?? VERSION;
    const net = fakeFetch((c) => {
      if (c.url.endsWith('/v1/querybatch')) return { body: { results: [{ vulns: [{ id: 'MAL-1' }] }] } };
      if (c.url.endsWith('/v1/vulns/MAL-1')) return { body: { id: 'MAL-1' } };
      if (c.method === 'HEAD') return { status: 200, headers: { 'last-modified': 'Tue, 23 Aug 2016 17:56:58 GMT' } };
      if (c.url.endsWith('.tgz')) return served ? { bytes: served } : { status: 503 };
      if (c.url === `${NPM}/fs`) {
        return { body: { time: { created: '2014-06-02T00:00:00Z', [version]: '2016-08-23T17:56:58Z' }, versions: { [version]: { name: 'fs', version, dist: {} } } } };
      }
      return { status: 404 };
    });
    const dir = await tempDir();
    const lockfile = join(dir, 'package-lock.json');
    const integrity = over.integrity ?? sri(served ?? EMPTY);
    const entry = { version, resolved: over.resolved ?? URL.replace(VERSION, version), integrity };
    await writeFile(lockfile, JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { fs: version } }, 'node_modules/fs': entry, ...(over.second && { 'node_modules/b/node_modules/fs': over.second }) } }));
    const common = {
      lockfile, failOn: 'suspect' as const, cacheDir: join(dir, 'cache'), env: {}, now: () => new Date('2026-12-20T12:00:00Z'),
      http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, ...(over.content === false && { content: false }), ...(over.offline && { offline: true }),
    };
    const report = await scan(common);
    const single = await inspect({ ...common, spec: `fs@${version}` });
    const scanned = report.findings.some((f) => f.malicious);
    assert.equal(single.finding?.malicious ?? false, scanned, 'inspect and scan agree');
    return { malicious: scanned, failing: report.summary.failing, warnings: report.warnings.join('\n'), calls: net.calls.map((c) => c.url) };
  }

  it('is not malware once its tarball is known to be empty, and a warning says so', async () => {
    const got = await both(EMPTY);
    assert.deepEqual([got.malicious, got.failing], [false, 0]);
    assert.match(got.warnings, /fs@0\.0\.1-security is an empty placeholder with no code, so MAL-1 is not applied/);
  });

  it('stays malware when the version number is all it has in common', async () => {
    const evil = tgz({ ...files({ scripts: { postinstall: 'node x.js' } }), 'x.js': '1' });
    assert.equal((await both(evil)).malicious, true);
    assert.equal((await both(EMPTY, { integrity: sri(evil) })).malicious, true, 'the lockfile installs other bytes');
    assert.equal((await both(undefined)).malicious, true, 'not readable');
    assert.equal((await both(EMPTY, { content: false })).malicious, true, 'not allowed to read it');
    assert.equal((await both(EMPTY, { offline: true })).malicious, true, 'offline');
    assert.equal((await both(EMPTY, { integrity: 'md5-AAAA' })).malicious, true, 'an integrity that cannot be compared');
    assert.equal((await both(EMPTY, { version: '1.0.0' })).malicious, true, 'another version');
  });

  it('stays malware when a second copy in the lockfile has another hash', async () => {
    const second = { version: VERSION, resolved: URL, integrity: sri(Buffer.from('other')) };
    assert.equal((await both(EMPTY, { second })).malicious, true);
    assert.equal((await both(EMPTY, { second: { ...second, integrity: sri(EMPTY) } })).malicious, false);
  });

  it('is not fetched from a URL that cannot be trusted', async () => {
    const resolved = `https://evil.example/fs/-/fs-${VERSION}.tgz`;
    const got = await both(EMPTY, { resolved });
    assert.equal(got.malicious, true);
    assert.ok(!got.calls.includes(resolved));
  });
});

describe('withoutPlaceholders', () => {
  const osv = { byPackage: new Map([[`fs@${VERSION}`, ['MAL-1']]]), advisories: new Map([['MAL-1', { malicious: true }]]) } as unknown as OsvResult;
  const run = async (over: Partial<PlaceholderCopy>, elsewhere = false, others: Array<Partial<PlaceholderCopy>> = []) => {
    const net = fakeFetch(() => ({ bytes: EMPTY }));
    const base = { name: 'fs', version: VERSION, source: 'registry' as const };
    const pkg = { ...base, ...over } as unknown as LockedPackage;
    const entries = [over, ...others].map((o) => ({ ...base, ...o }));
    const http = { fetch: net.fetch, attempts: 1, backoffMs: 0 };
    const got = await withoutPlaceholders(osv, [pkg], { http, entries, fromElsewhere: () => elsewhere });
    return { malware: got.osv.byPackage.size === 1, calls: net.calls.length };
  };
  const integrity = sri(EMPTY);

  it('believes only the npm registry, even when another one is trusted', async () => {
    assert.deepEqual(await run({ integrity, resolved: URL }), { malware: false, calls: 1 });
    assert.deepEqual(await run({ integrity, resolved: URL.replace('npmjs.org', 'yarnpkg.com') }), { malware: false, calls: 1 });
    assert.deepEqual(await run({ integrity, resolved: URL.replace('registry.npmjs.org', 'npm.example.com') }), { malware: true, calls: 0 });
  });

  it('needs a hash when the project may install it from another registry', async () => {
    assert.deepEqual(await run({}), { malware: false, calls: 1 });
    assert.deepEqual(await run({}, true), { malware: true, calls: 0 });
    assert.deepEqual(await run({ integrity }, true), { malware: false, calls: 1 }, 'the same bytes, wherever they come from');
  });

  it('needs every copy to pass', async () => {
    const good = { integrity, resolved: URL };
    const other = sri(Buffer.from('other'));
    assert.equal((await run(good, true, [good])).malware, false);
    const bad: Array<[string, Partial<PlaceholderCopy>]> = [
      ['another hash', { ...good, integrity: other }],
      ['another registry', { ...good, resolved: URL.replace('registry.npmjs.org', 'npm.example.com') }],
      ['no hash, and perhaps another registry', { resolved: URL }],
      ['git', { source: 'git', resolved: 'git+ssh://git@github.com/x/fs.git' }],
      ['a folder', { source: 'file', resolved: 'file:fs' }],
      ['inside another package', { bundled: true }],
    ];
    for (const [label, copy] of bad) {
      assert.equal((await run(good, true, [copy])).malware, true, label);
      assert.equal((await run(copy, true, [good])).malware, true, `${label}, first`);
    }
  });

  it('compares every hash of an integrity, and refuses one it cannot compare', async () => {
    const sha1 = `sha1-${createHash('sha1').update(EMPTY).digest('base64')}`;
    const other = sri(Buffer.from('other'));
    assert.equal((await run({ integrity: `${sha1} ${integrity}` }, true)).malware, false);
    for (const i of [`${sha1} ${other}`, `${sha1} ${other}?x`, `${integrity}?x`, `${sha1} md5-AAAA`, `${sha1} sha512-`]) {
      assert.equal((await run({ integrity: i }, true)).malware, true, i);
    }
  });
});

describe('a placeholder in a yarn.lock, which records no hash of the tarball', () => {
  const lock = `__metadata:\n  version: 8\n  cacheKey: 10\n\n"fs@npm:${VERSION}":\n  version: ${VERSION}\n  resolution: "fs@npm:${VERSION}"\n  checksum: 10/${'a'.repeat(128)}\n  languageName: node\n  linkType: hard\n`;
  const run = async (files: Record<string, string>, env = {}) => {
    const dir = await tempDir();
    for (const [name, text] of Object.entries({ 'yarn.lock': lock, 'package.json': `{"dependencies":{"fs":"${VERSION}"}}`, ...files })) await writeFile(join(dir, name), text);
    const net = fakeFetch((c) => {
      if (c.url.endsWith('/v1/querybatch')) return { body: { results: [{ vulns: [{ id: 'MAL-1' }] }] } };
      if (c.url.endsWith('/v1/vulns/MAL-1')) return { body: { id: 'MAL-1' } };
      if (c.method === 'HEAD') return { status: 200, headers: { 'last-modified': 'Tue, 23 Aug 2016 17:56:58 GMT' } };
      if (c.url === `${NPM}/fs`) return { body: { time: { [VERSION]: '2016-08-23T17:56:58Z' }, versions: { [VERSION]: { name: 'fs', version: VERSION, dist: {} } } } };
      return c.url.endsWith('.tgz') ? { bytes: EMPTY } : { status: 404 };
    });
    const common = { lockfile: join(dir, 'yarn.lock'), failOn: 'suspect' as const, cacheDir: join(dir, 'cache'), env, now: () => new Date('2026-12-20T12:00:00Z'), http: { fetch: net.fetch, attempts: 1, backoffMs: 0 } };
    const scanned = (await scan(common)).findings.some((f) => f.malicious);
    assert.equal((await inspect({ ...common, spec: `fs@${VERSION}` })).finding?.malicious ?? false, scanned, 'inspect and scan agree');
    return scanned ? 'malware' : 'placeholder';
  };

  it('is one only when the project installs from the npm registry', async () => {
    assert.equal(await run({}), 'placeholder');
    assert.equal(await run({ '.yarnrc.yml': 'npmRegistryServer: "https://registry.yarnpkg.com"\n' }), 'placeholder');
    assert.equal(await run({ '.yarnrc.yml': 'npmScopes:\n  corp:\n    npmRegistryServer: "https://npm.corp.example"\n' }), 'placeholder', 'only @corp goes elsewhere');
    assert.equal(await run({ '.yarnrc.yml': 'npmRegistryServer: "https://npm.corp.example"\n' }), 'malware');
    assert.equal(await run({ '.yarnrc.yml': 'npmRegistryServer: "${CORP}"\n' }), 'malware', 'a setting that cannot be read');
    assert.equal(await run({ '.npmrc': 'registry=https://npm.corp.example/\n' }), 'malware');
    assert.equal(await run({}, { npm_config_registry: 'https://npm.corp.example/' }), 'malware');
    assert.equal(await run({}, { YARN_NPM_REGISTRY_SERVER: 'https://npm.corp.example/' }), 'malware');
  });
});
