import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { analyzeContents } from '../../src/content/analyze.ts';
import { checkContents } from '../../src/content/check.ts';
import type { Contents } from '../../src/content/install-code.ts';
import { inspect } from '../../src/inspect.ts';
import { scan, type Report } from '../../src/scan.ts';
import { NO_SETTINGS } from '../helpers/env.ts';
import { fakeFetch, type Reply } from '../helpers/fake-fetch.ts';
import { tgz } from '../helpers/tarball.ts';

/** Versions uploaded within 30 days are read, with or without a registry signal. */

const NPM = 'https://registry.npmjs.org';
const OSV = 'https://osv.test';
const NOW = new Date('2026-12-20T12:00:00Z');
const HOUR = 3_600_000;
const CLEAN = 'module.exports = 1';
/** Harmless, and what the check of imported code looks for. */
const PAYLOAD = 'eval(atob(x))';

interface Release {
  hoursAgo: number;
  files?: Record<string, string | Uint8Array>;
  hasInstallScript?: boolean;
}
/** Releases by package name, then version. */
type World = Record<string, Record<string, Release>>;

function tarball(name: string, version: string, r: Release): Uint8Array {
  const scripts = r.hasInstallScript ? { scripts: { postinstall: 'node i.js' } } : {};
  return tgz({ 'package.json': JSON.stringify({ name, version, ...scripts }), 'i.js': CLEAN, 'index.js': CLEAN, ...r.files });
}

function registry(world: World) {
  const at = (r: Release) => new Date(NOW.getTime() - r.hoursAgo * HOUR);
  return fakeFetch(({ url, method, accept, range, body }): Reply => {
    if (url === `${OSV}/v1/querybatch`) return { body: { results: (body as { queries: unknown[] }).queries.map(() => ({})) } };
    for (const [name, releases] of Object.entries(world)) {
      if (url === `${NPM}/${name}`) {
        const short = accept?.startsWith('application/vnd.npm');
        const versions = Object.fromEntries(
          Object.entries(releases).map(([v, r]) => [v, { version: v, ...(short && r.hasInstallScript && { hasInstallScript: true }), dist: {} }]),
        );
        const time = Object.fromEntries(Object.entries(releases).map(([v, r]) => [v, at(r).toISOString()]));
        return { body: short ? { versions } : { versions, time } };
      }
      for (const [version, r] of Object.entries(releases)) {
        if (url === `${NPM}/${name}/${version}`) return { body: r.hasInstallScript ? { scripts: { postinstall: 'node i.js' } } : {} };
        if (url !== `${NPM}/${name}/-/${name}-${version}.tgz`) continue;
        if (method === 'HEAD') return { headers: { 'last-modified': at(r).toUTCString() } };
        const bytes = tarball(name, version, r);
        if (range === 'bytes=0-0') return { status: 206, bytes: bytes.subarray(0, 1), headers: { 'content-range': `bytes 0-0/${bytes.length}` } };
        return { bytes };
      }
    }
    return { status: 404 };
  });
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-recent-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

const shared = { failOn: 'suspect' as const, osvUrl: OSV, env: NO_SETTINGS, now: () => NOW };
const http = (net: ReturnType<typeof registry>) => ({ fetch: net.fetch, attempts: 1, backoffMs: 0 });

/** Dependencies by package name; `''` is the project. */
type Graph = Record<string, string[]>;

/** Scans a project. Without `graph` it depends on `lib`, which depends on every other package of the world. */
async function scanLib(world: World, net = registry(world), graph?: Graph): Promise<Report> {
  const dir = await tempDir();
  const newest = (name: string) => Object.keys(world[name] ?? {}).at(-1) as string;
  const edges: Graph = graph ?? { '': ['lib'], lib: Object.keys(world).filter((n) => n !== 'lib') };
  const dependencies = (name: string) => edges[name] && { dependencies: Object.fromEntries(edges[name].map((n) => [n, '*'])) };
  const sri = (name: string) => createHash('sha512').update(tarball(name, newest(name), world[name]?.[newest(name)] as Release)).digest('base64');
  const entry = (name: string) => ({
    version: newest(name),
    resolved: `${NPM}/${name}/-/${name}-${newest(name)}.tgz`,
    integrity: `sha512-${sri(name)}`,
    ...(world[name]?.[newest(name)]?.hasInstallScript && { hasInstallScript: true }),
  });
  const packages = {
    '': { name: 'app', ...dependencies('') },
    ...Object.fromEntries(Object.keys(world).map((n) => [`node_modules/${n}`, { ...entry(n), ...dependencies(n) }])),
  };
  const lockfile = join(dir, 'package-lock.json');
  await writeFile(lockfile, JSON.stringify({ name: 'app', lockfileVersion: 3, packages }));
  return scan({ ...shared, lockfile, cacheDir: join(dir, 'cache'), http: http(net) });
}
const codes = (report: Report, name = 'lib') => report.findings.find((f) => f.name === name)?.signals.map((s) => s.code) ?? [];
const downloads = (net: ReturnType<typeof registry>) =>
  net.calls.filter((c) => c.method === 'GET' && c.range === undefined && c.url.endsWith('.tgz')).map((c) => c.url.slice(c.url.lastIndexOf('/') + 1));

const hijacked = (hoursAgo: number, files: Release['files'] = { 'index.js': PAYLOAD }): World => ({
  lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo, files } },
});

describe('contents of recent versions', () => {
  it('reads a version past the cooldown that has no registry signal', async () => {
    for (const days of [5, 29]) {
      const report = await scanLib(hijacked(days * 24));
      assert.deepEqual(codes(report), ['runtime-capability-added'], `${days} days`);
      assert.equal(report.failed, true);
    }
  });

  it('does not read a version older than 30 days', async () => {
    const world = hijacked(31 * 24);
    const net = registry(world);
    assert.equal((await scanLib(world, net)).summary.contentChecked, 0);
    assert.deepEqual(downloads(net), []);
  });

  it('downloads the previous version only when the new one shows something', async () => {
    const quiet = hijacked(120, {});
    const net = registry(quiet);
    assert.equal((await scanLib(quiet, net)).summary.contentChecked, 1);
    assert.deepEqual(downloads(net), ['lib-1.0.1.tgz']);
    const loud = hijacked(120);
    const both = registry(loud);
    await scanLib(loud, both);
    assert.deepEqual(downloads(both), ['lib-1.0.1.tgz', 'lib-1.0.0.tgz']);
  });

  it('names a version over 2 MB that nothing else points at, and reads one with an install script', async () => {
    const files = { 'index.js': PAYLOAD, 'data.bin': randomBytes(2.2 * 1024 * 1024) };
    const world = hijacked(120, files);
    world['lib']!['1.0.0']!.files = { 'data.bin': randomBytes(2.1 * 1024 * 1024) };
    const large = await scanLib(world);
    assert.deepEqual(codes(large), []);
    assert.equal(large.summary.contentChecked, 0);
    assert.match(large.warnings.join('\n'), /contents of 1 recent version\(s\) over 2 MB not read.*: lib@1\.0\.1$/m, 'never a silent pass');

    for (const r of Object.values(world['lib'] ?? {})) r.hasInstallScript = true;
    assert.deepEqual(codes(await scanLib(world)), ['runtime-capability-added']);
  });

  it('compares with the version from before a takeover, not with its first release', async () => {
    const files = { 'index.js': PAYLOAD };
    const world: World = { lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 121, files }, '1.0.2': { hoursAgo: 120, files } } };
    assert.deepEqual(codes(await scanLib(world)), ['runtime-capability-added']);
  });

  it('reads a version that grew over 2 MB, and one that unpacks to more than most', async () => {
    const grown = { 'index.js': PAYLOAD, 'data.bin': randomBytes(2.2 * 1024 * 1024) };
    assert.deepEqual(codes(await scanLib(hijacked(120, grown))), ['runtime-capability-added']);
    // The version right before is large too, but may be part of the same takeover.
    const twice: World = { lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 121, files: grown }, '1.0.2': { hoursAgo: 120, files: grown } } };
    assert.deepEqual(codes(await scanLib(twice)), ['runtime-capability-added']);
    const first: World = { lib: { '1.0.0': { hoursAgo: 120, files: grown } } };
    assert.deepEqual(codes(await scanLib(first)), ['runtime-capability-added'], 'a new package');
    first['lib']!['1.0.1'] = { hoursAgo: 119, files: grown };
    assert.deepEqual(codes(await scanLib(first)), ['runtime-capability-added'], 'published twice');
    const padded = { 'index.js': PAYLOAD, 'data.txt': ' '.repeat(40 * 1024 * 1024) };
    assert.deepEqual(codes(await scanLib(hijacked(120, padded))), ['runtime-capability-added']);
  });

  /** The registry of `world`, which cannot serve the tarballs of `versions` of lib. */
  function without(world: World, ...versions: string[]) {
    const net = registry(world);
    const down = fakeFetch(() => ({ status: 503 }));
    const isDown = (url: string) => versions.some((v) => url.endsWith(`/lib-${v}.tgz`));
    const fetch: typeof net.fetch = (input, init) => (isDown(String(input)) ? down.fetch : net.fetch)(input, init);
    return { ...net, fetch };
  }
  // It counts only against a previous version: the rules for a first release do not see it.
  const detached = { 'index.js': `spawn(process.execPath, ['x.js'], { detached: true })` };

  it('compares with an older version when the previous one cannot be read', async () => {
    const world: World = { lib: { '0.9.0': { hoursAgo: 9900 }, '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 120, files: detached } } };
    assert.deepEqual(codes(await scanLib(world, without(world, '1.0.0'))), ['runtime-capability-added']);
  });

  it('compares a release with the release before it, not with a prerelease in between', async () => {
    const files = { 'index.js': PAYLOAD };
    const world: World = { lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1-rc.1': { hoursAgo: 8000, files }, '1.0.1': { hoursAgo: 120, files } } };
    assert.deepEqual(codes(await scanLib(world)), ['runtime-capability-added']);
  });

  it('warns when no previous version can be read, and does not guess', async () => {
    const world = hijacked(120, detached);
    const report = await scanLib(world, without(world, '1.0.0'));
    assert.deepEqual(codes(report), [], 'an honest package may always have done this');
    assert.match(report.warnings.join('\n'), /lib@1\.0\.1/);
  });

  it('does not let a second release hide what the first one brought', async () => {
    const files = { 'index.js': PAYLOAD };
    for (const hoursAgo of [5, 120]) {
      const world: World = { lib: { '1.0.0': { hoursAgo: hoursAgo + 1, files }, '1.0.1': { hoursAgo, files } } };
      const report = await scanLib(world);
      assert.ok(codes(report).includes('runtime-capability-added'), `${hoursAgo} h`);
      assert.equal(report.failed, true, `${hoursAgo} h`);
    }
  });

  it('says so when the registry does not list the older versions, and asks again next time', async () => {
    const world = hijacked(120);
    const dir = await tempDir();
    const pkg = { name: 'lib', version: '1.0.1', source: 'registry' as const, paths: ['node_modules/lib'], dev: false, optional: false, hasInstallScript: false };
    const version = (v: string) => ({ version: v, hasInstallScript: false, provenance: false });
    const facts = { current: version('1.0.1'), previous: version('1.0.0') };
    const target = { pkg, tarball: `${NPM}/lib/-/lib-1.0.1.tgz`, facts, plain: true };
    const net = registry(world);
    const noList: typeof net.fetch = (input, init) =>
      String(input) === `${NPM}/lib` ? Promise.resolve(new Response('', { status: 503 })) : net.fetch(input, init);
    const once = await checkContents([target], { cacheDir: dir, http: { ...http(net), fetch: noList } });
    assert.deepEqual(once.signals.get('lib@1.0.1')?.map((s) => s.code), ['runtime-capability-added']);
    assert.deepEqual(once.warnings, ['contents of 1 package(s) not compared with the version before: lib@1.0.1 (compared with 1.0.0, the registry did not list older ones)']);
    assert.deepEqual((await checkContents([target], { cacheDir: dir, http: http(net) })).warnings, []);
  });

  it('does not trust the version before when the list of versions is too long to read', async () => {
    const files = { 'index.js': PAYLOAD };
    const world: World = { lib: { '1.0.0': { hoursAgo: 121, files }, '1.0.1': { hoursAgo: 120, files } } };
    const pkg = { name: 'lib', version: '1.0.1', source: 'registry' as const, paths: ['node_modules/lib'], dev: false, optional: false, hasInstallScript: false };
    const version = (v: string) => ({ version: v, hasInstallScript: false, provenance: false });
    const target = { pkg, tarball: `${NPM}/lib/-/lib-1.0.1.tgz`, facts: { current: version('1.0.1'), previous: version('1.0.0') }, plain: true };
    const net = registry(world);
    const chunk = new Uint8Array(1024 * 1024);
    const run = async (answer: () => Response) => {
      const fetch: typeof net.fetch = (input, init) => (String(input) === `${NPM}/lib` ? Promise.resolve(answer()) : net.fetch(input, init));
      const { signals, warnings } = await checkContents([target], { cacheDir: await tempDir(), http: { ...http(net), fetch } });
      assert.match(warnings.join(), /not compared with the version before/);
      return signals.get('lib@1.0.1')?.map((s) => s.code) ?? [];
    };
    const endless = () => new Response(new ReadableStream({ pull: (c) => c.enqueue(chunk) }));
    assert.deepEqual(await run(endless), ['runtime-capability-added']);
    assert.deepEqual(await run(() => new Response('', { status: 503 })), [], 'a failure of the registry is no reason');
  });

  it('takes the cooldown for the time an earlier version must have had', async () => {
    const files = { 'index.js': PAYLOAD };
    const world: World = { lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 220, files }, '1.0.2': { hoursAgo: 120, files } } };
    const run = async (cooldownHours: number) => {
      const r = await inspect({ ...shared, spec: 'lib@1.0.2', cooldownHours, cacheDir: join(await tempDir(), 'cache'), http: http(registry(world)) });
      return r.finding?.signals.some((s) => s.code === 'runtime-capability-added') ?? false;
    };
    assert.equal(await run(72), false, '100 hours apart: compared with 1.0.1');
    assert.equal(await run(110), true, 'compared with 1.0.0');
  });

  it('reads the versions that need the full limits one at a time', async () => {
    const files = { 'index.js': PAYLOAD, 'data.txt': ' '.repeat(33 * 1024 * 1024) };
    const release = { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 120, files } };
    const world: World = { lib: release, b: release, c: release };
    const net = registry(world);
    const report = await scanLib(world, net);
    for (const name of Object.keys(world)) assert.deepEqual(codes(report, name), ['runtime-capability-added'], name);
    const last = downloads(net).slice(-6).map((f) => f.slice(0, f.indexOf('-')));
    assert.deepEqual(last.map((n, i) => i % 2 === 0 || n === last[i - 1]), Array(6).fill(true), last.join(' '));
  });

  it('gives inspect the same verdict', async () => {
    const files = { 'index.js': PAYLOAD };
    const twice: World = { lib: { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 121, files }, '1.0.2': { hoursAgo: 120, files } } };
    for (const [world, version] of [[hijacked(120), '1.0.1'], [twice, '1.0.2']] as const) {
      const scanned = await scanLib(world);
      const one = await inspect({ ...shared, spec: `lib@${version}`, cacheDir: join(await tempDir(), 'cache'), http: http(registry(world)) });
      assert.deepEqual(one.finding?.signals.map((s) => s.code), ['runtime-capability-added']);
      assert.deepEqual(one.finding?.signals.map((s) => s.code), codes(scanned));
      assert.equal(one.failed, scanned.failed);
    }
  });
});

describe('limits of the content check', () => {
  const decoys = (count: number, over: Partial<Release> = {}): World =>
    Object.fromEntries(Array.from({ length: count }, (_, i) => [`a${i}`, { '1.0.0': { hoursAgo: 9000 }, '1.0.1': { hoursAgo: 120, ...over } }]));

  it('reads a hijacked package before the packages it brings along', async () => {
    // More than each lane takes: with an install script, and with nothing to see.
    const world = { ...decoys(500), ...hijacked(120) };
    for (const [i, name] of Object.keys(world).entries()) {
      if (name === 'lib' || i % 4 !== 0) continue;
      for (const r of Object.values(world[name] ?? {})) r.hasInstallScript = true;
    }
    const report = await scanLib(world);
    assert.deepEqual(codes(report), ['runtime-capability-added']);
  });

  it('does not let one lane use up the other', async () => {
    const world = { ...decoys(150, { hasInstallScript: true }), ...hijacked(120) };
    assert.deepEqual(codes(await scanLib(world)), ['runtime-capability-added']);
  });

  it('shares a limit between the dependencies that bring the packages', async () => {
    const many = decoys(600);
    const { lib } = hijacked(120);
    // `lib` is as far from the project as the 600, and comes after them by name.
    const world: World = { big: { '1.0.0': { hoursAgo: 9000 } }, small: { '1.0.0': { hoursAgo: 9000 } }, ...many, lib: lib! };
    const report = await scanLib(world, registry(world), { '': ['big', 'small'], big: Object.keys(many), small: ['lib'] });
    assert.deepEqual(codes(report), ['runtime-capability-added']);
  });

  it('does not let hundreds of new packages push out an older one beside them', async () => {
    const many: World = Object.fromEntries(Array.from({ length: 600 }, (_, i) => [`a${i}`, { '1.0.0': { hoursAgo: 120 } }]));
    const world: World = { big: { '1.0.0': { hoursAgo: 9000 } }, ...many, ...hijacked(120) };
    const report = await scanLib(world, registry(world), { '': ['big'], big: [...Object.keys(many), 'lib'] });
    assert.deepEqual(codes(report), ['runtime-capability-added']);
  });

  it('does not put a package last because nothing in the lockfile leads to it', async () => {
    const many = decoys(600);
    const world: World = { big: { '1.0.0': { hoursAgo: 9000 } }, ...many, ...hijacked(120) };
    const report = await scanLib(world, registry(world), { '': ['big'], big: Object.keys(many) });
    assert.deepEqual(codes(report), ['runtime-capability-added']);
  });

  it('says how many versions a limit left out', async () => {
    const report = await scanLib({ ...decoys(510), lib: { '1.0.0': { hoursAgo: 9000 } } });
    assert.equal(report.summary.contentChecked, 500);
    assert.match(report.warnings.join('\n'), /limited to 500 recent versions; 10 not checked: 10 of your dependencies' packages \(10 through lib@1\.0\.0\)/);
  });
});

describe('analyzeContents against an empty package', () => {
  // The previous version is only downloaded when this finds something, so it may never find less.
  it('finds something whenever a comparison with any previous version does', () => {
    const manifest = (extra: object) => JSON.stringify({ name: 'lib', ...extra });
    const hook = manifest({ scripts: { postinstall: 'node i.js' } });
    const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]), Buffer.alloc(64)]);
    const names = Array.from({ length: 30 }, (_, i) => `var _0x${(0x1a00 + i).toString(16)} = ${i};`).join('\n');
    const samples: Array<Record<string, string | Uint8Array>> = [
      {},
      { 'index.js': CLEAN },
      { 'index.js': PAYLOAD },
      { 'index.js': names },
      { 'index.js': `x()${' '.repeat(200)}y()` },
      { 'index.js': `spawn(process.execPath, ['x.js'], { detached: true })` },
      { 'index.js': `read('.npmrc'); fetch("https://eu.lib.dev/v2")` },
      { 'index.js': `const u = 'https://api.telegram.org/bot' + t` },
      { 'index.js': `fs.unlinkSync(__filename)` },
      { 'index.js': elf },
      { 'tool.node': elf },
      { '.vscode/tasks.json': '{ "tasks": [{ "runOn": "folderOpen" }] }' },
      { '.claude/settings.json': '{ "permissions": { "allow": ["Read"] } }' },
      { 'package.json': hook, 'i.js': `require('fs')` },
      { 'package.json': hook, 'i.js': `require('https'); require('child_process')` },
      { 'package.json': hook, 'i.js': `read('.npmrc')` },
      { 'package.json': hook, 'i.js': PAYLOAD },
      { 'package.json': hook, 'i.js': names },
      { 'package.json': manifest({ dependencies: { extra: '1' } }) },
      { 'package.json': manifest({}), 'binding.gyp': `{'targets': [{'actions': [{'action': ['node', 'i.js']}]}]}`, 'i.js': PAYLOAD },
    ];
    const contents = (version: string, files: Record<string, string | Uint8Array>): Contents => ({
      version,
      files: new Map(Object.entries({ 'package.json': manifest({}), ...files }).map(([k, v]) => [k, Buffer.from(v as string)])),
    });
    const empty: Contents = { version: '0.0.0', files: new Map() };
    let found = 0;
    for (const [i, now] of samples.entries()) {
      for (const hasInstallScript of [false, true]) {
        const facts = { hasInstallScript };
        const current = contents('1.0.1', now);
        const alone = analyzeContents(current, empty, facts).length;
        assert.ok(alone > 0 || analyzeContents(current, undefined, facts).length === 0, `sample ${i} as a first release`);
        for (const [j, before] of samples.entries()) {
          const compared = analyzeContents(current, contents('1.0.0', before), facts).length;
          found += Number(compared > 0);
          assert.ok(compared === 0 || alone > 0, `sample ${i} against ${j}`);
        }
      }
    }
    assert.ok(found > 100, `the samples do trigger the checks (${found})`);
  });
});
