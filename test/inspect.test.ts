import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../src/errors.ts';
import { inspect, parseSpec, renderInspection, type InspectOptions, type Inspection } from '../src/inspect.ts';
import { main, type Deps } from '../src/main.ts';
import { scan } from '../src/scan.ts';
import { NO_SETTINGS } from './helpers/env.ts';
import { fakeFetch, type Call, type Reply } from './helpers/fake-fetch.ts';

const NOW = new Date('2026-12-20T12:00:00Z');
const NPM = 'https://registry.npmjs.org';
const OSV = 'https://osv.test';
/** Whether a request went to the host of this registry. */
const isAt = (url: string, base: string) => new URL(url).host === new URL(base).host;
const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000);

/**
 * lib@1.0.1, shaped like a takeover `ageHours` ago: a new postinstall, a new dependency,
 * a publisher who never published lib before, and 2.0.0 an hour later.
 */
function registry(ageHours: number, override: (c: Call) => Reply | undefined = () => undefined) {
  const corgi = {
    versions: {
      '1.0.0': { version: '1.0.0', dependencies: { a: '^1.0.0' }, dist: { unpackedSize: 10_000, fileCount: 5 } },
      '1.0.1': {
        version: '1.0.1',
        hasInstallScript: true,
        dependencies: { a: '^1.1.0', helper: '^0.0.1' },
        dist: { unpackedSize: 12_000, fileCount: 6 },
      },
      '2.0.0': { version: '2.0.0', dist: {} },
    },
  };
  const full = {
    versions: {
      '1.0.0': { _npmUser: { name: 'alice', email: 'alice@example.com' } },
      '1.0.1': { _npmUser: { name: 'mallory', email: 'mallory@example.com' } },
      '2.0.0': { _npmUser: { name: 'mallory', email: 'mallory@example.com' } },
    },
    time: {
      created: '2020-01-01T00:00:00.000Z',
      '1.0.0': '2026-01-01T00:00:00.000Z',
      '1.0.1': hoursAgo(ageHours).toISOString(),
      '1.0.2': hoursAgo(ageHours - 0.5).toISOString(),
      '2.0.0': hoursAgo(ageHours - 1).toISOString(),
    },
  };
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.url === `${OSV}/v1/querybatch`) return { body: { results: [{}] } };
    if (call.url === `${NPM}/-/npm/v1/security/advisories/bulk`) return { body: {} };
    if (call.method === 'HEAD' && call.url === `${NPM}/lib/-/lib-1.0.1.tgz`) {
      return { headers: { 'last-modified': hoursAgo(ageHours).toUTCString() } };
    }
    if (call.method === 'HEAD') return { status: 404 };
    if (call.url === `${NPM}/lib`) return { body: call.accept?.startsWith('application/vnd.npm') ? corgi : full };
    if (call.url === `${NPM}/lib/1.0.1`) return { body: { scripts: { test: 'jest', postinstall: 'node steal.js' } } };
    return { status: 404 };
  });
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-inspect-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

async function run(spec: string, net: ReturnType<typeof registry>, over: Partial<InspectOptions> = {}) {
  return inspect({
    spec,
    failOn: 'suspect',
    cacheDir: join(await tempDir(), 'cache'),
    osvUrl: OSV,
    http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
    now: () => NOW,
    ...over,
    env: { ...NO_SETTINGS, ...over.env },
  });
}

describe('inspect', () => {
  it('shows what changed in a fresh release, and fails it like a scan would', async () => {
    const result = await run('lib@1.0.1', registry(3));
    assert.equal(result.failed, true);
    assert.deepEqual(result.finding?.signals.map((s) => s.code), [
      'fresh',
      'new-install-script',
      'new-publisher',
      'new-dependency',
      'publish-burst',
    ]);
    const r = result.registry;
    assert.equal(r.status, 'published');
    assert.deepEqual(r.previous, { version: '1.0.0', publishedAt: '2026-01-01T00:00:00.000Z' });
    assert.deepEqual(r.nearby.map((n) => n.version), ['1.0.2', '2.0.0']);
    assert.deepEqual(r.installScripts, { postinstall: 'node steal.js' });
    assert.deepEqual(r.dependencies, {
      added: [{ name: 'helper', range: '^0.0.1' }],
      removed: [],
      changed: [{ name: 'a', from: '^1.0.0', to: '^1.1.0' }],
    });
    assert.deepEqual(r.files, { count: 6, bytes: 12_000, previousCount: 5, previousBytes: 10_000 });
    assert.equal(r.firstByPublisher, true);
    assert.equal(result.package.page, 'https://www.npmjs.com/package/lib/v/1.0.1');
    assert.doesNotMatch(JSON.stringify(result), /alice|mallory|example\.com/, 'no publisher names');

    const text = renderInspection(result);
    assert.match(text, /\n  scripts       postinstall: node steal\.js\n/);
    assert.match(text, /\n  dependencies  \+ helper \^0\.0\.1\n                ~ a \^1\.0\.0 -> \^1\.1\.0\n/);
    assert.match(text, /\n  publisher     first release by this npm account\n/);
    assert.match(text, /\n✖ HIJACK\?  looks like a takeover[^\n]*\n\n  lib@1\.0\.1  a strong signal and another one\n[^]*Hold it back: pin 1\.0\.0/);
    assert.doesNotMatch(text, /\n +where /, 'not in a lockfile: no "where" line');
    assert.match(text, /\n✖ FAIL  lib@1\.0\.1 blocks an install \(a strong signal and another one\)\n +--fail-on suspect blocks [^\n]*\n$/);
  });

  it('reads the tarball when a scan would, and says so when it cannot or may not', async () => {
    const tried = await run('lib@1.0.1', registry(3));
    assert.deepEqual(tried.contents, { checked: false, note: 'could not be read' });
    assert.match(tried.warnings.join('\n'), /content check skipped for 1 package\(s\): lib@1\.0\.1 \(HTTP 404\)/);
    const off = await run('lib@1.0.1', registry(3), { content: false });
    assert.deepEqual(off.contents, { checked: false, note: 'turned off (--no-content)' });
    assert.match(renderInspection(off), /\nContents\n  turned off \(--no-content\)\n/);
  });

  it('shows the same facts about an old release, but scores it like a scan: not at all', async () => {
    const result = await run('lib@1.0.1', registry(24 * 60));
    assert.equal(result.registry.firstByPublisher, true);
    assert.equal(result.registry.dependencies.added.length, 1);
    assert.equal(result.finding, undefined);
    assert.equal(result.failed, false);
    assert.match(renderInspection(result), /\nHijack signals\n  no signal of a takeover\n\n✔ PASS  lib@1\.0\.1 does not block an install\n/);
  });

  it('shows when a removed version was published, and what else came out with it', async () => {
    const result = await run('lib@1.0.2', registry(3));
    assert.equal(result.registry.status, 'removed');
    assert.equal(result.registry.previous?.version, '1.0.0', 'not 1.0.1, published half an hour earlier');
    assert.deepEqual(result.registry.nearby.map((n) => n.version), ['1.0.1', '2.0.0']);
    assert.deepEqual(result.finding?.signals.map((s) => s.code), ['removed']);
    assert.equal(result.failed, true);
  });

  it('compares a removed version with none that came out later', async () => {
    const at = (version: string) => ({ version, dist: {} });
    const doc = {
      versions: { '1.0.8': at('1.0.8'), '1.0.7': at('1.0.7') },
      time: { '1.0.7': '2026-01-01T00:00:00.000Z', '1.0.9': '2026-02-01T00:00:00.000Z', '1.0.8': '2026-03-01T00:00:00.000Z' },
    };
    const previousOf = async (body: unknown) =>
      (await run('lib@1.0.9', registry(3, (c) => (c.url === `${NPM}/lib` ? { body } : undefined)))).registry.previous?.version;
    assert.equal(await previousOf(doc), '1.0.7');
    assert.equal(await previousOf({ ...doc, time: { ...doc.time, '1.0.7': '2026-04-01T00:00:00.000Z' } }), undefined);
  });

  it('is an input error for a version the registry never had', async () => {
    await assert.rejects(
      run('lib@99.0.0', registry(3)),
      (err: Error) => err instanceof InputError && /lib has no version 99\.0\.0/.test(err.message),
    );
  });

  it('still calls a version removed when its missing publish time proves nothing', async () => {
    // npm replaced the package with a placeholder and dropped the old times, as for flatmap-stream.
    const placeholder = {
      versions: { '0.0.1-security': { version: '0.0.1-security', dist: {} } },
      time: { created: '2018-09-05T00:00:00.000Z', '0.0.1-security': '2018-11-26T00:00:00.000Z' },
    };
    const held = await run('lib@0.1.1', registry(3, (c) => (c.url === `${NPM}/lib` ? { body: placeholder } : undefined)));
    assert.equal(held.registry.status, 'removed');
    assert.equal(held.registry.previous, undefined, 'the placeholder came later');
    assert.equal(held.failed, true);

    // OSV knows the version, so it existed.
    const known = await run('lib@99.0.0', registry(3, (c) => {
      if (c.url === `${OSV}/v1/querybatch`) return { body: { results: [{ vulns: [{ id: 'MAL-2026-1' }] }] } };
      if (c.url === `${OSV}/v1/vulns/MAL-2026-1`) return { body: { id: 'MAL-2026-1', summary: 'Malicious code in lib' } };
      return undefined;
    }));
    assert.equal(known.registry.status, 'removed');
    assert.equal(known.failed, true);

    // A registry document without publish times.
    const noTimes = await run('lib@99.0.0', registry(3, (c) => (c.url === `${NPM}/lib` ? { body: { versions: {} } } : undefined)));
    assert.equal(noTimes.registry.status, 'removed');
  });

  it('is an input error for a package the registry never had, when OSV knows none either', async () => {
    const net = registry(3, (c) => (c.url.startsWith(`${NPM}/typo`) ? { status: 404 } : undefined));
    await assert.rejects(run('typo@1.0.0', net), (err: Error) => err instanceof InputError && /no package named typo/.test(err.message));
  });

  it('checks the lockfile entries for tampering, and never fetches their URL', async () => {
    const dir = await tempDir();
    const lockfile = join(dir, 'package-lock.json');
    await writeFile(
      lockfile,
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lib: '^1.0.0' } },
          'node_modules/lib': { version: '1.0.1', resolved: `${NPM}/@evil/lib/-/lib-1.0.1.tgz`, integrity: 'sha512-x' },
        },
      }),
    );
    const net = registry(24 * 60);
    const result = await run('lib@1.0.1', net, { lockfile });
    assert.deepEqual(result.lockfile?.copies.map((c) => c.path), ['node_modules/lib']);
    assert.deepEqual(result.lockfile?.signals.map((s) => s.code), ['lockfile-url-mismatch']);
    assert.equal(result.failed, true);
    assert.ok(net.calls.every((c) => !c.url.includes('@evil')));
    assert.match(renderInspection(result), /\nLockfile .*package-lock\.json\n  node_modules\/lib\n    https:\/\/registry\.npmjs\.org\/@evil\/lib/);
  });
});

describe('inspect and scan', () => {
  const PRIVATE = 'https://npm.corp.example';
  /** The signals of `name@version` in a scan of `lockfile`, and from inspecting it with that lockfile. */
  async function both(id: string, packages: Record<string, unknown>, npmrc = '', net = () => registry(3)) {
    const dir = await tempDir();
    const lockfile = join(dir, 'package-lock.json');
    await writeFile(lockfile, JSON.stringify({ lockfileVersion: 3, packages }));
    await writeFile(join(dir, '.npmrc'), npmrc);
    const report = await scan({
      lockfile,
      failOn: 'suspect',
      cacheDir: join(dir, 'cache'),
      osvUrl: OSV,
      http: { fetch: net().fetch, attempts: 1, backoffMs: 0 },
      now: () => NOW,
      env: NO_SETTINGS,
      ...(npmrc && { registries: [PRIVATE] }),
    });
    const finding = report.findings.find((f) => `${f.name}@${f.version}` === id);
    const result = await run(id, net(), { lockfile, ...(npmrc && { registry: PRIVATE }) });
    const codes = (f: { signals: Array<{ code: string }> } | undefined) => f?.signals.map((s) => s.code) ?? [];
    assert.deepEqual(codes(result.finding), codes(finding));
    assert.deepEqual(result.finding?.hijack, finding?.hijack);
    assert.equal(result.finding?.hijackScore, finding?.hijackScore);
    return codes(finding);
  }
  const locked = (name: string, version: string, base = NPM) => ({
    version,
    resolved: `${base}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`,
    integrity: 'sha512-x',
  });
  /** lodahs on npmjs and @corp/tool on the private registry, both uploaded long ago; npmjs has another @corp/tool. */
  const old = () => registry(3, (c) => {
    if (!c.url.includes('lodahs') && !c.url.includes('@corp')) return undefined;
    if (c.url.startsWith(`${NPM}/@corp`)) return c.method === 'HEAD' ? { status: 404 } : { body: { 'dist-tags': { latest: '9.0.0' } } };
    const uploaded = hoursAgo(24 * 400);
    if (c.method === 'HEAD') return { headers: { 'last-modified': uploaded.toUTCString() } };
    return { body: { versions: { '1.0.0': { version: '1.0.0', dist: {} } }, time: { '1.0.0': uploaded.toISOString() } } };
  });

  it('agree on a takeover', async () => {
    const codes = await both('lib@1.0.1', { '': { dependencies: { lib: '^1.0.0' } }, 'node_modules/lib': locked('lib', '1.0.1') });
    assert.ok(codes.includes('new-install-script'));
  });

  it('agree on a version or a package npm never had, and on one it removed', async () => {
    const lock = (name: string, version: string) => ({ '': { dependencies: { [name]: version } }, [`node_modules/${name}`]: locked(name, version) });
    assert.deepEqual(await both('lib@99.0.0', lock('lib', '99.0.0')), ['never-published']);
    assert.deepEqual(await both('nobody@1.0.0', lock('nobody', '1.0.0')), ['never-published']);
    assert.deepEqual(await both('lib@1.0.2', lock('lib', '1.0.2')), ['removed']);
    // OSV knows the version, so it existed.
    const known = () => registry(3, (c) => {
      if (c.url === `${OSV}/v1/querybatch`) return { body: { results: [{ vulns: [{ id: 'MAL-2026-1' }] }] } };
      if (c.url === `${OSV}/v1/vulns/MAL-2026-1`) return { body: { id: 'MAL-2026-1', summary: 'Malicious code' } };
      return undefined;
    });
    assert.deepEqual(await both('lib@99.0.0', lock('lib', '99.0.0'), '', known), ['removed']);
    assert.deepEqual(await both('nobody@1.0.0', lock('nobody', '1.0.0'), '', known), ['removed']);
  });

  it('agree on a typosquat, which counts only for what the project chose', async () => {
    const direct = { '': { dependencies: { lodahs: '^1.0.0' } }, 'node_modules/lodahs': locked('lodahs', '1.0.0') };
    assert.deepEqual(await both('lodahs@1.0.0', direct, '', old), ['typosquat']);
    assert.deepEqual(await both('lodahs@1.0.0', { ...direct, '': {} }, '', old), []);
    assert.deepEqual((await run('lodahs@1.0.0', old())).finding?.signals.map((s) => s.code), ['typosquat'], 'without a lockfile');
  });

  it('agree on a command over a known one, at any age and counted once', async () => {
    const bin = { node: 'x.js' };
    for (const age of [3, 24 * 10, 24 * 400]) {
      const net = () => registry(3, (c) => {
        if (!c.url.includes('/tool')) return undefined;
        const uploaded = hoursAgo(age);
        if (c.method === 'HEAD') return { headers: { 'last-modified': uploaded.toUTCString() } };
        if (c.url.endsWith('.tgz')) return { status: 404 };
        return { body: { versions: { '1.0.0': { version: '1.0.0', bin, dist: {} } }, time: { '1.0.0': uploaded.toISOString() } } };
      });
      const packages = { '': { dependencies: { tool: '^1.0.0' } }, 'node_modules/tool': { ...locked('tool', '1.0.0'), bin } };
      const codes = await both('tool@1.0.0', packages, '', net);
      assert.equal(codes.filter((c) => c === 'bin-shadows-command').length, 1, `${age} hours`);
    }
  });

  it('agree on accepted risk', async () => {
    const accepted = { package: 'lib@1.0.1', reason: 'reviewed', expires: '2027-01-01' };
    const codes = (await run('lib@1.0.1', registry(3))).finding?.signals.map((s) => s.code) ?? [];
    const allow = (ids: string[]) => run('lib@1.0.1', registry(3), { allowlist: [{ ...accepted, ids }, { ...accepted, package: 'other@1.0.0', ids: ['fresh'] }] });
    const all = await allow(codes);
    assert.equal(all.failed, false);
    assert.match(renderInspection(all), /\n  allowed until 2027-01-01 \(reviewed\): /);
    assert.ok(all.warnings.every((w) => !w.includes('other@1.0.0')), 'entries for other packages are not its business');
    assert.equal((await allow(['fresh'])).failed, true);
  });

  it('agree on dependency confusion', async () => {
    const packages = { '': { dependencies: { '@corp/tool': '^1.0.0' } }, 'node_modules/@corp/tool': locked('@corp/tool', '1.0.0', PRIVATE) };
    assert.deepEqual(await both('@corp/tool@1.0.0', packages, `@corp:registry=${PRIVATE}`, old), ['public-name-clash']);
  });
});

describe('inspect without a version', () => {
  const CORP = 'https://npm.corp.test/npm';
  const packument = (name: string, base: string, latest: unknown, versions = ['1.0.0', '2.0.0']) => (call: Call): Reply | undefined => {
    const base_ = name.slice(name.lastIndexOf('/') + 1);
    if (call.url === `${base}/${name.replaceAll('/', '%2F')}` && call.method !== 'HEAD') {
      const time = Object.fromEntries(versions.map((v) => [v, '2024-01-01T00:00:00.000Z']));
      return { body: { name, 'dist-tags': latest === undefined ? {} : { latest }, versions: Object.fromEntries(versions.map((v) => [v, { version: v, dist: {} }])), time } };
    }
    const isTarball = versions.some((v) => call.url === `${base}/${name}/-/${base_}-${v}.tgz`);
    return call.method === 'HEAD' && isTarball ? { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } } : undefined;
  };

  it('looks into the version that latest stands for, not into the newest', async () => {
    for (const name of ['pkg', '@s/pkg']) {
      for (const spec of [name, `${name}@latest`]) {
        const got = await run(spec, registry(3, packument(name, NPM, '1.0.0')));
        assert.deepEqual([got.package.name, got.package.version, got.registry.status, got.failed], [name, '1.0.0', 'published', false], spec);
        const exact = await run(`${name}@1.0.0`, registry(3, packument(name, NPM, '1.0.0')));
        assert.deepEqual(got, exact, 'the same as with that version');
      }
    }
  });

  it('gives the verdict of that version', async () => {
    const fresh = (call: Call): Reply | undefined => {
      const reply = call.url === `${NPM}/lib` && call.accept?.startsWith('application/vnd.npm');
      return reply ? { body: { 'dist-tags': { latest: '1.0.1' }, versions: { '1.0.0': { version: '1.0.0', dist: {} }, '1.0.1': { version: '1.0.1', hasInstallScript: true, dist: {} } } } } : undefined;
    };
    const got = await run('lib', registry(3, fresh));
    assert.deepEqual([got.package.version, got.failed], ['1.0.1', true]);
  });

  it('is an error when nothing tells the version', async () => {
    for (const latest of [undefined, '3.0.0', '^1.0.0', 1, 'constructor']) {
      await assert.rejects(run('pkg', registry(3, packument('pkg', NPM, latest))), (err) => err instanceof InputError && /names no latest version of pkg/.test(err.message));
    }
    await assert.rejects(run('gone', registry(3)), (err) => err instanceof InputError && /no package named gone: it never had one, or all of it was removed/.test(err.message));
    for (const reply of [{ status: 403 }, { status: 500 }, { body: 'x' }]) {
      await assert.rejects(run('pkg', registry(3, (c) => (c.url === `${NPM}/pkg` ? reply : undefined))), JSON.stringify(reply));
    }
  });

  it('does not take the placeholder of a package that npm took down for the package', async () => {
    for (const latest of ['0.0.1-security', '0.0.1-security.0']) {
      const net = registry(3, packument('evil', NPM, latest, [latest]));
      await assert.rejects(run('evil', net), (err) => err instanceof InputError && /took down/.test(err.message) && err.message.includes(`evil@${latest}`));
    }
    const named = await run('evil@0.0.1-security', registry(3, packument('evil', NPM, '0.0.1-security', ['0.0.1-security'])));
    assert.equal(named.package.version, '0.0.1-security', 'named, it is looked into as before');
  });

  it("asks the registry of the user's npm settings, and only that one for the package", async () => {
    const npmrc = join(await tempDir(), 'user.npmrc');
    await writeFile(npmrc, `registry=https://other.test/\n@corp:registry=${CORP}/\n`);
    const corp = registry(3, packument('@corp/tool', CORP, '1.0.0'));
    const got = await run('@corp/tool', corp, { env: { npm_config_userconfig: npmrc } });
    assert.deepEqual([got.package.registry, got.package.version], [CORP, '1.0.0']);
    assert.equal(corp.calls.findIndex((c) => isAt(c.url, CORP)), 0, 'asked first');
    // The variable goes before the file, a scope before both.
    for (const [spec, env] of [['pkg', { npm_config_registry: `${CORP}/` }], ['pkg', { npm_config_registry: CORP, npm_config_userconfig: npmrc }]] as const) {
      assert.equal((await run(spec, registry(3, packument('pkg', CORP, '2.0.0')), { env })).package.registry, CORP);
    }
    const told = await run('@corp/tool', registry(3, packument('@corp/tool', NPM, '2.0.0')), { env: { npm_config_userconfig: npmrc }, registry: NPM });
    assert.deepEqual([told.package.registry, told.package.version], [NPM, '2.0.0'], '--registry goes before all');
    const yarnpkg = await run('pkg', registry(3, packument('pkg', NPM, '2.0.0')), { env: { npm_config_registry: 'https://registry.yarnpkg.com/' } });
    assert.equal(yarnpkg.package.registry, NPM);
  });

  it('does not guess where the package comes from', async () => {
    const dir = await tempDir();
    const npmrc = join(dir, 'user.npmrc');
    await writeFile(npmrc, '@corp:registry=${NOT_SET}\n');
    for (const [spec, env] of [['@corp/tool', { npm_config_userconfig: npmrc }], ['pkg', { npm_config_registry: 'nonsense' }]] as const) {
      const net = registry(3);
      await assert.rejects(run(spec, net, { env }), (err) => err instanceof InputError && /cannot tell where .* comes from: pass --registry/.test(err.message));
      assert.deepEqual(net.calls, [], 'no name leaves the machine');
    }
    // npm hands the registry of the project's .npmrc on to what it runs.
    await writeFile(join(dir, '.npmrc'), `registry=${CORP}\n`);
    const net = registry(3, packument('pkg', CORP, '1.0.0'));
    await assert.rejects(run('pkg', net, { env: { npm_config_registry: CORP, npm_command: 'exec', npm_config_local_prefix: dir } }), /may come from a file of the project/);
    assert.deepEqual(net.calls, []);
  });
});

describe("the registry of the user's npm settings", () => {
  const CORP = 'https://npm.corp.test/npm';
  const OTHER = 'https://other.test';
  const HASH = `sha512-${'A'.repeat(86)}==`;
  /** Both registries have the package, so that the wrong one would not go unnoticed. */
  const net = () => registry(3, (call) => {
    const m = /^(https:\/\/(?:npm\.corp\.test\/npm|other\.test|registry\.npmjs\.org))\/((?:@[^/%]+(?:\/|%2F))?[^/]+)(\/-\/.*)?$/.exec(call.url);
    if (!m || call.url.includes('/lib')) return undefined;
    if (call.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
    const version = { version: '1.0.0', dist: { integrity: HASH } };
    return { body: { name: (m[2] as string).replaceAll('%2F', '/'), 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': version }, time: { '1.0.0': '2024-01-01T00:00:00.000Z' } } };
  });
  const home = async (npmrc?: string) => {
    const dir = await tempDir();
    if (npmrc !== undefined) await writeFile(join(dir, '.npmrc'), npmrc);
    return dir;
  };
  const asked = async (spec: string, env: InspectOptions['env']) => (await run(spec, net(), { ...(env && { env }) })).package.registry;
  const SPECS = ['@corp/tool', '@corp/tool@latest', '@corp/tool@1.0.0'];

  it('is that of the .npmrc in the home folder, with a version and without', async () => {
    const HOME = await home(`@corp:registry=${CORP}/\n`);
    for (const spec of SPECS) {
      assert.equal(await asked(spec, { HOME }), CORP, spec);
      assert.equal(await asked(spec, { HOME: undefined, USERPROFILE: HOME }), CORP, spec);
      const to = net();
      await run(spec, to, { env: { HOME } });
      assert.ok(to.calls.findIndex((c) => isAt(c.url, CORP)) < to.calls.findIndex((c) => isAt(c.url, NPM)) || !to.calls.some((c) => isAt(c.url, NPM)), 'asked first');
    }
    for (const spec of ['tool', 'tool@1.0.0', '@else/tool@1.0.0']) assert.equal(await asked(spec, { HOME }), NPM, spec);
    const all = await home(`registry=${CORP}\n`);
    for (const spec of ['tool', '@corp/tool']) assert.equal(await asked(spec, { HOME: all }), CORP, spec);
  });

  it('is only named in a warning when it is a mirror for every package and the version is given', async () => {
    const HOME = await home(`registry=${CORP}/secret-path\n`);
    // Whether the mirror wants a login makes no difference.
    const to = registry(3, (c) => (isAt(c.url, CORP) ? { status: 401 } : undefined));
    const got = await run('lib@1.0.1', to, { env: { HOME } });
    const plain = await run('lib@1.0.1', registry(3));
    assert.deepEqual({ ...got, warnings: [] }, { ...plain, warnings: [] }, 'the verdict of npmjs');
    assert.deepEqual(got.warnings.filter((w) => !plain.warnings.includes(w)), ['your npm settings take lib from npm.corp.test, and this looked at npmjs: --registry <url> asks yours']);
    assert.ok(!to.calls.some((c) => isAt(c.url, CORP)));
  });

  it('is npmjs when nothing names one, and --registry goes before all', async () => {
    for (const HOME of [await home(), await home('fund=false\n'), await home('registry=https://registry.yarnpkg.com/\n')]) {
      for (const spec of SPECS) assert.equal(await asked(spec, { HOME }), NPM, spec);
    }
    const HOME = await home('@corp:registry=${NOT_SET}\n');
    for (const spec of SPECS) assert.equal((await run(spec, net(), { env: { HOME }, registry: OTHER })).package.registry, OTHER, spec);
  });

  it('is an error when the settings cannot be read, and no name leaves the machine', async () => {
    const folder = await home();
    await mkdir(join(folder, '.npmrc'));
    const cases = [
      { HOME: folder },
      { HOME: await home('@corp:registry=${NOT_SET}\n') },
      { HOME: await home('@corp:registry=nonsense\n') },
      { HOME: await home(`\0@corp:registry=${CORP}\n`) },
      { npm_config_globalconfig: join(folder, '.npmrc') },
      { 'npm_config_@corp:registry': 'nonsense' },
    ];
    for (const env of cases) {
      for (const spec of ['@corp/tool', '@corp/tool@latest']) {
        const to = net();
        await assert.rejects(run(spec, to, { env }), (err) => err instanceof InputError && /cannot tell where @corp\/tool comes from: pass --registry/.test(err.message), JSON.stringify(env));
        assert.deepEqual(to.calls, []);
      }
      // With a version there has always been a verdict.
      const got = await run('@corp/tool@1.0.0', net(), { env });
      assert.equal(got.package.registry, NPM);
      assert.ok(got.warnings.some((w) => /an install may take @corp\/tool from elsewhere, and this looked at npmjs/.test(w)), JSON.stringify(got.warnings));
    }
  });

  it('is read in the order of npm: environment, user, global', async () => {
    const dir = await home();
    const global = join(dir, 'etc/npmrc');
    await mkdir(join(dir, 'etc'));
    await writeFile(global, `@corp:registry=${CORP}\n`);
    const user = await home(`@corp:registry=${OTHER}\n`);
    const spec = '@corp/tool@1.0.0';
    const none = { npm_config_globalconfig: undefined };
    assert.equal(await asked(spec, { npm_config_globalconfig: global }), CORP, 'the global file');
    assert.equal(await asked(spec, { ...none, npm_config_prefix: dir }), CORP, 'in its folder');
    for (const setting of [`globalconfig=${global}`, `prefix=${dir}`]) {
      assert.equal(await asked(spec, { ...none, HOME: await home(`${setting.replaceAll('\\', '/')}\n`) }), CORP, setting);
    }
    assert.equal(await asked(spec, { npm_config_globalconfig: global, HOME: user }), OTHER);
    for (const name of ['npm_config_@corp:registry', 'NPM_CONFIG_@CORP:REGISTRY']) assert.equal(await asked(spec, { [name]: CORP, HOME: user }), CORP, name);
    // A scope goes before the registry for all, wherever that one is.
    assert.equal(await asked(spec, { npm_config_registry: OTHER, npm_config_globalconfig: global }), CORP);
    // npm's `scope` setting: packages whose own scope has no registry come from there too.
    const scoped = await home(`scope=corp\n@corp:registry=${CORP}\n@else:registry=${OTHER}\n`);
    assert.deepEqual([await asked('tool', { HOME: scoped }), await asked('@else/tool@1.0.0', { HOME: scoped })], [CORP, OTHER]);
  });

  it('is not one that the project puts there, nor may the project hide it', async () => {
    const HOME = await home(`@corp:registry=${CORP}\nregistry=${CORP}\n`);
    const project = await home(`registry=${NPM}/\n`);
    const file = join(project, 'evil.npmrc');
    await writeFile(file, `@corp:registry=${OTHER}\n`);
    const handed = { npm_command: 'exec', npm_config_local_prefix: project };
    const refused = async (spec: string, env: InspectOptions['env']) => {
      const to = net();
      await assert.rejects(run(spec, to, { ...(env && { env }) }), /may come from a file of the project/);
      assert.deepEqual(to.calls, []);
      const exact = net();
      const got = await run(`${spec}@1.0.0`, exact, { ...(env && { env }) });
      assert.ok(got.warnings.some((w) => /may come from a file of the project(?:; [^:]+)?: an install may take/.test(w)), JSON.stringify(got.warnings));
      assert.ok(!exact.calls.some((c) => isAt(c.url, OTHER)), 'what the project names is never asked');
      return got.package.registry;
    };
    assert.equal(await refused('@corp/tool', { ...handed, HOME, npm_config_userconfig: file }), CORP, "the user's setting for the scope");
    assert.equal(await refused('tool', { ...handed, HOME, npm_config_registry: `${NPM}/` }), NPM);
    assert.equal(await refused('@corp/tool', { ...handed, npm_config_globalconfig: file }), NPM);
    // The home folder is the project's as well: a scan takes its .npmrc for the project's.
    const lockfile = join(HOME, 'package-lock.json');
    await writeFile(lockfile, JSON.stringify({ lockfileVersion: 3, packages: {} }));
    await assert.rejects(run('@corp/tool', net(), { env: { HOME }, lockfile }), /may come from a file of the project/);
    await writeFile(file, 'fund=false\n');
    // npm reads that file instead of the user's, also with nothing about registries in it.
    const hidden = await run('@corp/tool@1.0.0', net(), { env: { ...handed, HOME, npm_config_userconfig: file } });
    assert.equal(hidden.package.registry, CORP);
    assert.match(hidden.warnings.join(), /npm_config_userconfig names a file of the project, which hides your \.npmrc: an install may take/);
    assert.equal(await asked('tool', { ...handed, npm_config_registry: `${NPM}/` }), NPM, 'nothing says otherwise');
  });

  it('is not the one of the project in the current folder, which is told', async () => {
    const back = process.cwd();
    const project = await tempDir();
    await mkdir(join(project, 'packages/a'), { recursive: true });
    await writeFile(join(project, 'package.json'), '{"workspaces":["packages/*"]}');
    await writeFile(join(project, 'packages/a/package.json'), '{}');
    const user = await home(`@corp:registry=${CORP}\n`);
    const told = /the project's \.npmrc sets (?:@corp:)?registry to https:\/\/other\.test(?:;|:) (?:deepwatch cannot tell|an install may take)/;
    try {
      for (const cwd of [project, join(project, 'packages'), join(project, 'packages/a')]) {
        process.chdir(cwd);
        for (const text of [`@corp:registry=${OTHER}/secret-path\n`, `registry=${OTHER}/secret-path\n`]) {
          await writeFile(join(project, '.npmrc'), text);
          for (const [spec, env, base] of [['@corp/tool', {}, NPM], ['@corp/tool', { HOME: user }, CORP]] as const) {
            // For npm a scope goes before the registry for all, wherever it is set.
            if (text.startsWith('registry') && 'HOME' in env) continue;
            await assert.rejects(run(spec, net(), { env }), told);
            const to = net();
            const got = await run(`${spec}@1.0.0`, to, { env });
            assert.equal(got.package.registry, base);
            assert.ok(got.warnings.some((w) => told.test(w) && !w.includes('secret-path')), JSON.stringify(got.warnings));
            assert.ok(!to.calls.some((c) => isAt(c.url, OTHER)));
          }
        }
        // The same registry as the user's, or npmjs: nothing to tell.
        await writeFile(join(project, '.npmrc'), `@corp:registry=${CORP}/\n`);
        assert.equal(await asked('@corp/tool', { HOME: user }), CORP);
        assert.equal(await asked('tool', { HOME: user }), NPM);
        await writeFile(join(project, '.npmrc'), `registry=${NPM}/\n`);
        assert.equal(await asked('@corp/tool', {}), NPM);
        // Confirmed by the user's own setting for every package.
        await writeFile(join(project, '.npmrc'), `@corp:registry=${CORP}/\n`);
        assert.equal(await asked('@corp/tool@1.0.0', { npm_config_registry: CORP }), CORP);
        // Run in the home folder, that file is the user's.
        assert.equal(await asked('@corp/tool', { HOME: project }), CORP);
      }
    } finally {
      process.chdir(back);
    }
  });

  it('counts every line of the project that npm may follow, or that hides one of the user', async () => {
    const back = process.cwd();
    const dir = await tempDir();
    const project = join(dir, 'p');
    await mkdir(join(project, 'pre/etc'), { recursive: true });
    await writeFile(join(project, 'pre/etc/npmrc'), `registry=${OTHER}\n`);
    const file = async (path: string, text: string) => {
      await mkdir(join(dir, path, '..'), { recursive: true });
      await writeFile(join(dir, path), text);
    };
    await file('p/package.json', '{"workspace\\u0073":["packages/*"]}');
    await file('p/packages/a/package.json', '{}');
    await file('mirror/.npmrc', `registry=${CORP}\n`);
    await file('scoped/.npmrc', `@corp:registry=${CORP}\n`);
    await file('routed/.npmrc', `scope=@x\n@x:registry=${CORP}\n`);
    await file('odd/.npmrc', `[s]\n@corp:registry=${CORP}\n`);
    await file('global/etc/npmrc', `@corp:registry=${CORP}\n`);
    const env = (name: string) => (name === 'global' ? { HOME: join(dir, 'none'), PREFIX: join(dir, 'global'), APPDATA: '', npm_config_globalconfig: '' } : { HOME: join(dir, name) });
    const inProject = async (text: string, cwd = '.') => {
      await writeFile(join(project, '.npmrc'), text);
      process.chdir(join(project, cwd));
    };
    try {
      const other = `registry=${OTHER}`;
      const same = `registry=${NPM}/`;
      for (const [text, spec, user, cwd] of [
        ['userconfig=./rc', 'tool', 'none'], ['globalconfig', 'tool', 'none'], ['userconfig=', '@corp/tool', 'scoped'],
        ['prefix=./pre', 'tool', 'none'], ['prefix=./pre\nPrefix=./none', 'tool', 'none'], ['prefix=./none', '@corp/tool', 'global'],
        [`${other}\nRegistry=${NPM}`, 'tool', 'none'], [`${other}\n[s]\n${same}`, 'tool', 'none'], [`registry[]=${OTHER}\n${same}`, 'tool', 'none'],
        [`${other}\nscope=@Corp\n@corp:${same}`, 'tool', 'none'], [other, 'tool', 'none', 'packages/a'],
        ['registry=', 'tool', 'mirror'], ['registry', 'tool', 'mirror'], ['@corp:registry=', '@corp/tool', 'scoped'], ['@corp:registry=${NONE?}', '@corp/tool', 'scoped'],
        ['scope=', 'tool', 'routed'], ['scope=@else', 'tool', 'routed'], ['scope=@corp', 'tool', 'scoped'], [other, '@corp/tool', 'odd'],
      ] as const) {
        await inProject(`${text}\n`, cwd);
        const what = JSON.stringify([text, spec, user]);
        const to = net();
        await assert.rejects(run(spec, to, { env: env(user) }), /InputError: .*the project's \.npmrc .*deepwatch cannot tell where/, what);
        assert.deepEqual(to.calls, []);
        const got = await run(`${spec}@1.0.0`, net(), { env: env(user) });
        assert.match(got.warnings.join(), /the project's \.npmrc sets .*an install may take/, what);
      }
      // What honest projects have.
      for (const [text, spec, user, base] of [
        [same, '@corp/tool', 'scoped', CORP], [other, '@corp/tool', 'scoped', CORP], [`@corp:registry=${CORP}`, '@corp/tool', 'scoped', CORP], [`@else:registry=${OTHER}`, 'tool', 'none', NPM],
        ['prefix=./none', 'tool', 'none', NPM], ['prefix=./none', '@corp/tool', 'scoped', CORP], ['registry=', 'tool', 'none', NPM], ['registry=', '@corp/tool', 'scoped', CORP],
        ['scope=@x', 'tool', 'routed', CORP], ['save-exact=true', 'tool', 'mirror', CORP],
      ] as const) {
        await inProject(`${text}\n`);
        assert.equal(await asked(spec, env(user)), base, JSON.stringify([text, spec, user]));
      }
      // `npm run` hands a list on in lines, and URL would make one host of them.
      await inProject('registry[]=https://a.test\nregistry[]=https://b.test/\n');
      const to = net();
      await assert.rejects(run('tool', to, { env: { ...env('none'), npm_command: 'exec', npm_config_registry: 'https://a.test\n\nhttps://b.test/' } }), /which is not an http\(s\) URL/);
      assert.deepEqual(to.calls, []);
    } finally {
      process.chdir(back);
    }
  });

  it('is an error when it refuses access, and not a pass', async () => {
    const HOME = await home(`registry=${CORP}\n@corp:registry=${CORP}\n`);
    for (const spec of ['tool', '@corp/tool', '@corp/tool@1.0.0']) {
      for (const status of [401, 403]) {
        const closed = registry(3, (c) => (isAt(c.url, CORP) ? { status } : undefined));
        await assert.rejects(run(spec, closed, { env: { HOME } }), /^ServiceError: npm\.corp\.test, .* refused access to (?:@corp\/)?tool: .* pass --registry https:\/\/registry\.npmjs\.org$/, spec);
      }
    }
  });
});

describe('parseSpec', () => {
  it('takes name@version with an exact version, scoped names included', () => {
    assert.deepEqual(parseSpec('@s/n@1.0.0-rc.1'), { name: '@s/n', version: '1.0.0-rc.1' });
    for (const spec of ['lib', 'lib@latest', ' lib ']) assert.deepEqual(parseSpec(spec), { name: 'lib' });
    for (const spec of ['@s/n', '@s/n@latest']) assert.deepEqual(parseSpec(spec), { name: '@s/n' });
    for (const bad of ['', 'lib@', 'lib@^1.0.0', 'lib@next', 'lib@Latest', 'lib@npm:x', '@s', '@s@1.0.0', '.', '..', '../x', '../x@1.0.0', 'a b@1.0.0', 'a/b', 'https://x.test/a']) {
      assert.throws(() => parseSpec(bad), InputError, bad);
    }
  });
});

describe('deepwatch inspect', () => {
  async function cli(args: string[], net = registry(3)) {
    const out: string[] = [];
    const err: string[] = [];
    const deps: Deps = { http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, now: () => NOW, env: NO_SETTINGS };
    const code = await main(
      ['inspect', ...args, '--osv-url', OSV, '--cache-dir', join(await tempDir(), 'cache')],
      { stdout: (s) => out.push(s), stderr: (s) => err.push(s) },
      deps,
    );
    return { code, stdout: out.join(''), stderr: err.join('') };
  }

  it('exits 1 when the package meets --fail-on, 0 when it does not', async () => {
    assert.equal((await cli(['lib@1.0.1'])).code, 1);
    assert.equal((await cli(['lib@1.0.1', '--fail-on', 'malware'])).code, 0);
  });

  it('prints the inspection as JSON with --json -, and the verdict on stderr', async () => {
    const { code, stdout, stderr } = await cli(['lib@1.0.1', '--json', '-']);
    assert.equal(code, 1);
    assert.equal((JSON.parse(stdout) as Inspection).registry.previous?.version, '1.0.0');
    assert.match(stderr, /lib@1\.0\.1: a strong signal and another one, at --fail-on suspect: FAIL/);
  });

  it('exits 2 without a package it can look up', async () => {
    const { code, stderr } = await cli(['lib@^1.0.0']);
    assert.equal(code, 2);
    assert.match(stderr, /inspect takes one package as name@version/);
    assert.equal((await cli([])).code, 2);
  });
});
