import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { inspect } from '../../src/inspect.ts';
import type { Entry } from '../../src/lockfile/collect.ts';
import { checkPublishedHashes } from '../../src/registry/published.ts';
import { scan } from '../../src/scan.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';

/** A Yarn 1 project with an offline mirror: its hashes are compared with those npmjs publishes. */

const NPM = 'https://registry.npmjs.org';
const OSV = 'https://osv.test';
const NOW = () => new Date('2026-12-20T12:00:00Z');
const sri = (algorithm: string, text: string) => `${algorithm}-${createHash(algorithm).update(text).digest('base64')}`;
const sha1 = (text: string) => createHash('sha1').update(text).digest('hex');
const HONEST = sri('sha512', 'honest');
const OTHER = sri('sha512', 'other');
const URL_A = `${NPM}/a/-/a-1.0.0.tgz`;

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

interface Locked {
  name?: string;
  resolved?: string;
  integrity?: string;
}
async function project(locked: Locked[], files: Record<string, string> = { '.yarnrc': 'yarn-offline-mirror "./m"\n', 'm/a-1.0.0.tgz': 'x' }) {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-published-'));
  dirs.push(dir);
  const entries = locked.map(({ name = 'a', resolved = URL_A, integrity }, i) =>
    `"${name}@^1.0.${i}":\n  version "1.0.0"\n  resolved "${resolved}"\n${integrity === undefined ? '' : `  integrity "${integrity}"\n`}`,
  );
  const dependencies = Object.fromEntries(locked.map(({ name = 'a' }, i) => [name, `^1.0.${i}`]));
  const all = { '.git/HEAD': '', 'package.json': JSON.stringify({ dependencies }), 'yarn.lock': `# yarn lockfile v1\n\n\n${entries.join('\n')}`, ...files };
  for (const [name, text] of Object.entries(all)) {
    await mkdir(join(dir, name, '..'), { recursive: true });
    await writeFile(join(dir, name), text);
  }
  return dir;
}

function network(override: (call: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.url === `${OSV}/v1/querybatch`) return { body: { results: (call.body as { queries: unknown[] }).queries.map(() => ({})) } };
    if (call.url.endsWith('/advisories/bulk')) return { body: {} };
    if (call.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
    const m = /^https:\/\/registry\.npmjs\.org\/(a|@s%2Fb)\/1\.0\.0$/.exec(call.url);
    if (m) return { body: { name: decodeURIComponent(m[1] as string), version: '1.0.0', dist: { integrity: HONEST, shasum: sha1('honest') } } };
    return { status: 404 };
  });
}

async function check(dir: string, net = network(), registries: string[] = [], env: Record<string, string> = {}) {
  const report = await scan({
    lockfile: join(dir, 'yarn.lock'), failOn: 'suspect', registries, cacheDir: join(dir, '../', `${dir.split(/[\\/]/).pop()}-cache`),
    osvUrl: OSV, now: NOW, env: { HOME: join(dir, '../home'), ...env }, http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
  });
  dirs.push(`${dir}-cache`);
  return {
    failed: report.failed,
    codes: report.findings.flatMap((f) => f.signals.map((s) => s.code)),
    texts: report.findings.flatMap((f) => f.signals.map((s) => s.text)).join('\n'),
    warnings: report.warnings.filter((w) => /mirror/.test(w)),
    asked: net.calls.filter((c) => /\/1\.0\.0$/.test(c.url)).map((c) => c.url),
  };
}

describe('the hashes of a project with an offline mirror', () => {
  it('passes when they are the ones that npmjs publishes', async () => {
    for (const locked of [
      { integrity: HONEST },
      { integrity: `${sri('sha1', 'honest')} ${HONEST}` },
      { resolved: `${URL_A}#${sha1('honest')}` },
      { resolved: `https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#${sha1('honest')}` },
      { resolved: `a-1.0.0.tgz#${sha1('honest')}` },
    ]) {
      const got = await check(await project([locked]));
      assert.deepEqual([got.failed, got.codes, got.warnings, got.asked], [false, [], [], [`${NPM}/a/1.0.0`]], JSON.stringify(locked));
    }
  });

  it('fails when one of them is not, of whatever kind', async () => {
    for (const locked of [
      { integrity: OTHER },
      { integrity: `${HONEST} ${OTHER}` },
      { integrity: `${sri('sha1', 'honest')} ${OTHER}` },
      { resolved: `${URL_A}#${sha1('other')}` },
      { resolved: `a-1.0.0.tgz#${sha1('other')}` },
      { integrity: `${HONEST} ${sri('sha224', 'other')}` },
      { integrity: `${sri('sha1', 'honest')} ${sri('sha384', 'other')}` },
    ]) {
      const got = await check(await project([locked]));
      assert.deepEqual([got.failed, got.codes], [true, ['lockfile-hash-conflict']], JSON.stringify(locked));
    }
  });

  it('looks at every copy of a version', async () => {
    const got = await check(await project([{ integrity: HONEST }, { integrity: sri('sha256', 'other') }]));
    assert.equal(got.failed, true);
    assert.match(got.texts, /of a kind that npmjs does not publish \(sha256\)/);
    assert.equal(got.asked.length, 1);
  });

  it('asks for a scoped name', async () => {
    const got = await check(await project([{ name: '@s/b', resolved: `${NPM}/@s/b/-/b-1.0.0.tgz`, integrity: OTHER }]));
    assert.deepEqual([got.codes, got.asked], [['lockfile-hash-conflict'], [`${NPM}/@s%2Fb/1.0.0`]]);
  });

  it('names an entry without a hash, which Yarn does not check, and compares the others', async () => {
    const named = /^1 package\(s\) may be installed from the project's offline mirror, and the lockfile has no hash for them, .*: a@1\.0\.0$/;
    for (const resolved of [URL_A, 'a-1.0.0.tgz', `${URL_A}#${sha1('other').toUpperCase()}`]) {
      const got = await check(await project([{ resolved }]));
      assert.deepEqual([got.failed, got.warnings.length, got.asked], [false, 1, []], resolved);
      assert.match(got.warnings[0] ?? '', named, resolved);
    }
    const other = { name: '@s/b', resolved: `${NPM}/@s/b/-/b-1.0.0.tgz` };
    const good = await check(await project([{}, { ...other, integrity: HONEST }]));
    assert.deepEqual([good.failed, good.codes, good.warnings.length], [false, ['lockfile-no-integrity'], 1]);
    assert.match(good.warnings[0] ?? '', named);
    const swapped = await check(await project([{}, { ...other, integrity: OTHER }]));
    assert.deepEqual([swapped.failed, swapped.codes.toSorted()], [true, ['lockfile-hash-conflict', 'lockfile-no-integrity']]);
  });

  it('gives no verdict when npmjs cannot be asked or answers something else', async () => {
    for (const reply of [{ status: 503 }, { body: { name: 'a', version: '1.0.1' } }, { body: [] }, { body: { name: 'a', version: '1.0.0', dist: { integrity: 'sha512-' } } }]) {
      const net = network((c) => (/\/1\.0\.0$/.test(c.url) ? reply : undefined));
      await assert.rejects(project([{ integrity: HONEST }]).then((d) => check(d, net)), /^ServiceError/);
    }
  });

  it('warns about what npmjs cannot tell, and does not send it a private name', async () => {
    const sha1Only = network((c) => (/\/1\.0\.0$/.test(c.url) ? { body: { name: 'a', version: '1.0.0', dist: { shasum: sha1('honest') } } } : undefined));
    const old = await check(await project([{ integrity: HONEST }]), sha1Only);
    assert.equal(old.failed, false);
    assert.match(old.warnings[0] ?? '', /^1 package\(s\) may be installed from the project's offline mirror, .*: a@1\.0\.0$/);

    const dir = await project([{ resolved: 'https://npm.corp.test/a/-/a-1.0.0.tgz', integrity: OTHER }]);
    const other = await check(dir, network(), ['https://npm.corp.test/']);
    assert.match(other.warnings[0] ?? '', /another registry.*: a@1\.0\.0$/);
    assert.deepEqual(other.asked, []);
  });

  it('compares every npmjs URL, however it is written and whatever the project sets for the name', async () => {
    for (const start of ['http://registry.npmjs.org', 'https://REGISTRY.npmjs.org', 'https://registry.npmjs.org:443', 'https://registry.yarnpkg.com']) {
      const got = await check(await project([{ resolved: `${start}/a/-/a-1.0.0.tgz`, integrity: OTHER }]));
      assert.ok(got.codes.includes('lockfile-hash-conflict'), start);
    }
    const files = { '.yarnrc': 'yarn-offline-mirror "./m"\n"@s:registry" "https://npm.corp.test/"\n', 'm/a-1.0.0.tgz': 'x' };
    const got = await check(await project([{ name: '@s/b', resolved: `${NPM}/@s/b/-/b-1.0.0.tgz`, integrity: OTHER }], files));
    assert.ok(got.codes.includes('lockfile-hash-conflict'), 'a scope that the project sends elsewhere');
  });

  it('knows that Yarn compares the SHA-1 of the URL as well', async () => {
    const sha1Only = network((c) => (/\/1\.0\.0$/.test(c.url) ? { body: { name: 'a', version: '1.0.0', dist: { shasum: sha1('honest') } } } : undefined));
    const right = await check(await project([{ resolved: `${URL_A}#${sha1('honest')}`, integrity: OTHER }]), sha1Only);
    assert.deepEqual([right.failed, right.warnings.filter((w) => /mirror/.test(w))], [false, []]);
    const wrong = await check(await project([{ resolved: `${URL_A}#${sha1('other')}`, integrity: `${sri('sha1', 'honest')} ${OTHER}` }]), sha1Only);
    assert.deepEqual([wrong.failed, wrong.codes], [true, ['lockfile-hash-conflict']]);
    // It goes by the strongest hash of the integrity, so the right SHA-1 in there says nothing.
    const inside = await check(await project([{ integrity: `${sri('sha1', 'honest')} ${OTHER}` }]), sha1Only);
    assert.match(inside.warnings.join(), /npmjs has only an older kind of hash .*: a@1\.0\.0$/);
  });

  it('gives the signal once when two copies differ', async () => {
    const got = await check(await project([{ integrity: HONEST }, { integrity: OTHER }]));
    assert.deepEqual([got.failed, got.codes], [true, ['lockfile-hash-conflict']]);
  });

  it('warns about git and URL dependencies, which Yarn takes from the mirror too', async () => {
    const commit = 'b'.repeat(40);
    for (const resolved of [`git+https://git.test/x/a.git#${commit}`, `https://codeload.github.com/x/a/tar.gz/${commit}`, 'https://files.test/a.tgz']) {
      const dir = await project([{ name: '@s/b', resolved: `${NPM}/@s/b/-/b-1.0.0.tgz`, integrity: HONEST }]);
      const spec = resolved.replace(/#.*/, '');
      await writeFile(join(dir, 'package.json'), JSON.stringify({ dependencies: { '@s/b': '^1.0.0', a: spec } }));
      await writeFile(join(dir, 'yarn.lock'), `# yarn lockfile v1\n\n\n"@s/b@^1.0.0":\n  version "1.0.0"\n  resolved "${NPM}/@s/b/-/b-1.0.0.tgz"\n  integrity "${HONEST}"\n\n"a@${spec}":\n  version "1.0.0"\n  resolved "${resolved}"\n`);
      assert.match((await check(dir)).warnings.join('\n'), /offline mirror, although they come from git or a URL.*: a@1\.0\.0/, resolved);
    }
  });

  it('sees a mirror in the project that the user or the environment names', async () => {
    const locked = [{ integrity: OTHER }];
    const mirror = { 'm/a-1.0.0.tgz': 'x' };
    for (const name of ['YARN_YARN_OFFLINE_MIRROR', 'npm_config_yarn_offline_mirror', 'NPM_CONFIG_YARN_OFFLINE_MIRROR', 'npm_config_yarn-offline-mirror']) {
      assert.equal((await check(await project(locked, mirror), network(), [], { [name]: './m' })).failed, true, name);
    }
    for (const [file, text] of [['.yarnrc', 'yarn-offline-mirror "../m"\n'], ['.npmrc', 'yarn-offline-mirror=../m\n']] as const) {
      const dir = await project(locked, { ...mirror, [`home/${file}`]: text });
      assert.equal((await check(dir, network(), [], { HOME: join(dir, 'home') })).failed, true, file);
    }
    assert.equal((await check(await project(locked, mirror), network(), [], { YARN_OFFLINE_MIRROR: './m' })).failed, false, 'no setting of Yarn');
  });

  it('sees a mirror in the file that YARN_USERCONFIG names', async () => {
    const locked = [{ integrity: OTHER }];
    for (const [text, extra, failed] of [
      ['yarn-offline-mirror "./m"\n', {}, true], ['yarn-offline-mirror=./m\n', {}, true],
      // For .npmrc the variable of npm goes first, for .yarnrc it does not count.
      ['yarn-offline-mirror=./m\n', { npm_config_userconfig: 'none' }, false], ['yarn-offline-mirror "./m"\n', { npm_config_userconfig: 'none' }, true],
    ] as Array<[string, Record<string, string>, boolean]>) {
      const dir = await project(locked, { 'm/a-1.0.0.tgz': 'x' });
      const settings = join(await project(locked, { settings: text.replace('./m', join(dir, 'm').replaceAll('\\', '/')) }), 'settings');
      assert.equal((await check(dir, network(), [], { YARN_USERCONFIG: settings, ...extra })).failed, failed, `${text} ${JSON.stringify(extra)}`);
    }
  });

  it('sees a mirror that a file above the project names, also with a userconfig', async () => {
    const locked = [{ integrity: OTHER }];
    const mirror = { 'home/p/m/a-1.0.0.tgz': 'x', 'home/p/.git/HEAD': '', 'home/p/package.json': JSON.stringify({ dependencies: { a: '^1.0.0' } }) };
    for (const [file, text] of [
      ['home/.npmrc', 'yarn-offline-mirror=p/m\n'], ['home/.yarnrc', 'yarn-offline-mirror "./p/m"\n'],
      ['.npmrc', 'yarn-offline-mirror=home/p/m\n'], ['pre/etc/npmrc', 'yarn-offline-mirror=../../home/p/m\n'],
    ] as const) {
      const dir = await project(locked, { ...mirror, [file]: text });
      await copyFile(join(dir, 'yarn.lock'), join(dir, 'home/p/yarn.lock'));
      const env = { HOME: join(dir, 'home'), PREFIX: join(dir, 'pre'), npm_config_userconfig: join(dir, 'other') };
      assert.equal((await check(join(dir, 'home/p'), network(), [], env)).failed, true, file);
    }
  });

  it('warns about a file of the user that cannot be read', async () => {
    for (const files of [{ 'home/.npmrc/x': '' }, { 'home/.yarnrc/x': '' }, { 'home/.yarnrc': 'a\0b' }] as Array<Record<string, string>>) {
      const dir = await project([{ integrity: HONEST }], { 'm/a-1.0.0.tgz': 'x', ...files });
      const got = await check(dir, network(), [], { HOME: join(dir, 'home') });
      assert.equal(got.warnings.filter((w) => /cannot tell whether it names an offline mirror/.test(w)).length, 1, Object.keys(files)[0]);
    }
  });

  it('names the copy from another registry although npmjs has the version', async () => {
    const dir = await project([{ integrity: HONEST }, { resolved: 'https://npm.corp.test/a/-/a-1.0.0.tgz', integrity: OTHER }]);
    const got = await check(dir, network(), ['https://npm.corp.test']);
    assert.ok(got.warnings.some((w) => /no hash to compare the lockfile with.*a@1\.0\.0/.test(w)), got.warnings.join('\n'));
  });

  it('asks nothing without files in a mirror', async () => {
    const got = await check(await project([{ integrity: OTHER }], {}));
    assert.deepEqual([got.failed, got.asked], [false, []]);
  });

  it('keeps what npmjs published, not the verdict', async () => {
    const dir = await project([{ integrity: HONEST }]);
    assert.equal((await check(dir)).failed, false);
    const lock = `# yarn lockfile v1\n\n\n"a@^1.0.0":\n  version "1.0.0"\n  resolved "${URL_A}"\n  integrity "${OTHER}"\n`;
    await writeFile(join(dir, 'yarn.lock'), lock);
    const again = await check(dir);
    assert.deepEqual([again.failed, again.asked], [true, []]);
  });

  it('is part of inspect --lockfile too', async () => {
    const dir = await project([{ integrity: OTHER }]);
    const net = network((c) => (c.url === `${NPM}/a` ? { body: { versions: { '1.0.0': { version: '1.0.0', dist: {} } }, time: { '1.0.0': '2024-01-01T00:00:00Z' } } } : undefined));
    const got = await inspect({
      spec: 'a@1.0.0',
      lockfile: join(dir, 'yarn.lock'), failOn: 'suspect', cacheDir: `${dir}-cache`, osvUrl: OSV, now: NOW,
      env: { HOME: join(dir, '../home') }, http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
    });
    dirs.push(`${dir}-cache`);
    assert.equal(got.failed, true);
    assert.deepEqual(got.lockfile?.signals.map((s) => s.code), ['lockfile-hash-conflict']);
  });

  it('takes linear time for one version that the lockfile has 100,000 times', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-copies-'));
    dirs.push(dir);
    const entries = Array.from({ length: 100_000 }, (_, i): Entry => ({
      name: 'a', version: '1.0.0', source: 'registry', path: `a${i}`, dev: false, optional: false, ...(i % 2 === 0 && { integrity: OTHER }),
    }));
    const start = performance.now();
    const got = await checkPublishedHashes(entries, { cacheDir: dir, isPublic: () => true, http: { fetch: network().fetch, attempts: 1, backoffMs: 0 } });
    assert.ok(performance.now() - start < 3000, `${Math.round(performance.now() - start)} ms`);
    assert.deepEqual([[...got.signals.keys()], got.warnings.length], [['a@1.0.0'], 0]);
  });
});
