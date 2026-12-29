import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { checkConfusion, fromPrivateRegistry } from '../../src/registry/confusion.ts';
import type { LockedPackage } from '../../src/types.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';

const NPM = 'https://registry.npmjs.org';
const ART = 'https://artifactory.example/api/npm/npm';

const pkg = (name: string, version: string, resolved?: string): LockedPackage => ({
  name,
  version,
  source: 'registry',
  paths: [`node_modules/${name}`],
  dev: false,
  optional: false,
  hasInstallScript: false,
  ...(resolved !== undefined && { resolved }),
});
const fromArt = (name: string, version: string) =>
  pkg(name, version, `${ART}/${name}/-/${name.slice(name.lastIndexOf('/') + 1)}-${version}.tgz`);

/** npmjs knows lodash@4.17.21, corp-utils (latest 99.0.0) and @acme/ui@1.0.0, nothing else. */
function npmjs(override: (c: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.method === 'HEAD') {
      return call.url === `${NPM}/lodash/-/lodash-4.17.21.tgz` || call.url === `${NPM}/@acme/ui/-/ui-1.0.0.tgz`
        ? { status: 200 }
        : { status: 404 };
    }
    if (call.url === `${NPM}/corp-utils`) return { body: { 'dist-tags': { latest: '99.0.0' } } };
    if (call.url === `${NPM}/@acme%2Fui`) return { body: { 'dist-tags': { latest: '1.0.0' } } };
    return { status: 404 };
  });
}

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
async function run(pkgs: LockedPackage[], net = npmjs(), privateScopes: string[] = [], cacheDir?: string) {
  const dir = cacheDir ?? (await mkdtemp(join(tmpdir(), 'deepwatch-conf-')));
  dirs.push(dir);
  return checkConfusion(pkgs, { cacheDir: dir, privateScopes, http: { fetch: net.fetch, attempts: 1, backoffMs: 0 } });
}
const texts = (r: Awaited<ReturnType<typeof run>>) =>
  [...r.signals].map(([id, list]) => `${id}: ${list.map((s) => `${s.text} +${s.points}`).join('; ')}`);

/** npmjs has @navikt/ds with these versions, each built from the repository given, if any. */
function published(versions: Record<string, string | undefined>, latest: string, over: { status?: number; body?: unknown } = {}) {
  const url = (v: string) => `${NPM}/-/npm/v1/attestations/@navikt%2fds@${v}`;
  return npmjs((c) => {
    if (c.method === 'HEAD') return { status: /-(.+)\.tgz$/.exec(c.url)?.[1] === '1.0.0' ? 200 : 404 };
    if (c.url === `${NPM}/@navikt%2Fds`) {
      const doc = (v: string, repo?: string) => ({ version: v, repository: 'github:navikt/ds', dist: repo === undefined ? {} : { attestations: { url: url(v), provenance: {} } } });
      return { body: { 'dist-tags': { latest }, versions: Object.fromEntries(Object.entries(versions).map(([v, repo]) => [v, doc(v, repo)])) } };
    }
    const [v] = Object.keys(versions).filter((x) => c.url === url(x));
    if (v === undefined) return undefined;
    if (over.status !== undefined || over.body !== undefined) return over;
    const workflow = { repository: versions[v], path: '.github/workflows/release.yml', ref: 'refs/heads/main' };
    const payload = Buffer.from(JSON.stringify({ predicate: { buildDefinition: { externalParameters: { workflow } } } })).toString('base64');
    return { body: { attestations: [{ predicateType: 'https://slsa.dev/provenance/v1', bundle: { dsseEnvelope: { payload } } }] } };
  });
}

describe('a package that its owner has on GitHub Packages and on npmjs', () => {
  const HOST = 'https://npm.pkg.github.com';
  const OWN = 'https://github.com/navikt/ds';
  const clash = async (net: ReturnType<typeof npmjs>, version = '1.0.0', host = HOST) => {
    const r = await run([pkg('@navikt/ds', version, `${host}/@navikt/ds/-/ds-${version}.tgz`)], net, ['@navikt']);
    const [s] = [...r.signals.values()].flat();
    return s && `${s.strength}${s.group ? `: ${s.group}` : ''}`;
  };

  it('is a weak signal when the provenance names that account', async () => {
    assert.equal(await clash(published({ '1.0.0': OWN }, '1.0.0')), 'weak: name');
    assert.equal(await clash(published({ '1.0.0': 'https://github.com/NAVIKT/other' }, '1.0.0')), 'weak: name');
    assert.equal(await clash(published({ '1.1.0': OWN }, '1.1.0'), '1.0.1'), 'weak: name', 'npmjs does not have the locked version');
  });

  it('stays strong for another account, however similar, and without provenance', async () => {
    for (const repo of [undefined, 'https://github.com/navikt-evil/ds', 'https://github.com/evil/navikt', 'https://gitlab.com/navikt/ds', 'https://github.com.evil.example/navikt/ds', 'https://github.com/navikt', 'https://evil@github.com/navikt/ds']) {
      assert.equal(await clash(published({ '1.0.0': repo }, '1.0.0')), 'strong', String(repo));
    }
    assert.equal(await clash(published({ '1.0.0': OWN }, '1.0.0', { status: 503 })), 'strong');
    assert.equal(await clash(published({ '1.0.0': OWN }, '1.0.0', { body: {} })), 'strong');
    assert.equal(await clash(published({ '1.0.0': OWN }, '1.0.0'), '1.0.0', 'https://npm.corp.example'), 'strong', 'only GitHub ties a scope to an account');
  });

  it('goes by the versions an install would get, not by the locked one', async () => {
    assert.equal(await clash(published({ '1.0.0': OWN, '1.0.1': undefined }, '1.0.1')), 'strong', 'latest');
    assert.equal(await clash(published({ '1.0.0': OWN, '2.0.0': undefined }, '1.0.0')), 'strong', 'the highest');
    assert.equal(await clash(published({ '1.0.0': OWN, '1.9.0': undefined, '2.0.0': OWN }, '2.0.0')), 'strong', 'the highest that fits');
    assert.equal(await clash(published({ '0.9.0': undefined, '1.0.0': OWN, '1.9.0': OWN, '2.0.0': OWN }, '2.0.0')), 'weak: name', 'an older one says nothing about them');
  });

  it('needs provenance on every version from the locked one up', async () => {
    assert.equal(await clash(published({ '1.0.0': undefined, '1.9.0': OWN, '2.0.0': OWN }, '2.0.0')), 'strong', 'the locked one');
    assert.equal(await clash(published({ '1.0.0': OWN, '1.0.5': undefined, '1.9.0': OWN, '2.0.0': OWN }, '2.0.0')), 'strong', 'one in between');
    assert.equal(await clash(published({ '1.0.0': OWN, '1.5.0-rc.1': undefined, '2.0.0': OWN }, '2.0.0')), 'strong', 'a prerelease');
  });

  it('reads whose it is for the versions that ~, ^ and any range take, and for the locked one', async () => {
    const EVIL = 'https://github.com/evil/ds';
    const all = { '1.0.0': OWN, '1.0.8': OWN, '1.0.9-rc.1': OWN, '1.8.0': OWN, '1.9.0-rc.1': OWN, '2.0.0': OWN, '3.0.0': OWN, '4.0.0-rc.1': OWN };
    assert.equal(await clash(published(all, '2.0.0')), 'weak: name');
    for (const v of Object.keys(all)) {
      assert.equal(await clash(published({ ...all, [v]: EVIL }, '2.0.0')), 'strong', v);
    }
  });

  it('is asked again on every scan', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-conf-'));
    const p = [pkg('@navikt/ds', '1.0.0', `${HOST}/@navikt/ds/-/ds-1.0.0.tgz`)];
    const strengths = [];
    for (const repo of [OWN, undefined]) strengths.push([...(await run(p, published({ '1.0.0': repo }, '1.0.0'), ['@navikt'], dir)).signals.values()].flat()[0]?.strength);
    assert.deepEqual(strengths, ['weak', 'strong']);
  });
});

describe('checkConfusion', () => {
  it('lets a proxy mirror public packages, and remembers it', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-conf-'));
    const first = npmjs();
    const r = await run([fromArt('lodash', '4.17.21')], first, [], dir);
    assert.deepEqual(texts(r), []);
    assert.deepEqual(r.warnings, []);
    const again = npmjs();
    await run([fromArt('lodash', '4.17.21')], again, [], dir);
    assert.equal(again.calls.length, 0, 'a mirror is cached');
    await run([fromArt('@acme/ui', '1.0.0')], npmjs(), [], dir);
    const later = await run([fromArt('@acme/ui', '1.0.0')], npmjs(), ['@acme'], dir);
    assert.equal(later.signals.size, 1, 'but not for a scope that is private now');
  });

  it('flags an internal name that someone published on npmjs, higher than ours', async () => {
    const r = await run([fromArt('corp-utils', '1.2.0')]);
    assert.deepEqual(texts(r), [
      'corp-utils@1.2.0: from artifactory.example, but npmjs has a public package of this name (latest 99.0.0): an install without the private registry setting takes the public one +40',
    ]);
  });

  it('warns about unscoped internal names nobody owns on npmjs', async () => {
    const r = await run([fromArt('corp-db', '3.0.0'), fromArt('@acme/secret', '1.0.0')]);
    assert.deepEqual(texts(r), []);
    assert.match(r.warnings.join('\n'), /1 package\(s\) from a private registry have names nobody owns on npmjs.*: corp-db$/);
  });

  it('flags the same version on npmjs for a scope the .npmrc sends to the private registry', async () => {
    assert.deepEqual(texts(await run([fromArt('@acme/ui', '1.0.0')])), [], 'scope not configured: a mirror');
    assert.match(texts(await run([fromArt('@acme/ui', '1.0.0')], npmjs(), ['@acme']))[0] ?? '', /@acme is sent to artifactory\.example, but npmjs has this very version too/);
  });

  it('asks nothing for npmjs, yarnpkg or lockfiles that name no registry', async () => {
    const net = npmjs();
    const pkgs = [
      pkg('a', '1.0.0', `${NPM}/a/-/a-1.0.0.tgz`),
      pkg('b', '1.0.0', 'https://registry.yarnpkg.com/b/-/b-1.0.0.tgz#abc'),
      pkg('c', '1.0.0'),
    ];
    assert.equal(pkgs.filter(fromPrivateRegistry).length, 0);
    await run(pkgs, net);
    assert.equal(net.calls.length, 0);
  });
});
