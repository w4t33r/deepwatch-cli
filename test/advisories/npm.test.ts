import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { addNpmMalware, inRange, isFromNpmjs, queryNpmMalware } from '../../src/advisories/npm.ts';
import type { Advisory } from '../../src/advisories/types.ts';
import { inspect } from '../../src/inspect.ts';
import { scan } from '../../src/scan.ts';
import type { LockedPackage } from '../../src/types.ts';
import { NO_SETTINGS } from '../helpers/env.ts';
import { fakeFetch, type Call, type Reply } from '../helpers/fake-fetch.ts';

const NPM = 'https://registry.npmjs.org';
const OSV = 'https://osv.test';
const BULK = `${NPM}/-/npm/v1/security/advisories/bulk`;
const ID = 'GHSA-2jwj-r853-cwhh';

/** An advisory as npm serves it (recorded for art-template, 2026-12-29). */
const entry = (over: Record<string, unknown> = {}) => ({
  id: 1123359,
  url: `https://github.com/advisories/${ID}`,
  title: 'Malware in art-template',
  severity: 'critical',
  vulnerable_versions: '=4.13.5',
  cwe: ['CWE-506'],
  cvss: { score: 0, vectorString: null },
  ...over,
});
const answering = (reply: Reply) => fakeFetch(() => reply);
const query = (pkgs: Array<[string, string]>, net: ReturnType<typeof fakeFetch>) =>
  queryNpmMalware(pkgs.map(([name, version]) => ({ name, version })), { fetch: net.fetch, attempts: 1, backoffMs: 0 });
const pkg = (name: string, resolved?: string): LockedPackage => ({
  name,
  version: '1.0.0',
  source: 'registry',
  paths: [`node_modules/${name}`],
  dev: false,
  optional: false,
  hasInstallScript: false,
  ...(resolved !== undefined && { resolved }),
});

describe('queryNpmMalware', () => {
  it('asks once for every version of a name, and reports only the versions in the range', async () => {
    const net = answering({ body: { 'art-template': [entry()] } });
    const r = await query([['art-template', '4.13.2'], ['art-template', '4.13.5'], ['lodash', '4.17.21']], net);
    assert.deepEqual(net.calls.map((c) => [c.method, c.url, c.body]), [
      ['POST', BULK, { 'art-template': ['4.13.2', '4.13.5'], lodash: ['4.17.21'] }],
    ]);
    assert.deepEqual([...r.byPackage].map(([id, a]) => [id, a.map((x) => [x.id, x.malicious, x.source])]), [
      ['art-template@4.13.5', [[ID, true, 'github']]],
    ]);
    assert.deepEqual(r.warnings, []);
  });

  it('leaves vulnerabilities to OSV', async () => {
    const r = await query([['a', '1.0.0']], answering({ body: { a: [entry({ vulnerable_versions: '<2.0.0', cwe: ['CWE-79'] })] } }));
    assert.equal(r.byPackage.size, 0);
    assert.deepEqual(r.warnings, []);
  });

  it('makes a failure or an answer it does not know a warning, never a pass in silence', async () => {
    const cases: Array<[Reply, RegExp]> = [
      [{ status: 503 }, /HTTP 503/],
      [{ status: 404 }, /HTTP 404/],
      [new Error('socket hang up'), /socket hang up/],
      [{ raw: '<html>' }, /not valid JSON/],
      [{ body: [] }, /not an object/],
      [{ body: { other: [entry()] } }, /not asked about/],
      [{ body: { a: {} } }, /not a list/],
      [{ body: { a: [null] } }, /not an object/],
      [{ body: { a: [entry({ url: 'https://evil.example/GHSA-2jwj-r853-cwhh' })] } }, /without a GitHub id/],
      [{ body: { a: [entry({ vulnerable_versions: undefined })] } }, /has no versions/],
      [{ body: { a: [entry({ cwe: 'CWE-506' })] } }, /has no CWE list/],
    ];
    for (const [reply, why] of cases) {
      const r = await query([['a', '4.13.5']], answering(reply));
      assert.equal(r.byPackage.size, 0);
      assert.equal(r.warnings.length, 1, String(why));
      assert.match(r.warnings[0] as string, /npm's own malware list was not checked for 1 package\(s\), only OSV: /);
      assert.match(r.warnings[0] as string, why);
    }
  });

  it('warns about a range it cannot read', async () => {
    const r = await query([['a', '1.0.0']], answering({ body: { a: [entry({ vulnerable_versions: '^1.0.0' })] } }));
    assert.equal(r.byPackage.size, 0);
    assert.match(r.warnings.join(), /cannot read, check by hand: a@1\.0\.0 \(GHSA-2jwj-r853-cwhh, "\^1\.0\.0"\)/);
  });

  it('keeps what the other requests found when one fails', async () => {
    const many = Array.from({ length: 1001 }, (_, i): [string, string] => [`p${String(i).padStart(4, '0')}`, '4.13.5']);
    const net = fakeFetch((c) => ('p1000' in (c.body as object) ? { status: 500 } : { body: { p0000: [entry()] } }));
    const r = await query(many, net);
    assert.equal(net.calls.length, 2);
    assert.deepEqual([...r.byPackage.keys()], ['p0000@4.13.5']);
    assert.match(r.warnings.join(), /not checked for 1 package\(s\)/);
  });

  it('asks nothing when there is nothing to ask', async () => {
    const net = answering({ status: 500 });
    assert.deepEqual((await query([], net)).warnings, []);
    assert.equal(net.calls.length, 0);
  });
});

describe('inRange', () => {
  it('reads the ranges npm serves', () => {
    const cases: Array<[string, string, boolean | undefined]> = [
      ['1.2.3', '=1.2.3', true],
      ['1.2.4', '=1.2.3', false],
      ['0.0.0-stage', '>=0', true],
      ['1.2.3', '*', true],
      ['4.17.20', '>=4.0.0 <4.17.21', true],
      ['4.17.21', '>=4.0.0 <4.17.21', false],
      ['3.0.0', '>= 4.0.0, < 5.0.0', false],
      ['2.0.0', '=1.0.0 || =2.0.0', true],
      ['2.0.0', '=1.0.0 || ~2', undefined],
      ['1.0.0', '', undefined],
      ['nope', '<1.0.0', undefined],
    ];
    for (const [version, range, want] of cases) assert.equal(inRange(version, range), want, `${version} in "${range}"`);
  });
});

describe('isFromNpmjs', () => {
  const rules = { privateScopes: ['@corp'], privateDefault: false, known: () => true };
  it('never lets the name of a private package out', () => {
    assert.equal(isFromNpmjs(pkg('a', `${NPM}/a/-/a-1.0.0.tgz`), rules), true);
    assert.equal(isFromNpmjs(pkg('a', 'https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#ab'), rules), true);
    assert.equal(isFromNpmjs(pkg('a', 'https://npm.corp.example/a/-/a-1.0.0.tgz'), rules), false);
    assert.equal(isFromNpmjs(pkg('@Corp/a', `${NPM}/@Corp/a/-/a-1.0.0.tgz`), rules), false);
    assert.equal(isFromNpmjs({ ...pkg('a'), source: 'git' }, rules), false);
  });
  it('without a URL in the lockfile: only when npmjs knows it and no other registry is set', () => {
    assert.equal(isFromNpmjs(pkg('a'), rules), true);
    assert.equal(isFromNpmjs(pkg('a'), { ...rules, known: () => false }), false);
    assert.equal(isFromNpmjs(pkg('a'), { ...rules, privateDefault: true }), false);
  });
});

describe('addNpmMalware', () => {
  const adv = (id: string, malicious: boolean): Advisory => ({ id, aliases: [], cves: [], cvss: [], cwes: [], malicious, npm: [] });
  const npm = { byPackage: new Map([['a@1.0.0', [{ ...adv(ID, true), source: 'github' as const }]]]), warnings: [] };
  it('does not repeat what OSV knows, and does not touch another package', () => {
    const known = { advisories: new Map([['MAL-1', adv('MAL-1', true)]]), byPackage: new Map([['a@1.0.0', ['MAL-1']]]) };
    assert.deepEqual(addNpmMalware(known, npm).byPackage.get('a@1.0.0'), ['MAL-1']);

    const other = { advisories: new Map([[ID, adv(ID, false)]]), byPackage: new Map([['a@1.0.0', [ID]], ['b@1.0.0', [ID]]]) };
    const merged = addNpmMalware(other, npm);
    assert.deepEqual(merged.byPackage.get('a@1.0.0')?.map((k) => merged.advisories.get(k)?.malicious), [true]);
    assert.deepEqual(merged.byPackage.get('b@1.0.0')?.map((k) => merged.advisories.get(k)?.malicious), [false]);
  });
});

describe('scan and inspect with npm malware', () => {
  const dirs: string[] = [];
  after(async () => {
    for (const d of dirs) await rm(d, { recursive: true, force: true });
  });
  const network = (bulk: (c: Call) => Reply, everyName = false) =>
    fakeFetch((c) => {
      if (c.url === BULK) return bulk(c);
      if (c.url.endsWith('/v1/querybatch')) return { body: { results: (c.body as { queries: unknown[] }).queries.map(() => ({})) } };
      if (c.method === 'HEAD' && c.url.startsWith(`${NPM}/`) && /hidden|@corp/.test(c.url)) return { status: 404 };
      if (c.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
      if (c.url === `${NPM}/art-template` || (everyName && c.url.startsWith(`${NPM}/`))) return { body: { time: { '4.13.5': '2024-01-01T00:00:00Z' }, versions: { '4.13.5': { dist: {} } } } };
      return { status: 404 };
    });
  const npmLock = (packages: Record<string, string>) =>
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: Object.fromEntries(Object.keys(packages).map((n) => [n, '*'])) },
        ...Object.fromEntries(
          Object.entries(packages).map(([n, host]) => [
            `node_modules/${n}`,
            { version: '4.13.5', integrity: 'sha512-AAAA', resolved: `${host}/${n}/-/${n.split('/').pop()}-4.13.5.tgz` },
          ]),
        ),
      },
    });
  async function setup(file: string, text: string, npmrc = '') {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-npm-'));
    dirs.push(dir);
    await writeFile(join(dir, file), text);
    await writeFile(join(dir, '.npmrc'), npmrc);
    return { lockfile: join(dir, file), cacheDir: join(dir, 'cache') };
  }
  const common = (net: ReturnType<typeof fakeFetch>) => ({
    failOn: 'suspect' as const,
    osvUrl: OSV,
    env: NO_SETTINGS,
    now: () => new Date('2026-12-29T12:00:00Z'),
    http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
  });
  const CORP = 'https://npm.corp.example';
  const NOT_ASKED = /malware list was not asked/;
  const notAsked = (n: number) =>
    `npm's own malware list was not asked about ${n} package(s): the project uses another registry for them, or registry settings that deepwatch cannot read (OSV was asked)`;
  const asked = (net: ReturnType<typeof fakeFetch>) => net.calls.filter((c) => c.url === BULK).map((c) => c.body);

  it('both fail a version only GitHub calls malware, and say who does', async () => {
    const at = await setup('package-lock.json', npmLock({ 'art-template': NPM }));
    const net = network(() => ({ body: { 'art-template': [entry()] } }));
    const report = await scan({ ...common(net), ...at });
    const shown = await inspect({ ...common(net), cacheDir: at.cacheDir, spec: 'art-template@4.13.5', lockfile: at.lockfile });
    const alone = await inspect({ ...common(net), cacheDir: at.cacheDir, spec: 'art-template@4.13.5' });
    for (const f of [report.findings[0], shown.finding, alone.finding]) {
      assert.equal(f?.failing, true);
      assert.deepEqual(f?.advisories.map((a) => [a.id, a.malicious, a.source]), [[ID, true, 'github']]);
    }
  });

  it('both only warn when npm does not answer', async () => {
    const at = await setup('package-lock.json', npmLock({ 'art-template': NPM }));
    const net = network(() => ({ status: 503 }));
    const report = await scan({ ...common(net), ...at });
    const shown = await inspect({ ...common(net), cacheDir: at.cacheDir, spec: 'art-template@4.13.5', lockfile: at.lockfile });
    assert.equal(report.failed, false);
    assert.equal(shown.failed, false);
    for (const r of [report, shown]) assert.match(r.warnings.join('\n'), /npm's own malware list was not checked for 1 package\(s\), only OSV: HTTP 503/);
  });

  it('sends no name from another registry, a private scope or a URL that is not what it should be', async () => {
    const corp = 'https://npm.corp.example';
    const lock = npmLock({ 'art-template': NPM, internal: corp, '@corp/x': NPM, evil: 'https://evil.example' });
    const at = await setup('package-lock.json', lock, `@corp:registry=${corp}\n`);
    const net = network(() => ({ body: {} }));
    const report = await scan({ ...common(net), ...at, registries: [corp] });
    assert.deepEqual(asked(net), [{ 'art-template': ['4.13.5'] }]);
    // Once for the scan, with the count. The tampered one has a finding instead.
    assert.deepEqual(report.warnings.filter((w) => NOT_ASKED.test(w)), [notAsked(2)]);
    assert.deepEqual(report.findings.map((f) => f.name).includes('evil'), true);
    for (const spec of ['internal@4.13.5', '@corp/x@4.13.5', 'evil@4.13.5']) {
      const one = network(() => ({ body: {} }));
      await inspect({ ...common(one), cacheDir: at.cacheDir, spec, lockfile: at.lockfile }).catch(() => undefined);
      assert.deepEqual(asked(one), [], spec);
    }
  });

  it('pnpm: asks about packages npmjs knows, and about none when another registry is the default', async () => {
    const pnpm = [
      "lockfileVersion: '9.0'", 'importers:', '  .:', '    dependencies:',
      '      art-template:', '        specifier: ^4.0.0', '        version: 4.13.5',
      '      hidden:', '        specifier: ^1.0.0', '        version: 1.0.0',
      'packages:', '  art-template@4.13.5:', '    resolution: {integrity: sha512-AAAA}',
      '  hidden@1.0.0:', '    resolution: {integrity: sha512-AAAA}',
      'snapshots:', '  art-template@4.13.5: {}', '  hidden@1.0.0: {}', '',
    ].join('\n');
    const open = network(() => ({ body: {} }));
    const plain = await scan({ ...common(open), ...(await setup('pnpm-lock.yaml', pnpm)) });
    assert.doesNotMatch(plain.warnings.join('\n'), NOT_ASKED);
    assert.deepEqual(asked(open), [{ 'art-template': ['4.13.5'] }]);
    const closed = network(() => ({ body: {} }));
    const at = await setup('pnpm-lock.yaml', pnpm, 'registry=https://npm.corp.example/\n');
    const report = await scan({ ...common(closed), ...at, registries: [CORP] });
    const shown = await inspect({ ...common(closed), cacheDir: at.cacheDir, spec: 'art-template@4.13.5', lockfile: at.lockfile, registries: [CORP] });
    assert.deepEqual(asked(closed), []);
    assert.deepEqual(report.warnings.filter((w) => NOT_ASKED.test(w)), [notAsked(2)]);
    assert.deepEqual(shown.warnings.filter((w) => NOT_ASKED.test(w)), [notAsked(1)]);
  });

  it('Yarn: sends npm no name from a registry that .yarnrc.yml sets', async () => {
    // npmjs has all three by name: only the settings tell that they come from elsewhere.
    const names = ['art-template', '@acme/x', '@open/y'];
    const lock = [
      '__metadata:', '  version: 8', '  cacheKey: 10', '',
      ...names.flatMap((n) => [`"${n}@npm:^4.0.0":`, '  version: 4.13.5', `  resolution: "${n}@npm:4.13.5"`, '  checksum: 10/ab', '  languageName: node', '  linkType: hard', '']),
    ].join('\n');
    const corp = "npmRegistryServer: 'https://npm.corp.example'";
    const cases: Array<[string, string, string[]]> = [
      ['nothing set', '', names],
      ['npmjs itself', "npmRegistryServer: 'https://registry.npmjs.org'\n", names],
      ['one scope', `npmScopes:\n  acme:\n    ${corp}\n`, ['art-template', '@open/y']],
      ['the default', `${corp}\n`, []],
      ['the default and a scope, the same', `${corp}\nnpmScopes:\n  acme:\n    ${corp}\n`, []],
    ];
    for (const [what, yarnrc, sent] of cases) {
      const at = await setup('yarn.lock', lock);
      await writeFile(join(dirname(at.lockfile), '.yarnrc.yml'), yarnrc);
      const net = network(() => ({ body: {} }), true);
      const report = await scan({ ...common(net), ...at, registries: [CORP].slice(yarnrc.includes(CORP) ? 0 : 1) });
      assert.deepEqual(asked(net).flatMap((b) => Object.keys(b as object)).sort(), [...sent].sort(), what);
      const left = names.length - sent.length;
      assert.deepEqual(report.warnings.filter((w) => NOT_ASKED.test(w)), left > 0 ? [notAsked(left)] : [], what);
      for (const n of names) {
        const one = network(() => ({ body: {} }), true);
        const shown = await inspect({ ...common(one), cacheDir: at.cacheDir, spec: `${n}@4.13.5`, lockfile: at.lockfile, registries: [CORP].slice(yarnrc.includes(CORP) ? 0 : 1) });
        assert.deepEqual(asked(one), sent.includes(n) ? [{ [n]: ['4.13.5'] }] : [], `inspect, ${what}: ${n}`);
        assert.equal(shown.warnings.some((w) => NOT_ASKED.test(w)), !sent.includes(n), `inspect, ${what}: ${n}`);
      }
    }
  });

  it('inspect --registry: asks npmjs nothing and says so', async () => {
    const corp = 'https://npm.corp.example';
    const doc = { time: { '4.13.5': '2024-01-01T00:00:00Z' }, versions: { '4.13.5': { dist: {} } } };
    const net = fakeFetch((c) => {
      if (c.url.endsWith('/v1/querybatch')) return { body: { results: [{}] } };
      if (c.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
      return c.url === `${corp}/art-template` ? { body: doc } : { status: 404 };
    });
    const at = await setup('package-lock.json', npmLock({}));
    const shown = await inspect({ ...common(net), cacheDir: at.cacheDir, spec: 'art-template@4.13.5', registry: corp });
    assert.deepEqual(asked(net), []);
    assert.deepEqual(shown.warnings.filter((w) => NOT_ASKED.test(w)), [notAsked(1)]);
  });
});
