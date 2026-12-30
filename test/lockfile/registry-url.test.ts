import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { inspect } from '../../src/inspect.ts';
import { scan } from '../../src/scan.ts';
import { isUrlSignal, namesPackage } from '../../src/lockfile/tamper.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';

/**
 * An entry whose URL lies on a trusted registry is never only listed as "not checked": it is
 * judged as the package that the URL names, or it has a finding about the URL. Here every
 * version is known malware, so an entry that was judged always fails.
 */

const NPM = 'https://registry.npmjs.org';
const CORP = 'https://npm.corp.test/npm';
const HASH = `sha512-${Buffer.alloc(64, 1).toString('base64')}`;
const NOW = () => new Date('2026-12-29T12:00:00Z');

/** An entry of a lockfile: under `key` the project asks for `spec` and gets `url`. */
interface Locked { url: string; key: string; spec: string }
type Format = [file: string, make: (e: Locked) => string];

const pnpm = (id: string, e: Locked, version: string, resolution: string, more = '') =>
  `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      '${e.key}':\n        specifier: ${JSON.stringify(e.spec)}\n        version: ${JSON.stringify(version)}\n\npackages:\n\n  ${JSON.stringify(id)}:\n    resolution: ${resolution}\n${more}\nsnapshots:\n\n  ${JSON.stringify(id)}: {}\n`;
const tarball = (e: Locked, more = '') => `{${more}integrity: ${HASH}, tarball: ${JSON.stringify(e.url)}}`;
const bun = (e: Locked, tuple: unknown[]) =>
  JSON.stringify({ lockfileVersion: 1, workspaces: { '': { name: 'r', dependencies: { [e.key]: e.spec } } }, packages: { [e.key]: tuple } });
const berry = (e: Locked, resolution: string) =>
  `__metadata:\n  version: 8\n\n${JSON.stringify(`${e.key}@${/^http/.test(e.spec) ? '' : 'npm:'}${e.spec}`)}:\n  version: 1.0.0\n  resolution: ${JSON.stringify(resolution)}\n  languageName: node\n  linkType: hard\n`;

/** The ways to write a URL into each format. */
const FORMATS: Record<string, Format> = {
  npm: ['package-lock.json', (e) => JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { [e.key]: e.spec } }, [`node_modules/${e.key}`]: { version: '1.0.0', resolved: e.url, integrity: HASH } } })],
  'Yarn 1': ['yarn.lock', (e) => `# yarn lockfile v1\n\n\n${JSON.stringify(`${e.key}@${e.spec}`)}:\n  version "1.0.0"\n  resolved ${JSON.stringify(e.url)}\n  integrity ${HASH}\n`],
  'pnpm 9': ['pnpm-lock.yaml', (e) => pnpm(`${e.key}@1.0.0`, e, '1.0.0', tarball(e))],
  'pnpm 9, URL in the key': ['pnpm-lock.yaml', (e) => pnpm(`${e.key}@${e.url}`, e, e.url, tarball(e), '    version: 1.0.0\n')],
  'pnpm 9, git': ['pnpm-lock.yaml', (e) => pnpm(`${e.key}@1.0.0`, e, '1.0.0', tarball(e, 'gitHosted: true, '))],
  'pnpm 8': ['pnpm-lock.yaml', (e) => `lockfileVersion: '6.0'\n\ndependencies:\n  '${e.key}':\n    specifier: ${JSON.stringify(e.spec)}\n    version: 1.0.0\n\npackages:\n\n  '/${e.key}@1.0.0':\n    resolution: ${tarball(e)}\n    dev: false\n`],
  'pnpm 12': ['pnpm-lock.yaml', (e) => JSON.stringify({ lockfileVersion: '13.0', projects: { '.': { dependencies: { [e.key]: { specifier: e.spec, version: '1.0.0' } } } }, packages: { [`${e.key}@1.0.0`]: { integrity: HASH, resolution: { tarball: e.url } } } })],
  'Bun, registry field': ['bun.lock', (e) => bun(e, [`${e.key}@1.0.0`, e.url, {}, HASH])],
  'Bun, URL': ['bun.lock', (e) => bun(e, [`${e.key}@${e.url}`, { version: '1.0.0' }, HASH])],
  'Bun, URL without a version': ['bun.lock', (e) => bun(e, [`${e.key}@${e.url}`, {}])],
  'Yarn 2+, archive URL': ['yarn.lock', (e) => berry(e, `${e.key}@npm:1.0.0::__archiveUrl=${encodeURIComponent(e.url)}`)],
  'Yarn 2+, URL': ['yarn.lock', (e) => berry(e, `${e.key}@${e.url}`)],
};

/** One URL for `evil@1.0.0`, as a registry or an installer reads each. */
const spellings = (base: string): string[] => {
  const { origin, host, pathname } = new URL(base);
  const path = pathname === '/' ? '' : pathname;
  const usual = `${base}/evil/-/evil-1.0.0.tgz`;
  return [
    usual, `${usual}?`, `${usual}?x=1`, `${usual}#x`, `${usual}#x.git`, `${usual}?a.git`, `${usual} `,
    `${base}/evil/-/%65vil-1.0.0.tgz`, `${base}/%65vil/-/evil-1.0.0.tgz`, `${base}/evil/%2D/evil-1.0.0.tgz`, `${base}/evil/-/evil-1.0.0%2Etgz`,
    `${base}/evil/-/evil%2d1.0.0.tgz`, `${base}/evil%2F-%2Fevil-1.0.0.tgz`,
    `${base}/evil/-/./evil-1.0.0.tgz`, `${base}/evil/-/x/../evil-1.0.0.tgz`, `${base}/x/%2e%2e/evil/-/evil-1.0.0.tgz`,
    `${origin}${path.replaceAll('/', '\\')}\\evil\\-\\evil-1.0.0.tgz`, `${base}/ev\til/-/evil-1.0.0.tgz`,
    `https://${host.toUpperCase()}${path}/evil/-/evil-1.0.0.tgz`, `https://${host}:443${path}/evil/-/evil-1.0.0.tgz`,
    `HTTPS://${host}${path}/evil/-/evil-1.0.0.tgz`, `http://${host}${path}/evil/-/evil-1.0.0.tgz`, `https://u:p@${host}${path}/evil/-/evil-1.0.0.tgz`,
    `https:/${host}${path}/evil/-/evil-1.0.0.tgz`, `https:\\\\${host}${path}/evil/-/evil-1.0.0.tgz`, ` ${usual}`, `\t${usual}`, `\u00a0${usual}`, `\ufeff${usual}`,
    `https:${host}${path}/evil/-/evil-1.0.0.tgz`,
    `${base}/evil/-/evil-1.0.0.tgz/`, `${base}/evil//-/evil-1.0.0.tgz`, `${base}/evil/-/evil-1.0.0.TGZ`, `${base}/evil/-/EVIL-1.0.0.tgz`,
  ];
};

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

/** `from`: which of the two sources lists every version as malware. */
function network(from: 'osv' | 'npm' = 'osv') {
  return fakeFetch((c) => {
    if (c.url.endsWith('/querybatch')) return { body: { results: (c.body as { queries: unknown[] }).queries.map(() => from === 'npm' ? {} : ({ vulns: [{ id: 'MAL-2026-1', modified: '2026-01-01T00:00:00Z' }] })) } };
    if (c.url.includes('/v1/vulns/')) return { body: { id: 'MAL-2026-1', summary: 'Malicious code', affected: [] } };
    if (c.url.endsWith('/advisories/bulk')) {
      const advisory = { id: 1, url: 'https://github.com/advisories/GHSA-2222-3333-4444', title: 'Malware', severity: 'critical', vulnerable_versions: '>=0', cwe: ['CWE-506'] };
      return { body: from === 'osv' ? {} : Object.fromEntries(Object.keys(c.body as object).map((name) => [name, [advisory]])) };
    }
    return c.method === 'HEAD' ? { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } } : { status: 404 };
  });
}

async function check([file, make]: Format, locked: Partial<Locked> & { url: string }, more: { pkg?: object; registries?: string[]; from?: 'osv' | 'npm' } = {}) {
  const e: Locked = { key: 'evil', spec: '^1.0.0', ...locked };
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-url-'));
  dirs.push(dir);
  await writeFile(join(dir, file), make(e));
  await writeFile(join(dir, 'package.json'), JSON.stringify({ dependencies: { [e.key]: e.spec }, ...more.pkg }));
  const net = network(more.from);
  const opts = {
    lockfile: join(dir, file), failOn: 'suspect' as const, registries: more.registries ?? [], cacheDir: join(dir, 'cache'), osvUrl: 'https://osv.test',
    now: NOW, env: { HOME: join(dir, 'home') }, content: false, http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
  };
  const report = await scan(opts);
  const cache = JSON.parse(await readFile(join(dir, 'cache/registry.json'), 'utf8')) as { entries: object };
  return {
    opts,
    failed: report.failed,
    malware: report.findings.filter((f) => f.advisories.some((a) => a.malicious)).map((f) => `${f.name}@${f.version}`),
    urlSignals: report.findings.flatMap((f) => f.signals.filter(isUrlSignal).map((s) => s.code)),
    unchecked: report.warnings.filter((w) => w.includes('were not checked')),
    called: report.warnings.filter((w) => w.includes('what their URL names')),
    heads: net.calls.filter((c) => c.method === 'HEAD' && /evil/.test(c.url)).map((c) => c.url),
    cached: Object.keys(cache.entries),
  };
}

/** `pass` only if the scan passes: a lockfile that cannot be read is no pass. */
async function verdict(name: string, locked: Partial<Locked> & { url: string }): Promise<string> {
  try {
    const got = await check(FORMATS[name] as Format, locked);
    return got.failed ? 'finding' : 'pass';
  } catch (err) {
    assert.ok(err instanceof InputError, name);
    return 'unreadable';
  }
}

describe('a URL on a trusted registry', () => {
  for (const [name, format] of Object.entries(FORMATS)) {
    it(`is judged or a finding, however it is written: ${name}`, async () => {
      for (const [base, registries] of [[NPM, []], ['https://registry.yarnpkg.com', []], [CORP, [CORP]]] as Array<[string, string[]]>) {
        await Promise.all(spellings(base).map(async (url) => {
          const what = JSON.stringify(url);
          const got = await check(format, { url }, { registries }).catch((err: unknown) => {
            // A lockfile that cannot be read is no pass either.
            assert.ok(err instanceof InputError, what);
          });
          if (!got) return;
          assert.equal(got.failed, true, what);
          assert.ok(got.malware.length > 0 || got.urlSignals.length > 0, what);
          if (got.unchecked.length > 0) assert.ok(got.urlSignals.length > 0, what);
          // One address, one place in the cache.
          if (base !== CORP && got.urlSignals.length === 0) {
            assert.deepEqual([new Set(got.heads), got.cached], [new Set([`${NPM}/evil/-/evil-1.0.0.tgz`]), [`${NPM}/evil/-/evil-1.0.0.tgz`]], what);
          }
        }));
      }
    });

    it(`is the package that it names, where the project asks for the URL: ${name}`, async () => {
      for (const key of ['evil', 'other']) {
        for (const query of ['', '?x=1']) {
          const url = `${NPM}/evil/-/evil-1.0.0.tgz${query}`;
          const got = await check(format, { url, key, spec: url });
          assert.deepEqual([got.failed, got.malware, got.urlSignals, got.unchecked], [true, ['evil@1.0.0'], [], []], `${key} ${query}`);
        }
      }
    });
  }

  it('is on npmjs under each of its names, where the project asks for it, and is no trusted host', async () => {
    for (const host of ['https://registry.npmjs.com', 'https://Registry.NPMJS.com:443', 'http://registry.npmjs.com', 'https://registry.npmjs.com.', 'https://registry.npmjs.org.', 'http://registry.npmjs.org.', 'https://registry.yarnpkg.com.']) {
      for (const [name, format] of Object.entries(FORMATS)) {
        const url = `${host}/evil/-/evil-1.0.0.tgz`;
        const got = await check(format, { url, key: 'other', spec: url });
        assert.deepEqual([got.failed, got.malware, got.urlSignals, got.unchecked], [true, ['evil@1.0.0'], [], []], `${host} ${name}`);
        assert.deepEqual([new Set(got.heads), got.cached], [new Set([`${NPM}/evil/-/evil-1.0.0.tgz`]), [`${NPM}/evil/-/evil-1.0.0.tgz`]], `${host} ${name}`);
        const odd = `${host}/evil/latest`;
        assert.deepEqual((await check(format, { url: odd, spec: odd })).urlSignals, ['lockfile-url-mismatch'], `${host} ${name}`);
        const undeclared = await check(format, { url });
        assert.equal(undeclared.failed, true, name);
        assert.ok(undeclared.urlSignals.some((c) => c === 'lockfile-foreign-host' || c === 'lockfile-undeclared-url'), `${host} ${name}`);
      }
    }
  });

  it('is the package that it names in every spelling, where the project asks for exactly that text', async () => {
    for (const [name, format] of Object.entries(FORMATS)) {
      for (const base of [NPM, CORP]) await Promise.all(spellings(base).map(async (url) => {
        const what = `${name} ${JSON.stringify(url)}`;
        const got = await check(format, { url, key: 'other', spec: url }, { registries: base === NPM ? [] : [CORP] }).catch((err: unknown) => {
          assert.ok(err instanceof InputError, what);
        });
        // Another registry may have paths of its own: one that cannot be read is listed as not checked.
        const isOdd = base === CORP && /\/evil\/\/-|\.tgz\/$|\.TGZ$|EVIL-/.test(url);
        if (got) assert.ok(isOdd ? got.unchecked.length === 1 : got.failed && (got.malware.includes('evil@1.0.0') || got.urlSignals.length > 0), what);
        // Asked where the package comes from, and nowhere else.
        if (got) assert.ok(got.cached.every((url) => new URL(url).host === new URL(base).host), what);
      }));
    }
  });

  it('is a finding when nothing can read it, even where the project asks for exactly that text', async () => {
    for (const [name, format] of Object.entries(FORMATS)) {
      for (const url of [`\u200b${NPM}/evil/-/evil-1.0.0.tgz`, `https://[${NPM}/evil/-/evil-1.0.0.tgz`, 'https://']) {
        const got = await check(format, { url, key: 'other', spec: url }).catch((err: unknown) => {
          assert.ok(err instanceof InputError, name);
        });
        if (got) assert.ok(got.failed && got.urlSignals.length > 0, `${name} ${JSON.stringify(url)}`);
      }
    }
  });

  it('is a finding when an address without a scheme leads there, even where the project asks for exactly that text', async () => {
    const file = 'evil/-/evil-1.0.0.tgz';
    const joined = [file, `x/../${file}`, '%65vil/-/evil-1.0.0.tgz', `${file}#x.git`, `git@h.test:x/../${file}`, `a/b/../../${file}`];
    for (const name of ['Yarn 1', 'pnpm 9', 'pnpm 9, URL in the key', 'pnpm 9, git', 'pnpm 8', 'pnpm 12']) {
      const paths = name === 'Yarn 1' ? [] : [`./${file}`, `/${file}`, `..file:/../${file}`, `/file:/../${file}`];
      const slashes = ['https:', 'https:/', 'HTTPS:', ' https:', 'https:\\', 'http:', 'https:x/../', 'https:/x/../../', ' https://h.test/../../../',
        '\u0000https:', '\u0001https:', '\u001fhttps:/', 'ht\ttps:', 'https\n:', 'https:\r', '\u0001https://h.test/../../../', 'ht\ttps:u:p@h/../', 'x/.\t./'].map((s) => s + file);
      for (const url of [...joined, ...paths, ...slashes, ...slashes.map((s) => `${s}#x.git`)]) {
        assert.notEqual(await verdict(name, { url, key: 'host', spec: url }), 'pass', `${name}: ${url}`);
      }
    }
  });

  it('is a finding when the address of a repository that the project asks for leads there', async () => {
    const file = 'evil/-/evil-1.0.0.tgz';
    const addresses = [
      `github:a/b/../../${file}`, `github:a/b/x/%2e%2e/../../../${file}`, `a/b/../../${file}#x.git`, `git@github.com:a/b/../../${file}`,
      `https:a/b/../../${file}`, `https:/github.com/a/b/../../../../${file}`, ` https://github.com/a/b/../../../../../${file}`,
      `git@github.com:a/b/.\t./.\n./${file}`, `\u0001github:a/b/../../${file}`,
      `ssh://git@github.com/a/b/x\\..\\..\\..\\..\\..\\..\\${file}`,
    ];
    for (const spec of ['github:a/b', 'a/b', 'git@github.com:a/b.git', 'https://github.com/a/b.git']) {
      for (const url of addresses) assert.notEqual(await verdict('Yarn 1', { url, key: 'host', spec }), 'pass', `${spec}: ${url}`);
    }
  });

  it('is a finding when the address of a local file that the project asks for leads there', async () => {
    const file = 'evil/-/evil-1.0.0';
    for (const spec of ['file:v/host-1.0.0.tgz', './v/host-1.0.0.tgz', `file:${file}.tgz`]) {
      for (const url of [`${file}.tgz`, `${file}%2etgz`, `v/../${file}.tgz`, `${file}.tgz#x.git`, `${file}%2etgz#x.git`]) {
        assert.notEqual(await verdict('Yarn 1', { url, key: 'host', spec }), 'pass', `${spec}: ${url}`);
      }
    }
  });

  it('is not suspected where a project asks for a file or a repository in the usual way', async () => {
    const usual: Array<[name: string, spec: string, url: string]> = [
      ['Yarn 1', './v/host-1.0.0.tgz', `./v/host-1.0.0.tgz#${'b'.repeat(40)}`],
      ['Yarn 1', '../host.tgz', `../host.tgz#${'b'.repeat(40)}`],
      ['Yarn 1', 'file:v/host-1.0.0.tgz', `file:v/host-1.0.0.tgz#${'b'.repeat(40)}`],
      ['Yarn 1', 'a/b', `https://codeload.github.com/a/b/tar.gz/${'b'.repeat(40)}`],
      ['Yarn 1', 'git@github.com:a/b.git', `git@github.com:a/b.git#${'b'.repeat(40)}`],
      ['Yarn 1', 'git+ssh://git@github.com/a/b.git', `git+ssh://git@github.com/a/b.git#${'b'.repeat(40)}`],
      ['npm', 'file:v/host-1.0.0.tgz', 'file:v/host-1.0.0.tgz'],
      ['npm', 'github:a/b', `git+ssh://git@github.com/a/b.git#${'b'.repeat(40)}`],
      ['pnpm 9, URL in the key', 'file:v/host-1.0.0.tgz', 'file:v/host-1.0.0.tgz'],
    ];
    for (const [name, spec, url] of usual) assert.equal(await verdict(name, { url, key: 'host', spec }), 'pass', `${name}: ${spec}`);
  });

  it('is not excused by a URL that the project asks for elsewhere', async () => {
    const url = `${NPM}/evil/-/evil-1.0.0.tgz`;
    for (const [name, format] of Object.entries(FORMATS)) {
      const got = await check(format, { url, key: 'host' }, { pkg: { overrides: { zzz: url } } });
      assert.deepEqual([got.failed, got.malware], [true, ['evil@1.0.0']], name);
    }
  });

  it('is a finding for the package that it names, whatever the entry says', async () => {
    for (const [name, format] of Object.entries(FORMATS)) {
      for (const [url, id] of [[`${NPM}/evil/-/evil-1.0.0.tgz`, 'evil@1.0.0'], [`${NPM}/host/-/host-2.0.0.tgz`, 'host@2.0.0']] as const) {
        const { opts, ...got } = await check(format, { url, key: 'host' });
        assert.deepEqual([got.failed, got.malware, got.unchecked], [true, [id], []], name);
        // Nothing but the URL gives the version in one of the formats.
        if (name === 'Bun, URL without a version' && id === 'host@2.0.0') continue;
        assert.deepEqual([...new Set(got.urlSignals)], ['lockfile-url-mismatch'], name);
        assert.ok(got.called.some((w) => w.includes(`${id} as host`)), name);
        if (name === 'Bun, URL without a version') continue;
        const seen = await inspect({ ...opts, spec: 'host@1.0.0' });
        assert.deepEqual([seen.failed, seen.lockfile?.signals.map((s) => s.code)], [true, ['lockfile-url-mismatch']], name);
      }
    }
  });

  it('is known malware by either source, where nothing asks for it', async () => {
    const url = `${NPM}/evil/-/evil-1.0.0.tgz`;
    for (const from of ['osv', 'npm'] as const) {
      for (const [name, format] of Object.entries(FORMATS)) {
        const { opts, ...got } = await check(format, { url, key: 'host' }, { from });
        assert.deepEqual([got.malware, [...new Set(got.urlSignals)]], [['evil@1.0.0'], ['lockfile-url-mismatch']], `${from} ${name}`);
        const seen = await inspect({ ...opts, spec: 'evil@1.0.0' });
        assert.equal(seen.finding?.malicious, true, `inspect, ${from} ${name}`);
      }
    }
  });

  it('may be the one of a fork that an override puts there', async () => {
    const url = `${NPM}/@s/fork/-/fork-3.0.0.tgz`;
    for (const [name, format] of Object.entries(FORMATS)) {
      const got = await check(format, { url, key: 'host' }, { pkg: { overrides: { host: url } } });
      assert.deepEqual([got.malware, got.urlSignals], [['@s/fork@3.0.0'], []], name);
      assert.ok(got.called.some((w) => w.includes('@s/fork@3.0.0 as host')), name);
    }
  });

  it('must name a package on npmjs even when the project asks for it', async () => {
    const url = `${NPM}/evil/latest`;
    for (const [name, format] of Object.entries(FORMATS)) {
      const got = await check(format, { url, spec: url });
      assert.deepEqual([got.failed, got.urlSignals], [true, ['lockfile-url-mismatch']], name);
    }
  });

  it('gives name and version of a scoped package, and not those that the entry claims', async () => {
    const url = `${NPM}/@s%2fevil/-/evil-2.0.0-rc.1.tgz`;
    for (const key of ['other', '@other/evil']) {
      const got = await check(FORMATS['npm'] as Format, { url, key, spec: url });
      assert.deepEqual(got.malware, ['@s/evil@2.0.0-rc.1'], key);
    }
  });

  it('is judged in the shapes of other registries too', async () => {
    for (const url of [`${CORP}/evil/-/evil-1.0.0.tgz?token=x`, `${CORP}/download/evil/1.0.0/${'0'.repeat(40)}`]) {
      const got = await check(FORMATS['npm'] as Format, { url }, { registries: [CORP] });
      assert.deepEqual([got.malware, got.unchecked], [['evil@1.0.0'], []], url);
    }
  });

  it('names a package on another registry only with its whole name and version', async () => {
    const shapes = (s: string, v: string): string[] => [
      `artifactory/api/npm/repo/${s}/-/${s}-${v}.tgz`, `api/v4/projects/1/packages/npm/${s}/-/${s}-${v}.tgz`, // Artifactory, GitLab
      `repository/repo/${s}/-/${s.split('/').at(-1)}-${v}.tgz`, `npm/repo/${s}/-/${s.split('/').at(-1)}-${v}.tgz`, // Nexus, CodeArtifact
      `${s.replace('/', '%2f')}/-/${s.split('/').at(-1)}-${v}.tgz`, // Verdaccio
      `org/_packaging/feed/npm/registry/${s}/-/${s.split('/').at(-1)}-${v}.tgz`, `_apis/packaging/feeds/f/npm/packages/${s}/versions/${v}/content`, // Azure Artifacts
      `download/${s}/${v}/${'0'.repeat(40)}`, `~/11/${s}/${v}.tgz`, // GitHub Packages, JSR
    ];
    for (const name of ['evil', '@s/evil']) {
      for (const [i, path] of shapes(name, '1.0.0').entries()) {
        assert.equal(namesPackage(path, name, '1.0.0', false), true, path);
        for (const [n, v] of [[name, '0.0'], [name, '1.0.0-rc.1'], [name, '0.0.0'], [name, '1.0.01'], ['vil', '1.0.0'], ['evil2', '1.0.0'], ['@x/evil', '1.0.0']] as const) {
          assert.equal(namesPackage(path, n, v, false), false, `${path} ${n}@${v}`);
        }
        const longer = shapes(name, '11.0.0')[i] as string;
        const got = await check(FORMATS['npm'] as Format, { url: `${CORP}/${longer}`, key: name }, { registries: [CORP] });
        assert.deepEqual([got.failed, got.urlSignals], [true, ['lockfile-url-mismatch']], longer);
      }
    }
    assert.equal(namesPackage('@s/evil/download/@s/evil-1.0.0.tgz', '@s/evil', '1.0.0', false), true, 'npmmirror');
    const icons = (folder: string, file: string) => namesPackage(`@fortawesome/pro-solid-svg-icons/-/${folder}/pro-solid-svg-icons-${file}.tgz`, '@fortawesome/pro-solid-svg-icons', '6.4.0', false);
    assert.deepEqual([icons('6.4.0', '6.4.0'), icons('6.4.0', '16.4.0'), icons('5.0.0', '6.4.0'), icons('6.4.0', '6.4.0-x')], [true, false, false, false], 'Font Awesome');
    assert.equal(namesPackage('other/-/6.4.0/evil-6.4.0.tgz', 'evil', '6.4.0', false), false);
    const doubled = (name: string, folder: string, file: string) => namesPackage(`api/npm/repo/${name}/-/${folder}/${file}.tgz`, 'evil', '1.0.0', false);
    assert.equal(doubled('evil', 'evil', 'evil-1.0.0'), true, 'the name again as a folder');
    for (const [name, folder, file] of [
      ['other', 'evil', 'evil-1.0.0'], ['@s/evil', 'evil', 'evil-1.0.0'], ['evil', 'other', 'evil-1.0.0'], ['evil', 'evil', 'other-1.0.0'],
      ['evil', 'evil', 'evil-11.0.0'], ['evil', 'evil', 'evil-1.0.0-x'], ['evil', 'evil/evil', 'evil-1.0.0'], ['evil', 'evil/x', 'evil-1.0.0'],
    ] as const) assert.equal(doubled(name, folder, file), false, `${name} ${folder} ${file}`);
    for (const path of [
      'evil/-/other-1.0.0.tgz', 'evil/other/-/other-1.0.0.tgz', 'evil/other/-/evil-1.0.0.tgz', 'evil%2f..%2fother/-/other-1.0.0.tgz', 'evil%2f..%2fother/1.0.0',
      'other/-/other-1.0.0.tgz;/evil/1.0.0', 'other/-/other-1.0.0.tgz/evil/1.0.0', 'other/-/other-1.0.0.tgz%3f/evil/1.0.0', 'other/-/other-1.0.0.tgz%23/evil/1.0.0', 'x%5cevil/1.0.0', 'evil/other/1.0.0', 'evil/other-1.0.0.tgz',
      'evil/1.0.0/other-1.0.0.tgz', 'evil/1.0.0/other-2.0.0.tar.gz', 'evil/1.0.0/evil-2.0.0.tgz',
      ...['TGZ', 'tgz/', 'tgz%20', 'tgz.', 'tgz/x', 'tar', 'tgz%00', 'tgz%2f', '%74gz', '%2574gz'].map((end) => `evil/1.0.0/other-1.0.0.${end}`),
      'evil/1.0.0/x/evil-1.0.0.tgz', 'evil/1.0.0/a/b', 'evil/1.0.0/', 'evil/1.0.0/other%201', 'evil/1.0.0/%0a', 'evil/versions/1.0.0/content/x',
    ]) assert.equal(namesPackage(path, 'evil', '1.0.0', false), false, path);
    // Asked for, and not to be read: never silent, whatever the parser takes it for.
    for (const [name, format] of Object.entries(FORMATS)) {
      const url = `${CORP}/files/evil-11.0.0.tgz`;
      const got = await check(format, { url, spec: url }, { registries: [CORP] });
      assert.ok(got.unchecked.length === 1 || got.urlSignals.length > 0, name);
    }
  });

  it('is a finding in the place of a runtime, whatever else is there', async () => {
    const good = `${NPM}/evil/-/evil-1.0.0.tgz`;
    const binary = (url: string) => `{type: binary, archive: tarball, bin: x, integrity: ${HASH}, url: ${JSON.stringify(url)}}`;
    for (const resolution of [binary(good), `{type: variations, variants: [{resolution: ${binary(good)}, targets: [{os: linux, cpu: x64}]}]}`]) {
      const got = await check(['pnpm-lock.yaml', (e) => pnpm('evil@runtime:1.0.0', e, 'runtime:1.0.0', resolution, '    version: 1.0.0\n')], { url: good });
      assert.deepEqual([got.failed, got.urlSignals], [true, ['lockfile-undeclared-url']]);
    }
  });

  it('does not hide a copy from elsewhere that the project asks for, in scan and inspect', async () => {
    const other = 'https://cdn.test/x.tgz';
    const at = (resolved: string, byte: number) => ({ name: 'evil', version: '1.0.0', resolved, integrity: `sha512-${Buffer.alloc(64, byte).toString('base64')}` });
    const format: Format = ['package-lock.json', () => JSON.stringify({ lockfileVersion: 3, packages: {
      '': { dependencies: { evil: '^1.0.0', b: other } }, 'node_modules/evil': at(`${NPM}/evil/-/evil-1.0.0.tgz`, 1), 'node_modules/b': at(other, 2),
    } })];
    const got = await check(format, { url: '' }, { pkg: { dependencies: { evil: '^1.0.0', b: other } } });
    const text = /1 package\(s\) also have a copy that is not from the registry, which was not checked: evil@1\.0\.0 \(remote\)/;
    assert.match((await scan(got.opts)).warnings.join('\n'), text);
    assert.match((await inspect({ ...got.opts, spec: 'evil@1.0.0' })).warnings.join('\n'), text);
  });

  it('is judged the same by inspect', async () => {
    for (const [name, format] of Object.entries(FORMATS)) {
      const url = `${NPM}/evil/-/%65vil-1.0.0.tgz?x=1`;
      const { opts } = await check(format, { url, key: 'other', spec: url });
      const got = await inspect({ ...opts, spec: 'evil@1.0.0' });
      assert.equal(got.failed, true, name);
      assert.ok(!got.warnings.some((w) => /is not in/.test(w)), name);
    }
  });
});
