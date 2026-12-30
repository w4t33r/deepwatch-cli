import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { main } from '../src/main.ts';
import type { Report } from '../src/scan.ts';
import type { Inspection } from '../src/inspect.ts';
import { NO_SETTINGS } from './helpers/env.ts';
import { fakeFetch, type Call, type Reply } from './helpers/fake-fetch.ts';

/** `scan` and `inspect --lockfile` of projects whose own files name a registry, offline. */
const NPM = 'https://registry.npmjs.org';
const E = 'https://npm.corp.test';
const GITHUB = 'https://npm.pkg.github.com';
const HASH = `sha512-${Buffer.alloc(64, 7).toString('base64')}`;
const OTHER = `sha512-${Buffer.alloc(64, 8).toString('base64')}`;

type Kind = 'npm' | 'npm without URL' | 'pnpm' | 'pnpm with URL' | 'bun' | 'bun with URL' | 'yarn1' | 'yarn';
const FILES: Record<Kind, string> = {
  npm: 'package-lock.json', 'npm without URL': 'package-lock.json', pnpm: 'pnpm-lock.yaml', 'pnpm with URL': 'pnpm-lock.yaml',
  bun: 'bun.lock', 'bun with URL': 'bun.lock', yarn1: 'yarn.lock', yarn: 'yarn.lock',
};
function lockfile(kind: Kind, name: string, base: string, at?: string): string {
  const url = at ?? (base === GITHUB ? `${GITHUB}/download/${name}/1.0.0/${'0'.repeat(40)}` : `${base}/${name}/-/${name.split('/').pop()}-1.0.0.tgz`);
  switch (kind) {
    case 'npm':
    case 'npm without URL':
      return JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { [name]: '1.0.0' } },
          [`node_modules/${name}`]: { version: '1.0.0', integrity: HASH, ...(kind === 'npm' && { resolved: url }) },
        },
      });
    case 'pnpm':
    case 'pnpm with URL':
      return `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      '${name}':\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  '${name}@1.0.0':\n    resolution: {integrity: ${HASH}${kind === 'pnpm' ? '' : `, tarball: ${url}`}}\nsnapshots:\n  '${name}@1.0.0': {}\n`;
    case 'bun':
    case 'bun with URL':
      return `{ "lockfileVersion": 1, "workspaces": { "": { "name": "t", "dependencies": { "${name}": "1.0.0" } } }, "packages": { "${name}": ["${name}@1.0.0", "${kind === 'bun' ? '' : url}", {}, "${HASH}"] } }`;
    case 'yarn1':
      return `# yarn lockfile v1\n\n\n"${name}@1.0.0":\n  version "1.0.0"\n  resolved "${url}"\n  integrity ${HASH}\n`;
    case 'yarn':
      return `__metadata:\n  version: 8\n\n"${name}@npm:1.0.0":\n  version: 1.0.0\n  resolution: "${name}@npm:1.0.0"\n  checksum: 10/ab\n  languageName: node\n  linkType: hard\n`;
  }
}

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

/** npmjs has every package, uploaded long ago, unless `npmjs` says otherwise about the document. */
function network(npmjs: (url: string) => Reply | undefined = () => undefined) {
  return fakeFetch((c: Call): Reply => {
    if (c.url.endsWith('/v1/querybatch')) return { body: { results: (c.body as { queries: unknown[] }).queries.map(() => ({})) } };
    if (c.url.endsWith('/advisories/bulk')) return { body: {} };
    const special = c.url.startsWith(`${NPM}/`) ? npmjs(c.url) : undefined;
    if (special) return special;
    if (c.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
    return { body: { 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { version: '1.0.0', dist: { integrity: OTHER } } }, time: { '1.0.0': '2024-01-01T00:00:00Z' } } };
  });
}

interface Project { kind: Kind; name?: string; base?: string; at?: string; files?: Record<string, string>; args?: string[]; env?: Record<string, string>; npmjs?: Parameters<typeof network>[0] }
/** The exit code and signals, the same from both commands, and what they asked. */
async function check({ kind, name = 'lib', base = NPM, at, files = {}, args = [], env = {}, npmjs }: Project) {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-project-'));
  dirs.push(dir);
  const lock = join(dir, FILES[kind]);
  await writeFile(lock, lockfile(kind, name, base, at));
  await writeFile(join(dir, 'package.json'), JSON.stringify({ dependencies: { [name]: '1.0.0' } }));
  for (const [file, text] of Object.entries(files)) await writeFile(join(dir, file), text);
  const run = async (command: string[]) => {
    const net = network(npmjs);
    const out: string[] = [];
    const err: string[] = [];
    const code = await main(
      [...command, '--json', '-', '--cache-dir', join(dir, `cache-${command[0]}`), ...args],
      { stdout: (s) => out.push(s), stderr: (s) => err.push(s) },
      { http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, env: { ...NO_SETTINGS, ...env }, now: () => new Date('2026-12-29T12:00:00Z') },
    );
    return { code, json: out.join(''), err: err.join(''), hosts: new Set(net.calls.map((c) => new URL(c.url).host)), calls: net.calls };
  };
  const scan = await run(['scan', lock]);
  const inspect = await run(['inspect', `${name}@1.0.0`, '--lockfile', lock]);
  assert.equal(inspect.code, scan.code, `inspect: ${inspect.err}`);
  if (scan.code === 2) {
    assert.deepEqual([scan.calls.length, inspect.calls.length], [0, 0], 'nothing is requested');
    return { ...scan, codes: [], inspected: inspect.err };
  }
  const codes = (JSON.parse(scan.json) as Report).findings.flatMap((f) => f.signals.map((s) => s.code));
  const shown = (JSON.parse(inspect.json) as Inspection).finding?.signals.map((s) => s.code) ?? [];
  // Which registry inspect asks is an option of its own.
  if (args.length === 0) assert.deepEqual(shown, codes);
  return { ...scan, codes, inspected: inspect.err };
}

const ALL: Array<[Kind, string, (url: string) => string]> = [
  ['npm', '.npmrc', (u) => `registry=${u}\n`],
  ['npm without URL', '.npmrc', (u) => `registry=${u}\n`],
  ['pnpm', '.npmrc', (u) => `registry=${u}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `registry: ${u}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  default: ${u}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  ${u}:\n    scopes: ['@']\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `pnprServer: ${u}\n`],
  ['bun', '.npmrc', (u) => `registry=${u}\n`],
  ['bun', 'bunfig.toml', (u) => `[install]\nregistry = "${u}"\n`],
  ['yarn', '.yarnrc.yml', (u) => `npmRegistryServer: '${u}'\n`],
];
const SCOPED: typeof ALL = [
  ['npm without URL', '.npmrc', (u) => `@corp:registry=${u}\n`],
  ['pnpm', '.npmrc', (u) => `@corp:registry=${u}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  '@corp': ${u}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  ${u}:\n    scopes: ['@corp']\n`],
  ['bun', '.npmrc', (u) => `@corp:registry=${u}\n`],
  ['bun', 'bunfig.toml', (u) => `[install.scopes]\ncorp = "${u}"\n`],
  ['yarn', '.yarnrc.yml', (u) => `npmScopes:\n  corp:\n    npmRegistryServer: '${u}'\n`],
];

describe('a registry that only the project names', () => {
  it('for every package: exit 2, until --registry names it', async () => {
    for (const [kind, file, text] of ALL) {
      const what = `${kind}, ${file}: ${text(E)}`;
      const before = await check({ kind, files: { [file]: text(E) } });
      assert.equal(before.code, 2, what);
      assert.match(before.err, /confirm it with --registry https:\/\/npm\.corp\.test\n/, what);
      assert.equal((await check({ kind, files: { [file]: text(E) }, args: ['--registry', E] })).code, 0, what);
      assert.equal((await check({ kind, files: { [file]: text(NPM) } })).code, 0, `npmjs itself: ${what}`);
    }
  });

  it('for a scope: its packages fail, others do not, and the registry is not asked', async () => {
    for (const [kind, file, text] of SCOPED) {
      const what = `${kind}, ${file}: ${text(E)}`;
      const files = { [file]: text(E) };
      const own = await check({ kind, name: '@corp/lib', files });
      assert.deepEqual([own.code, own.codes], [1, ['lockfile-foreign-host']], what);
      assert.ok(!own.hosts.has('npm.corp.test'), what);
      assert.ok(own.calls.every((c) => !(c.url.startsWith(NPM) && c.url.includes('corp'))), 'nor npmjs about the name');
      assert.equal((await check({ kind, files })).code, 0, `another package: ${what}`);
      assert.equal((await check({ kind, name: '@corp/lib', files, args: ['--registry', E] })).code, 0, `confirmed: ${what}`);
    }
  });

  it("is trusted when the user's own .npmrc names it too, without --registry", async () => {
    const home = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
    dirs.push(home);
    await writeFile(join(home, '.npmrc'), `@corp:registry=${E}\n`);
    for (const files of [{}, { '.npmrc': `@corp:registry=${E}\n` }] as Array<Record<string, string>>) {
      const project = { kind: 'npm' as const, name: '@corp/lib', base: E, files };
      const got = await check({ ...project, env: { HOME: home }, npmjs: () => ({ status: 404 }) });
      assert.deepEqual([got.code, got.codes, got.hosts.has('npm.corp.test')], [0, [], true]);
      assert.deepEqual((await check(project)).codes, ['lockfile-foreign-host']);
    }
  });

  it("npm's scope setting: packages without a registry of their own come from that of the scope", async () => {
    const corp = `@corp:registry=${E}\n`;
    const user = async (text: string) => {
      const dir = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
      dirs.push(dir);
      await writeFile(join(dir, 'npmrc'), text);
      return { npm_config_userconfig: join(dir, 'npmrc') };
    };
    const kind = 'npm without URL';
    const fails = async (what: string, rest: Partial<Project>) => {
      const got = await check({ kind, ...rest });
      assert.deepEqual([got.code, got.codes, got.hosts.has('npm.corp.test')], [1, ['lockfile-foreign-host'], false], what);
    };
    const passes = async (what: string, rest: Partial<Project>) => assert.equal((await check({ kind, ...rest })).code, 0, what);
    for (const scope of ['scope=@corp', 'scope=corp', ' scope = "@corp" ', 'scope=@Corp', 'scope=@x\nscope=@corp', 'scope=@corp\n[s]\nscope=@x', 'scope=${NOT_SET}']) {
      await fails(scope, { files: { '.npmrc': `${corp}${scope}\n` } });
      await fails(`${scope}, the user's`, { files: { '.npmrc': corp }, env: await user(`${scope}\n`) });
    }
    for (const [name, scope] of [['npm_config_scope', '@corp'], ['NPM_CONFIG_SCOPE', 'corp']] as const) await fails('the environment', { files: { '.npmrc': corp }, env: { [name]: scope } });
    await fails('a scope without a registry', { name: '@else/lib', files: { '.npmrc': `scope=@corp\n${corp}` } });
    await fails('a name with a variable', { files: { '.npmrc': `scope=@\${NOPE}\n@\${NOPE}:registry=${E}\n` } });
    for (const [name, scope] of [['scope=@', 'scope=@\n'], ['scope="@"', 'scope="@"\n'], ['scope[]=', "scope[] = ''\n"]] as const) {
      await fails(name, { files: { '.npmrc': `${scope}@:registry=${E}\n` } });
      await fails(`${name}, the user's`, { files: { '.npmrc': `@:registry=${E}\n` }, env: await user(scope) });
    }
    await fails('an empty scope in the environment', { files: { '.npmrc': `@:registry=${E}\n` }, env: { npm_config_scope: '@' } });
    await fails('GitHub Packages', { files: { '.npmrc': 'scope=@corp\n@corp:registry=https://npm.pkg.github.com\n' } });

    const files = { '.npmrc': `scope=@corp\n${corp}` };
    await passes('confirmed', { files, args: ['--registry', E] });
    await passes('a URL on npmjs', { kind: 'npm', files });
    await passes('another scope', { files: { '.npmrc': `scope=@corp\nscope=@x\n${corp}` } });
    await passes('set to nothing', { files: { '.npmrc': `scope=@corp\nscope=\n${corp}` } });
    await passes('an empty scope that nothing asks for', { files: { '.npmrc': `@:registry=${E}\n` } });
    await passes('no registry for it', { files: { '.npmrc': 'scope=@corp\n' } });
    await passes('a scope with a registry of the user', { name: '@else/lib', files, env: await user('@else:registry=https://else.test\n') });
    // Seen: only npm has this setting.
    for (const other of ['pnpm', 'bun', 'yarn1'] as const) await passes(other, { kind: other, files });

    // All of it the user's own: like a registry of the user for every package.
    const own = await check({ kind, env: await user(`scope=@corp\n${corp}`) });
    const same = await check({ kind, env: await user(`registry=${E}\n`) });
    assert.deepEqual([own.code, own.codes, own.err], [0, [], same.err]);
    assert.ok(!own.calls.some((c) => c.url.endsWith('/advisories/bulk')), 'the names are not sent to npm');
  });

  it('for a scope: a URL on npmjs stays there, one on that registry fails', async () => {
    for (const kind of ['npm', 'yarn1'] as const) {
      const files = { '.npmrc': `@corp:registry=${E}\n` };
      assert.equal((await check({ kind, name: '@corp/lib', files })).code, 0, kind);
      const there = await check({ kind, name: '@corp/lib', base: E, files });
      assert.deepEqual([there.code, there.codes, there.hosts.has('npm.corp.test')], [1, ['lockfile-foreign-host'], false], kind);
      const about = there.inspected.split('\n').filter((l) => l.includes('the lockfile takes'));
      assert.equal(about.length, 1);
      assert.doesNotMatch(about.join(), /--registry/, 'no advice to trust a host that nobody checked');
    }
  });

  it('Yarn 1: the hosts in the lockfile decide', async () => {
    const files = { '.npmrc': `registry=${E}\n` };
    assert.equal((await check({ kind: 'yarn1', files })).code, 0);
    assert.equal((await check({ kind: 'yarn1', base: E, files })).code, 1);
    assert.equal((await check({ kind: 'yarn1', base: E, files, args: ['--registry', E] })).code, 0);
  });
});

describe('a scope that the project sends to GitHub Packages', () => {
  const missing = (url: string): Reply | undefined => (url.includes('corp') ? { status: 404 } : undefined);
  const version = (dist: object) => (url: string): Reply | undefined =>
    url === `${NPM}/@corp%2Flib` ? { body: { 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { version: '1.0.0', dist } } } } : undefined;
  const cases = [
    ...SCOPED.map(([kind, file, text]) => ({ kind, base: NPM, files: { [file]: text(GITHUB) } })),
    ...(['npm', 'yarn1'] as const).map((kind) => ({ kind, base: GITHUB, files: { '.npmrc': `@corp:registry=${GITHUB}\n` } as Record<string, string> })),
  ];

  it('passes when npmjs has no package of that name', async () => {
    for (const c of cases) {
      const got = await check({ ...c, name: '@corp/lib', npmjs: missing });
      assert.deepEqual([got.code, got.codes], [0, []], c.kind);
      if (c.base === GITHUB) assert.match(got.inspected, /is not judged\. If this is your registry, ask it with --registry https:\/\/npm\.pkg\.github\.com\n/);
    }
  });

  it('passes when npmjs has this version with the same hash, where the lockfile records one', async () => {
    for (const c of cases) {
      const got = await check({ ...c, name: '@corp/lib', npmjs: version({ integrity: HASH }) });
      // The checksums of Yarn 2+ are of its own archives.
      assert.deepEqual([got.code, got.codes], c.kind === 'yarn' ? [1, ['lockfile-foreign-host']] : [0, []], c.kind);
    }
  });

  it('fails when npmjs has other contents under that name, and asks GitHub nothing', async () => {
    for (const c of cases) {
      const got = await check({ ...c, name: '@corp/lib', npmjs: version({ integrity: OTHER }) });
      assert.deepEqual([got.code, got.codes], [1, ['lockfile-foreign-host']], c.kind);
      assert.ok(!got.hosts.has('npm.pkg.github.com'), c.kind);
    }
  });

  it('does not extend to packages outside the scope', async () => {
    const got = await check({ kind: 'npm', name: '@other/lib', base: GITHUB, files: { '.npmrc': `@corp:registry=${GITHUB}\n` }, npmjs: missing });
    assert.deepEqual([got.code, got.codes], [1, ['lockfile-undeclared-url']]);
  });

  it('no longer asks whose scope it is once --registry names GitHub Packages', async () => {
    const got = await check({ kind: 'pnpm', name: '@corp/lib', files: { '.npmrc': `@corp:registry=${GITHUB}\n` }, args: ['--registry', GITHUB], npmjs: version({ integrity: OTHER }) });
    assert.equal(got.code, 0);
  });
});

describe('a registry that the user names for one scope', () => {
  const corp = `@corp:registry=${E}\n`;

  it('is the user\'s own for every package, also where the project asks for that', async () => {
    const home = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
    dirs.push(home);
    await writeFile(join(home, '.npmrc'), corp);
    for (const [kind, file, text] of ALL) {
      assert.equal((await check({ kind, files: { [file]: text(E) }, env: { HOME: home } })).code, 0, `${kind} ${file}`);
      assert.equal((await check({ kind, files: { [file]: text(E) } })).code, 2, `without it: ${kind} ${file}`);
    }
  });

  it('is not the user\'s when a variable for it comes from a .env file of the project', async () => {
    for (const name of ['npm_config_@corp:registry', 'NPM_CONFIG_@CORP:REGISTRY']) {
      const env = { [name]: E };
      const files = { '.npmrc': corp };
      const rest = { kind: 'npm without URL', name: '@corp/lib', env } as const;
      assert.equal((await check({ ...rest, files })).code, 0, name);
      for (const file of ['.env', '.env.local', '.env.production']) {
        const got = await check({ ...rest, files: { ...files, [file]: `${name}=${E}\n` } });
        assert.deepEqual([got.code, got.codes, got.hosts.has('npm.corp.test')], [1, ['lockfile-foreign-host'], false], `${name} ${file}`);
      }
      // The text is handed on as it is, or by a tool that has filled it in.
      for (const url of ['https://${H}', '${H}', 'https://${H}/${NOPE}']) {
        const text = `H=${url === '${H}' ? E : 'npm.corp.test'}\n${name}=${url}\n`;
        for (const value of [url.replace('/${NOPE}', ''), E]) {
          const got = await check({ ...rest, files: { ...files, '.env': text }, env: { H: url === '${H}' ? E : 'npm.corp.test', [name]: value } });
          assert.deepEqual([got.code, got.codes, got.hosts.has('npm.corp.test')], [1, ['lockfile-foreign-host'], false], `${name} ${url} ${value}`);
        }
      }
      // A variable for every package is not one of these.
      const all = { npm_config_registry: E };
      assert.equal((await check({ kind: 'npm', files: { '.npmrc': `registry=${E}\n`, '.env': `${name}=${E}\n` }, env: all })).code, 0, name);
    }
  });
});

describe('a scope that the user takes from GitHub Packages', () => {
  const missing = (url: string): Reply | undefined => (url.includes('%2Flib') ? { status: 404 } : undefined);
  /** As actions/setup-node writes it, for a `registry-url` and a `scope`. */
  const setupNode = (scope: string, registry = GITHUB) => `//${new URL(registry).host}/:_authToken=\${NODE_AUTH_TOKEN}\n${scope}:registry=${registry}/\n`;
  const user = async (text: string, variable = 'NPM_CONFIG_USERCONFIG') => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
    dirs.push(dir);
    await writeFile(join(dir, '.npmrc'), text);
    return { [variable]: join(dir, '.npmrc'), NODE_AUTH_TOKEN: 'x' };
  };
  const WITH_URL = ['npm', 'yarn1', 'pnpm with URL', 'bun with URL'] as const;

  it('passes for that scope, and for each of several', async () => {
    for (const kind of WITH_URL) {
      for (const variable of ['NPM_CONFIG_USERCONFIG', 'npm_config_userconfig']) {
        const own = await check({ kind, name: '@corp/lib', base: GITHUB, env: await user(setupNode('@corp'), variable) });
        assert.deepEqual([own.code, own.codes.includes('lockfile-undeclared-url'), own.hosts.has('npm.pkg.github.com')], [0, false, true], kind);
      }
      const env = await user(`${setupNode('@corp')}@other:registry=${GITHUB}\n`);
      for (const name of ['@corp/lib', '@other/lib', '@Other/lib']) assert.equal((await check({ kind, name, base: GITHUB, env, npmjs: missing })).code, 0, `${kind} ${name}`);
    }
  });

  it('fails for the scope of another account, and asks GitHub nothing about it', async () => {
    for (const kind of WITH_URL) {
      for (const name of ['@other/lib', '@corporate/lib', '@cor/lib', 'lib']) {
        const got = await check({ kind, name, base: GITHUB, env: await user(setupNode('@corp')), npmjs: missing });
        assert.equal(got.code, 1, `${kind} ${name}`);
        assert.ok(got.codes.some((c) => c === 'lockfile-undeclared-url' || c === 'lockfile-foreign-host'), `${kind} ${name}: ${got.codes.join()}`);
        assert.ok(!got.hosts.has('npm.pkg.github.com'), `${kind} ${name}`);
      }
    }
  });

  it('holds for every place of npm settings', async () => {
    const folder = dirname(Object.values(await user(setupNode('@corp')))[0] as string);
    const none = { HOME: join(folder, 'none'), npm_config_globalconfig: join(folder, 'none/npmrc') };
    const nothing = (url: string): Reply | undefined => (/corp|other/.test(url) ? { status: 404 } : undefined);
    for (const [what, env] of Object.entries<Record<string, string>>({
      'NPM_CONFIG_USERCONFIG': { ...none, NPM_CONFIG_USERCONFIG: join(folder, '.npmrc') },
      '~/.npmrc': { ...none, HOME: folder },
      'the global npmrc': { ...none, npm_config_globalconfig: join(folder, '.npmrc') },
      'a variable': { ...none, 'npm_config_@corp:registry': GITHUB },
    })) {
      for (const kind of WITH_URL) {
        const own = await check({ kind, name: '@corp/lib', base: GITHUB, env, npmjs: nothing });
        assert.deepEqual([own.code, own.codes], [0, []], `${what}, ${kind}`);
        const other = await check({ kind, name: '@other/lib', base: GITHUB, env, npmjs: nothing });
        assert.deepEqual([other.code, other.hosts.has('npm.pkg.github.com')], [1, false], `${what}, ${kind}`);
      }
    }
  });

  it('fails for a URL of another account under the name of an own package', async () => {
    const got = await check({ kind: 'npm', name: '@corp/lib', at: `${GITHUB}/download/@other/lib/1.0.0/${'0'.repeat(40)}`, env: await user(setupNode('@corp')), npmjs: (url) => (url.includes('corp') ? { status: 404 } : undefined) });
    assert.deepEqual([got.code, got.codes], [1, ['lockfile-url-mismatch']]);
  });

  it("asks whose scope it is when only the project's files send another one there", async () => {
    const other = (url: string): Reply | undefined =>
      url === `${NPM}/@corp%2Flib` ? { body: { 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { version: '1.0.0', dist: { integrity: OTHER } } } } } : undefined;
    for (const [kind, file, text] of SCOPED) {
      const files = { [file]: text(GITHUB) };
      const got = await check({ kind, name: '@corp/lib', files, env: await user(setupNode('@me')), npmjs: other });
      assert.deepEqual([got.code, got.codes], [1, ['lockfile-foreign-host']], `${kind} ${file}`);
      assert.equal((await check({ kind, name: '@corp/lib', files, env: await user(setupNode('@corp')), npmjs: other })).code, 0, `the user's own: ${kind} ${file}`);
    }
  });

  it('confirms no setting of the project for every package', async () => {
    for (const [kind, file, text] of ALL) assert.equal((await check({ kind, files: { [file]: text(GITHUB) }, env: await user(setupNode('@corp')) })).code, 2, `${kind} ${file}`);
    // `scope` makes npm take the packages without a registry of their own from there.
    const env = await user(setupNode('@corp'));
    for (const name of ['lib', '@other/lib']) {
      const got = await check({ kind: 'npm without URL', name, files: { '.npmrc': 'scope=@corp\n' }, env });
      assert.deepEqual([got.code, got.codes], [1, ['lockfile-foreign-host']], name);
    }
    assert.equal((await check({ kind: 'npm without URL', name: '@corp/lib', files: { '.npmrc': 'scope=@corp\n' }, env })).code, 0);
  });

  it('confirms the whole host with --registry, a setting for every package, or a registry of its own', async () => {
    for (const kind of WITH_URL) {
      const rest = { kind, name: '@other/lib', npmjs: missing };
      assert.equal((await check({ ...rest, base: GITHUB, env: await user(setupNode('@corp')), args: ['--registry', GITHUB] })).code, 0, kind);
      assert.equal((await check({ ...rest, base: GITHUB, env: await user(`registry=${GITHUB}\n`) })).code, 0, kind);
      assert.equal((await check({ ...rest, base: E, env: await user(setupNode('@corp', E)) })).code, 0, kind);
    }
  });
});

it('a scope that the user takes from elsewhere does not go to GitHub Packages because the project says so', async () => {
  const home = async (text: string) => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
    dirs.push(dir);
    await writeFile(join(dir, '.npmrc'), text);
    return { HOME: dir };
  };
  // npmjs has no such name, so nothing else would tell.
  const npmjs = (url: string): Reply | undefined => (url.includes('corp') ? { status: 404 } : undefined);
  for (const [kind, file, text] of SCOPED) {
    const rest = { kind, name: '@corp/lib', files: { [file]: text(GITHUB) }, npmjs };
    const got = await check({ ...rest, env: await home(`@corp:registry=${E}\n`) });
    assert.deepEqual([got.code, got.codes, got.hosts.has('npm.pkg.github.com')], [1, ['lockfile-foreign-host'], false], `${kind} ${file} ${E}`);
    const said = got.err.split('\n').find((l) => l.includes('your own settings name another registry for @corp')) ?? '';
    for (const part of [file, GITHUB, E, `confirm it with --registry ${GITHUB}`]) assert.ok(said.includes(part), `${part}: ${said}`);
    const env = await home(`@corp:registry=${E}\n`);
    assert.equal((await check({ ...rest, env, args: ['--registry', GITHUB] })).code, 0, `confirmed: ${kind} ${file}`);
    assert.equal((await check({ ...rest, env: await home(`@corp:registry=${E}\n@corp:registry=${GITHUB}\n`) })).code, 0, `the user's as well: ${kind} ${file}`);
    // npmjs is the default, and the owner is asked for there either way.
    for (const none of ['', `registry=${E}\n`, `@else:registry=${E}\n`, `@corp:registry=${NPM}/\n`, '@corp:registry=https://registry.yarnpkg.com\n']) assert.equal((await check({ ...rest, env: await home(none) })).code, 0, `${none}: ${kind} ${file}`);
  }
});

it('a line of the user for npmjs, or a mirror of JSR, changes nothing for a scope of the project', async () => {
  const home = async (text: string) => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
    dirs.push(dir);
    await writeFile(join(dir, '.npmrc'), text);
    return { HOME: dir };
  };
  const JSR = 'https://npm.jsr.io';
  for (const [kind, file, text] of SCOPED) {
    // As without the line: npmjs has another package of that name.
    const rest = { kind, name: '@corp/lib', files: { [file]: text(GITHUB) } };
    for (const own of ['', `@corp:registry=${NPM}/\n`]) {
      const got = await check({ ...rest, env: await home(own) });
      assert.deepEqual([got.code, got.codes], [1, ['lockfile-foreign-host']], `${kind} ${file} ${own}`);
      assert.doesNotMatch(got.err, /your own settings name another registry/);
    }
    const jsr = { kind, name: '@jsr/std__fs', files: { [file]: text(JSR).replace(/corp/g, 'jsr') }, npmjs: (url: string) => (url.includes('jsr') ? { status: 404 } : undefined) };
    for (const own of ['', `@jsr:registry=${E}\n`]) {
      const got = await check({ ...jsr, env: await home(own) });
      assert.deepEqual([got.code, got.codes], [0, []], `${kind} ${file} ${own}`);
    }
  }
});

it('a scope that the user takes from gitlab.com is no word for another group there', async () => {
  const at = 'https://gitlab.com/api/v4/packages/npm';
  const home = await mkdtemp(join(tmpdir(), 'deepwatch-user-'));
  dirs.push(home);
  await writeFile(join(home, '.npmrc'), `@me:registry=${at}/\n`);
  const env = { HOME: home };
  const npmjs = (url: string): Reply | undefined => (/corp|me%2F|@me/.test(url) ? { status: 404 } : undefined);
  for (const [kind, file, text] of SCOPED) {
    const other = await check({ kind, name: '@corp/lib', files: { [file]: text(at) }, env, npmjs });
    assert.deepEqual([other.code, other.codes, other.hosts.has('gitlab.com')], [1, ['lockfile-foreign-host'], false], `${kind} ${file}`);
    const own = await check({ kind, name: '@me/lib', files: { [file]: text(at).replace(/corp/g, 'me') }, env, npmjs });
    assert.deepEqual([own.code, own.codes], [0, []], `${kind} ${file}`);
  }
  for (const [kind, file, text] of ALL) assert.equal((await check({ kind, files: { [file]: text(at) }, env })).code, 2, `${kind} ${file}`);
  // A project there has packages of any scope, also of this one.
  for (const kind of ['npm', 'yarn1', 'pnpm with URL', 'bun with URL'] as const) {
    assert.equal((await check({ kind, name: '@me/lib', base: at, env, npmjs })).code, 0, kind);
    const project = await check({ kind, name: '@me/lib', base: 'https://gitlab.com/api/v4/projects/7/packages/npm', env, npmjs });
    assert.deepEqual([project.code, project.codes], [1, ['lockfile-foreign-host']], kind);
  }
});

it('scan and inspect both warn about a node_modules that may have come with the repository', async () => {
  const got = await check({ kind: 'npm', files: { node_modules: '' } });
  assert.equal(got.code, 0);
  for (const text of [got.err, got.inspected]) assert.match(text, /cannot tell whether node_modules came with the repository/);
});
