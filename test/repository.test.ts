import assert from 'node:assert/strict';
import { promises as disk, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { InputError } from '../src/errors.ts';
import { glob, readFile, readFrom } from '../src/files.ts';
import { pnpmConfigFolders } from '../src/lockfile/pnpm-user.ts';
import { main } from '../src/main.ts';
import { openRepository, Repository, repositoryName } from '../src/repository.ts';
import type { Report } from '../src/scan.ts';
import { fakeFetch, type Call, type Reply } from './helpers/fake-fetch.ts';
import { COMMIT, fakeGithub, treeOf, type Kept } from './helpers/fake-github.ts';
import { index } from './helpers/git-index.ts';

const ADDRESS = 'https://github.com/o/r';
const NPM = 'https://registry.npmjs.org';
const HASH = `sha512-${Buffer.alloc(64, 1).toString('base64')}`;
const sample = (name: string) => readFileSync(fileURLToPath(new URL(`./fixtures/lockfiles/${name}`, import.meta.url)), 'utf8');

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-repo-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

/** npm, OSV and GitHub: every version is old, and nothing is known about it. */
function network(files: Record<string, Kept>, over?: (call: Call) => Reply | undefined) {
  const github = fakeGithub(files, over);
  return fakeFetch((c) => {
    const answer = github(c);
    if (answer) return answer;
    if (c.url.endsWith('/querybatch')) return { body: { results: (c.body as { queries: unknown[] }).queries.map(() => ({})) } };
    if (c.url.endsWith('/advisories/bulk')) return { body: {} };
    return c.method === 'HEAD' ? { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } } : { status: 404 };
  });
}

async function run(args: string[], net: ReturnType<typeof network>, env: Record<string, string> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const own = await tempDir();
  const code = await main([...args, '--cache-dir', join(own, 'cache')], { stdout: (s) => out.push(s), stderr: (s) => err.push(s) }, {
    http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, now: () => new Date('2026-12-29T12:00:00Z'), env: { HOME: join(own, 'home'), PREFIX: join(own, 'prefix'), ...env },
  });
  return { code, stdout: out.join(''), stderr: err.join('') };
}

const scanned = async (files: Record<string, Kept>, over?: (call: Call) => Reply | undefined, env = {}) => {
  const net = network(files, over);
  return { ...(await run(['scan', ADDRESS, '--json', '-'], net, env)), calls: net.calls };
};

async function write(files: Record<string, Kept>): Promise<string> {
  const dir = await tempDir();
  await mkdir(join(dir, '.git'));
  await writeFile(join(dir, '.git/index'), index(Object.keys(files).sort()));
  for (const [path, text] of Object.entries(files)) {
    await mkdir(dirname(join(dir, path)), { recursive: true });
    await writeFile(join(dir, path), text as string);
  }
  return dir;
}

const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { a: '^1.0.0' } }, 'node_modules/a': { version: '1.0.0', resolved: `${NPM}/a/-/a-1.0.0.tgz`, integrity: HASH } } });
const PACKAGE = JSON.stringify({ name: 'r', dependencies: { a: '^1.0.0' } });
const PLAIN = { 'package.json': PACKAGE, 'package-lock.json': LOCK };
const CORP = 'https://npm.corp.test/';

const WORKSPACES = {
  'package.json': JSON.stringify({ workspaces: ['packages/*', './Apps/web/', 'deep/**'] }),
  'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', resolved: 'https://codeload.test/a.tgz', integrity: HASH } } }),
  'packages/x/package.json': JSON.stringify({ dependencies: { a: 'https://codeload.test/a.tgz' } }),
  'packages/x/node_modules/y/package.json': '{ not JSON',
  'Apps/web/package.json': '{}',
  'deep/one/two/package.json': '{}',
};
const PNPM = { 'package.json': '{}', 'pnpm-lock.yaml': sample('pnpm-v9.yaml') };
const YARN = { 'package.json': '{}', 'yarn.lock': sample('yarn-berry.lock') };
const YARN1 = { 'package.json': '{}', 'yarn.lock': sample('yarn-v1.lock') };
const BUN = { 'package.json': '{}', 'bun.lock': sample('bun.lock') };

/** What a check asks the disk for: each of these gives another report without it. */
const PROJECTS: Record<string, Record<string, string>> = {
  npm: PLAIN,
  'npm, all kinds of entries': { 'package.json': sample('package.json'), 'package-lock.json': sample('npm-package-lock.json') },
  'npm-shrinkwrap.json, twice the same': { ...PLAIN, 'npm-shrinkwrap.json': LOCK },
  'npm-shrinkwrap.json and another package-lock.json': { ...PLAIN, 'npm-shrinkwrap.json': `${LOCK} ` },
  'two package managers': { ...PLAIN, ...YARN1 },
  'pnpm 9': PNPM,
  'pnpm 8': { 'package.json': '{}', 'pnpm-lock.yaml': sample('pnpm-v6.yaml') },
  'pnpm 12': { 'package.json': '{}', 'pnpm-lock.yaml': sample('pnpm-v13.yaml') },
  'Yarn 2+': YARN,
  'Yarn 1': YARN1,
  Bun: BUN,
  workspaces: WORKSPACES,
  'a workspace whose package.json cannot be read': { ...WORKSPACES, 'deep/one/two/package.json': '{ not JSON' },
  'a workspace pattern that takes Node minutes': { ...WORKSPACES, 'package.json': JSON.stringify({ workspaces: ['{a,b}'.repeat(20), 'packages/*'] }) },
  'a node_modules in the repository': { ...PLAIN, 'node_modules/a/package.json': '{}', 'node_modules/@s/b/i.js': '' },
  'a node_modules in a workspace, and one above it': { ...WORKSPACES, 'packages/node_modules/z/i.js': '', 'deep/one/two/node_modules/z/i.js': '' },
  'a node_modules in a folder of another project': { ...PLAIN, 'examples/node_modules/z/i.js': '' },
  'a node_modules of a workspace of Yarn 1': { ...YARN1, 'package.json': '{"workspaces":["w"]}', 'w/package.json': '{}', 'w/node_modules/z/i.js': '' },
  'a package.json that cannot be read': { ...PLAIN, 'package.json': '{' },
  'a registry in .npmrc': { ...PLAIN, '.npmrc': `registry=${CORP}\n` },
  'a scope in .npmrc': { ...PLAIN, '.npmrc': `@corp:registry=${CORP}\n` },
  'a cache of npm in the project': { ...PLAIN, '.npmrc': 'cache=.cache\n', '.cache/x': 'x' },
  'a cache of npm in the home folder': { ...PLAIN, '.npmrc': 'cache=~/.cache/npm\n' },
  'an empty cache of npm in the project': { ...PLAIN, '.npmrc': 'cache=.cache\n', '.cache/.gitkeep': '' },
  'a prefix with settings of its own': { ...PLAIN, '.npmrc': 'prefix=own\n', 'own/etc/npmrc': 'x=1' },
  'settings of corepack': { ...PLAIN, '.corepack.env': `COREPACK_NPM_REGISTRY=${CORP}\n` },
  'pnpm settings': { ...PNPM, 'pnpm-workspace.yaml': `registries:\n  '@corp': ${CORP}\n` },
  'config dependencies of pnpm': { ...PNPM, 'pnpm-workspace.yaml': `configDependencies:\n  cfg: 1.0.0+${HASH}\n` },
  'config dependencies of pnpm in package.json': { ...PNPM, 'package.json': JSON.stringify({ pnpm: { configDependencies: { cfg: `1.0.0+${HASH}` } } }) },
  'config dependencies of pnpm that cannot be read': { 'pnpm-lock.yaml': PNPM['pnpm-lock.yaml'], 'package.json5': '{pnpm: {configDependencies: {}}}' },
  'pnpm settings in another file': { ...PNPM, 'pnpm-workspace.yaml': "include:\n  ./config/r.yaml: '*'\n", 'config/r.yaml': `registry: ${CORP}\n` },
  'a .pnpmfile.cjs': { ...PNPM, '.pnpmfile.cjs': '' },
  'a lockfile per branch': { ...PNPM, 'pnpm-workspace.yaml': 'gitBranchLockfile: true\n', 'pnpm-lock.main.yaml': '' },
  'packages in .yarn/cache': { ...YARN, '.yarn/cache/a.zip': 'x' },
  'settings of Yarn 2+': { ...YARN, '.yarnrc.yml': `npmScopes:\n  corp:\n    npmRegistryServer: ${CORP}\n` },
  'settings of Yarn 1': { ...YARN1, '.yarnrc': `registry "${CORP}"\nyarn-offline-mirror "./mirror"\n`, 'mirror/a.tgz': 'x' },
  'settings of Bun': { ...BUN, 'bunfig.toml': `[install.scopes]\ncorp = "${CORP}"\n` },
  'a registry in .env': { ...BUN, '.env': `BUN_CONFIG_REGISTRY=${CORP}\n` },
};

describe('scan https://github.com/<owner>/<repo>', () => {
  for (const [name, files] of Object.entries(PROJECTS)) {
    it(`reports what a scan of a clone does: ${name}`, async () => {
      const dir = await write(files);
      const local = await run(['scan', dir, '--json', '-'], network({}));
      const online = await scanned(files);
      const plain = (text: string) => text.replaceAll(JSON.stringify(dir).slice(1, -1), 'DIR').replaceAll(dir, 'DIR')
        .replaceAll(/https:\/\/github\.com\/o\/r\/blob\/\w+\//g, '').replaceAll(ADDRESS, 'DIR')
        .replace('clone the repository and pass', 'pass').replaceAll(/DIR(?:\/|\\+)/g, '');
      assert.equal(online.code, local.code, online.stderr);
      assert.equal(plain(online.stderr), plain(local.stderr));
      assert.equal(plain(online.stdout), plain(local.stdout));
    });
  }

  it('shows the commit, the file, and that the code of the project was not checked', async () => {
    const page = `${ADDRESS}/blob/${COMMIT}/package-lock.json`;
    const { code, stdout } = await run(['scan', `${ADDRESS}.git/`], network(PLAIN));
    assert.equal(code, 0);
    assert.ok(stdout.includes(`  ${page}\n  Only the packages were checked`), stdout);
    assert.equal((JSON.parse((await scanned(PLAIN)).stdout) as Report).lockfile, page);
    const bad = await run(['scan', ADDRESS], network({ ...PLAIN, 'package-lock.json': LOCK.replace(`${NPM}/a/`, 'https://evil.test/a/') }));
    assert.equal(bad.code, 1);
    assert.match(bad.stdout, /git log -p [^\n]*-- package-lock\.json/);
    assert.match(bad.stdout, /where +package-lock\.json:\d+/);
  });

  it('writes no annotation for a file that the checkout does not have', async () => {
    const bad = { ...PLAIN, 'package-lock.json': LOCK.replace(`${NPM}/a/`, 'https://evil.test/a/') };
    const sarif = join(await tempDir(), 'x.sarif');
    const { stderr } = await run(['scan', ADDRESS, '--github', '--sarif', sarif], network(bad), { GITHUB_WORKSPACE: process.cwd() });
    assert.match(stderr, /::error title=/);
    assert.doesNotMatch(stderr, /::error [^:]*file=/);
    assert.match(readFileSync(sarif, 'utf8'), new RegExp(`"uri": ?"${ADDRESS}/blob/${COMMIT}/package-lock\\.json"`));
  });

  it('asks for one commit, only for files that a check opens, each once, and sends no token', async () => {
    const files = { ...WORKSPACES, 'README.md': 'x', 'src/index.js': 'x' };
    const { calls, code } = await scanned(files, undefined, { GITHUB_TOKEN: 'secret', GH_TOKEN: 'secret' });
    assert.equal(code, 0);
    const github = calls.map((c) => c.url).filter((u) => /github/.test(u));
    assert.deepEqual(github.slice(0, 2), ['https://api.github.com/repos/o/r/commits/HEAD', `https://api.github.com/repos/o/r/git/trees/${COMMIT}?recursive=1`]);
    const raw = `https://raw.githubusercontent.com/o/r/${COMMIT}/`;
    assert.deepEqual(github.slice(2).sort(), ['Apps/web/package.json', 'deep/one/two/package.json', 'package-lock.json', 'package.json', 'packages/x/package.json'].map((f) => raw + f));
    assert.ok(!JSON.stringify(calls).includes('secret'));
  });

  it('never opens a file of this disk but the user\'s own settings and the cache', async () => {
    const own = await tempDir();
    const home = join(own, 'home');
    const prefix = join(own, 'prefix');
    await writeFile(join(own, 'npmrc'), `registry=${CORP}\n`);
    const opened: string[] = [];
    const names = ['readFile', 'stat', 'lstat', 'readdir', 'realpath', 'glob', 'access', 'open', 'opendir'] as const;
    const real = names.map((name) => disk[name]);
    const table = disk as unknown as Record<string, unknown>;
    names.forEach((name, i) => {
      table[name] = (...args: unknown[]) => {
        opened.push(resolve(String(args[0])));
        return (real[i] as (...a: unknown[]) => unknown)(...args);
      };
    });
    syncBuiltinESMExports();
    let result;
    const outsides = [];
    try {
      const env = { npm_config_userconfig: join(own, 'npmrc'), HOME: home, PREFIX: prefix };
      const outside = 'x'.repeat(3) + '/../../../../..' + own.replaceAll('\\', '/').replace(/^\w:/, '');
      result = await scanned({ ...PLAIN, '.npmrc': `registry=${CORP}\n` }, undefined, env);
      for (const line of [`cache=${own}`, `prefix=${outside}`]) outsides.push(await scanned({ ...PLAIN, '.npmrc': `${line}\n`, 'x.txt': '' }, undefined, env));
      for (const project of Object.values(PROJECTS)) await scanned(project, undefined, env);
      const lock = PNPM['pnpm-lock.yaml'].replace('importers:\n', `importers:\n\n  ../../../..${own.replaceAll('\\', '/').replace(/^\w:/, '')}: {}\n`);
      outsides.push(await scanned({ ...PNPM, 'pnpm-lock.yaml': lock }, undefined, env));
    } finally {
      names.forEach((name, i) => { table[name] = real[i]; });
      syncBuiltinESMExports();
    }
    assert.ok(opened.includes(join(own, 'npmrc')), 'the recorder works, and the settings of the user are read');
    const theirs = [join(own, 'npmrc'), ...['.npmrc', '.yarnrc'].map((f) => join(home, f)), ...['npmrc', 'yarnrc'].map((f) => join(prefix, 'etc', f)),
      ...pnpmConfigFolders({}, home).flatMap(({ folder }) => ['config.yaml', 'auth.ini'].map((f) => join(folder, f)))];
    assert.deepEqual(opened.filter((p) => !theirs.includes(p) && !/[\\/]cache[\\/][\w.-]+$/.test(p)), []);
    // Confirmed by the user's own settings, which are on the disk.
    assert.equal(result.code, 0, result.stderr);
    for (const { code, stderr } of outsides) {
      assert.equal(code, 2);
      assert.match(stderr, /a place outside of it/);
    }
  });

  it('refuses a prefix that may be a folder of the checkout in another place', async () => {
    for (const project of [PLAIN, PNPM]) {
      for (const [prefix, isRefused] of [['/app/x', true], ['x', true], ['./y', false]] as const) {
        const files = { ...project, '.npmrc': `prefix=${prefix}\n`, 'x/etc/npmrc': `registry=${CORP}\n` };
        const online = await scanned(files);
        assert.equal(online.code === 2, isRefused, `${prefix}: ${online.stderr}`);
        assert.equal((await run(['scan', await write(files)], network({}))).code === 2, isRefused, prefix);
      }
    }
  });

  it("trusts the registries of the user's own .npmrc, never those of the repository", async () => {
    for (const variable of ['npm_config_userconfig', 'npm_config_globalconfig', 'HOME']) {
      const own = await tempDir();
      const file = join(own, '.npmrc');
      const env = { HOME: join(own, 'none'), [variable]: variable === 'HOME' ? own : file };
      const files = { ...PLAIN, 'package-lock.json': LOCK.replace(NPM, 'https://npm.corp.test') };
      const codes = async () => {
        const alone = await scanned(files, undefined, env);
        const both = await scanned({ ...files, '.npmrc': `registry=${CORP}\n` }, undefined, env);
        return [alone.code, both.code];
      };
      const [without] = await codes();
      assert.notEqual(without, 0);
      assert.equal((await codes())[1], 2);
      await writeFile(file, `registry=${CORP}\n`);
      assert.deepEqual(await codes(), [0, 0], variable);
    }
  });

  it('takes no other address', async () => {
    assert.equal(repositoryName('some/folder'), undefined);
    assert.equal(repositoryName('C:\\x'), undefined);
    assert.deepEqual(repositoryName('https://GitHub.com/My-Org/re.po_1.git'), { owner: 'My-Org', name: 're.po_1' });
    for (const name of ['git', '.github', 'a.git.b']) assert.deepEqual(repositoryName(`${ADDRESS.slice(0, -1)}${name}`), { owner: 'o', name });
    assert.deepEqual(repositoryName('https://github.com/git/git.git'), { owner: 'git', name: 'git' });
    for (const text of [
      'http://github.com/o/r', 'https://github.com/o', 'https://github.com/o/r/tree/dev', 'https://github.com/o/r?x', 'https://github.com/o/r#x', 'https://github.com/o/..', 'https://github.com/o/.', 'https://github.com/o/..git',
      'https://github.com/o/.git', 'https://u:pass@github.com/o/r', 'https://github.com.evil.test/o/r', 'https://gitlab.com/o/r', 'git://github.com/o/r', 'ssh://git@github.com/o/r',
      'https://github.com/o/r%2fx', 'https://github.com/o/r\n', 'file:///etc',
    ]) {
      const net = network(PLAIN);
      const { code, stderr } = await run(['scan', text], net);
      assert.deepEqual([code, net.calls.length], [2, 0], text);
      assert.match(stderr, /the only address that can be scanned/);
      assert.doesNotMatch(stderr, /pass@/);
    }
    const inspected = await run(['inspect', 'a@1.0.0', '--lockfile', ADDRESS], network(PLAIN));
    assert.deepEqual([inspected.code, /not an address/.test(inspected.stderr)], [2, true]);
  });

  it('is an error when GitHub does not give the whole list', async () => {
    const list = (change: (tree: Array<Record<string, unknown>>) => unknown) => (c: Call) =>
      c.url.includes('/git/trees/') ? { body: change(treeOf(PLAIN) as Array<Record<string, unknown>>) } : undefined;
    const answers: Array<[RegExp, (c: Call) => Reply | undefined]> = [
      [/more files than GitHub lists/, list((tree) => ({ tree, truncated: true }))],
      [/not in the shape/, list((tree) => ({ tree }))],
      [/not in the shape/, list(() => ({ truncated: false }))],
      ...[{ path: '../x' }, { path: 'a//b' }, { path: '/a' }, { path: './a' }, { sha: 'x' }, { size: '1' }, { size: undefined }, { mode: '040000' }, { mode: '160000' }, { type: 'x' }, { path: 'package.json' }]
        .map((odd): [RegExp, (c: Call) => Reply | undefined] => [/not in the shape/, list((tree) => ({ tree: [...tree, { ...tree[0], path: 'z', ...odd }], truncated: false }))]),
      [/too long/, list((tree) => ({ tree: [...tree, { ...tree[0], path: 'a/'.repeat(100_000) + 'z' }], truncated: false }))],
      [/no public repository/, (c) => (c.url.endsWith('/HEAD') ? { status: 404 } : undefined)],
      [/has no commit/, (c) => (c.url.endsWith('/HEAD') ? { status: 409 } : undefined)],
      [/has moved/, (c) => (c.url.endsWith('/HEAD') ? { status: 301, headers: { location: 'https://evil.test/' } } : undefined)],
      [/60 questions an hour/, (c) => (c.url.endsWith('/HEAD') ? { status: 403 } : undefined)],
      [/60 questions an hour/, (c) => (c.url.includes('/git/trees/') ? { status: 429 } : undefined)],
      [/did not answer with a commit/, (c) => (c.url.endsWith('/HEAD') ? { raw: '<html>' } : undefined)],
      [/did not answer with a commit/, (c) => (c.url.endsWith('/HEAD') ? { raw: 'x'.repeat(5000) } : undefined)],
      [/HTTP 500/, (c) => (c.url.includes('/git/trees/') ? { status: 500 } : undefined)],
    ];
    for (const [problem, over] of answers) {
      const { code, stderr, stdout } = await scanned(PLAIN, over);
      assert.deepEqual([code, stdout], [2, ''], String(problem));
      assert.match(stderr, problem);
    }
  });

  it('is an error when a file that a check opens cannot be read, also where the check would go on', async () => {
    // Each of these is only a warning, or nothing, when it is not there or cannot be read on the disk.
    const optional: Array<[string, Record<string, string>]> = [
      ['package.json', PLAIN], ['.corepack.env', PLAIN], ['.npmrc', PLAIN], ['.yarnrc', YARN1], ['.npmrc', YARN1], ['.pnpmfile.cjs', PNPM], ['.env', BUN], ['packages/z/package.json', WORKSPACES],
    ];
    for (const [file, project] of optional) {
      const what: Array<[Kept, RegExp]> = [[{ link: 'other' }, /is a link/], [{ submodule: true }, /is a submodule/]];
      if (file !== '.pnpmfile.cjs') what.push([{ lfs: true }, /Git LFS/], [{ size: 65 * 1024 * 1024 }, /too large/]);
      for (const [kept, problem] of what) {
        const { code, stderr } = await scanned({ ...project, [file]: kept });
        assert.equal(code, 2, `${file} ${JSON.stringify(kept)}`);
        assert.match(stderr, problem, file);
      }
      if (file === '.pnpmfile.cjs') continue;
      for (const reply of [{ status: 404 }, { status: 500 }, { status: 429 }, { status: 302 }, { raw: 'changed' }, { raw: 'x'.repeat(100_000) }, new Error('reset')]) {
        const { code, stderr } = await scanned({ ...project, [file]: '{}\n' }, (c) => (c.url.endsWith(`/${file}`) ? reply : undefined));
        assert.equal(code, 2, `${file} ${JSON.stringify(reply)} ${stderr}`);
      }
    }
  });

  it('is an error where a link or a submodule may hold a part of the project', async () => {
    const x = WORKSPACES['packages/x/package.json'];
    const lookups: Array<[Record<string, Kept>, number]> = [
      [{ 'packages/z': { link: '../elsewhere' }, 'elsewhere/package.json': '{}' }, 2],
      [{ 'packages/z': { link: '/etc' } }, 2],
      [{ 'packages/z': { link: '../../out' } }, 2],
      [{ 'packages/z': { submodule: true } }, 2],
      [{ 'packages/z': { link: 'y' }, 'packages/y': { link: 'x' } }, 2],
      [{ 'deep/one/three': { submodule: true } }, 2],
      [{ 'packages/README.md': { link: '../README.md' }, 'README.md': '' }, 0], // a file
      [{ 'packages/z': { link: '../nothing' } }, 0], // leads nowhere
      [{ docs: { link: 'packages' }, vendor: { submodule: true } }, 0], // no check looks there
      [{ 'packages/x/node_modules/z': { link: '..' } }, 0],
    ];
    for (const [more, code] of lookups) {
      const got = await scanned({ ...WORKSPACES, 'packages/x/package.json': x, ...more });
      assert.equal(got.code, code, `${JSON.stringify(more)} ${got.stderr}`);
    }
    assert.equal((await scanned({ ...YARN, '.yarn': { link: 'x' } })).code, 2);
    assert.equal((await scanned({ ...PLAIN, '.npmrc': 'cache=.c/d\n', '.c': { link: 'x' } })).code, 2);
  });

  it('never says that it cannot tell where a node_modules comes from', async () => {
    const lookups: Array<[Record<string, Kept>, string | undefined]> = [
      [{}, undefined],
      [{ 'node_modules/a/i.js': '' }, 'node_modules (1 package) is in the repository'],
      [{ 'Node_Modules/a/i.js': '' }, 'node_modules (1 package) is in the repository'],
      [{ node_modules: { link: 'vendor' } }, 'node_modules is in the repository'],
      [{ node_modules: { submodule: true } }, 'node_modules is in the repository'],
      [{ 'node_modules/a': { submodule: true } }, 'node_modules (1 package) is in the repository'],
      [{ 'vendor/node_modules/a/i.js': '' }, undefined],
    ];
    for (const [more, says] of lookups) {
      const { code, stdout, stderr } = await scanned({ ...PLAIN, ...more });
      assert.equal(code, 0, `${JSON.stringify(more)} ${stderr}`);
      const found = (JSON.parse(stdout) as Report).warnings.filter((w) => w.includes('node_modules'));
      assert.deepEqual(found.map((w) => w.split(':')[0]), says === undefined ? [] : [says], JSON.stringify(more));
    }
  });

  it('is an error for two names that some systems take for one, among those that a check looks for', async () => {
    for (const more of [{ 'Package-Lock.json': LOCK }, { '.NPMRC': '' }, { 'PACKAGE.json': '' }] as Array<Record<string, string>>) {
      const { code, stderr } = await scanned({ ...PLAIN, ...more });
      assert.equal(code, 2, JSON.stringify(more));
      assert.match(stderr, /Windows and macOS take for/);
    }
    assert.equal((await scanned({ ...WORKSPACES, 'packages/X/package.json': '{}' })).code, 2);
    assert.equal((await scanned({ ...WORKSPACES, 'packages\\x/package.json': '{}' })).code, 2, 'a backslash');
    assert.equal((await scanned({ ...PLAIN, 'readme.md': '', 'README.md': '' })).code, 0);
  });

  it('is an error when there is no lockfile, with advice that fits', async () => {
    const { code, stderr } = await scanned({ 'package.json': '{}', 'sub/yarn.lock': '' });
    assert.equal(code, 2);
    assert.match(stderr, /no lockfile in https:\/\/github\.com\/o\/r \(looked for .*\); clone the repository and pass its path/);
  });

  it('stops at a limit for all files together', async () => {
    const many = Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`packages/p${i}/package.json`, { size: 60 * 1024 * 1024 }]));
    const { code, stderr } = await scanned({ ...WORKSPACES, ...many });
    assert.equal(code, 2);
    assert.match(stderr, /more settings and package\.json files than are read/);
  });
});

describe('Repository', () => {
  it('finds the files of a pattern as Node does', async () => {
    const files = [
      'package.json', 'packages/a/package.json', 'packages/b/package.json', 'packages/.hidden/package.json', 'packages/a/nested/package.json', 'packages/package.json',
      'packages/@s/c/package.json', 'packages/node_modules/d/package.json', 'packages/e/other.json', 'apps/web/package.json', 'apps/x-1/package.json', 'apps/x-2/package.json', 'a b/c/package.json',
    ];
    const dir = await write(Object.fromEntries(files.map((f) => [f, '{}'])));
    const repo = new Repository({ owner: 'o', name: 'r' }, COMMIT, treeOf(Object.fromEntries(files.map((f) => [f, '{}']))) as never);
    const exclude = (name: string) => /(?:^|[\\/])(?:node_modules|\.git)$/.test(name);
    const find = async (pattern: string, cwd: string) => (await Array.fromAsync(glob(`${pattern}/package.json`, { cwd, exclude }))).map((f) => f.replaceAll('\\', '/')).sort();
    for (const pattern of [
      '.', '*', '**', 'packages', 'packages/*', './packages/*', 'packages//*', 'packages/**', 'packages/**/*', '**/a', 'packages/a', 'packages/@s/*', 'packages/@*/*', '{packages,apps}/*', 'apps/x-[12]', 'apps/x-?',
      'apps/!(web)', 'apps/@(web|x-1)', 'apps/+(w|e|b)', '*/*', '*/*/*', 'packages/.*', 'packages/.hidden', 'packages/node_modules/*', 'none/*', 'a b/*', '*/a/**', '{packages/a,apps/web}', 'apps/x-{1..2}', '#x', '!packages/*',
    ]) {
      assert.deepEqual(await readFrom(repo, () => find(pattern, repo.root)), await find(pattern, dir), pattern);
    }
    // As on Linux, on every system.
    assert.deepEqual(await readFrom(repo, () => find('Packages/*', repo.root)), []);
    assert.deepEqual(await readFrom(repo, () => find('[A-Z]*/*', repo.root)), []);
  });

  it('cannot tell what is outside, whatever the path and whoever asks', async () => {
    const own = await tempDir();
    await writeFile(join(own, 'secret'), 'x');
    const open = () => openRepository({ owner: 'o', name: 'r' }, { fetch: network(PLAIN).fetch, attempts: 1 });
    const { root } = await open();
    for (const path of [join(own, 'secret'), join(root, '..', 'secret'), resolve(root, own, 'secret'), dirname(root), '/', process.cwd(), 'package.json']) {
      const repo = await open();
      // A check that takes every error for "not there" does not hide it.
      await assert.rejects(repo.run(() => readFile(path).catch(() => 'nothing')), (err: Error) => err instanceof InputError && /a place outside of it/.test(err.message), path);
    }
  });

  it('is an error when git would write another text into a clone', async () => {
    const wide = [...`registry=${CORP}\n`].join('\0') + '\0';
    const pointer = (first: string) => `${first}\noid sha256:${'0'.repeat(64)}\nsize 12\n`;
    const changed: Array<[RegExp, Record<string, Kept>]> = [
      [/working-tree-encoding/, { '.npmrc': wide, '.gitattributes': '.npmrc working-tree-encoding=UTF-16LE\n' }],
      [/working-tree-encoding/, { '.npmrc': wide, '.gitattributes': '[attr]z working-tree-encoding=UTF-16LE\n* z\n' }],
      [/working-tree-encoding/, { '.npmrc': wide, 'w/.GitAttributes': '* working-tree-encoding=UTF-16LE\n' }],
      [/a link/, { '.gitattributes': { link: 'x' }, x: '' }],
      [/fills in/, { '.npmrc': '# $Id: x$\n', '.gitattributes': '* text ident\n' }],
      ...['version https://hawser.github.com/spec/v1', 'version http://git-media.io/v/2', '\n version https://git-lfs.github.com/spec/v1']
        .map((first): [RegExp, Record<string, Kept>] => [/Git LFS/, { '.npmrc': pointer(first) }]),
    ];
    for (const [reason, files] of changed) {
      const { code, stderr } = await scanned({ ...PLAIN, ...files });
      assert.equal(code, 2, JSON.stringify(files));
      assert.match(stderr, reason);
    }
    // Pictures in LFS, line ends, and an $Id$ in a file that no check opens.
    const fine = await scanned({ ...PLAIN, '.gitattributes': '* text=auto\n*.png filter=lfs diff=lfs -text\nident/** -diff\n*.c ident\n', 'a.c': '$Id$', 'a.png': { lfs: true } });
    assert.equal(fine.code, 0, fine.stderr);
  });

  it('is an error when settings lead out of the repository, where a clone may have files', async () => {
    const yarnrc = (text: string) => ({ ...YARN, '.yarnrc.yml': text });
    const outside: Array<Record<string, Kept>> = [
      { ...PLAIN, '.npmrc': 'prefix=/proc/self/cwd/own\n', 'own/etc/npmrc': `registry=${CORP}\n` },
      { ...PLAIN, '.npmrc': 'prefix=../r/own\n', 'own/etc/npmrc': `registry=${CORP}\n` },
      { ...PLAIN, '.npmrc': 'cache=/proc/self/cwd/own\n', 'own/x': 'x' },
      { ...PLAIN, '.npmrc': 'cache=~/r/own\n', 'own/x': 'x' },
      { ...PLAIN, '.npmrc': 'cache=~/.x/../r/own\n', 'own/x': 'x' },
      { ...PLAIN, '.npmrc': 'cache=~/.jenkins/workspace/r/own\n', 'own/x': 'x' },
      { ...PLAIN, '.npmrc': 'cache=~/.npm/../r/own\n', 'own/x': 'x' },
      { ...PLAIN, '.npmrc': 'cache=//proc/self/cwd/own\n', 'own/x': 'x' },
      { ...YARN1, '.yarnrc': 'yarn-offline-mirror "/proc/self/cwd/own"\n', 'own/a.tgz': 'x' },
      { ...yarnrc('injectEnvironmentFiles:\n  - ../r/own.env\nnpmRegistryServer: "${OWN}"\n'), 'own.env': `OWN=${CORP}\n` },
      yarnrc('injectEnvironmentFiles:\n  - /proc/self/cwd/own.env\nnpmRegistryServer: "${OWN}"\n'),
      yarnrc('cacheFolder: /proc/self/cwd/own\n'),
    ];
    for (const files of outside) {
      const { code, stderr } = await scanned(files);
      assert.equal(code, 2, JSON.stringify(files['.npmrc'] ?? files['.yarnrc'] ?? files['.yarnrc.yml']));
      assert.match(stderr, /a place outside of it|every package would come from there|settings of its own/);
    }
  });

  it('takes no longer for many names that differ in capitals only', () => {
    // 65,536 names of 16 letters.
    const names = Array.from({ length: 2 ** 16 }, (_, i) => Array.from({ length: 16 }, (_, j) => ((i >> j) & 1 ? 'A' : 'a')).join(''));
    const start = performance.now();
    new Repository({ owner: 'o', name: 'r' }, COMMIT, treeOf(Object.fromEntries(names.map((n) => [n, '']))) as never);
    const ms = performance.now() - start;
    assert.ok(ms < 5000, `${Math.round(ms)} ms`);
  });

  it('goes back to the disk afterwards', async () => {
    const own = await tempDir();
    await writeFile(join(own, 'f'), 'on disk');
    const repo = await openRepository({ owner: 'o', name: 'r' }, { fetch: network(PLAIN).fetch, attempts: 1 });
    await assert.rejects(repo.run(async () => { throw new InputError('x'); }), InputError);
    assert.equal(await readFile(join(own, 'f'), 'utf8'), 'on disk');
  });
});
