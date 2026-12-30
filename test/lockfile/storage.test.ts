import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, posix, win32 } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Installer } from '../../src/lockfile/index.ts';
import { allowedRegistries, yarnrcPairs } from '../../src/lockfile/registries.ts';
import { isOnOtherComputer } from '../../src/lockfile/storage.ts';
import type { Env } from '../../src/types.ts';
import { NO_SETTINGS } from '../helpers/env.ts';

const E = 'https://npm.corp.test';
const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
type Files = Record<string, string | Buffer>;
/** A checkout, next to a home folder. */
async function checkout(files: Files): Promise<string> {
  const top = await mkdtemp(join(tmpdir(), 'deepwatch-storage-'));
  dirs.push(top);
  const dir = join(top, 'app');
  await mkdir(join(top, 'home'));
  for (const [name, text] of Object.entries({ '.git/HEAD': '', ...files })) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), text);
  }
  return dir;
}
const read = (dir: string, installer: Installer, env: Env = {}, extra: string[] = []) =>
  allowedRegistries(join(dir, 'x.lock'), { installer, folders: [] }, extra, { ...NO_SETTINGS, HOME: join(dir, '../home'), ...env });
const warnings = async (files: Files, installer: Installer, env: Env = {}, extra: string[] = []) =>
  (await read(await checkout(files), installer, env, extra)).warnings;

/** Each way to name the folder of a cache or store: the installer, the file and its text. */
const WAYS: Array<[Installer, string, (path: string) => string]> = [
  ['npm', '.npmrc', (p) => `cache=${p}\n`],
  ['pnpm', '.npmrc', (p) => `store-dir=${p}\n`],
  ['pnpm', 'pnpm-workspace.yaml', (p) => `storeDir: '${p}'\n`],
  ['pnpm', 'pnpm-workspace.yaml', (p) => `globalVirtualStoreDir: '${p}'\n`],
  ['yarn1', '.yarnrc', (p) => `cache-folder "${p}"\n`],
  ['yarn1', '.yarnrc', (p) => `--install.preferred-cache-folder "${p}"\n`],
  ['yarn1', '.npmrc', (p) => `cache-folder=${p}\n`],
  ['yarn', '.yarnrc.yml', (p) => `cacheFolder: '${p}'\n`],
  ['yarn', '.yarnrc.yml', (p) => `globalFolder: '${p}'\n`],
  ['bun', 'bunfig.toml', (p) => `[install.cache]\ndir = "${p}"\n`],
  ['bun', 'bunfig.toml', (p) => `[install]\ncache = "${p}"\n`],
  ['bun', '.npmrc', (p) => `cache=${p}\n`],
  ['bun', '.env', (p) => `BUN_INSTALL_CACHE_DIR=${p}\n`],
  ['bun', '.env.production', (p) => `BUN_INSTALL=${p}\n`],
];

describe('a cache or store that the project names', () => {
  it('is refused in the project when it has files, however the path is written', async () => {
    for (const [installer, file, text] of WAYS) {
      for (const path of ['./zz', '.', 'a/../zz', '../app/zz', '../home/../app/zz']) {
        await assert.rejects(read(await checkout({ [file]: text(path), 'zz/v1/x': '' }), installer), (err: Error) =>
          err instanceof InputError && err.message.startsWith(`${file} sets `) && err.message.includes('a folder of the project') && !err.message.includes('zz'),
        `${installer} ${text(path)}`);
      }
      const dir = await checkout({ 'vendor/x': '' });
      await writeFile(join(dir, file), text(join(dir, 'vendor').replaceAll('\\', '/')));
      await assert.rejects(read(dir, installer), InputError, `${installer} ${file}: an absolute path`);
    }
  });

  it('is a warning in the project when it is missing or empty', async () => {
    for (const [installer, file, text] of WAYS) {
      for (const files of [{}, { 'zz/.gitkeep': '', 'zz/.gitignore': '*' }] as Files[]) {
        const found = await warnings({ [file]: text('./zz'), ...files }, installer);
        assert.equal(found.length, 1, `${installer} ${file}`);
        assert.match(found[0] ?? '', /a folder of the project that is empty now/);
        assert.ok(!found[0]?.includes('zz'));
      }
    }
    await assert.rejects(warnings({ '.npmrc': 'cache=./zz\n', 'zz/.gitkeep/x': '' }, 'npm'), InputError, 'a folder of that name');
    await assert.rejects(warnings({ '.npmrc': 'cache=./zz\n', zz: '' }, 'npm'), InputError, 'cannot be listed');
  });

  it('has the hashes of the lockfile compared for an offline mirror of Yarn 1', async () => {
    for (const files of [{ '.yarnrc': 'yarn-offline-mirror "./zz"\n' }, { '.npmrc': 'yarn-offline-mirror=./zz\n' }] as Files[]) {
      const full = await read(await checkout({ ...files, 'zz/a-1.0.0.tgz': '' }), 'yarn1');
      assert.deepEqual([full.hasMirror, full.warnings], [true, []]);
      const empty = await read(await checkout({ ...files, 'zz/.gitkeep': '' }), 'yarn1');
      assert.deepEqual([empty.hasMirror, empty.warnings.length], [false, 1]);
    }
  });

  it('is fine outside the project', async () => {
    for (const [installer, file, text] of WAYS) {
      for (const path of ['~/.c', '../.c', '../app2/.c', '/ci/cache']) {
        assert.deepEqual(await warnings({ [file]: text(path) }, installer), [], `${installer} ${text(path)}`);
      }
    }
  });

  it('is found behind a link, a variable, and in a file above', async () => {
    const linked = await checkout({ 'vendor/deep/x': '', '.npmrc': 'cache=../link/deep\n' });
    await symlink(join(linked, 'vendor'), join(linked, '../link'), 'junction');
    await assert.rejects(read(linked, 'npm'), InputError);
    const out = await checkout({ '.npmrc': 'cache=./link\n' });
    await symlink(join(linked, 'vendor'), join(out, 'link'), 'junction');
    await assert.rejects(read(out, 'npm'), InputError, 'a link of the project that leads out of it');

    const full = (files: Files, installer: Installer, env: Env = {}) => warnings({ 'c/x': '', ...files }, installer, env);
    await assert.rejects(full({ '.npmrc': 'cache=${DIR}/c\n' }, 'npm', { DIR: '.' }), InputError);
    assert.deepEqual(await warnings({ '.npmrc': 'cache=${DIR}/c\n' }, 'npm', { DIR: '/ci' }), []);
    await assert.rejects(warnings({ '.npmrc': 'cache=${DIR}/c\n', '${DIR}/c/x': '' }, 'npm'), InputError, 'npm then uses a folder of that name');
    assert.deepEqual(await warnings({ '.npmrc': 'store-dir=${DIR}/c\n' }, 'pnpm'), [], 'pnpm then keeps its own');
    await assert.rejects(full({ 'pnpm-workspace.yaml': "storeDir: '${DIR:-.}/c'\n" }, 'pnpm'), InputError);
    await assert.rejects(full({ '.env': 'DIR=.\nBUN_INSTALL=$DIR/c\n' }, 'bun'), InputError);
    await assert.rejects(full({ '.yarnrc.yml': "cacheFolder: '${DIR:-/ci}/c'\n", '.env.yarn': 'DIR=.\n' }, 'yarn'), InputError);

    const inner = await checkout({ '.yarnrc.yml': 'cacheFolder: ./.c\n', '.c/x': '', 'web/x': '' });
    await assert.rejects(read(join(inner, 'web'), 'yarn', { HOME: join(inner, '../home') }), InputError);
    const outer = await checkout({ 'web/.npmrc': 'cache=../.c\n', '.c/x': '' });
    await assert.rejects(read(join(outer, 'web'), 'npm', { HOME: join(outer, '../home') }), InputError, 'still in the checkout');
    const ci = await checkout({ 'ci.npmrc': 'cache=./.c\n', '.c/x': '' });
    await assert.rejects(read(ci, 'npm', { npm_config_userconfig: join(ci, 'ci.npmrc') }), InputError);
  });

  it('counts a folder that is called ~ for the installers that do not take it for the home folder', async () => {
    await assert.rejects(warnings({ '.yarnrc': 'cache-folder "~/c"\n', '~/c/x': '' }, 'yarn1'), InputError);
  });

  it('does not matter when another package manager is used, or when there is none', async () => {
    assert.deepEqual(await warnings({ '.npmrc': 'store-dir=./.c\ncache-folder=./.c\n' }, 'npm'), []);
    assert.deepEqual(await warnings({ '.npmrc': 'cache=./.c\n' }, 'pnpm'), []);
    assert.deepEqual(await warnings({ '.yarnrc': 'yarn-offline-mirror false\n' }, 'yarn1'), []);
    assert.deepEqual(await warnings({ 'bunfig.toml': '[install]\ncache = false\n' }, 'bun'), []);
    assert.deepEqual(await warnings({ '.npmrc': 'store-dir=\n' }, 'pnpm'), []);
  });

  it("is a warning in Yarn's own place, when packages are in it", async () => {
    assert.deepEqual(await warnings({ '.yarnrc.yml': 'enableGlobalCache: false\ncacheFolder: ./.yarn/cache\n' }, 'yarn'), []);
    const found = await warnings({ '.yarnrc.yml': 'enableGlobalCache: false\n', '.yarn/cache/a-npm-1.0.0-x.zip': '' }, 'yarn');
    assert.equal(found.length, 1);
    assert.match(found[0] ?? '', /^\.yarn\/cache holds packages: .*changed together; `yarn install --immutable --check-cache` notices it$/);
  });

  it("is refused in Yarn's own place when Yarn is told not to compare it with the lockfile", async () => {
    const zip = { '.yarn/cache/a-npm-1.0.0-x.zip': '' };
    for (const value of ['ignore', '"${MODE:-ignore}"', '"${MODE}"']) {
      const files = { '.yarnrc.yml': `checksumBehavior: ${value}\n` };
      await assert.rejects(warnings({ ...files, ...zip }, 'yarn'), /checksumBehavior to ignore/, value);
      assert.match((await warnings(files, 'yarn')).join(), /^\.yarnrc\.yml sets checksumBehavior: /, value);
    }
    // Yarn fetches such a file again.
    assert.equal((await warnings({ '.yarnrc.yml': 'checksumBehavior: update\n', ...zip }, 'yarn')).length, 2);
    for (const value of ['throw', 'reset']) assert.deepEqual(await warnings({ '.yarnrc.yml': `checksumBehavior: ${value}\n` }, 'yarn'), []);
  });
});

describe('.corepack.env', () => {
  it('is refused when it changes where the package manager comes from', async () => {
    for (const text of [
      `COREPACK_NPM_REGISTRY=${E}`, 'COREPACK_INTEGRITY_KEYS=0', 'COREPACK_INTEGRITY_KEYS=', 'COREPACK_INTEGRITY_KEYS=\'{"npm":[]}\'',
      'COREPACK_HOME=./home', 'COREPACK_ENABLE_UNSAFE_CUSTOM_URLS=1',
    ]) {
      for (const installer of ['npm', 'pnpm', 'yarn1', 'yarn'] as const) {
        await assert.rejects(warnings({ '.corepack.env': `${text}\n`, 'home/x': '' }, installer), (err: Error) =>
          err instanceof InputError && /^\.corepack\.env sets COREPACK_\w+: /.test(err.message) && !err.message.includes(E), text);
      }
    }
    const root = await checkout({ '.corepack.env': 'COREPACK_INTEGRITY_KEYS=0\n', 'web/x': '' });
    await assert.rejects(read(join(root, 'web'), 'pnpm'), InputError, 'in a folder above');
  });

  it('may hold other settings and a registry that is known', async () => {
    assert.deepEqual(await warnings({ '.corepack.env': `COREPACK_NPM_REGISTRY=${E}\n` }, 'pnpm', {}, [E]), []);
    assert.deepEqual(await warnings({ '.corepack.env': 'COREPACK_NPM_REGISTRY=https://registry.npmjs.org\nCOREPACK_ENABLE_AUTO_PIN=0\n' }, 'pnpm'), []);
    assert.deepEqual(await warnings({ '.corepack.env': 'COREPACK_INTEGRITY_KEYS=0\n' }, 'bun'), []);
    assert.deepEqual(await warnings({ '.corepack.env': 'COREPACK_INTEGRITY_KEYS=0\n' }, 'pnpm', { COREPACK_ENV_FILE: '0' }), []);
    await assert.rejects(warnings({ 'ci.env': 'COREPACK_INTEGRITY_KEYS=0\n' }, 'pnpm', { COREPACK_ENV_FILE: 'ci.env' }), InputError);
    assert.match((await warnings({ '.corepack.env': 'COREPACK_ENABLE_STRICT=0\n' }, 'pnpm'))[0] ?? '', /another package manager may run/);
  });
});

describe('settings files as the package managers read them', () => {
  it('takes variables from the files that .yarnrc.yml names', async () => {
    const rc = (files: string) => `npmRegistryServer: "\${REG:-https://registry.npmjs.org}"\ninjectEnvironmentFiles: ${files}\n`;
    for (const files of ['[".env.ci"]', '.env.ci', '["./x/../.env.ci?"]', '["${NONE:-.env.ci}"]', '[".env.ci", ".env.ok"]', '[".env.ok", ".env.ci"]']) {
      const found = warnings({ '.yarnrc.yml': rc(files), '.env.ci': `REG=${E}\n`, '.env.ok': 'REG=https://registry.npmjs.org\n' }, 'yarn');
      await assert.rejects(found, /npmRegistryServer by a variable/, files);
    }
    await assert.rejects(warnings({ '.yarnrc.yml': rc('["${NONE}"]') }, 'yarn'), /injectEnvironmentFiles/);
    assert.deepEqual(await warnings({ '.yarnrc.yml': rc('[".env.none?"]') }, 'yarn'), []);
  });

  it('looks at each .env file, whatever another one says', async () => {
    const files = { 'bunfig.toml': '[install]\nregistry = "$REG"\n', '.env.production': `REG=${E}\n`, '.env.test': 'REG=https://registry.npmjs.org\n' };
    await assert.rejects(warnings(files, 'bun'), InputError);
  });

  it('refuses a settings file in UTF-16, which Bun reads', async () => {
    const utf16 = (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
    for (const [installer, file] of [['bun', '.npmrc'], ['bun', 'bunfig.toml'], ['bun', '.env'], ['pnpm', 'pnpm-workspace.yaml'], ['yarn', '.yarnrc.yml']] as const) {
      await assert.rejects(warnings({ [file]: utf16(`registry=${E}\n`) }, installer), InputError, `${installer} ${file}`);
    }
  });

  it('reads the .yarnrc of Yarn 1 in the forms it is written in', () => {
    for (const [line, want] of [
      ['a "b"', [['a', 'b']]], ['"a" b # c', [['a', 'b']]], ['a: b', [['a', 'b']]], ['a:b', [['a', 'b']]], ['--*.a true', [['--*.a', 'true']]],
      ['x, "a" "b"', [['x', 'b'], ['a', 'b']]], ['x 1\ra "b"', [['x', '1'], ['a', 'b']]], ['"\\u0061": "b"', [['a', 'b']]],
      ['"@x:registry" "https://a.test"', [['@x:registry', 'https://a.test']]], ['registry https://a.test/', [['registry', 'https://a.test/']]],
      ['# a "b"\n\n  # c\na "b"#c', [['a', 'b']]], ['a : ./b#c # d', [['a', './b#c']]], ['a -\nb: - # c', [['a', '-'], ['b', '-']]], ['yarn-path ".yarn/releases/yarn-1.22.22.cjs"', [['yarn-path', '.yarn/releases/yarn-1.22.22.cjs']]],
    ] as const) {
      assert.deepEqual(yarnrcPairs(line), want, line);
    }
  });

  it('refuses a .yarnrc with a line that is not one whole setting', async () => {
    const lines = [
      // The value in the next line, or more of it.
      'cache-folder:\n  "./.c"', 'cache-folder:\n ./.c', '"cache-folder":\n./.c', 'cache-folder: /ci\n  /../.c', 'env:\n  a "b"', 'cache-folder', 'cache-folder:',
      // Yarn takes these for other words, or for more of them.
      'cache-folder "/ci"x', 'cache-folder /ci"/../.c"', 'cache-folder"./.c"', 'cache-folder: /ci\t#/../.c', 'cache-folder: /ci\u00a0#/../.c', 'cache-folder: /ci\u2028#/../.c',
      'a:b cache-folder:./.c', 'a 1cache-folder:./.c', 'a: truecache-folder:./.c', 'a b:', 'a: >-', '<<<<<<< a', '- a', '- "a"', '-', 'a - b', 'a - b ./.c', 'a -\n  b',
    ];
    for (const text of lines) {
      for (const whole of [text, `x "y"\n${text}\nstrict-ssl true`]) {
        assert.equal(yarnrcPairs(whole), undefined, whole);
        await assert.rejects(warnings({ '.yarnrc': `${whole}\n` }, 'yarn1'), InputError, whole);
      }
    }
  });

  it('refuses a .yarnrc that sends Yarn 1 to another folder', async () => {
    const files = (text: string) => ({ '.yarnrc': `x "y"\n${text}\n`, 'sub/yarn.lock': '' });
    for (const name of ['--cwd', '--install.cwd', '--*.cwd', '"--cwd"']) {
      for (const value of ['./sub', '"sub"', '..', '/sub']) {
        await assert.rejects(warnings(files(`${name} ${value}`), 'yarn1'), /^InputError: \.yarnrc sets --.*cwd: Yarn would install in another folder/, `${name} ${value}`);
      }
      assert.deepEqual(await warnings(files(`${name} "./"`), 'yarn1'), [], name);
    }
    const inside = ['--foo "--cwd=./sub"', '--install.production --cwd=./sub', '--install.cwd=./sub "--json"', '--cwd=sub true', '-- "x"', '--install. "x"', '--foo -s'];
    for (const text of inside) await assert.rejects(warnings(files(text), 'yarn1'), /inside another one/, text);
    for (const text of ['cwd "./sub"', '--install.check-files true', '--modules-folder "./m"', 'a "--cwd=./sub"']) assert.deepEqual(await warnings(files(text), 'yarn1'), [], text);

    const above = await checkout({ '.yarnrc': '--cwd "./app"\n', 'app/x': '', 'web/x': '' });
    const env = { HOME: join(above, '../home') };
    assert.deepEqual((await read(join(above, 'app'), 'yarn1', env)).warnings, []);
    await assert.rejects(read(join(above, 'web'), 'yarn1', env), /^InputError: \.\.\/\.yarnrc sets --cwd/);
  });

  it('refuses a .yarnrc that makes Yarn 1 leave the lockfile unread', async () => {
    for (const text of ['--no-lockfile true', '--install.no-lockfile true', '--*.no-lockfile: true', '"--install.no-lockfile", x true']) {
      await assert.rejects(warnings({ '.yarnrc': `x "y"\n${text}\n` }, 'yarn1'), /^InputError: \.yarnrc sets --.*no-lockfile: Yarn would not read the lockfile/, text);
    }
    for (const text of ['--install.no-lockfile false', 'no-lockfile true', '--install.pure-lockfile true', '--install.frozen-lockfile true']) {
      assert.deepEqual(await warnings({ '.yarnrc': `x "y"\n${text}\n` }, 'yarn1'), [], text);
    }
  });

  it('refuses a setting that sends pnpm to the lockfile of another folder', async () => {
    const at = (file: string, text: string) => ({ [file]: `${text}\n`, 'sub/pnpm-lock.yaml': '' });
    for (const [file, text] of [
      ['.npmrc', 'lockfile-dir=./sub'], ['.npmrc', '"lockfile-dir"="sub" ; x'], ['.npmrc', 'lockfile-dir=..'], ['.npmrc', 'lockfile-dir=${D}'],
      ['pnpm-workspace.yaml', 'lockfileDir: ./sub'], ['pnpm-workspace.yaml', '"lockfile\\u0044ir": sub'], ['pnpm-workspace.yaml', 'workspaceDir: sub'],
    ] as const) {
      await assert.rejects(warnings(at(file, text), 'pnpm', { D: 'sub' }), /^InputError: \S+ sets (?:lockfile-?|workspace)dir: pnpm would install from the lockfile in another folder/i, text);
    }
    for (const [file, text] of [['.npmrc', 'lockfile-dir=.'], ['pnpm-workspace.yaml', 'lockfileDir: ./'], ['pnpm-workspace.yaml', 'workspaceDir: .'], ['pnpm-workspace.yaml', 'lockfileDir:']] as const) {
      assert.deepEqual(await warnings(at(file, text), 'pnpm'), [], text);
    }
    assert.deepEqual(await warnings(at('.npmrc', 'lockfile-dir=./sub'), 'npm'), [], 'npm has no such setting');

    const dir = await checkout({ 'pnpm-workspace.yaml': 'lockfileDir: ./app\n', 'app/x': '', 'web/x': '' });
    const env = { HOME: join(dir, '../home') };
    assert.deepEqual((await read(join(dir, 'app'), 'pnpm', env)).warnings, []);
    await assert.rejects(read(join(dir, 'web'), 'pnpm', env), /sets lockfileDir/);
    const included = { 'pnpm-workspace.yaml': 'include:\n  ./more.yaml:\n    - lockfileDir\n', 'more.yaml': 'lockfileDir: ./sub\n' };
    await assert.rejects(warnings(included, 'pnpm'), /sets lockfileDir/);
  });

  it('refuses a setting that lets pnpm take the lockfile of a git branch, if there is one', async () => {
    const branch = { 'pnpm-lock.feature!x.yaml': '' };
    for (const [file, text] of [
      ['.npmrc', 'git-branch-lockfile=true'], ['.npmrc', 'git-branch-lockfile'], ['.npmrc', 'merge-git-branch-lockfiles=true'],
      ['pnpm-workspace.yaml', 'gitBranchLockfile: true'], ['pnpm-workspace.yaml', 'gitBranchLockfile: yes'], ['pnpm-workspace.yaml', 'mergeGitBranchLockfiles: true'],
    ] as const) {
      const files = { [file]: `${text}\n` };
      await assert.rejects(warnings({ ...files, ...branch }, 'pnpm'), /^InputError: \S+ sets \S+, and there is a lockfile for a git branch/, text);
      assert.deepEqual(await warnings(files, 'pnpm'), [], text);
    }
    for (const [file, text] of [['.npmrc', 'git-branch-lockfile=false'], ['pnpm-workspace.yaml', 'gitBranchLockfile: false']] as const) {
      assert.deepEqual(await warnings({ [file]: `${text}\n`, ...branch }, 'pnpm'), [], text);
    }
  });

  it('refuses a .yarnrc that is only YAML, where a name has many spellings', async () => {
    for (const text of [
      '{https-proxy: "http://p.test"}', "'https-proxy': http://p.test", '"https\\x2dproxy": http://p.test', '? https-proxy\n: http://p.test',
      '!!str https-proxy: http://p.test', '&a https-proxy: http://p.test', '- a', '"https-\n  proxy": http://p.test',
    ]) {
      assert.equal(yarnrcPairs(text), undefined, text);
      await assert.rejects(warnings({ '.yarnrc': `${text}\n` }, 'yarn1'), InputError, text);
    }
    for (const text of ['foo, https-proxy "http://p.test"\nstrict-ssl false', 'a 1\rhttps-proxy "http://p.test"\rstrict-ssl false', '--*.https-proxy "http://p.test"\n--*.strict-ssl false']) {
      await assert.rejects(warnings({ '.yarnrc': `${text}\n` }, 'yarn1'), /https-proxy/, text);
    }
  });
});

describe('a path on another computer', () => {
  it('is one that Windows opens on the network, unless the project is there', () => {
    const root = 'C:\\w';
    for (const path of ['//h.test/x', '\\\\h.test\\x\\y', '//H.test/x/../../z', '\\\\?\\UNC\\h.test\\x', '\\\\.\\pipe\\x']) {
      assert.equal(isOnOtherComputer(win32.resolve(root, path), root, win32.parse), true, path);
      assert.equal(isOnOtherComputer(posix.resolve('/w', path), '/w', posix.parse), false, `${path} is a plain path elsewhere`);
    }
    for (const path of ['x', '../x', '/x', 'D:/x', '//']) assert.equal(isOnOtherComputer(win32.resolve(root, path), root, win32.parse), false, path);
    assert.equal(isOnOtherComputer('\\\\Work\\p\\a\\x', '\\\\work\\p\\a', win32.parse), false);
    assert.equal(isOnOtherComputer('\\\\work\\q\\x', '\\\\work\\p\\a', win32.parse), true);
  });

  it('is never opened: npm and Yarn would read settings there', { skip: process.platform !== 'win32' }, async () => {
    // `.invalid` is no host anywhere. The message shows that nobody asked for it.
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-share-'));
    try {
      const at = async (files: Record<string, string>, installer: Installer) => {
        for (const [name, text] of Object.entries(files)) await writeFile(join(dir, name), text);
        return allowedRegistries(join(dir, 'x.lock'), { installer, folders: [] }, [], { HOME: join(dir, 'home') });
      };
      await assert.rejects(at({ '.npmrc': 'prefix=//h.invalid/x\n' }, 'npm'), /sets prefix, a folder on another computer/);
      await assert.rejects(at({ '.npmrc': '', '.yarnrc.yml': "injectEnvironmentFiles: ['//h.invalid/x/.env']\nnpmRegistryServer: '${R:-https://registry.npmjs.org}'\n" }, 'yarn'), /names a file on another computer/);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
