import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { bunRegistries, namedRegistries, pnpmRegistries, type NamedRegistry } from '../../src/lockfile/registry-files.ts';

const E = 'https://registry.corp.test/';
/** `setting scope-or-prefix url` of each registry. */
const short = (list: NamedRegistry[]) =>
  list.map((r) => [r.setting, r.scope ?? (r.prefix !== undefined ? `${r.prefix}:` : 'all'), r.url].join(' '));
const pnpm = (text: string) => short(pnpmRegistries(text).registries);
const bun = (text: string, env = {}) => short(bunRegistries(text, env).registries);

describe('pnpmRegistries', () => {
  it('reads each way to name a registry', () => {
    assert.deepEqual(pnpm(`registry: ${E}\n`), [`registry all ${E}`]);
    assert.deepEqual(pnpm(`registries:\n  default: ${E}\n  '@Corp': ${E}npm/\n`), [`registries all ${E}`, `registries @corp ${E}npm/`]);
    assert.deepEqual(pnpm(`registries:\n  ${E}:\n    serverType: artifactory\n    scopes: ['@', '@corp']\n    prefix: work\n`), [
      `registries all ${E}`,
      `registries @corp ${E}`,
      `registries work: ${E}`,
    ]);
    assert.deepEqual(pnpm(`namedRegistries:\n  gh: ${E}\npnprServer: ${E}\n`), [`pnprServer all ${E}`, `namedRegistries gh: ${E}`]);
    assert.deepEqual(pnpm(`"\\u0072egistry": ${E}\n`), [`registry all ${E}`], 'spelled with an escape');
  });

  it('reads the other settings in upper and lower case, as pnpm 10 hands them to scripts', () => {
    const read = (line: string) => pnpmRegistries(`packages: [w]\n${line}\n`);
    for (const line of ['httpsProxy: http://p.test', 'httpsproxy: http://p.test', 'proxy: http://p.test']) {
      assert.deepEqual(read(line).network.map((s) => s.kind), ['proxy'], line);
    }
    for (const line of ['strictSSL: "false"', 'strictSsl: false', 'ca: x', 'caFile: ./ca.pem', 'cafile: ./ca.pem']) {
      assert.deepEqual(read(line).network.map((s) => s.kind), ['tls'], line);
    }
    for (const name of ['storeDir', 'cacheDir', 'lockfileDir', 'workspaceDir']) {
      for (const key of [name, name.toLowerCase()]) assert.deepEqual(read(`${key}: ./s`).folders, [[name, './s']], key);
    }
    assert.deepEqual(read('pnpmFile: ./x.cjs').hooks, ['./x.cjs']);
    assert.throws(() => read('update: true'), InputError);
  });

  it('finds nothing where nothing moves npm packages', () => {
    assert.deepEqual(pnpm(''), []);
    const user = 'packages:\n  - &a packages/*\n';
    assert.throws(() => pnpmRegistries(user), InputError);
    assert.deepEqual(pnpmRegistries(user, 'config.yaml', false, false).registries, [], "the user's own file");
    assert.deepEqual(pnpm('packages:\n  - packages/*\nregistrySupportsTimeField: true\n'), []);
    assert.deepEqual(pnpm(`registries:\n  ${E}:\n    ecosystem: pypi\n    packages: ['*']\n`), []);
  });

  it('warns about names that sound like a registry, without their values', () => {
    const { registries, warnings } = pnpmRegistries(
      `registryUrl: secret\nregistrySupportsTimeField: true\nregistries:\n  ${E}:\n    scopes: ['@']\n    mystery: secret\n`,
    );
    assert.deepEqual(short(registries), [`registries all ${E}`]);
    assert.deepEqual(warnings, [
      'pnpm-workspace.yaml: deepwatch does not know "registryUrl" in the settings; if it names a registry, that was not checked',
      'pnpm-workspace.yaml: deepwatch does not know "mystery" in an entry of "registries"; if it names a registry, that was not checked',
    ]);
    assert.equal(pnpmRegistries(`registries:\n  corp: ${E}\n`).warnings.length, 1, 'a scope without @');
    const url = '"https://me:secret@a.test/?url": x';
    assert.match(pnpmRegistries(url, 'config.yaml', false, false).warnings.join(), /a name that is no word/);
    assert.throws(() => pnpmRegistries(url), (err: Error) => /: a setting is not written as pnpm writes/.test(err.message) && !err.message.includes('secret'));
  });

  it('refuses what it cannot place', () => {
    for (const text of [
      'registry: 5', 'registry: [a]', 'registry: registry.corp.test', 'registry: https://${HOST}/', 'registries: x',
      'registries:\n  https://a.test/: https://b.test/', 'registries:\n  https://a.test/:\n    scopes: [corp]',
      'registries:\n  https://a.test/:\n    scopes: "@"', 'registries:\n  https://a.test/:\n    ecosystem: other', 'registries:\n  not-a-url:\n    scopes: ["@"]',
      `registry: ${E}\nregistry: ${E}`, `x: &a registry\n*a : ${E}`, 'namedRegistries: [x]', '- registry', "include:\n  './a.yaml': registries",
      "include:\n  '@corp/policy': '*'", "include:\n  '@corp/policy': [registries]", "include:\n  './*.yaml': '*'", 'r\0e\0g\0',
    ]) {
      assert.throws(() => pnpmRegistries(text), InputError, JSON.stringify(text));
    }
  });

  it('refuses a variable in the name of a setting, which pnpm fills in', () => {
    const names = ['${NO-registries}', 'reg${NO-istries}', 'reg${NO:-istry}', 'reg${SET}', 'config${NO-Dependencies}', 'pnpm${NO-file}', 'lock${NO-fileDir}', 'over${NO-rides}'];
    for (const name of names) {
      for (const key of [name, `"${name}"`, `'${name}'`, `"${name.replaceAll('$', '\\x24')}"`]) {
        assert.throws(() => pnpmRegistries(`packages:\n  - w/*\n${key}: x\n`), /InputError: pnpm-workspace\.yaml: a setting is not written as pnpm writes/, key);
        assert.throws(() => pnpmRegistries(`packages:\n  - w/*\n${key}: x\n`, 'config.yaml', false, false), /InputError: config\.yaml: a setting has a variable in its name/, key);
      }
      assert.throws(() => pnpmRegistries(`include:\n  './a.yaml': ['${name}']\n`), /"include" has a variable in the name of a setting/, name);
    }
    assert.deepEqual(pnpmRegistries('stateDir: ${HOME}/state\n').warnings, [], 'a variable in a value');
  });

  it('never prints a value, which may hold a password', () => {
    assert.throws(() => pnpmRegistries('registry: ftp://me:secret@a.test/'), (err: Error) => !err.message.includes('secret'));
    assert.throws(() => bunRegistries('[install]\nregistry = "ftp://me:secret@a.test/"', {}), (err: Error) => !err.message.includes('secret'));
  });
});

describe('bunRegistries', () => {
  it('reads each way to name a registry', () => {
    assert.deepEqual(bun(`[install]\nregistry = "${E}"\nexact = true\n`), [`install.registry all ${E}`]);
    assert.deepEqual(bun(`install.registry = { url = "${E}", token = "$T" }`), [`install.registry all ${E}`]);
    assert.deepEqual(bun(`[install.scopes]\nCorp = "${E}"\n"@b" = { username = "u", password = "$P", url = "${E}" }\n`), [
      `install.scopes @corp ${E}`,
      `install.scopes @b ${E}`,
    ]);
    assert.deepEqual(bunRegistries('[install]\nregistry = "$REG"', { REG: E }).registries, [
      { file: 'bunfig.toml', setting: 'install.registry', url: E, fromVariable: true },
    ]);
    assert.deepEqual(bun('[install]\nregistry = "$REG/"', { REG: E }), [`install.registry all ${E}`], 'Bun drops the slash');
    assert.deepEqual(bun(`["\\u0069nstall"]\n"r\\u0065gistry" = "${E}"`), [`install.registry all ${E}`], 'spelled with escapes');
  });

  it('passes over the settings that Bun ignores, with a warning when they sound like a registry', () => {
    assert.deepEqual(bunRegistries(`[install]\nregistry = "${E}"\nregistryUrl = "secret"\n[install.scopes]\nb = { registry = "secret" }\n`, {}), {
      registries: [{ file: 'bunfig.toml', setting: 'install.registry', url: E }],
      network: [],
      hooks: [],
      folders: [],
      warnings: [
        'bunfig.toml: deepwatch does not know "registryUrl" in "install"; if it names a registry, that was not checked',
        'bunfig.toml: deepwatch does not know "registry" in a registry of "install.scopes"; if it names a registry, that was not checked',
      ],
    });
    assert.deepEqual(bunRegistries('[install]\nfrozen = true\nregistry = { url = "https://a.test", x = 1 }', {}).warnings, []);
    assert.deepEqual(bun(`[install]\nregistry = "${E}"\nfrozen = true\n`), [`install.registry all ${E}`]);
    assert.deepEqual(bun('[install.scopes]\ncorp = { version = "1" }'), []);
  });

  it('finds nothing where no registry is named', () => {
    assert.deepEqual(bun(''), []);
    assert.deepEqual(bun('[test]\ncoverage = true\n[install]\nnewSetting = 1\n'), []);
    assert.deepEqual(bun('[install]\nregistry = { token = "$T" }'), [], 'only credentials for the default registry');
  });

  it('refuses what it cannot place', () => {
    for (const text of [
      '[install]\nregistry = 5', '[install]\nregistry = "a.test"', '[install]\nregistry = "$NOT_SET"',
      '[install]\nscopes = "x"', '[install.scopes]\n"@a/b" = "https://a.test"', '[install.scopes]\n"" = "https://a.test"',
      `[install]\nregistry = "${E}"\n[install]`, 'install = "registry"', `[[install]]\nregistry = "${E}"`,
    ]) {
      assert.throws(() => bunRegistries(text, {}), InputError, JSON.stringify(text));
    }
  });
});

describe('namedRegistries', () => {
  const NONE = { registries: [], network: [], hooks: [], folders: [], warnings: [] };
  const dirs: string[] = [];
  after(async () => {
    for (const d of dirs) await rm(d, { recursive: true, force: true });
  });
  async function project(files: Record<string, string>, lock: string) {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-registries-'));
    dirs.push(dir);
    await mkdir(join(dir, 'config'));
    for (const [name, text] of Object.entries(files)) await writeFile(join(dir, name), text);
    return namedRegistries(dir, lock === 'pnpm-lock.yaml' ? 'pnpm' : lock === 'bun.lock' ? 'bun' : 'npm', {});
  }

  it('reads the file of the package manager that the lockfile belongs to', async () => {
    const files = { 'pnpm-workspace.yaml': `registry: ${E}pnpm/\n`, 'bunfig.toml': `[install]\nregistry = "${E}bun/"\n` };
    assert.deepEqual(short((await project(files, 'pnpm-lock.yaml')).registries), [`registry all ${E}pnpm/`]);
    assert.deepEqual(short((await project(files, 'bun.lock')).registries), [`install.registry all ${E}bun/`]);
    assert.deepEqual(await project(files, 'package-lock.json'), NONE);
    assert.deepEqual(await project({}, 'pnpm-lock.yaml'), NONE);
    assert.deepEqual(await project({}, 'bun.lock'), NONE);
  });

  it('follows the files that pnpm-workspace.yaml includes', async () => {
    const include = (spec: string, settings: string) => ({ 'pnpm-workspace.yaml': `include:\n  ${spec}: ${settings}\n` });
    const found = await project({ ...include('./config/r.yaml', '[registries]'), 'config/r.yaml': `registries:\n  '@corp': ${E}\n` }, 'pnpm-lock.yaml');
    assert.deepEqual(found.registries, [{ file: './config/r.yaml', setting: 'registries', url: E, scope: '@corp' }]);
    assert.equal((await project({ ...include('./config/r.yaml', "'*'"), 'config/r.yaml': `registry: ${E}\n` }, 'pnpm-lock.yaml')).registries.length, 1);
    assert.deepEqual(await project(include('./config/none.yaml', '[catalog]'), 'pnpm-lock.yaml'), NONE, 'holds no registries');
    await assert.rejects(project(include('./config/none.yaml', '[registry]'), 'pnpm-lock.yaml'), InputError);
    await assert.rejects(project(include('../r.yaml', "'*'"), 'pnpm-lock.yaml'), InputError);
    const nested = { ...include('./config/r.yaml', "'*'"), 'config/r.yaml': "include:\n  ./b.yaml: '*'\n" };
    await assert.rejects(project(nested, 'pnpm-lock.yaml'), InputError);
  });
});
