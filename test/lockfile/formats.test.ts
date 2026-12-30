import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseBunLockfile, readBunLockfile } from '../../src/lockfile/bun.ts';
import { findLockfile, lockfileAt, parseLockfile } from '../../src/lockfile/index.ts';
import { parseNpmLockfile } from '../../src/lockfile/npm.ts';
import { parsePnpmLockfile } from '../../src/lockfile/pnpm.ts';
import { parseYarnLockfile } from '../../src/lockfile/yarn.ts';
import type { LockedPackage } from '../../src/types.ts';

// One project (test/fixtures/lockfiles/package.json) locked by each package manager:
// aliases, a scoped package, a git dependency, an install script, platform-optional
// binaries, two versions of one package, dev and optional dependencies.
const fixture = (name: string) =>
  readFileSync(new URL(`../fixtures/lockfiles/${name}`, import.meta.url), 'utf8');

const npm = parseNpmLockfile(fixture('npm-package-lock.json'));
const formats: Array<[string, LockedPackage[]]> = [
  ['pnpm 12 (v13)', parsePnpmLockfile(fixture('pnpm-v13.yaml'))],
  ['pnpm 9', parsePnpmLockfile(fixture('pnpm-v9.yaml'))],
  ['pnpm 8 (v6)', parsePnpmLockfile(fixture('pnpm-v6.yaml'))],
  ['yarn 1', parseYarnLockfile(fixture('yarn-v1.lock'))],
  ['yarn 4', parseYarnLockfile(fixture('yarn-berry.lock'))],
  ['bun', parseBunLockfile(fixture('bun.lock'))],
];

const ids = (pkgs: LockedPackage[], withFlags: boolean) =>
  pkgs.map((p) => {
    // Bun records a git dependency by its ref, not the version in its package.json.
    const version = p.source === 'git' ? '<git>' : p.version;
    const flags = withFlags ? `${p.dev ? ' dev' : ''}${p.optional ? ' optional' : ''}` : '';
    return `${p.name}@${version} ${p.source}${flags}`;
  });

describe('every lockfile format', () => {
  it('finds the same packages with the same sources as npm', () => {
    assert.equal(npm.length, 40);
    for (const [label, pkgs] of formats) assert.deepEqual(ids(pkgs, false), ids(npm, false), label);
  });

  it('derives the same dev and optional flags as npm where the format allows', () => {
    for (const [label, pkgs] of formats.filter(([l]) => !l.startsWith('yarn'))) {
      assert.deepEqual(ids(pkgs, true), ids(npm, true), label);
    }
  });

  it('keeps every package as prod and required for yarn, which does not record dev', () => {
    for (const [, pkgs] of formats.filter(([l]) => l.startsWith('yarn'))) {
      assert.ok(pkgs.every((p) => !p.dev && !p.optional));
    }
  });

  it('records the names of the project dependencies, aliases by their real name', () => {
    const want = ['@sindresorhus/is', 'chalk', 'debug', 'esbuild', 'is-number', 'is-odd', 'ms', 'semver', 'supports-color', 'uuid'];
    for (const [file, as] of [
      ['npm-package-lock.json', 'package-lock.json'],
      ['pnpm-v6.yaml', 'pnpm-lock.yaml'],
      ['pnpm-v9.yaml', 'pnpm-lock.yaml'],
      ['pnpm-v13.yaml', 'pnpm-lock.yaml'],
      ['yarn-berry.lock', 'yarn.lock'],
      ['bun.lock', 'bun.lock'],
    ] as const) {
      assert.deepEqual([...parseLockfile(as, fixture(file)).directNames].sort(), want, file);
    }
    assert.deepEqual([...parseLockfile('yarn.lock', fixture('yarn-v1.lock')).directNames], [], 'Yarn 1 records none');
  });

  it('reports aliases under the real package name', () => {
    for (const [label, pkgs] of formats) {
      assert.ok(pkgs.some((p) => p.name === 'ms' && p.version === '2.0.0'), label);
      assert.ok(!pkgs.some((p) => p.name === 'my-ms'), label);
    }
  });
});

describe('parsePnpmLockfile', () => {
  it('skips workspace links and reads peer-suffixed snapshot keys', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      lib:',
      '        specifier: workspace:*',
      '        version: link:packages/lib',
      '      react-dom:',
      '        specifier: ^18.0.0',
      '        version: 18.3.1(react@18.3.1)',
      'packages:',
      '  react-dom@18.3.1:',
      '    resolution: {integrity: sha512-a}',
      '  react@18.3.1:',
      '    resolution: {integrity: sha512-b}',
      'snapshots:',
      '  react-dom@18.3.1(react@18.3.1):',
      '    dependencies:',
      '      react: 18.3.1',
      '  react@18.3.1: {}',
    ].join('\n');
    assert.deepEqual(
      parsePnpmLockfile(text).map((p) => [p.name, p.version, p.dev, p.paths]),
      [
        ['react', '18.3.1', false, ['react@18.3.1']],
        ['react-dom', '18.3.1', false, ['react-dom@18.3.1']],
      ],
    );
  });

  it('reads a non-default registry tarball and tells a remote tarball from the registry', () => {
    const text = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  lib@1.0.0:',
      '    resolution: {integrity: sha512-a, tarball: https://npm.corp.example/lib/-/lib-1.0.0.tgz}',
      '  odd@1.0.0:',
      '    resolution: {tarball: https://example.com/downloads/odd.tgz}',
      '  local@file:vendor/local:',
      '    resolution: {directory: vendor/local, type: directory}',
      '    version: 0.1.0',
      'snapshots:',
      '  lib@1.0.0: {}',
      '  odd@1.0.0: {}',
      '  local@file:vendor/local: {}',
    ].join('\n');
    const got = parsePnpmLockfile(text);
    assert.deepEqual(
      got.map((p) => [p.name, p.source, p.resolved]),
      [
        ['lib', 'registry', 'https://npm.corp.example/lib/-/lib-1.0.0.tgz'],
        ['local', 'file', undefined],
        ['odd', 'remote', 'https://example.com/downloads/odd.tgz'],
      ],
    );
  });

  it('scans both documents of a pnpm 11+ lockfile, the env one (pnpm itself) as prod', () => {
    const env = [
      '---',
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    configDependencies: {}',
      '    packageManagerDependencies:',
      '      pnpm:',
      '        specifier: 12.16.1',
      '        version: 12.16.1',
      'packages:',
      '  pnpm@12.16.1:',
      '    resolution: {integrity: sha512-p}',
      '  pnpm-linux@12.16.1:',
      '    resolution: {integrity: sha512-l}',
      'snapshots:',
      '  pnpm@12.16.1:',
      '    optionalDependencies:',
      '      pnpm-linux: 12.16.1',
      '  pnpm-linux@12.16.1:',
      '    optional: true',
      '',
      '---',
    ].join('\n');
    const pkgs = parsePnpmLockfile(`${env}\n${fixture('pnpm-v9.yaml')}`);
    assert.equal(pkgs.length, 42);
    assert.deepEqual(
      pkgs.filter((p) => p.name.startsWith('pnpm')).map((p) => [p.name, p.dev, p.optional]),
      [
        ['pnpm', false, false],
        ['pnpm-linux', false, true],
      ],
    );
    assert.deepEqual(ids(pkgs.filter((p) => !p.name.startsWith('pnpm')), true), ids(npm, true));
  });

  it('rejects versions it cannot read', () => {
    assert.throws(() => parsePnpmLockfile("lockfileVersion: 5.4\npackages: {}"), /need 6\.x, 9\.x or 13\.x/);
    assert.throws(() => parsePnpmLockfile('- a list'), InputError);
    assert.throws(
      () => parsePnpmLockfile("lockfileVersion: '9.0'\npackages: {}\nsnapshots:\n  ghost@1.0.0: {}"),
      /no packages entry/,
    );
  });

  describe('refuses a lockfile with a package that would go unread', () => {
    const entry = (key: string) => `  ${key}:\n    resolution: {integrity: sha512-AAAA}\n`;
    const v9 = (project: string, packages: string[], snapshots: string) =>
      `lockfileVersion: '9.0'\nimporters:\n  .:\n${project}packages:${packages.length > 0 ? `\n${packages.map(entry).join('')}` : ' {}\n'}snapshots:${snapshots === '' ? ' {}' : `\n${snapshots}`}`;
    const dep = (field: string, version: string, name = 'a') => `    ${field}:\n      ${name}:\n        specifier: ^1.0.0\n        version: ${version}\n`;
    const twoDocuments = (env: string) => `---\n${env}---\n${v9('    dependencies: {}\n', [], '')}`;

    it('one that is in packages only', () => {
      const text = v9(dep('dependencies', '1.0.0'), ['a@1.0.0', 'b@1.0.0'], '  a@1.0.0: {}\n');
      for (const t of [text, twoDocuments(text)]) assert.throws(() => parsePnpmLockfile(t), /package "b@1\.0\.0" has no snapshots entry/);
      const none = v9('    dependencies: {}\n', ['a@1.0.0'], '').replace('snapshots: {}', '');
      assert.throws(() => parsePnpmLockfile(none), /package "a@1\.0\.0" has no snapshots entry/);
      assert.throws(() => parsePnpmLockfile(`${none}snapshots: [a]\n`), /"snapshots" is not a mapping/);
    });

    it('one that a project names, whatever the kind of dependency', () => {
      for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'configDependencies', 'packageManagerDependencies']) {
        const text = v9(dep(field, '1.0.0'), ['b@1.0.0'], '  b@1.0.0: {}\n');
        for (const t of [text, twoDocuments(text)]) assert.throws(() => parsePnpmLockfile(t), /project "\." depends on "a" 1\.0\.0, which has no entry/, field);
        const both = v9(dep(field, '1.0.0'), ['a@1.0.0', 'b@1.0.0'], '  b@1.0.0: {}\n');
        for (const t of [both, twoDocuments(both)]) assert.throws(() => parsePnpmLockfile(t), InputError, field);
      }
      const other = v9(dep('dependencies', '1.0.0(b@1.0.0)'), ['a@1.0.0'], '  a@1.0.0: {}\n');
      assert.throws(() => parsePnpmLockfile(other), /which has no entry/, 'other peers');
      assert.throws(() => parsePnpmLockfile(v9('    dependencies:\n      a: {specifier: ^1.0.0}\n', [], '')), /has no version/);
      assert.equal(parsePnpmLockfile(v9(dep('dependencies', 'link:../a'), ['b@1.0.0'], '  b@1.0.0: {}\n')).length, 1);
    });

    it('one that another package names, unless a workspace package provides it', () => {
      const snapshots = "  b@1.0.0(a@1.0.0):\n    dependencies:\n      a: 1.0.0\n";
      const lock = (project: string) => v9(project, ['b@1.0.0'], snapshots);
      assert.throws(() => parsePnpmLockfile(lock(dep('dependencies', '1.0.0(a@1.0.0)', 'b'))), /"b@1\.0\.0\(a@1\.0\.0\)" depends on "a" 1\.0\.0, which has no entry/);
      const linked = "    dependencies:\n      a:\n        specifier: workspace:*\n        version: link:packages/a\n      b:\n        specifier: ^1.0.0\n        version: 1.0.0(a@1.0.0)\n";
      assert.deepEqual(parsePnpmLockfile(lock(linked)).map((p) => p.name), ['b']);
    });

    it('in lockfileVersion 6 too, where a repository has its address for a key', () => {
      const v6 = (deps: string, packages: string) => `lockfileVersion: '6.0'\ndependencies:\n${deps}packages:\n${packages}`;
      const a = '  a:\n    specifier: ^1.0.0\n    version: 1.0.0\n';
      assert.throws(() => parsePnpmLockfile(v6(a, entry('/b@1.0.0'))), /the project depends on "a" 1\.0\.0, which has no entry/);
      assert.throws(() => parsePnpmLockfile(v6(a, `${entry('/a@1.0.0')}    dependencies:\n      b: 1.0.0\n`)), /"\/a@1\.0\.0" depends on "b" 1\.0\.0/);
      assert.equal(parsePnpmLockfile(v6(a, entry('/a@1.0.0'))).length, 1);
      const git = 'github.com/o/r/0123456789012345678901234567890123456789';
      const repository = `  ${git}:\n    resolution: {tarball: https://codeload.github.com/o/r/tar.gz/0123456789012345678901234567890123456789}\n    name: a\n    version: 1.0.0\n`;
      assert.equal(parsePnpmLockfile(v6(a.replace('version: 1.0.0', `version: ${git}`), repository))[0]?.source, 'git');
    });
  });

  it('refuses a package from a registry that only pnpm-workspace.yaml names, and says why', () => {
    const resolutions = ['{integrity: sha512-AAAA}', "{integrity: sha512-AAAA, tarball: 'https://npm.corp.example/a.tgz'}"];
    for (const resolution of resolutions) {
      const old = `lockfileVersion: '9.0'\npackages:\n  a@work:1.0.0:\n    resolution: ${resolution}\n    version: 1.0.0\nsnapshots:\n  a@work:1.0.0: {}`;
      const next = `lockfileVersion: 13\npackages:\n  a@work:1.0.0:\n    resolution: ${resolution}\n    version: 1.0.0`;
      for (const text of [old, next]) assert.throws(() => parsePnpmLockfile(text), /"a@work:1\.0\.0" comes from the registry with the prefix "work" in pnpm-workspace\.yaml, which is not supported/);
    }
  });
});

describe('keys of a package-lock.json', () => {
  const lock = (packages: object, more: object = {}) => JSON.stringify({ lockfileVersion: 2, packages, ...more });
  const a = { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-AAAA' };

  it('have no backslash, which Windows reads as a slash', () => {
    for (const key of ['node_modules\\a', 'node_modules\\@s\\a', 'node_modules/b\\node_modules\\a', 'packages\\a', '\\']) {
      for (const entry of [a, { version: '1.0.0' }, { link: true, resolved: 'x' }]) {
        assert.throws(() => parseNpmLockfile(lock({ '': {}, 'node_modules/a': a, [key]: entry })), /backslash in the key/, key);
      }
      assert.throws(() => parseNpmLockfile(lock({ 'node_modules/a': a }, { dependencies: { a, [key]: a } })), /backslash in the key/, key);
      assert.throws(() => parseNpmLockfile(lock({}, { dependencies: { b: { dependencies: { c: {}, [key]: a } }, d: {} } })), /backslash in the key/, key);
    }
    assert.equal(parseNpmLockfile(lock({ 'node_modules/a': a }, { dependencies: { a: { ...a, dependencies: { b: a } } } })).length, 1);
  });

  it('of a folder come without a download', () => {
    const { resolved, integrity } = a;
    for (const key of ['', 'packages/a', 'Node_Modules/a', 'node_modules/', 'node_modules']) {
      for (const entry of [{ resolved }, { integrity }, a, { resolved: 'packages/a', link: true }]) {
        assert.throws(() => parseNpmLockfile(lock({ [key]: entry, 'node_modules/b': a })), /is a folder of the project/, `${key} ${JSON.stringify(entry)}`);
      }
    }
    // As npm left it in a real project for a package that became a workspace.
    const linked = { 'node_modules/a': { resolved: 'packages/a', link: true }, 'packages/a': { version: '1.0.0', integrity } };
    assert.deepEqual(parseNpmLockfile(lock(linked)), []);
  });
});

describe('parseYarnLockfile', () => {
  it('reads Yarn 1 git and remote entries and keeps the resolved URL', () => {
    const pkgs = parseYarnLockfile(fixture('yarn-v1.lock'));
    const git = pkgs.find((p) => p.source === 'git');
    assert.equal(git?.name, 'is-number');
    const debug = pkgs.find((p) => p.name === 'debug');
    assert.match(debug?.resolved ?? '', /^https:\/\/registry\.yarnpkg\.com\/debug\/-\/debug-4\.3\.4\.tgz#/);
    assert.match(debug?.integrity ?? '', /^sha512-/);

    const remote = parseYarnLockfile(
      '# yarn lockfile v1\n\n"x@https://example.com/x.tgz":\n  version "1.0.0"\n  resolved "https://example.com/x.tgz#abc"\n',
    );
    assert.equal(remote[0]?.source, 'remote');
  });

  it('skips Yarn 2+ workspaces and reads patched packages as the registry base', () => {
    const text = [
      '__metadata:',
      '  version: 8',
      '',
      '"app@workspace:.":',
      '  version: 0.0.0-use.local',
      '  resolution: "app@workspace:."',
      '',
      '"resolve@patch:resolve@npm%3A^1.22.0#~builtin<compat/resolve>":',
      '  version: 1.22.8',
      '  resolution: "resolve@patch:resolve@npm%3A1.22.8#~builtin<compat/resolve>::version=1.22.8&hash=c3c19d"',
    ].join('\n');
    assert.deepEqual(parseYarnLockfile(text).map((p) => [p.name, p.version, p.source]), [
      ['resolve', '1.22.8', 'registry'],
    ]);
  });

  it('rejects what is not a yarn lockfile, and unknown protocols', () => {
    assert.throws(() => parseYarnLockfile('just text\n'), InputError);
    assert.throws(
      () => parseYarnLockfile('__metadata:\n  version: 8\n"x@weird:1":\n  version: 1.0.0\n  resolution: "x@weird:1"\n'),
      /unknown resolution protocol/,
    );
  });
});

describe('parseBunLockfile', () => {
  it('resolves nested copies the way the installer does', () => {
    const text = `{
      // comments and trailing commas are allowed
      "lockfileVersion": 1,
      "workspaces": { "": { "name": "app", "devDependencies": { "tool": "1.0.0", }, "dependencies": { "lib": "1.0.0" } } },
      "packages": {
        "lib": ["lib@1.0.0", "", { "dependencies": { "shared": "^1.0.0" } }, "sha512-a"],
        "tool": ["tool@1.0.0", "", { "dependencies": { "shared": "^2.0.0" } }, "sha512-b"],
        "tool/shared": ["shared@2.0.0", "", {}, "sha512-c"],
        "shared": ["shared@1.0.0", "", {}, "sha512-d"],
        "local": ["local@file:./local", {}],
      },
    }`;
    assert.deepEqual(
      parseBunLockfile(text).map((p) => `${p.name}@${p.version} ${p.source}${p.dev ? ' dev' : ''}`),
      ['lib@1.0.0 registry', 'local@file:./local file', 'shared@1.0.0 registry', 'shared@2.0.0 registry dev', 'tool@1.0.0 registry dev'],
    );
  });

  it('reads a tarball on disk the way Bun writes it', () => {
    const entry = (spec: string) => readBunLockfile(JSON.stringify({ lockfileVersion: 2, packages: { a: [`a@${spec}`, {}, 'sha512-a'] } })).entries[0];
    // What Bun 1.5 wrote for each of them.
    for (const spec of ['v/a-1.0.0.tgz', './v/a.tgz', '../a.tgz', 'a.tgz', 'v/a.tar.gz', 'v/a.tar', 'a b/a.tgz', '@s/a.tgz', 'v/A.TGZ', 'v/x.git.tgz', '1.0.0/a.tgz', '1.0.0.tgz']) {
      const e = entry(spec);
      assert.deepEqual([e?.source, e?.resolved, e?.integrity], ['file', `file:${spec}`, 'sha512-a'], spec);
    }
    // A GitHub repository, a host, or nothing that Bun writes: never a file of the project, nor a version.
    for (const spec of ['v/a.tgz#abc', '1.0.0/a.tgz#abc', '1owner/repo', '1owner/repo#abc', '//host/a.tgz', '\\\\host\\a.tgz', 'git@h.test:o/a.tgz', '1@h.test:o/a.tgz', 'x:/a.tgz', 'v%2fa.tgz', 'v/a.zip', 'v/a']) {
      assert.throws(() => entry(spec), /unknown resolution/, spec);
    }
    for (const spec of ['1.0.0', '1.0.0-rc.1', '1.0.0-0a+b-c.1']) assert.equal(entry(spec)?.source, 'registry', spec);
  });

  it('rejects broken JSONC and unknown versions', () => {
    assert.throws(() => parseBunLockfile('{ "lockfileVersion": 1, '), /not valid JSONC/);
    assert.throws(() => parseBunLockfile('{ "lockfileVersion": 9, "packages": {} }'), /lockfileVersion 9/);
    assert.throws(
      () => parseBunLockfile('{ "lockfileVersion": 1, "packages": { "x": "x@1.0.0" } }'),
      /not a \[name@version/,
    );
  });
});

describe('parseLockfile', () => {
  it('picks the parser by file name and warns about yarn dev dependencies', () => {
    assert.equal(parseLockfile('x/pnpm-lock.yaml', fixture('pnpm-v9.yaml')).packages.length, 40);
    assert.equal(parseLockfile('bun.lock', fixture('bun.lock')).packages.length, 40);
    assert.equal(parseLockfile('npm-shrinkwrap.json', fixture('npm-package-lock.json')).packages.length, 40);
    const yarn = parseLockfile('yarn.lock', fixture('yarn-v1.lock'));
    assert.equal(yarn.packages.length, 40);
    assert.match(yarn.warnings[0] ?? '', /does not record dev dependencies/);
  });

  it('warns when no package has an integrity hash', () => {
    const npm = (...hashes: Array<string | undefined>) =>
      parseLockfile('package-lock.json', JSON.stringify({
        lockfileVersion: 3,
        packages: Object.fromEntries(hashes.map((integrity, i) => [`node_modules/p${i}`, { version: '1.0.0', integrity }])),
      })).warnings;
    assert.match(npm(undefined, undefined)[0] ?? '', /no package in the lockfile has an integrity hash/);
    assert.deepEqual([npm('sha512-a', undefined), npm()], [[], []], 'one of them: a signal instead');
    const yarn = (hash: string) => parseLockfile('yarn.lock', `# yarn lockfile v1\n\na@1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz${hash}"\n`).warnings.length;
    assert.deepEqual([yarn(''), yarn(`#${'a'.repeat(40)}`)], [2, 1]);
    assert.equal(parseLockfile('yarn.lock', fixture('yarn-berry.lock')).warnings.length, 1);
  });

  it('rejects the binary bun.lockb with the command that writes bun.lock', () => {
    assert.throws(() => parseLockfile('bun.lockb', ''), /--save-text-lockfile/);
  });

  it('rejects unknown files', () => {
    assert.throws(() => parseLockfile('requirements.txt', ''), /unknown lockfile type/);
    assert.throws(() => parseLockfile('config.yaml', 'a: 1'), /not a pnpm lockfile/);
  });
});

describe('findLockfile', () => {
  const dirs: string[] = [];
  after(async () => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));
  const dirWith = async (...files: string[]) => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-find-'));
    dirs.push(dir);
    await mkdir(join(dir, 'node_modules'));
    for (const f of files) await writeFile(join(dir, f), '');
    return dir;
  };

  it('finds the one lockfile, preferring bun.lock to bun.lockb', async () => {
    let dir = await dirWith('package.json', 'pnpm-lock.yaml');
    assert.equal(await findLockfile(dir), join(dir, 'pnpm-lock.yaml'));
    dir = await dirWith('bun.lockb', 'bun.lock');
    assert.equal(await findLockfile(dir), join(dir, 'bun.lock'));
  });

  it('takes a folder for the lockfile in it, and leaves any other path alone', async () => {
    const dir = await dirWith('package.json', 'yarn.lock');
    assert.equal(await lockfileAt(dir), join(dir, 'yarn.lock'));
    assert.equal(await lockfileAt(join(dir, 'yarn.lock')), join(dir, 'yarn.lock'));
    assert.equal(await lockfileAt(join(dir, 'missing.json')), join(dir, 'missing.json'));
    await assert.rejects(lockfileAt(await dirWith('package.json')), /no lockfile/);
  });

  describe('with both npm lockfiles', () => {
    const LOCK = 'package-lock.json';
    const SHRINKWRAP = 'npm-shrinkwrap.json';
    const refusedAnyWay = async (dir: string, why: RegExp, named = [LOCK, SHRINKWRAP]) => {
      for (const path of [dir, ...named.map((f) => join(dir, f))]) await assert.rejects(lockfileAt(path), why, path);
    };

    it('refuses them when they differ, whichever is named: npm 11 and 12 take different ones', async () => {
      const dir = await dirWith(LOCK, SHRINKWRAP);
      await writeFile(join(dir, LOCK), ' ');
      await refusedAnyWay(dir, /npm-shrinkwrap\.json and package-lock\.json in .* differ: npm 11 .* npm 12 /);
    });

    it('goes on when they are the same, or when there is only one', async () => {
      let dir = await dirWith(LOCK, SHRINKWRAP);
      assert.equal(await lockfileAt(dir), join(dir, SHRINKWRAP));
      for (const f of [LOCK, SHRINKWRAP]) assert.equal(await lockfileAt(join(dir, f)), join(dir, f));
      for (const f of [LOCK, SHRINKWRAP]) {
        dir = await dirWith(f);
        assert.equal(await lockfileAt(dir), join(dir, f));
        assert.equal(await lockfileAt(join(dir, f)), join(dir, f));
      }
    });

    it('sees one whose name is written in another case, where the system opens it by either', async (t) => {
      const dir = await dirWith(LOCK, 'NPM-Shrinkwrap.JSON');
      if (!(await stat(join(dir, SHRINKWRAP)).catch(() => undefined))) return t.skip('names are case-sensitive here');
      await writeFile(join(dir, LOCK), ' ');
      await refusedAnyWay(dir, / differ: /, [LOCK, SHRINKWRAP, 'PACKAGE-LOCK.json', 'NPM-Shrinkwrap.JSON']);
    });

    it('refuses one that is a folder, and follows a link', async (t) => {
      const folder = await dirWith(LOCK);
      await mkdir(join(folder, SHRINKWRAP));
      await refusedAnyWay(folder, /npm-shrinkwrap\.json is not a file/, [LOCK]);
      const dir = await dirWith(LOCK, 'other.json');
      await writeFile(join(dir, 'other.json'), ' ');
      try {
        await symlink(join(dir, 'other.json'), join(dir, SHRINKWRAP), 'file');
      } catch {
        return t.skip('this user may not make links');
      }
      await refusedAnyWay(dir, / differ: /);
    });

    it('refuses one that cannot be read instead of taking it for missing', async (t) => {
      const dir = await dirWith(LOCK);
      // A link to itself: opening it fails, and not because it is not there.
      try {
        await symlink(SHRINKWRAP, join(dir, SHRINKWRAP), 'file');
      } catch {
        return t.skip('this user may not make links');
      }
      await refusedAnyWay(dir, /cannot read .*npm-shrinkwrap\.json/, [LOCK]);
    });

    it('does not mind them when the lockfile of another package manager is named', async () => {
      const dir = await dirWith(LOCK, SHRINKWRAP, 'pnpm-lock.yaml');
      await writeFile(join(dir, LOCK), ' ');
      assert.equal(await lockfileAt(join(dir, 'pnpm-lock.yaml')), join(dir, 'pnpm-lock.yaml'));
      await assert.rejects(lockfileAt(dir), /several lockfiles/);
    });
  });

  it('counts a name in another case where the system opens the file by it', async (t) => {
    const dir = await dirWith('Package-Lock.json', 'pnpm-lock.yaml');
    if (!(await stat(join(dir, 'package-lock.json')).catch(() => undefined))) {
      assert.equal(await findLockfile(dir), join(dir, 'pnpm-lock.yaml'));
      return t.skip('names are case-sensitive here');
    }
    await assert.rejects(findLockfile(dir), /several lockfiles .*package-lock\.json, pnpm-lock\.yaml/);
  });

  it('refuses to guess between package managers, or when there is none', async () => {
    await assert.rejects(findLockfile(await dirWith('package-lock.json', 'yarn.lock')), /several lockfiles/);
    await assert.rejects(findLockfile(await dirWith('package.json')), /no lockfile/);
  });
});

describe('entries that package managers read differently than they look', () => {
  const yarn1 = (entry: string) => parseLockfile('yarn.lock', `# yarn lockfile v1\n\n\n${entry}\n`);
  const berry = (key: string, version: string, resolution: string) =>
    parseLockfile('yarn.lock', `__metadata:\n  version: 8\n\n"${key}":\n  version: ${version}\n  resolution: "${resolution}"\n`).packages;

  it('Yarn 1: refuses fields it does not write, and entries without a URL', () => {
    const bad = [
      'a@^1.0.0:\n  version "1.0.0"\n  resolved: "https://x.example/a.tgz"',
      'a@^1.0.0:\n  version "1.0.0"\n  "resolved" "https://x.example/a.tgz"',
      'a@^1.0.0:\n  version "1.0.0"\n  resolved "https://x.example/a.tgz"\r  integrity sha512-a',
      'a@^1.0.0:\n  version "1.0.0"\n  version "2.0.0"\n  resolved "https://x.example/a.tgz"',
      'a@^1.0.0:\n  version "1.0.0"\n   resolved "https://x.example/a.tgz"',
      'a@^1.0.0:\n  version "1.0.0"\n  integrity sha512-a',
    ];
    for (const entry of bad) assert.throws(() => yarn1(entry), InputError, entry);
  });

  it('Yarn 1: a folder spec in the header does not hide a URL', () => {
    const [p] = yarn1('"a@file:a", a@^1.0.0:\n  version "1.0.0"\n  resolved "https://x.example/a.tgz"').packages;
    assert.deepEqual([p?.source, p?.resolved], ['remote', 'https://x.example/a.tgz']);
  });

  it('Yarn 2+: takes the package, version and URL from the resolution', () => {
    const got = (...args: Parameters<typeof berry>) => berry(...args).map((p) => [p.name, p.version, p.source, p.resolved]);
    assert.deepEqual(got('a@npm:^1.0.0', '1.0.0', 'a@npm:1.0.1'), [['a', '1.0.1', 'registry', undefined]]);
    assert.deepEqual(got('a@npm:^1.0.0', '1.0.0', 'a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fx.example%2Fa.tgz'), [
      ['a', '1.0.0', 'registry', 'https://x.example/a.tgz'],
    ]);
    assert.deepEqual(got('ts@patch:@t/ts6@npm%3A6.0.2#a.patch', '6.0.2', 'ts@patch:@t/ts6@npm%3A6.0.2#a.patch::version=6.0.2&hash=1'), [
      ['@t/ts6', '6.0.2', 'registry', undefined],
    ]);
    assert.deepEqual(got('a@file:./a.tgz', '1.0.0', 'a@file:./a.tgz#./a.tgz::hash=1&locator=app%40workspace%3A.'), [
      ['a', '1.0.0', 'file', 'file:./a.tgz'],
    ]);
    const twice = 'a@npm:1.0.0::__archiveUrl=https%3A%2F%2Fregistry.npmjs.org%2Fa%2F-%2Fa-1.0.0.tgz&__archiveUrl=https%3A%2F%2Fx.example%2Fa.tgz';
    assert.throws(() => berry('a@npm:^1.0.0', '1.0.0', twice), /two URLs/);
    assert.deepEqual(got('a@patch:a@workspace%3Ax#a.patch', '1.0.0', 'a@patch:a@workspace%3Ax#a.patch::version=1.0.0&hash=1'), [
      ['a', '1.0.0', 'file', undefined],
    ]);
  });

  it('Bun: refuses line breaks that only Bun takes for one', () => {
    const text = (end: string) => `{\n  // one${end}  "lockfileVersion": 1,${end}  "workspaces": {"": {}},${end}  "packages": {}${end}}`;
    for (const end of ['\n', '\r\n']) assert.deepEqual(parseBunLockfile(text(end)), []);
    for (const end of ['\r', '\u2028', '\u2029']) {
      assert.throws(() => parseBunLockfile(text('\n').replace('// one', `// one${end} "x": 1,`)), /line break that is not LF or CRLF/, JSON.stringify(end));
      assert.throws(() => parseBunLockfile(text(end)), /line break/, JSON.stringify(end));
    }
  });

  it('Bun: keeps every URL and refuses duplicate keys', () => {
    const lock = (packages: string, extra = '') => `{"lockfileVersion": 1, ${extra} "workspaces": {}, "packages": {${packages}}}`;
    const [p] = parseBunLockfile(lock('"a": ["a@1.0.0", "https://x.example/a?b=1", {}, "sha512-a"]'));
    assert.equal(p?.resolved, 'https://x.example/a?b=1');
    assert.throws(() => parseBunLockfile(lock('', '"packages": {},')), /duplicate key "packages"/);
    assert.throws(() => parseBunLockfile(lock('"a": [], "\\u0061": []')), /duplicate key "a"/);
  });

  it('pnpm: the key names the package, and a tarball wins over a folder', () => {
    const lock = (rest: string) => `lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    ${rest}\nsnapshots:\n  a@1.0.0: {}\n`;
    assert.throws(() => parsePnpmLockfile(lock('resolution: {integrity: sha512-a}\n    name: b')), /says it is b@1\.0\.0/);
    assert.throws(() => parsePnpmLockfile(lock("resolution: {integrity: sha512-a}\n    version: 1.0.1")), /says it is a@1\.0\.1/);
    const [p] = parsePnpmLockfile(lock('resolution: {directory: a, tarball: https://x.example/a.tgz}'));
    assert.equal(p?.source, 'remote');
  });

  it('pnpm: refuses a key it cannot install the named package by', () => {
    const lock = (key: string, rest: string) =>
      parsePnpmLockfile(`lockfileVersion: '9.0'\npackages:\n  '${key}':\n    resolution: ${rest}\n    name: a\n    version: 1.0.0\nsnapshots:\n  '${key}': {}\n`);
    const hash = '{integrity: sha512-a}';
    for (const spec of ['v1.0.0', '=1.0.0', '1.0', '^1.0.0', 'latest', '1.0.0/x', 'x/y', 'file:x', 'https://x.example/b.tgz', 'npm:b@1.0.0']) {
      assert.throws(() => lock(`b@${spec}`, hash), /has no exact version/, spec);
    }
    assert.throws(() => lock('a@latest', '{tarball: https://x.example/a.tgz}'), /has no exact version/);
    const url = 'https://x.example/a.tgz';
    assert.deepEqual(lock(`b@${url}`, `{tarball: ${url}}`).map((p) => [p.name, p.version, p.source]), [['a', '1.0.0', 'remote']]);
  });

  it('pnpm: reads the URLs of binary resolutions', () => {
    const lock = (key: string, resolution: string) =>
      parsePnpmLockfile(`lockfileVersion: '9.0'\npackages:\n  '${key}':\n    resolution: ${resolution}\n    version: 24.0.0\nsnapshots:\n  '${key}': {}\n`)
        .map((p) => [p.name, p.source, p.resolved]);
    const binary = (url: string) => `{type: binary, archive: tarball, url: '${url}', integrity: sha512-a, bin: bin/node}`;
    const all = (...urls: string[]) => `{type: variations, variants: [${urls.map((u) => `{resolution: ${binary(u)}, targets: [{os: linux, cpu: x64}]}`).join(', ')}]}`;
    const node = 'https://nodejs.org/download/release/v24.0.0/node-v24.0.0-linux-x64.tar.gz';
    const other = 'https://x.example/node.tgz';
    assert.deepEqual(lock('node@runtime:24.0.0', all(node, node)), [['node', 'remote', undefined]]);
    assert.deepEqual(lock('node@runtime:24.0.0', all(node, other)), [['node', 'remote', other]]);
    assert.deepEqual(lock('a@runtime:24.0.0', binary(node)), [['a', 'remote', node]]);
    assert.deepEqual(lock('a@file:x', binary(other)), [['a', 'remote', other]]);
    for (const bad of ['{type: variations, variants: []}', '{type: x, url: y}', `{type: git, repo: x, commit: y, tarball: '${other}'}`]) {
      assert.throws(() => lock('a@file:x', bad), InputError, bad);
    }
  });

  it('refuses an integrity that holds no hash, in every format', () => {
    const url = 'https://registry.npmjs.org/a/-/a-1.0.0.tgz';
    const formats: Record<string, (integrity: unknown) => unknown> = {
      npm: (integrity) => parseLockfile('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0', resolved: url, integrity } } })),
      pnpm: (i) => parsePnpmLockfile(`lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: ${JSON.stringify(i)}}\nsnapshots:\n  a@1.0.0: {}\n`),
      yarn: (i) => parseYarnLockfile(`# yarn lockfile v1\n\na@1.0.0:\n  version "1.0.0"\n  resolved "${url}"\n  integrity ${JSON.stringify(String(i))}\n`),
      bun: (i) => parseBunLockfile(JSON.stringify({ lockfileVersion: 1, workspaces: { '': {} }, packages: { a: ['a@1.0.0', '', {}, i] } })),
    };
    for (const [format, parse] of Object.entries(formats)) {
      for (const bad of ['', ' ', 'x', 'sha512-', 'sha512-?x', 'sha999-AAAA', 'sha512-!!', 1, null]) {
        assert.throws(() => parse(bad), /integrity that is no hash/, `${format} ${JSON.stringify(bad)}`);
      }
      for (const good of ['sha512-AA==', 'sha1-AAAA= sha512-AA==', 'sha512-AAAA?x', 'x sha256-AA==']) parse(good);
    }
  });

  it('npm: refuses a URL as a version, and checks the registry copy whatever other copies say', () => {
    const lock = (packages: object) => JSON.stringify({ lockfileVersion: 3, packages });
    for (const version of ['https://x.example/a.tgz', 'latest', '>=1', '1.x', '^1.0.0', 'v1.0.0']) {
      assert.throws(() => parseLockfile('package-lock.json', lock({ 'node_modules/a': { version } })), /for a version/, version);
    }
    const url = 'https://registry.npmjs.org/a/-/a-1.0.0.tgz';
    const copies = { 'node_modules/b/node_modules/a': { version: '1.0.0', resolved: 'file:a' }, 'node_modules/a': { version: '1.0.0', resolved: url, integrity: 'sha512-a' } };
    for (const order of [copies, Object.fromEntries(Object.entries(copies).reverse())]) {
      const [p] = parseLockfile('package-lock.json', lock(order)).packages;
      assert.deepEqual([p?.source, p?.resolved, p?.integrity, p?.paths.length], ['registry', url, 'sha512-a', 2]);
    }
  });

  it('refuses a name that npm does not allow: installers may read it as another one', () => {
    const berry = (id: string) => `__metadata:\n  version: 8\n\n"a@npm:^1.0.0":\n  version: 1.0.0\n  resolution: ${JSON.stringify(id)}\n`;
    const parsers: Array<[string, (name: string) => unknown]> = [
      ['npm path', (n) => parseNpmLockfile(JSON.stringify({ lockfileVersion: 3, packages: { [`node_modules/${n}`]: { version: '1.0.0' } } }))],
      ['npm name', (name) => parseNpmLockfile(JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { name, version: '1.0.0' } } }))],
      ['pnpm', (n) => parsePnpmLockfile(`lockfileVersion: '9.0'\npackages:\n  ${JSON.stringify(`${n}@1.0.0`)}:\n    resolution: {integrity: sha512-AA==}\nsnapshots:\n  ${JSON.stringify(`${n}@1.0.0`)}: {}\n`)],
      ['yarn 1', (n) => parseYarnLockfile(`# yarn lockfile v1\n\n${JSON.stringify(`${n}@^1.0.0`)}:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"\n`)],
      ['yarn 4', (n) => parseYarnLockfile(berry(`${n}@npm:1.0.0`))],
      ['bun', (n) => parseBunLockfile(JSON.stringify({ lockfileVersion: 1, workspaces: { '': {} }, packages: { a: [`${n}@1.0.0`, '', {}, 'sha512-AA=='] } }))],
    ];
    for (const [format, parse] of parsers) {
      for (const bad of ['a/', 'a/.', './a', 'b/../a', 'a\\', '%61', 'a%20', 'a?x', 'npm:a', 'a ', 'a\tb', '@s/a/', '@s/../a']) {
        assert.throws(() => parse(bad), InputError, `${format} ${JSON.stringify(bad)}`);
      }
      for (const good of ['a', '@s/a', 'JSONStream', '-', '-a', '_a', 'a.b_c~d', "a!*'"]) parse(good);
    }
    parseNpmLockfile(JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a(b)': { version: '1.0.0' } } }));
    const folder = { 'node_modules/my app': { version: '1.0.0', resolved: 'file:my app' } };
    assert.equal(parseNpmLockfile(JSON.stringify({ lockfileVersion: 3, packages: folder }))[0]?.source, 'file', 'its files are in the project');
    for (const version of ['1.0.0\t', '\t1.0.0', '1.0.0 ', 'v1.0.0', '^1.0.0', 'latest']) {
      assert.throws(() => parseYarnLockfile(berry(`a@npm:${version}`)), /which is not exact/, JSON.stringify(version));
    }
  });
});
