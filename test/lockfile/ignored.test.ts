import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Installer } from '../../src/lockfile/index.ts';
import { allowedRegistries } from '../../src/lockfile/registries.ts';
import { pnpmRegistries } from '../../src/lockfile/registry-files.ts';

const dirs: string[] = [];
after(async () => Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))));
async function project(files: Record<string, string>): Promise<string> {
  const top = await mkdtemp(join(tmpdir(), 'deepwatch-ignored-'));
  dirs.push(top);
  for (const [name, text] of Object.entries({ '.git/HEAD': '', ...files })) {
    await mkdir(dirname(join(top, name)), { recursive: true });
    await writeFile(join(top, name), text);
  }
  return top;
}
const warned = async (files: Record<string, string>, installer: Installer, lockfile = 'x.lock', folders: string[] = []) => {
  const dir = await project(files);
  return (await allowedRegistries(join(dir, lockfile), { installer, folders }, [], { HOME: join(dir, 'nobody') })).warnings;
};

describe('a setting that makes an install ignore the lockfile', () => {
  it('warns for npm, and names npm ci', async () => {
    for (const text of ['package-lock=false', '"package-lock" = "false"', 'package-lock=false ; x', 'package-lock=null', 'package-lock=undefined', 'shrinkwrap=false']) {
      const [text1, ...more] = await warned({ '.npmrc': `${text}\n` }, 'npm');
      assert.match(text1 ?? '', /^\.npmrc turns (package-lock|shrinkwrap) off: `npm install` .* Install with `npm ci`$/, text);
      assert.deepEqual(more, []);
    }
    for (const text of ['package-lock=true', 'package-lock', 'package-lock=0', 'package_lock=false', 'lockfile=false', '# package-lock=false']) {
      assert.deepEqual(await warned({ '.npmrc': `${text}\n` }, 'npm'), [], text);
    }
  });

  it('warns for pnpm, in both files', async () => {
    for (const [file, text] of [
      ['.npmrc', 'lockfile=false'], ['.npmrc', 'package-lock=false'], ['.npmrc', 'package-lock=false\nlockfile=false'],
      ['pnpm-workspace.yaml', 'lockfile: false'], ['pnpm-workspace.yaml', '"lockfile": no'], ['pnpm-workspace.yaml', 'a: 1\npackageLock: false'],
      ['pnpm-workspace.yaml', '"lockf\\u0069le": false'],
    ] as const) {
      const found = await warned({ [file]: `${text}\n` }, 'pnpm');
      assert.ok(found.length > 0 && found.every((w) => w.startsWith(`${file} turns `) && w.includes('--frozen-lockfile')), `${text}: ${found.join()}`);
    }
    for (const [file, text] of [
      ['.npmrc', 'package-lock=false\nlockfile=true'], ['.npmrc', 'shrinkwrap=false'], ['.npmrc', 'frozen-lockfile=false'],
      ['pnpm-workspace.yaml', 'lockfile: true'], ['pnpm-workspace.yaml', 'lockfile:\n  format: v13'], ['pnpm-workspace.yaml', 'frozenLockfile: false'],
      ['pnpm-workspace.yaml', 'preferFrozenLockfile: false'], ['pnpm-workspace.yaml', 'catalog:\n  lockfile: 1.0.4'],
    ] as const) {
      assert.deepEqual(await warned({ [file]: `${text}\n` }, 'pnpm'), [], text);
    }
    assert.deepEqual(await warned({ '.npmrc': 'lockfile=false\npackage-lock=false\n' }, 'yarn1'), [], 'Yarn has no such setting');
    assert.deepEqual(await warned({ 'a/.npmrc': 'lockfile=false\n' }, 'pnpm', 'x.lock', ['a']), [], 'a package of the workspace');
  });

  it('knows the inner names that pnpm 10 takes from pnpm-workspace.yaml', async () => {
    const file = 'pnpm-workspace.yaml';
    for (const text of ['useLockfile: false', 'useLockfile:', 'useLockfile: 0', 'useLockfile: ""', 'lockfile: true\nuseLockfile: false']) {
      const [first, ...more] = await warned({ [file]: `${text}\n` }, 'pnpm');
      assert.match(first ?? '', /^pnpm-workspace\.yaml turns useLockfile off: /, text);
      assert.deepEqual(more, [], text);
    }
    for (const text of ['update: true', '"update": yes', 'update: "false"', 'update: latest', 'update: [a]', '"upd\\u0061te": true', '? update\n: true']) {
      await assert.rejects(warned({ [file]: `${text}\n` }, 'pnpm'), /^InputError: pnpm-workspace\.yaml/, text);
    }
    for (const text of ['useLockfile: true', 'update: false', 'update:', 'update:\n  ignoreDependencies: [a]', 'updateConfig:\n  ignoreDependencies: [a]', 'catalog:\n  update: 1.0.0']) {
      assert.deepEqual(await warned({ [file]: `${text}\n` }, 'pnpm'), [], text);
    }
  });

  it("only warns about a file of the user's that may turn it off in YAML it cannot read", () => {
    const user = (text: string) => pnpmRegistries(`${text}\n`, 'config.yaml', false, false);
    assert.deepEqual(user('lockfile:\n  format: v13\nx: &a 1').warnings, [], 'nothing is turned off');
    for (const text of [
      '{lockfile: false}', 'lockfile : false', 'lockfile: *a', 'a:\n  lockfile: false\nb: &a 1',
      'catalog:\n  react: &r ^18.0.0\n  react-dom: *r\nsharedWorkspaceLockfile: false', 'packages: [\n  app,\n  lib\n]\nsharedWorkspaceLockfile: false',
    ]) {
      const [first, ...more] = user(text).warnings;
      assert.match(first ?? '', /^config\.yaml may make an install leave this lockfile out, /, text);
      assert.deepEqual(more, []);
    }
    assert.throws(() => user('{lockfile: false, registry: "https://r.example/"}'), /^InputError: config\.yaml: /);
  });

  it('goes by the last value in .npmrc, and by no other `true` than that of the setting', async () => {
    for (const installer of ['npm', 'pnpm'] as const) {
      for (const on of ['package-lock=true', 'package-lock = true ', 'package-lock']) {
        assert.deepEqual(await warned({ '.npmrc': `package-lock=false\n${on}\n` }, installer), [], on);
      }
      for (const more of ['', '[x]\npackage-lock=true', '[x]\nlockfile=true', 'package-lock[]=true', 'package-lock=true\npackage-lock=false', '${NOPE-package-lock}=true', 'package-lock=${NOPE-true}']) {
        assert.equal((await warned({ '.npmrc': `package-lock=false\n${more}\n` }, installer)).filter((w) => / turns package-lock off/.test(w)).length > 0, true, more);
      }
    }
  });

  it('follows an include, and says when it cannot', async () => {
    const include = (from: string) => ({ 'pnpm-workspace.yaml': `include:\n  "${from}":\n    - lockfile\n`, 'more.yaml': 'lockfile: false\n' });
    assert.match((await warned(include('./more.yaml'), 'pnpm')).join(), /turns lockfile off/);
    assert.match((await warned(include('some-package'), 'pnpm')).join(), /from another file, which deepwatch did not read/);
  });

  it('says that packages of a pnpm workspace have lockfiles of their own', async () => {
    const own = /shared-?workspace-?lockfile off: each package of the workspace has a lockfile of its own, scan those too$/i;
    const members = 'packages:\n  - a\n';
    assert.match((await warned({ '.npmrc': 'shared-workspace-lockfile=false\n', 'pnpm-workspace.yaml': members }, 'pnpm')).join(), own);
    assert.match((await warned({ 'pnpm-workspace.yaml': `${members}sharedWorkspaceLockfile: false\n` }, 'pnpm')).join(), own);
    assert.deepEqual(await warned({ '.npmrc': 'shared-workspace-lockfile=true\n', 'pnpm-workspace.yaml': members }, 'pnpm'), []);
    assert.deepEqual(await warned({ '.npmrc': 'shared-workspace-lockfile=false\n' }, 'pnpm'), [], 'no workspace');
  });

  it('says that npm 12 does not read a lone npm-shrinkwrap.json', async () => {
    assert.match((await warned({}, 'npm', 'npm-shrinkwrap.json')).join(), /^npm 12 does not read npm-shrinkwrap\.json: /);
    assert.deepEqual(await warned({ 'package-lock.json': '' }, 'npm', 'npm-shrinkwrap.json'), []);
    assert.deepEqual(await warned({}, 'npm', 'package-lock.json'), []);
  });
});

/** What each rule says was seen in real installs of npm 11 and 12, pnpm 10 and 12, Yarn 1 and Bun. */
describe('a lockfile in a folder that a root above lists as a workspace', () => {
  const LOCKS = { npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml', yarn1: 'yarn.lock', yarn: 'yarn.lock', bun: 'bun.lock' } as const;
  type Name = keyof typeof LOCKS;
  const list = (installer: Name, patterns: unknown): Record<string, string> => (installer === 'pnpm'
    ? { 'pnpm-workspace.yaml': `packages: ${JSON.stringify(patterns)}\n` }
    : { 'package.json': JSON.stringify({ workspaces: patterns }) });
  const below = (folder: string, files: Record<string, string>) =>
    Object.fromEntries(Object.entries(files).map(([name, text]) => [`${folder}/${name}`, text]));
  const inFolder = async (files: Record<string, string>, installer: Name, folder = 'app') => {
    const top = await project({ [`${folder}/${LOCKS[installer]}`]: '', ...files });
    return (await allowedRegistries(join(top, folder, LOCKS[installer]), { installer, folders: [] }, [], { HOME: join(top, 'nobody') })).warnings;
  };

  it('is not the one that gets installed, and the warning names the other', async () => {
    for (const installer of ['npm', 'pnpm', 'yarn1', 'bun'] as const) {
      const file = installer === 'pnpm' ? 'pnpm-workspace.yaml' : 'package.json';
      assert.deepEqual(await inFolder({ ...list(installer, ['app']), [LOCKS[installer]]: '' }, installer), [
        `../${file} lists this folder as a workspace: an install here uses the lockfile of that folder and not this one, so scan ../${LOCKS[installer]}`,
      ]);
      assert.match((await inFolder(list(installer, ['app']), installer)).join(), /not this one, which has none, and deepwatch did not check what is installed then$/);
      assert.match((await inFolder(list(installer, ['packages/*']), installer, 'packages/x')).join(), /^\.\.\/\.\.\/.* lists this folder/);
    }
    assert.match((await inFolder(list('npm', { packages: ['app'] }), 'npm')).join(), /lists this folder/, 'the object of Yarn 1');
  });

  it('is judged by the rule of each installer', async () => {
    const all: Name[] = ['npm', 'pnpm', 'yarn1', 'bun'];
    const cases: Array<[unknown, Name[]]> = [
      [['**'], all], [['./app'], ['npm', 'pnpm', 'bun']], [['app/'], ['npm', 'pnpm', 'bun']], [['./app/'], ['npm', 'pnpm', 'bun']],
      [['*', '!app'], []], [['!app', 'app'], ['npm', 'bun']], [['lib/*'], []], [[], []],
    ];
    for (const [patterns, listed] of cases) {
      for (const installer of [...all, 'yarn'] as const) {
        const found = await inFolder(list(installer, patterns), installer);
        assert.equal(found.length, listed.includes(installer) ? 1 : 0, `${installer} ${JSON.stringify(patterns)}`);
      }
    }
  });

  it('may belong to a root of its own', async () => {
    for (const [installer, count] of [['npm', 1], ['bun', 1], ['yarn1', 0], ['pnpm', 0]] as const) {
      const found = await inFolder({ ...list(installer, ['app']), ...below('app', list(installer, ['l/*'])) }, installer);
      assert.equal(found.length, count, installer);
    }
    // Only npm goes on past a root that does not list the folder.
    for (const [installer, count] of [['npm', 1], ['bun', 0], ['yarn1', 0], ['pnpm', 0]] as const) {
      const found = await inFolder({ ...list(installer, ['mid/app']), ...below('mid', list(installer, ['other/*'])) }, installer, 'mid/app');
      assert.equal(found.length, count, installer);
    }
  });

  it('is used by pnpm when the workspace shares none', async () => {
    const files = list('pnpm', ['app']);
    const off: Array<Record<string, string>> = [{ '.npmrc': 'shared-workspace-lockfile=false\n' }, { 'pnpm-workspace.yaml': `${files['pnpm-workspace.yaml']}sharedWorkspaceLockfile: false\n` }];
    for (const more of off) {
      assert.doesNotMatch((await inFolder({ ...files, ...more }, 'pnpm')).join(), /lists this folder/);
    }
  });

  it('gives a warning, not an error, when the list cannot be read', async () => {
    // The last ones take Node minutes to compare.
    const slow = ['{a,b}'.repeat(20), '*a'.repeat(25), '+(+(a))b', '{1..99999}', '**/a/'.repeat(30)].map((p) => JSON.stringify({ workspaces: [p] }));
    for (const text of ['{', '[]', '{"workspaces":"app"}', '{"workspaces":[1]}', ...slow]) {
      assert.match((await inFolder({ 'package.json': text }, 'npm')).join(), /^\.\.\/package\.json may list this folder as a workspace/, text);
    }
    assert.match((await inFolder({ 'pnpm-workspace.yaml': 'packages: app\n' }, 'pnpm')).join(), /may list this folder/);
    await assert.rejects(inFolder({ 'pnpm-workspace.yaml': 'packages: &a\n  - app\n' }, 'pnpm'), InputError);
    assert.deepEqual(await inFolder({ 'package.json': '{"name":"x"}' }, 'npm'), []);
  });

  it('is not looked for above the checkout', async () => {
    assert.deepEqual(await inFolder({ ...list('npm', ['app']), 'app/.git/HEAD': '' }, 'npm'), []);
  });
});
