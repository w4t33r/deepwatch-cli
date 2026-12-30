import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';
import { promisify } from 'node:util';

import { committedModules } from '../../src/lockfile/committed.ts';
import { readIndex, UnreadableIndex, type IndexEntry } from '../../src/lockfile/git-index.ts';
import type { Installer } from '../../src/lockfile/index.ts';
import { scan } from '../../src/scan.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';
import { index } from '../helpers/git-index.ts';

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
async function temp(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-git-'));
  dirs.push(dir);
  return dir;
}

const run = promisify(execFile);
/** git without the settings of whoever runs the tests. */
async function git(cwd: string, ...args: string[]): Promise<string> {
  const none = join(dirs[0] ?? (await temp()), 'no-config');
  const own = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_')));
  const config = ['user.name=t', 'user.email=t@example.test', 'commit.gpgsign=false', 'core.protectNTFS=false', 'core.protectHFS=false'];
  const env = { ...own, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: none };
  return (await run('git', [...config.flatMap((c) => ['-c', c]), ...args], { cwd, env })).stdout.trim();
}

const FILE = '100644';
/** A repository that tracks these paths; only the index knows them, no file is written. */
async function repository(paths: ReadonlyArray<string | [mode: string, path: string]>, init: string[] = []): Promise<string> {
  const dir = await temp();
  await git(dir, 'init', '-q', ...init);
  await writeFile(join(dir, 'blob'), 'x');
  const blob = await git(dir, 'hash-object', '-w', 'blob');
  const info = paths.flatMap((p) => ['--cacheinfo', typeof p === 'string' ? `${FILE},${blob},${p}` : `${p[0]},${blob},${p[1]}`]);
  await git(dir, 'update-index', '--add', ...info);
  return dir;
}
const installed = (dir: string, folder = 'node_modules') => mkdir(join(dir, folder, 'a'), { recursive: true });
const check = (dir: string, folders: string[] = [''], installer: Installer = 'npm') => committedModules(join(dir, 'x.lock'), { installer, folders });
const entries = (data: Buffer) => {
  const out: IndexEntry[] = [];
  return { ...readIndex(data, (e) => out.push(e)), entries: out };
};

const IS = /^node_modules \(1 package\) is in the repository: .* Take the folder out of git, or install with npm ci, which replaces them$/;
const CANNOT_TELL = /^cannot tell whether node_modules came with the repository, /;
const LOCK = 'package-lock.json';

describe('a node_modules in the repository', () => {
  it('is a warning, in every format of the index', async () => {
    const paths = [LOCK, 'node_modules/.package-lock.json', 'node_modules/a/index.js', 'node_modules/a/package.json', 'src/a.js', `src/${'long/'.repeat(900)}b.js`, 'src/ü.js'];
    for (const version of ['2', '3', '4']) {
      const dir = await repository(paths);
      if (version === '3') await git(dir, 'update-index', '--skip-worktree', 'src/a.js');
      else await git(dir, 'update-index', '--index-version', version);
      const data = await readFile(join(dir, '.git/index'));
      assert.equal(data.readUInt32BE(4), Number(version));
      assert.deepEqual(entries(data).entries.map((e) => e.path).sort(), [...paths].sort(), version);
      const found = await check(dir);
      assert.equal(found.length, 1);
      assert.match(found[0] ?? '', IS, version);
    }
  });

  it('says nothing when it was only installed', async () => {
    const dir = await repository([LOCK, 'src/node_modules.js', 'node_modules.md', 'test/fixtures/node_modules/a/index.js', 'node_modules_old/a']);
    await installed(dir);
    assert.deepEqual(await check(dir), []);
  });

  it('is found as a link, as a submodule, and by the names that a file system takes for it', async () => {
    for (const entry of [['120000', 'node_modules'], ['160000', 'node_modules'], ['160000', 'node_modules/a']] as const) {
      assert.equal((await check(await repository([LOCK, [...entry]]))).length, 1, entry.join(' '));
    }
    for (const name of ['Node_Modules', 'NODE_MODULES', 'node_modules.', 'node_module\u017f', 'node_\u200cmodules']) {
      assert.equal((await check(await repository([LOCK, `${name}/a/index.js`]))).length, 1, name);
    }
  });

  it("is looked for in the project's folders and above it, and named", async () => {
    const paths = ['app/package-lock.json', 'app/web/node_modules/@s/a/x.js', 'app/web/node_modules/@s/b/x.js', 'node_modules/c/x.js', 'other/node_modules/d/x.js'];
    const dir = await repository(paths);
    await mkdir(join(dir, 'app'));
    assert.match((await check(join(dir, 'app'), ['', 'web'])).join('\n'), /^web\/node_modules \(2 packages\), \.\.\/node_modules \(1 package\) are in the repository: .*Take the folders out of git$/);
    assert.match((await check(join(dir, 'app'), ['', 'web', '../../..', '/etc'], 'pnpm')).join('\n'), /^web\/node_modules/);
  });

  it('is looked for between a folder of the project and the top, where Node looks too', async () => {
    const dir = await repository([LOCK, 'pkgs/node_modules/a/x.js', 'pkgs/a/index.js']);
    assert.match((await check(dir, ['', 'pkgs/a'])).join(), /^pkgs\/node_modules \(1 package\) is in the repository: .*Take the folder out of git$/);
  });

  it('is found behind a folder of the project that is a link', async () => {
    const dir = await repository([LOCK, ['120000', 'pkgs/a'], 'x/a/node_modules/a/x.js']);
    await mkdir(join(dir, 'x/a'), { recursive: true });
    await mkdir(join(dir, 'pkgs'));
    await symlink(join(dir, 'x/a'), join(dir, 'pkgs/a'), 'junction');
    assert.match((await check(dir, ['', 'pkgs/a'])).join(), /^pkgs\/a\/node_modules \(1 package\) is in the repository: .*Take the folder out of git$/);
  });

  it('is found in the workspaces of package.json, which the lockfile of Yarn 1 does not list', async () => {
    const dir = await repository(['yarn.lock', 'pkgs/a/node_modules/a/x.js']);
    await mkdir(join(dir, 'pkgs/a'), { recursive: true });
    await writeFile(join(dir, 'pkgs/a/package.json'), '{}');
    await writeFile(join(dir, 'package.json'), JSON.stringify({ private: true, workspaces: ['pkgs/*'] }));
    await writeFile(join(dir, 'yarn.lock'), '# yarn lockfile v1\n\n');
    const { fetch } = fakeFetch(() => ({ body: {} }));
    const { warnings } = await scan({ lockfile: join(dir, 'yarn.lock'), failOn: 'none', cacheDir: await temp(), env: {}, http: { fetch } });
    assert.ok(warnings.some((w) => w.startsWith('pkgs/a/node_modules (1 package) is in the repository')), warnings.join('\n'));
  });

  it('takes no longer for a deep tree than for a flat one', async () => {
    const path = 'node_modules/'.repeat(300);
    const dir = await repository([LOCK]);
    // The index of git with this many long paths would not fit on a command line.
    await writeFile(join(dir, '.git/index'), index([...Array.from({ length: 20_000 }, (_, i) => path + String(i).padStart(5, '0')), LOCK]));
    const start = performance.now();
    assert.match((await check(dir)).join(), IS);
    assert.ok(performance.now() - start < 10_000);
  });

  it('says so when there are too many folders to look in, next to what it found', async () => {
    const dir = await temp();
    await mkdir(join(dir, '.git'));
    const folders = Array.from({ length: 5000 }, (_, i) => `r${i}/${'a/'.repeat(198)}b`);
    const TOO_MANY = /^the project has too many folders to look for a node_modules/;
    await writeFile(join(dir, '.git/index'), index(['x.lock']));
    const start = performance.now();
    const none = await check(dir, ['', ...folders]);
    assert.ok(performance.now() - start < 30_000);
    assert.deepEqual([none.length, TOO_MANY.test(none[0] ?? '')], [1, true]);
    await writeFile(join(dir, '.git/index'), index(['node_modules/a/i.js', 'x.lock']));
    const found = await check(dir, ['', ...folders]);
    assert.deepEqual([found.length, TOO_MANY.test(found[0] ?? ''), IS.test(found[1] ?? '')], [2, true, true]);
    assert.deepEqual(await check(dir, ['', ...folders.slice(0, 50)]).then((w) => w.length), 1);
  });

  it('gives the advice to use npm ci only for npm', async () => {
    const dir = await repository([LOCK, 'node_modules/a/x.js']);
    for (const installer of ['pnpm', 'yarn1', 'yarn', 'bun'] as const) assert.match((await check(dir, [''], installer)).join(), /Take the folder out of git$/, installer);
  });

  it('is found in a worktree, whose .git is a file', async () => {
    const dir = await repository([LOCK, 'node_modules/a/x.js']);
    await git(dir, 'commit', '-qm', 'x');
    const other = join(await temp(), 'tree');
    await git(dir, 'worktree', 'add', '-q', other);
    assert.match((await readFile(join(other, '.git'), 'utf8')), /^gitdir: /);
    assert.match((await check(other)).join(), IS);
  });

  it('cannot be told without a list that is read here, which matters only when there is one', async () => {
    const paths = [LOCK, 'src/a.js'];
    const make: Record<string, () => Promise<string>> = {
      'no git': temp,
      'no index': async () => {
        const dir = await temp();
        await git(dir, 'init', '-q');
        return dir;
      },
      'SHA-256': () => repository(paths, ['--object-format=sha256']),
      'a split index': async () => {
        const dir = await repository(paths);
        await git(dir, 'update-index', '--split-index');
        return dir;
      },
      'a sparse index': async () => {
        const dir = await repository([...paths, 'web/b.js']);
        await git(dir, 'commit', '-qm', 'x');
        await git(dir, 'reset', '-q', '--hard');
        await git(dir, 'sparse-checkout', 'set', '--cone', '--sparse-index', 'src');
        assert.equal(entries(await readFile(join(dir, '.git/index'))).sparse, true);
        return dir;
      },
      'a .git that says nothing': async () => {
        const dir = await temp();
        await writeFile(join(dir, '.git'), 'nothing');
        return dir;
      },
      'a broken index': async () => {
        const dir = await repository(paths);
        await writeFile(join(dir, '.git/index'), 'DIRC');
        return dir;
      },
      'the repository of another project': async () => {
        const dir = join(await repository(paths), 'app');
        await mkdir(dir);
        return dir;
      },
    };
    for (const [what, dir] of await Promise.all(Object.entries(make).map(async ([w, f]) => [w, await f()] as const))) {
      assert.deepEqual(await check(dir), [], what);
      await installed(dir);
      const found = await check(dir);
      assert.equal(found.length, 1, what);
      assert.match(found[0] ?? '', CANNOT_TELL, what);
    }
  });

  it('is found in a folder that a sparse index has in place of its files', async () => {
    const dir = await repository([LOCK, 'node_modules/a/x.js', 'src/a.js']);
    await git(dir, 'commit', '-qm', 'x');
    await git(dir, 'reset', '-q', '--hard');
    await git(dir, 'sparse-checkout', 'set', '--cone', '--sparse-index', 'src');
    assert.ok(entries(await readFile(join(dir, '.git/index'))).entries.some((e) => e.path === 'node_modules/'));
    assert.match((await check(dir)).join(), /^node_modules is in the repository/);
  });

  it('reads a damaged index without another error than its own', async () => {
    const dir = await repository([LOCK, 'node_modules/a/x.js', 'src/a.js', 'src/b.js']);
    for (const version of ['2', '4']) {
      await git(dir, 'update-index', '--index-version', version);
      const good = await readFile(join(dir, '.git/index'));
      const wrong = Buffer.from(good);
      wrong[70] = (wrong[70] as number) ^ 1;
      assert.throws(() => entries(wrong), UnreadableIndex, 'the checksum');
      const read = (data: Buffer, what: string) => {
        try {
          entries(data);
        } catch (err) {
          assert.ok(err instanceof UnreadableIndex, `${what}: ${String(err)}`);
        }
      };
      const body = good.subarray(0, -20);
      for (let cut = 0; cut < good.length; cut++) {
        read(good.subarray(0, cut), `cut at ${cut}`);
        // With a checksum that fits, so that the rest is read.
        const part = body.subarray(0, cut);
        read(Buffer.concat([part, createHash('sha1').update(part).digest()]), `whole, cut at ${cut}`);
        for (const value of [0, 0x7f, 0x80, 0xff]) {
          const data = Buffer.concat([body, Buffer.alloc(20)]);
          data[cut] = value;
          read(data, `${value} at ${cut}`);
        }
      }
    }
  });
});
