import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { parseLockfile } from '../../src/lockfile/index.ts';
import { introducedBy } from '../../src/lockfile/introduced.ts';
import { findLines } from '../../src/lockfile/locate.ts';
import { allowedRegistries, npmrcSettings, yarnrcPairs, yarnrcRegistries } from '../../src/lockfile/registries.ts';
import { bunRegistries, pnpmRegistries } from '../../src/lockfile/registry-files.ts';
import { repoKey, tarballPath } from '../../src/lockfile/spec.ts';
import { listsFolder } from '../../src/lockfile/storage.ts';
import { DEFAULT_REGISTRIES, lockfileSignals, manifestDeps, namesPackage, normalizeBase, onRegistries } from '../../src/lockfile/tamper.ts';
import { parseYaml } from '../../src/lockfile/yaml.ts';

/**
 * The project's files are as long as whoever changes them likes. A pattern that starts again
 * at each of a million equal characters takes hours, and the scan with it.
 */

const SIZE = 1_000_000;
const long = (unit: string) => unit.repeat(SIZE / unit.length);

/** The time that `fn` takes in ms; refusing the text is as good as reading it. */
function timed(fn: () => unknown): number {
  const start = performance.now();
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof InputError || err instanceof RangeError, String(err));
  }
  return performance.now() - start;
}

it('a lockfile where every package has a finding takes no longer than its size allows', () => {
  const names = Array.from({ length: 7500 }, (_, i) => `p${i}`);
  const packages = Object.fromEntries(names.map((name, i) => [`node_modules/${name}`, { version: '1.0.0', dependencies: { [`p${i + 1}`]: '1.0.0' } }]));
  const dependencies = Object.fromEntries(names.map((name) => [name, '1.0.0']));
  const text = JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies }, ...packages } });
  const lock = parseLockfile('package-lock.json', text);
  const start = performance.now();
  const via = introducedBy(lock, names.map((name) => `${name}@1.0.0`));
  // Written so that no name is found, which takes the longest.
  const lines = findLines(text.replaceAll('/p', '/\\u0070'), names.map((name) => ({ path: `node_modules/${name}` })));
  const ms = performance.now() - start;
  assert.equal(via.get('p7499@1.0.0')?.count, 7500);
  assert.ok(lines.every((line) => line === undefined));
  assert.ok(ms < 4000, `${Math.round(ms)} ms`);
});

describe('a file of a million characters', () => {
  const readers: Record<string, (text: string) => unknown> = {
    'pnpm-workspace.yaml': (t) => pnpmRegistries(t),
    '.yarnrc.yml': (t) => yarnrcRegistries(t, {}),
    'bunfig.toml': (t) => bunRegistries(t, {}),
    '.npmrc': (t) => npmrcSettings(t, {}),
    '.yarnrc': (t) => yarnrcPairs(t),
    'pnpm-lock.yaml': (t) => parseLockfile('pnpm-lock.yaml', t),
    'yarn.lock': (t) => parseLockfile('yarn.lock', t),
    'bun.lock': (t) => parseLockfile('bun.lock', t),
    'package-lock.json': (t) => parseLockfile('package-lock.json', t),
  };
  const texts = [
    ...['\n', '\r\n', ' ', '\t', ',', '{', '#', '"', ' \n', '\n ', 'package-lock=false\nlockfile=true\n'].map(long),
    // Read up to its end, so that what comes after each space or line counts.
    `registry${long(' ')}=x`, `registry: a${long(' ')}b`, `registry:${long('\n')}x`, `a: {${long('\n  b,')}`, `a: "${long('\n  b')}`, `a: [${long('\n  "b",')}`,
  ];
  for (const [file, read] of Object.entries(readers)) {
    it(`takes no longer than one of other text: ${file}`, () => {
      for (const text of texts) {
        const ms = timed(() => read(text));
        assert.ok(ms < 2000, `${JSON.stringify(text.slice(0, 20))}: ${Math.round(ms)} ms`);
      }
    });
  }
});

describe('a value of a million characters', () => {
  it('takes no longer than another in an address or a spec', () => {
    const values = ['/', '#', '?', 'a/-/', '../', '%2f', '\\', '.', '@', ' ', 'https:', 'a/'].flatMap((unit) =>
      [`https://registry.npmjs.org/a/-/a-${long(unit)}.tgz`, `https://registry.npmjs.org/${long(unit)}`, `file:${long(unit)}\nx`, `github:a/b${long(unit)}\nx`, `${long(unit)}x`]);
    const readers: Record<string, (v: string) => unknown> = {
      normalizeBase, repoKey, tarballPath,
      listsFolder: (v) => listsFolder('npm', [v], 'a'),
      'the lockfile checks': (v) => {
        const text = JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { a: v } }, 'node_modules/a': { version: '1.0.0', resolved: v, integrity: 'sha512-x' } } });
        const lock = onRegistries(parseLockfile('package-lock.json', text), new Set([v]), DEFAULT_REGISTRIES);
        return lockfileSignals(lock.entries, new Set([v]), DEFAULT_REGISTRIES, lock.direct);
      },
      'yarn.lock': (v) => parseLockfile('yarn.lock', `# yarn lockfile v1\n\n\na@1:\n  version "1.0.0"\n  resolved ${JSON.stringify(v)}\n`),
    };
    for (const [name, read] of Object.entries(readers)) {
      for (const v of values) {
        const ms = timed(() => read(v));
        assert.ok(ms < 2000, `${name} ${JSON.stringify(v.slice(0, 40))}: ${Math.round(ms)} ms`);
      }
    }
  });
});

describe('a private registry', () => {
  it('can have a path of a million characters', () => {
    for (const name of ['a', '@a/a', long('a/') + 'b']) {
      for (const path of ['a/', '@a/a/', 'a/download/', 'a/1.0.0/', 'a/1.0.0/-', '/-/', 'a/-/a/a-', 'a/-/1.0.0/', 'a%2f'].map(long)) {
        const ms = timed(() => namesPackage(`${path}x`, name, '1.0.0', false));
        assert.ok(ms < 2000, `${name.slice(0, 10)} ${path.slice(0, 20)}: ${Math.round(ms)} ms`);
      }
    }
  });

  it('can be named by as many settings of npm as fit', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-long-'));
    after(() => rm(dir, { recursive: true, force: true }));
    const lines = (line: (i: number) => string) => Array.from({ length: 50_000 }, (_, i) => line(i)).join('\n');
    const registry = (i: number) => `@a${i}:registry=https://corp.example/`;
    for (const text of [`[x]\n${lines((i) => `scope=a${i}`)}`, `[x]\n${lines((i) => `scope=a${i}\n${registry(i)}`)}`, `${lines(registry)}\nscope=\${NOPE}`]) {
      await writeFile(join(dir, '.npmrc'), text);
      const start = performance.now();
      await allowedRegistries(join(dir, 'package-lock.json'), { installer: 'npm', folders: [] }, [], { HOME: join(dir, 'home') });
      const ms = performance.now() - start;
      assert.ok(ms < 5000, `${text.slice(-20)}: ${Math.round(ms)} ms`);
    }
  });
});

describe('workspace patterns that Node compares for minutes', () => {
  it('are a warning, and the others still count', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-long-'));
    after(() => rm(dir, { recursive: true, force: true }));
    await mkdir(join(dir, 'packages/a'), { recursive: true });
    await writeFile(join(dir, 'packages/a/package.json'), '{}');
    const read = async (workspaces: unknown) => {
      await writeFile(join(dir, 'package.json'), JSON.stringify({ workspaces }));
      const warnings: string[] = [];
      const start = performance.now();
      const { workspaces: found } = await manifestDeps(join(dir, 'package-lock.json'), warnings);
      assert.ok(performance.now() - start < 30_000, JSON.stringify(workspaces).slice(0, 60));
      return [found, warnings.map((w) => /(\d+) workspace pattern/.exec(w)?.[1])];
    };
    for (const pattern of ['{a,b}'.repeat(20), '{1..100000}', '*(a|*(b|c))'.repeat(20), '**/'.repeat(30), '*a'.repeat(30), 'a'.repeat(100_000)]) {
      assert.deepEqual(await read([pattern, 'packages/*']), [['packages/a'], ['1']], pattern.slice(0, 20));
      assert.deepEqual(await read({ packages: [pattern] }), [[], ['1']], pattern.slice(0, 20));
    }
    assert.deepEqual(await read(['packages/*', ...Array.from({ length: 100_000 }, () => 'packages/*')]), [['packages/a'], []]);
    assert.deepEqual(await read(['packages/*', ...Array.from({ length: 250 }, (_, i) => `p${i}`)]), [['packages/a'], ['251']]);
    assert.deepEqual(await read(['{packages,apps}/{a,b}', 'packages/**']), [['packages/a'], []]);
  });
});

describe('a path that no system can open', () => {
  it('counts as one out of the project', () => {
    const signalsOf = (folder: string) => {
      const text = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': { version: '1.0.0', resolved: `file:${folder}` } } });
      const lock = parseLockfile('package-lock.json', text);
      return [...lockfileSignals(lock.entries, new Set(), DEFAULT_REGISTRIES, lock.direct, [], { paths: new Set(), forced: [] }).values()].flat().map((s) => s.code);
    };
    assert.deepEqual(signalsOf(`a/${'../'.repeat(3)}x`), signalsOf(`a/${'../'.repeat(3000)}x`));
    assert.deepEqual(signalsOf(`a/${'../'.repeat(3000)}x`), ['lockfile-undeclared-url']);
  });
});

describe('the settings of pnpm that deepwatch looks for', () => {
  // The user's own file: that of a project is always read as a whole.
  const read = (text: string) => pnpmRegistries(text, 'config.yaml', false, false);

  it('are found wherever YAML has a key', () => {
    for (const before of ['', '\n\n', '# x\n\n', '\r\n', 'a: 1\n \n', '\ufeff']) {
      for (const [text, name] of [['ca: x', 'ca'], ['"ca" : x', 'ca'], ["'cafile': x", 'cafile']] as const) {
        let network: string[] | 'refused';
        try {
          network = read(`${before}${text}\n`).network.map((s) => s.setting);
        } catch (err) {
          assert.ok(err instanceof InputError);
          network = 'refused';
        }
        assert.ok(network === 'refused' || network.includes(name), JSON.stringify(before + text));
      }
      for (const text of ['lockfile: false', '"lockfile": false', 'packageLock: off']) {
        const { folders, warnings } = read(`${before}${text}\n`);
        assert.ok(folders.length > 0 || warnings.length > 0, JSON.stringify(before + text));
      }
    }
    assert.ok(read('sharedWorkspaceLockfile: false\n').folders.length > 0);
    for (const text of ['{\n  lockfile: false }\n', '{ a: 1,\n\n  lockfile: false }\n']) {
      const { folders, warnings } = read(text);
      assert.ok(folders.length > 0 || warnings.length > 0, JSON.stringify(text));
    }
  });

  it('are read from a file of the project too', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'deepwatch-long-'));
    after(() => rm(dir, { recursive: true, force: true }));
    await writeFile(join(dir, 'pnpm-workspace.yaml'), `${long('\n')}lockfile: false\n`);
    const { warnings } = await allowedRegistries(join(dir, 'pnpm-lock.yaml'), { installer: 'pnpm', folders: [] }, [], { HOME: join(dir, 'home') });
    assert.ok(warnings.some((w) => /lockfile/.test(w)), warnings.join('\n'));
  });
});
