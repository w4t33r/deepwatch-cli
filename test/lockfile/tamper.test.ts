import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Entry } from '../../src/lockfile/collect.ts';
import { parseLockfile } from '../../src/lockfile/index.ts';
import { readNpmLockfile } from '../../src/lockfile/npm.ts';
import { isRegistrySpec, realName, repoKey } from '../../src/lockfile/spec.ts';
import {
  copiesWarning,
  otherCopiesWarning,
  DEFAULT_REGISTRIES,
  lockfileSignals,
  folderWarning,
  manifestDeps,
  projectDeps,
  namesPackage,
} from '../../src/lockfile/tamper.ts';

const NPM = 'https://registry.npmjs.org';

const entry = (over: Partial<Entry> = {}): Entry => ({
  name: 'lodash',
  version: '4.17.21',
  source: 'registry',
  path: 'node_modules/lodash',
  resolved: `${NPM}/lodash/-/lodash-4.17.21.tgz`,
  integrity: 'sha512-AAAA',
  dev: false,
  optional: false,
  ...over,
});

/** Signals as `id -> ["code +points"]`, for short assertions. */
function signals(entries: Entry[], specs: string[] = [], registries: readonly string[] = DEFAULT_REGISTRIES) {
  return Object.fromEntries(
    [...lockfileSignals(entries, new Set(specs), registries)].map(([id, list]) => [
      id,
      list.map((s) => `${s.code} +${s.points}`),
    ]),
  );
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-tamper-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

describe('lockfileSignals', () => {
  it('passes standard npmjs and yarnpkg URLs', () => {
    const entries = [
      entry(),
      entry({ name: '@types/node', version: '24.0.0', resolved: `${NPM}/@types/node/-/node-24.0.0.tgz` }),
      entry({ name: 'ms', version: '2.0.0', resolved: 'https://registry.yarnpkg.com/ms/-/ms-2.0.0.tgz#9cd13c03' }),
      entry({ name: 'debug', version: '4.3.4', resolved: undefined }), // npm may omit registry URLs
    ];
    assert.deepEqual(signals(entries), {});
  });

  it('flags a URL for another package or version on npmjs', () => {
    // A package published as @evil/lodash, installed under the name lodash.
    const impostor = entry({ resolved: `${NPM}/@evil/lodash/-/lodash-4.17.21.tgz` });
    assert.deepEqual(signals([impostor]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
    const older = entry({ resolved: `${NPM}/lodash/-/lodash-4.17.20.tgz` });
    assert.deepEqual(signals([older]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
    const text = lockfileSignals([impostor], new Set(), DEFAULT_REGISTRIES).get('lodash@4.17.21')?.[0]?.text;
    assert.equal(text, 'lockfile URL is for another package or version: registry.npmjs.org/@evil/lodash/-/lodash-4.17.21.tgz');
  });

  it('flags a registry-shaped URL on a host that is not a configured registry', () => {
    const foreign = entry({ resolved: 'https://evil.example/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([foreign]), { 'lodash@4.17.21': ['lockfile-foreign-host +60'] });
    assert.deepEqual(signals([foreign], [], [...DEFAULT_REGISTRIES, 'https://evil.example']), {});
  });

  it('flags a plain URL that the project did not ask for, and not one it did', () => {
    const remote = entry({ source: 'remote', resolved: 'https://cdn.example/x/lodash.tgz' });
    assert.deepEqual(signals([remote]), { 'lodash@4.17.21': ['lockfile-undeclared-url +60'] });
    assert.deepEqual(signals([remote], ['https://cdn.example/x/lodash.tgz']), {});
    // The same URL with another fragment or query is still the one asked for.
    assert.deepEqual(signals([remote], ['https://cdn.example/x/lodash.tgz#sha']), {});
  });

  it('flags plain http, unless the registry itself is configured over http', () => {
    const http = entry({ resolved: 'http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([http]), { 'lodash@4.17.21': ['lockfile-http +30'] });
    const internal = entry({ resolved: 'http://npm.internal/lodash/-/lodash-4.17.21.tgz' });
    assert.deepEqual(signals([internal], [], [...DEFAULT_REGISTRIES, 'http://npm.internal/']), {});
  });

  it('lists the URL problem first', () => {
    const entries = [entry({ name: 'a', version: '1.0.0', resolved: undefined }), entry({ integrity: undefined, resolved: 'http://evil.example/lodash/-/lodash-4.17.21.tgz' })];
    assert.deepEqual(signals(entries)['lodash@4.17.21'], [
      'lockfile-foreign-host +60',
      'lockfile-http +30',
      'lockfile-no-integrity +20',
    ]);
  });

  it('flags a missing integrity only in a lockfile that records them, and not for bundled copies', () => {
    const bare = entry({ name: 'bare', version: '1.0.0', resolved: `${NPM}/bare/-/bare-1.0.0.tgz`, integrity: undefined });
    assert.deepEqual(signals([entry(), bare]), { 'bare@1.0.0': ['lockfile-no-integrity +20'] });
    assert.deepEqual(signals([bare]), {}, 'an old lockfile with no hashes at all');
    const { resolved, ...inTarball } = bare;
    assert.deepEqual(signals([entry(), { ...inTarball, bundled: true }]), {});
    assert.deepEqual(Object.values(signals([entry(), { ...inTarball, resolved, bundled: true }])).flat(), ['lockfile-no-integrity +20'], 'with a URL');
  });

  it('checks every copy, not only the first one', () => {
    const clean = entry();
    const tampered = entry({ path: 'node_modules/a/node_modules/lodash', resolved: `${NPM}/@evil/lodash/-/lodash-4.17.21.tgz` });
    assert.deepEqual(signals([clean, tampered]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
  });

  it('names a version whose other copy is not from the registry, unless the hash is the same', () => {
    const copy = (more: Partial<Entry>) =>
      entry({ path: 'node_modules/a/node_modules/lodash', source: 'remote', resolved: 'https://cdn.example/x.tgz', ...more });
    const named = /^1 package\(s\) also have a copy .*: lodash@4\.17\.21 \((?:remote|git)\)$/;
    for (const integrity of ['sha512-BBBB', 'sha1-CCCC', undefined]) {
      for (const list of [[entry(), copy({ integrity })], [copy({ integrity }), entry()]]) assert.match(otherCopiesWarning(list) ?? '', named);
    }
    assert.match(otherCopiesWarning([entry(), copy({ source: 'git', integrity: undefined })]) ?? '', named);
    assert.equal(otherCopiesWarning([entry(), copy({ integrity: 'sha512-AAAA' })]), undefined, 'the same tarball');
    assert.equal(otherCopiesWarning([copy({}), copy({ integrity: undefined })]), undefined, 'listed as not checked already');
    assert.equal(otherCopiesWarning([entry(), copy({ version: '4.17.20' })]), undefined);
  });

  it('flags copies of one version with different hashes, and warns where they cannot be compared', () => {
    const copy = (integrity: string | undefined, host = 'npm.corp.example') =>
      entry({ path: 'node_modules/a/node_modules/lodash', resolved: `https://${host}/lodash/-/lodash-4.17.21.tgz`, integrity });
    const registries = [...DEFAULT_REGISTRIES, 'https://npm.corp.example/'];
    const conflict = { 'lodash@4.17.21': ['lockfile-hash-conflict +60'] };
    assert.deepEqual(signals([entry(), copy('sha512-BBBB')], [], registries), conflict);
    assert.deepEqual(signals([entry(), copy('sha512-BBBB', 'registry.npmjs.org')]), conflict, 'the registry does not matter');
    assert.deepEqual(signals([entry(), copy('sha1-CCCC sha512-BBBB?x')], [], registries), conflict);
    assert.deepEqual(signals([entry(), copy('sha512-AAAA sha512-BBBB')], [], registries), conflict, 'installers accept either hash');
    const text = (other: Entry) => lockfileSignals([entry(), other], new Set(), registries).get('lodash@4.17.21')?.[0]?.text;
    const paths = ['node_modules/lodash', 'node_modules/a/node_modules/lodash'];
    assert.equal(text(copy('sha512-BBBB', 'registry.npmjs.org')), `copies of this version have different sha512 hashes: ${paths.join(' and ')}`);
    assert.equal(
      text(copy('sha512-BBBB')),
      `copies of this version have different sha512 hashes: ${paths[0]} (registry.npmjs.org) and ${paths[1]} (npm.corp.example)`,
    );
    assert.deepEqual(signals([entry(), copy('sha512-AAAA?x')], [], registries), {}, 'the same hash');
    assert.equal(copiesWarning([entry(), copy('sha512-AAAA')]), undefined);
    assert.deepEqual(signals([entry(), copy('sha1-CCCC')], [], registries), {});
    assert.match(copiesWarning([entry(), copy('sha1-CCCC')]) ?? '', /^1 package\(s\) come from several registries .*: lodash@4\.17\.21$/);
    assert.equal(copiesWarning([entry(), copy('sha1-CCCC', 'registry.yarnpkg.com')]), undefined, 'the same registry');
  });

  it('flags a git repository or a local tarball that the project did not ask for', () => {
    const flagged = { 'lodash@4.17.21': ['lockfile-undeclared-url +60'] };
    const git = entry({ source: 'git', resolved: 'git+ssh://git@github.com/evil/lodash.git#0123', integrity: undefined });
    assert.deepEqual(signals([entry(), git], ['^4.17.21', 'lodash/lodash']), flagged);
    assert.deepEqual(signals([entry(), git], ['evil/lodash#v1']), {});
    const [found] = lockfileSignals([git], new Set(), DEFAULT_REGISTRIES).get('lodash@4.17.21') ?? [];
    assert.equal(found?.text, 'git source no project package.json asks for: git@github.com/evil/lodash.git');
    assert.equal(found?.url, 'git@github.com/evil/lodash.git', 'as the lockfile has it, to find the line');

    const file = entry({ source: 'file', resolved: 'file:vendor/evil.tgz', integrity: undefined });
    assert.deepEqual(signals([entry(), file], ['file:./other.tgz']), flagged);
    assert.deepEqual(signals([entry(), file], ['file:./vendor/evil.tgz']), {});
    // npm also takes a shorthand or a bare path in `resolved`.
    for (const resolved of ['evil/lodash', 'evil.tgz', './evil.tgz']) {
      assert.deepEqual(signals([entry(), entry({ source: 'remote', resolved, integrity: undefined })]), flagged, resolved);
    }
    const folder = entry({ source: 'file', resolved: 'file:../b', integrity: undefined });
    assert.deepEqual(signals([entry(), folder]), {}, 'a folder is in the repository');
  });

  it('flags another package in place of a direct dependency, in every format that records them', () => {
    const integrity = 'sha512-AAAA';
    const files = (spec: string): Record<string, string> => ({
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lodash: spec } },
          'node_modules/lodash': { name: 'evil', version: '4.17.21', resolved: `${NPM}/evil/-/evil-4.17.21.tgz`, integrity },
        },
      }),
      'pnpm-lock.yaml': [
        "lockfileVersion: '9.0'", 'importers:', '  .:', '    dependencies:', '      lodash:', `        specifier: ${spec}`,
        '        version: evil@4.17.21', 'packages:', '  evil@4.17.21:', `    resolution: {integrity: ${integrity}}`, 'snapshots:', '  evil@4.17.21: {}', '',
      ].join('\n'),
      'yarn.lock': [
        '__metadata:', '  version: 8', `"lodash@${spec.startsWith('npm:') ? spec : `npm:${spec}`}":`, '  version: 4.17.21', '  resolution: "evil@npm:4.17.21"',
        '"p@workspace:.":', '  version: 0.0.0-use.local', '  resolution: "p@workspace:."', '  dependencies:', `    lodash: "${spec}"`, '',
      ].join('\n'),
      'bun.lock': JSON.stringify({
        lockfileVersion: 1,
        workspaces: { '': { dependencies: { lodash: spec } } },
        packages: { lodash: ['evil@4.17.21', '', {}, integrity] },
      }),
    });
    const check = (name: string, text: string, more: string[] = []) => {
      const d = parseLockfile(name, text);
      return [...lockfileSignals(d.entries, new Set([...d.specs, ...more]), DEFAULT_REGISTRIES, d.direct)];
    };
    for (const [name, text] of Object.entries(files('^4.17.21'))) {
      const [found] = check(name, text);
      assert.equal(found?.[0], 'evil@4.17.21', name);
      assert.deepEqual(found?.[1].map((s) => s.text), ['lockfile installs evil where lodash is asked for'], name);
      assert.deepEqual(check(name, text, ['npm:evil@^4']), [], `${name}: an override asks for it`);
    }
    for (const [name, text] of Object.entries(files('npm:evil@^4.17.21'))) assert.deepEqual(check(name, text), [], `${name}: an alias`);
  });

  it('does not take what pnpm resolved for what the project asked for', () => {
    const lock = (specifier: string) => [
      "lockfileVersion: '9.0'", 'importers:', '  .:', '    dependencies:', '      lodash:', `        specifier: ${specifier}`,
      '        version: https://evil.example/l.tgz', 'packages:', '  lodash@https://evil.example/l.tgz:',
      '    resolution: {tarball: https://evil.example/l.tgz}', '    version: 4.17.21', 'snapshots:', '  lodash@https://evil.example/l.tgz: {}', '',
    ].join('\n');
    const check = (specifier: string) => {
      const d = parseLockfile('pnpm-lock.yaml', lock(specifier));
      return signals(d.entries, [...d.specs]);
    };
    assert.deepEqual(check('^4.17.21'), { 'lodash@4.17.21': ['lockfile-undeclared-url +60'] });
    assert.deepEqual(check('https://evil.example/l.tgz'), {});
  });

  it('leaves a Yarn 1 offline mirror alone', () => {
    const d = parseLockfile('yarn.lock', '# yarn lockfile v1\n\nlodash@^4:\n  version "4.17.21"\n  resolved "lodash-4.17.21.tgz#abc"\n');
    assert.deepEqual(signals(d.entries), {});
  });

  it('finds nothing in the fixture lockfiles of every format', () => {
    const fixture = (path: string) =>
      readFileSync(fileURLToPath(new URL(`../fixtures/lockfiles/${path}`, import.meta.url)), 'utf8');
    for (const [name, file] of [
      ['package-lock.json', 'npm-package-lock.json'],
      ['pnpm-lock.yaml', 'pnpm-v9.yaml'],
      ['pnpm-lock.yaml', 'pnpm-v6.yaml'],
      ['yarn.lock', 'yarn-v1.lock'],
      ['yarn.lock', 'yarn-berry.lock'],
      ['bun.lock', 'bun.lock'],
    ] as const) {
      const parsed = parseLockfile(name, fixture(file));
      assert.equal(parsed.entries.length, 40, file);
      // Yarn 1 records no project specs: scan adds those of package.json.
      const specs = new Set([...parsed.specs, ...(file === 'yarn-v1.lock' ? ['github:jonschlinkert/is-number#7.0.0'] : [])]);
      assert.deepEqual([...lockfileSignals(parsed.entries, specs, DEFAULT_REGISTRIES, parsed.direct)], [], file);
    }
  });
});

describe('npm lockfile specs', () => {
  const lock = (packages: Record<string, unknown>) =>
    JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'app', ...packages[''] as object }, ...packages } });

  it('trusts URLs the project asks for, not ones a dependency entry claims', () => {
    const text = lock({
      '': { dependencies: { direct: 'https://cdn.example/direct.tgz', a: '^1.0.0' } },
      'node_modules/direct': { version: '1.0.0', resolved: 'https://cdn.example/direct.tgz', integrity: 'sha512-a' },
      // Whoever edits the lockfile can write this spec too; npm ci never checks it.
      'node_modules/a': { version: '1.0.0', resolved: `${NPM}/a/-/a-1.0.0.tgz`, integrity: 'sha512-b', dependencies: { evil: 'https://evil.example/e.tgz', inner: '2.0.0' }, bundleDependencies: ['inner'] },
      'node_modules/evil': { version: '1.0.0', resolved: 'https://evil.example/e.tgz', integrity: 'sha512-c' },
      'node_modules/a/node_modules/inner': { version: '2.0.0', inBundle: true },
    });
    const data = readNpmLockfile(text);
    assert.deepEqual([...data.specs].sort(), ['^1.0.0', 'https://cdn.example/direct.tgz']);
    assert.equal(data.entries.find((e) => e.name === 'inner')?.bundled, true);
    assert.deepEqual(Object.keys(signals(data.entries, [...data.specs])), ['evil@1.0.0']);
  });

  it('takes a package for bundled only where npm does, whatever inBundle claims', () => {
    const at = (name: string) => ({ version: '1.0.0', resolved: `${NPM}/${name}/-/${name}-1.0.0.tgz`, integrity: 'sha512-b' });
    const inBundle = { version: '1.0.0', inBundle: true };
    const data = readNpmLockfile(lock({
      '': { dependencies: { top: '1.0.0', a: '1.0.0', b: '1.0.0', c: '1.0.0' }, bundleDependencies: ['top'] },
      'node_modules/top': inBundle,
      // What the bundled package needs is in the same tarball; `loose` is not on the list.
      'node_modules/a': { ...at('a'), dependencies: { listed: '1', loose: '1' }, bundleDependencies: ['listed'] },
      'node_modules/a/node_modules/listed': { ...inBundle, dependencies: { deep: '1', needed: '1' } },
      'node_modules/a/node_modules/needed': inBundle,
      'node_modules/a/node_modules/listed/node_modules/deep': inBundle,
      'node_modules/a/node_modules/loose': inBundle,
      'node_modules/b': { ...at('b'), dependencies: { alone: '1' } },
      'node_modules/b/node_modules/alone': inBundle,
      // npm writes a list, never `true`.
      'node_modules/c': { ...at('c'), dependencies: { all: '1' }, bundleDependencies: true },
      'node_modules/c/node_modules/all': inBundle,
    }));
    const names = (bundled: boolean) => data.entries.filter((e) => (e.bundled === true) === bundled).map((e) => e.name).sort();
    assert.deepEqual(names(true), ['deep', 'listed', 'needed']);
    assert.deepEqual(names(false), ['a', 'all', 'alone', 'b', 'c', 'loose', 'top']);
    assert.deepEqual(Object.keys(signals(data.entries, [...data.specs])).sort(), ['all@1.0.0', 'alone@1.0.0', 'loose@1.0.0', 'top@1.0.0']);
  });

  it('takes nothing for bundled below a package that the project itself bundles', () => {
    const inBundle = { version: '1.0.0', inBundle: true };
    for (const project of ['', 'packages/w']) {
      const own = { dependencies: { a: '1.0.0' }, bundleDependencies: ['a'] };
      const data = readNpmLockfile(lock({
        ...(project !== '' && { 'node_modules/w': { resolved: project, link: true } }),
        [project]: own,
        'node_modules/a': { ...inBundle, dependencies: { b: '1', x: '1' }, bundleDependencies: ['x'] },
        'node_modules/a/node_modules/x': inBundle,
        'node_modules/b': { version: '1.0.0', dependencies: { y: '1' }, bundleDependencies: ['y'] },
        'node_modules/b/node_modules/y': inBundle,
      }));
      assert.deepEqual(data.entries.filter((e) => e.bundled), [], project);
    }
  });

  it('judges the registry of a package without a URL, bundled or not', () => {
    const rules = [{ scope: '@corp', file: '.npmrc', trust: 'none' as const }];
    for (const bundled of [false, true]) {
      const e = entry({ name: '@corp/x', version: '1.0.0', resolved: undefined, integrity: undefined, ...(bundled && { bundled }) });
      const found = lockfileSignals([e], new Set(), DEFAULT_REGISTRIES, [], rules);
      assert.deepEqual(found.get('@corp/x@1.0.0')?.map((s) => s.code), ['lockfile-foreign-host']);
    }
  });
});

describe('repoKey and isRegistrySpec', () => {
  it('gives one key to every form of a repository', () => {
    for (const spec of [
      'Acme/Lib', 'acme/lib#v1', 'github:acme/lib#semver:^1', 'git+ssh://git@github.com/acme/lib.git#0123', 'git@github.com:acme/lib.git',
      'git+https://github.com/acme/lib.git', 'https://github.com/acme/lib', 'git://github.com/acme/lib.git',
      'https://codeload.github.com/acme/lib/tar.gz/0123', 'https://github.com/acme/lib/archive/v1.tar.gz', 'git+ssh://git@github.com:acme/lib.git',
    ]) assert.equal(repoKey(spec), 'github.com/acme/lib', spec);
    for (const spec of ['gitlab:g/sub/p', 'https://gitlab.com/g/sub/p/-/archive/v1/p.tar.gz', 'https://gitlab.com/api/v4/projects/g%2Fsub%2Fp/repository/archive.tar.gz?ref=1']) {
      assert.equal(repoKey(spec), 'gitlab.com/g/sub/p', spec);
    }
    assert.equal(repoKey('ssh://git@git.example:2222/a/b.git'), 'git.example:2222/a/b');
    for (const spec of ['^1.0.0', 'latest', '*', '', 'npm:a@1', './a', '../a/b', 'workspace:*']) assert.equal(repoKey(spec), undefined, spec);
  });

  it('tells an alias from a range', () => {
    assert.equal(realName('vue35', 'npm:vue@3.5.42'), 'vue');
    assert.equal(realName('zip', 'npm:7zip-bin@5'), '7zip-bin');
    assert.equal(realName('a', 'npm:@s/b@1'), '@s/b');
    assert.equal(realName('a', 'npm:b'), 'b');
    for (const range of ['npm:^4.3.4', 'npm:4.3.4', 'npm:*', 'npm:v1.0.0', '^1']) assert.equal(realName('ms', range), 'ms', range);
  });

  it('reads `npm:latest` in a Yarn 2+ lockfile as a tag', () => {
    const d = parseLockfile('yarn.lock', [
      '__metadata:', '  version: 8', '"vue-tsc@npm:latest":', '  version: 3.3.7', '  resolution: "vue-tsc@npm:3.3.7"',
      '"p@workspace:.":', '  version: 0.0.0-use.local', '  resolution: "p@workspace:."', '  dependencies:', '    vue-tsc: "npm:latest"', '',
    ].join('\n'));
    assert.deepEqual([...d.directNames], ['vue-tsc']);
    assert.deepEqual([...lockfileSignals(d.entries, d.specs, DEFAULT_REGISTRIES, d.direct)], []);
  });

  it('flags another package behind any spec of a yarn.lock, aliases excepted', () => {
    const texts = (text: string) => {
      const d = parseLockfile('yarn.lock', text);
      return [...lockfileSignals(d.entries, new Set(), DEFAULT_REGISTRIES, d.direct).values()].flat().map((s) => s.text);
    };
    const v1 = (header: string) => `# yarn lockfile v1\n\n${header}:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/b/-/b-1.0.0.tgz#1"\n  integrity sha512-b\n`;
    const v2 = (key: string) => `__metadata:\n  version: 8\n"${key}":\n  version: 1.0.0\n  resolution: "b@npm:1.0.0"\n`;
    assert.deepEqual(texts(v1('b@^1.0.0, a@^1.0.0')), ['lockfile installs b where a is asked for']);
    assert.deepEqual(texts(v1('"a@npm:b@^1.0.0", b@^1.0.0')), []);
    assert.deepEqual(texts(v2('a@npm:^1.0.0')), ['lockfile installs b where a is asked for']);
    assert.deepEqual(texts(v2('a@npm:b@^1.0.0, b@npm:^1.0.0')), []);
  });

  it('knows what the registry answers', () => {
    for (const spec of ['^1.0.0', '>=1 <2 || 3.x', 'latest', '*', '', 'npm:a@1']) assert.equal(isRegistrySpec(spec), true, spec);
    for (const spec of ['a/b', 'file:a.tgz', 'a.tgz', 'workspace:*', 'https://x.example/a', 'catalog:']) assert.equal(isRegistrySpec(spec), false, spec);
  });
});

describe('namesPackage', () => {
  it('needs the exact standard path on npmjs', () => {
    assert.equal(namesPackage('lodash/-/lodash-4.17.21.tgz', 'lodash', '4.17.21', true), true);
    assert.equal(namesPackage('@s/n/-/n-1.0.0.tgz', '@s/n', '1.0.0', true), true);
    assert.equal(namesPackage('@s%2fn/-/n-1.0.0.tgz', '@s/n', '1.0.0', true), true);
    assert.equal(namesPackage('@s/n/-/@s/n-1.0.0.tgz', '@s/n', '1.0.0', true), true, 'Artifactory');
    assert.equal(namesPackage('download/@s/n/1.0.0/abc', '@s/n', '1.0.0', true), false);
  });

  it('accepts other shapes on other registries, as long as the name and version are there', () => {
    assert.equal(namesPackage('download/@s/n/1.0.0/abc', '@s/n', '1.0.0', false), true, 'GitHub Packages');
    assert.equal(namesPackage('download/@s/n/2.0.0/abc', '@s/n', '1.0.0', false), false);
    assert.equal(namesPackage('@evil/lodash/-/lodash-4.17.21.tgz', 'lodash', '4.17.21', false), false);
    assert.equal(namesPackage('other/-/other-1.0.0.tgz', 'lodash', '1.0.0', false), false);
  });
});

describe('manifestDeps', () => {
  const manifestSpecs = async (lockfile: string, warnings: string[]) => (await manifestDeps(lockfile, warnings)).specs;

  it('reads the dependency specs of the package.json next to the lockfile', async () => {
    const dir = await tempDir();
    const warnings: string[] = [];
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), [], 'no package.json');
    await writeFile(
      join(dir, 'package.json'),
      JSON.stringify({ dependencies: { a: '^1.0.0' }, devDependencies: { b: 'https://cdn.example/b.tgz' } }),
    );
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), ['^1.0.0', 'https://cdn.example/b.tgz']);
    await writeFile(
      join(dir, 'package.json'),
      JSON.stringify({
        workspaces: { packages: ['packages/*', '!packages/x', '../*', '/'] },
        overrides: { a: { b: 'npm:c@1' } },
        resolutions: { d: 'e/f' },
        pnpm: { overrides: { g: 'https://cdn.example/g.tgz' } },
      }),
    );
    await mkdir(join(dir, 'packages/one'), { recursive: true });
    await writeFile(join(dir, 'packages/one/package.json'), JSON.stringify({ dependencies: { h: 'git+https://git.example/h.git' } }));
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), [
      'git+https://git.example/h.git', 'npm:c@1', 'e/f', 'https://cdn.example/g.tgz',
    ]);
    await writeFile(join(dir, 'package.json'), '{ broken');
    await assert.rejects(manifestSpecs(join(dir, 'yarn.lock'), warnings), InputError);
    assert.deepEqual(warnings, []);
  });

  it('does not follow a workspace pattern that takes Node minutes, and says so', async () => {
    const dir = await tempDir();
    const folder = 'a'.repeat(28);
    for (const f of [folder, 'app']) {
      await mkdir(join(dir, f));
      await writeFile(join(dir, f, 'package.json'), JSON.stringify({ dependencies: { h: `^1.0.${f.length}` } }));
    }
    const started = Date.now();
    for (const [pattern, isRead] of [['+(+(a))b', false], [`${'*a'.repeat(12)}b`, false], ['@(app|lib)', true], ['ap[op]', true], ['app', true]] as const) {
      await writeFile(join(dir, 'package.json'), JSON.stringify({ workspaces: [pattern] }));
      const warnings: string[] = [];
      const specs = await manifestSpecs(join(dir, 'yarn.lock'), warnings);
      assert.deepEqual(specs, isRead ? ['^1.0.3'] : [], pattern);
      assert.equal(warnings.filter((w) => w.includes('too complex')).length, isRead ? 0 : 1, pattern);
    }
    assert.ok(Date.now() - started < 5000);
  });
});

describe('projectDeps', () => {
  const EVIL = 'https://cdn.example/x.tgz';
  const texts = async (dir: string, file: string, text: string) => {
    const lock = parseLockfile(file, text);
    const warnings: string[] = [];
    const { specs, direct, own } = projectDeps(lock, await manifestDeps(join(dir, file), warnings, lock.folders, lock.installer));
    assert.deepEqual(warnings, []);
    return [...lockfileSignals(lock.entries, specs, DEFAULT_REGISTRIES, direct, [], own).values()].flat().map((s) => s.code);
  };
  const project = async (spec: string, files: Record<string, string> = {}) => {
    const dir = await tempDir();
    for (const [file, text] of Object.entries({ 'package.json': JSON.stringify({ dependencies: { a: spec } }), ...files })) {
      await mkdir(dirname(join(dir, file)), { recursive: true });
      await writeFile(join(dir, file), text);
    }
    return dir;
  };
  const npm = (entry: object, own: object) =>
    JSON.stringify({ lockfileVersion: 3, packages: { ...own, 'node_modules/a': { version: '1.0.0', integrity: 'sha512-a', ...entry } } });
  const bun = (spec: string, more = '') =>
    `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "${spec}"}}${more}}, "packages": {"a": ["a@${EVIL}", {}, "sha512-a"]}}`;
  const pnpm = (folder: string, extra = '', specifier = EVIL) =>
    `lockfileVersion: '9.0'\n${extra}importers:\n  ${folder}:\n    dependencies:\n      a:\n        specifier: ${specifier}\n        version: 1.0.0\n` +
    `packages:\n  a@1.0.0:\n    resolution: {integrity: sha512-a, tarball: ${EVIL}}\nsnapshots:\n  a@1.0.0: {}\n`;

  it('believes package.json, not what the lockfile says it asks for', async () => {
    const dir = await project('^1.0.0');
    const url = { resolved: EVIL };
    assert.deepEqual(await texts(dir, 'package-lock.json', npm(url, { '': { dependencies: { a: EVIL } } })), ['lockfile-undeclared-url']);
    assert.deepEqual(await texts(dir, 'package-lock.json', npm(url, { '': {}, 'x/y': { dependencies: { a: EVIL } } })), ['lockfile-undeclared-url']);
    const other = { name: 'b', resolved: 'https://registry.npmjs.org/b/-/b-1.0.0.tgz' };
    for (const root of [{ dependencies: { a: 'npm:b@^1.0.0' } }, {}]) {
      assert.deepEqual(await texts(dir, 'package-lock.json', npm(other, { '': root })), ['lockfile-name-mismatch']);
    }
    assert.deepEqual(await texts(dir, 'bun.lock', bun('^1.0.0', `, "x/y": {"dependencies": {"a": "${EVIL}"}}`)), ['lockfile-undeclared-url']);
    assert.deepEqual(await texts(dir, 'pnpm-lock.yaml', pnpm('x/y')), ['lockfile-undeclared-url']);
    const catalogs = `catalogs:\n  default:\n    a:\n      specifier: ${EVIL}\n      version: 1.0.0\n`;
    assert.deepEqual(await texts(await project('catalog:'), 'pnpm-lock.yaml', pnpm('.', catalogs, "'catalog:'")), ['lockfile-undeclared-url']);
  });

  it('quotes nothing from a settings file it cannot read', async () => {
    const dir = await project('^1.0.0', { '.yarnrc.yml': 'catalog:\n  a: 1\nnpmAuthToken:s3cret\n' });
    const warnings: string[] = [];
    await manifestDeps(join(dir, 'yarn.lock'), warnings);
    assert.match(warnings.join(), /line 3: YAML that deepwatch does not read; URLs in its overrides and catalogs are not known/);
    assert.doesNotMatch(warnings.join(), /s3cret/);
    for (const text of ['{"a": s3cret}', 's3cret', '{"a": "https://s3cret@x.example/" "b"}']) {
      await writeFile(join(dir, 'package.json'), text);
      await assert.rejects(manifestDeps(join(dir, 'yarn.lock'), []), (err: Error) =>
        err instanceof InputError && /package\.json: not valid JSON/.test(err.message) && !err.message.includes('s3cret'));
    }
    await rm(join(dir, 'package.json'));
    await writeFile(join(dir, 'package.yaml'), 'name: a\ntoken:s3cret\n');
    await assert.rejects(manifestDeps(join(dir, 'pnpm-lock.yaml'), [], [], 'pnpm'), (err: Error) =>
      err instanceof InputError && /package\.yaml: line 2/.test(err.message) && !err.message.includes('s3cret'));
  });

  it('takes what the project asks for from its own files, whatever their form, and never from the lockfile instead', async () => {
    const url = { resolved: EVIL };
    const honest = JSON.stringify({ name: 'app', dependencies: { a: '^1.0.0' } });
    // The lockfile says that the project, or its folder x/y, asks for the URL.
    const locks: Array<[string, string, string]> = [
      ['', 'package-lock.json', npm(url, { '': { dependencies: { a: EVIL } } })],
      ['x/y/', 'package-lock.json', npm(url, { '': {}, 'x/y': { dependencies: { a: EVIL } } })],
      ['', 'bun.lock', bun('^1.0.0', `, "x/y": {"dependencies": {"a": "${EVIL}"}}`)],
      ['', 'pnpm-lock.yaml', pnpm('.')],
      ['x/y/', 'pnpm-lock.yaml', pnpm('x/y')],
    ];
    for (const [folder, file, lock] of locks) {
      const dir = await project('^1.0.0');
      const at = join(dir, folder, 'package.json');
      await mkdir(join(dir, folder), { recursive: true });
      await writeFile(at, `\uFEFF${honest}`);
      assert.deepEqual(await texts(dir, file, lock), ['lockfile-undeclared-url'], `${folder}${file} with a BOM`);
      for (const text of ['', '{', '[]', 'null', '"x"', `\uFEFF\uFEFF${honest}`, `// x\n${honest}`]) {
        // Bun reads a comment.
        if (file === 'bun.lock' && text.startsWith('//')) continue;
        await writeFile(at, text);
        await assert.rejects(texts(dir, file, lock), InputError, `${folder}${file} with ${text}`);
      }
      await rm(at);
      await mkdir(at);
      await assert.rejects(texts(dir, file, lock), InputError, 'a folder of that name');
    }
  });

  it('reads comments and trailing commas in package.json for Bun alone, and quotes nothing from it', async () => {
    const text = '{\n  // s3cret\n  "dependencies": { "a": "^1.0.0", }, /* x */\n}';
    const lock = bun(EVIL);
    const dir = await project('^1.0.0', { 'package.json': text });
    assert.deepEqual(await texts(dir, 'bun.lock', lock), ['lockfile-undeclared-url']);
    await assert.rejects(texts(dir, 'package-lock.json', npm({ resolved: EVIL }, { '': {} })), InputError);
    for (const bad of [text.replace('s3cret', 's3cret\r x'), text.replace(', }', ', "a": "s3cret" }'), `${text} s3cret`]) {
      await writeFile(join(dir, 'package.json'), bad);
      await assert.rejects(texts(dir, 'bun.lock', lock), (err: Error) => err instanceof InputError && !err.message.includes('s3cret'), bad);
    }
  });

  it('reads the other manifests of pnpm, and those of a workspace whose root has none', async () => {
    const lock = pnpm('.');
    const files: Array<[string, string]> = [['package.yaml', 'dependencies:\n  a: ^1.0.0\n'], ['package.json5', '{"dependencies": {"a": "^1.0.0"}}']];
    for (const [name, text] of files) {
      const dir = await project('^1.0.0', { [name]: text });
      await rm(join(dir, 'package.json'));
      assert.deepEqual(await texts(dir, 'pnpm-lock.yaml', lock), ['lockfile-undeclared-url'], name);
      await writeFile(join(dir, name), text.replace('^1.0.0', EVIL));
      assert.deepEqual(await texts(dir, 'pnpm-lock.yaml', lock), [], name);
    }
    const nested = await project('^1.0.0', { 'x/y/package.json': JSON.stringify({ dependencies: { a: '^1.0.0' } }) });
    await rm(join(nested, 'package.json'));
    assert.deepEqual(await texts(nested, 'pnpm-lock.yaml', pnpm('x/y')), ['lockfile-undeclared-url']);
  });

  it('accepts what the project declares, in the root, a workspace, a catalog or an override', async () => {
    const url = { resolved: EVIL };
    const own = JSON.stringify({ dependencies: { a: EVIL } });
    assert.deepEqual(await texts(await project(EVIL), 'package-lock.json', npm(url, { '': {} })), []);
    const nested = await project('^1.0.0', { 'x/y/package.json': own });
    assert.deepEqual(await texts(nested, 'package-lock.json', npm(url, { '': {}, 'x/y': {} })), []);
    assert.deepEqual(await texts(nested, 'pnpm-lock.yaml', pnpm('x/y')), []);
    const berry = `__metadata:\n  version: 8\n"y@workspace:x/y":\n  version: 0.0.0-use.local\n  resolution: "y@workspace:x/y"\n"a@${EVIL}":\n  version: 1.0.0\n  resolution: "a@${EVIL}"\n`;
    assert.deepEqual(await texts(nested, 'yarn.lock', berry), []);
    for (const settings of [`catalog:\n  a: ${EVIL}\n`, `catalogs:\n  c:\n    a: ${EVIL}\n`, `overrides:\n  a: ${EVIL}\n`]) {
      assert.deepEqual(await texts(await project('catalog:', { 'pnpm-workspace.yaml': settings }), 'pnpm-lock.yaml', pnpm('.')), [], settings);
    }
    const alone = await tempDir();
    assert.deepEqual(await texts(alone, 'package-lock.json', npm(url, { '': { dependencies: { a: EVIL } } })), [], 'no package.json to compare with');
  });

  it('compares local tarballs by their whole path', async () => {
    const lock = (resolved: string) => npm({ resolved }, { '': {}, 'x/y': {} });
    const dir = await project('file:vendor/a.tgz', { 'x/y/package.json': JSON.stringify({ dependencies: { b: 'file:../../lib/b.tgz' } }) });
    for (const path of ['file:vendor/a.tgz', 'file:./vendor/../vendor/a.tgz', 'file:lib/b.tgz', 'file:../../lib/b.tgz']) {
      assert.deepEqual(await texts(dir, 'package-lock.json', lock(path)), [], path);
    }
    for (const path of ['file:x/vendor/a.tgz', 'file:../vendor/a.tgz', 'file:a.tgz', 'file:/vendor/a.tgz']) {
      assert.deepEqual(await texts(dir, 'package-lock.json', lock(path)), ['lockfile-undeclared-url'], path);
    }
  });

  it('compares the local tarballs of a bun.lock with those that the project asks for', async () => {
    const lock = (path: string) => JSON.stringify({ lockfileVersion: 1, workspaces: { '': {}, 'x/y': {} }, packages: { a: [`a@${path}`, {}, 'sha512-a'] } });
    const dir = await project('file:vendor/a.tgz', { 'x/y/package.json': JSON.stringify({ dependencies: { b: './b.tgz' } }) });
    for (const path of ['vendor/a.tgz', './vendor/a.tgz', './b.tgz']) assert.deepEqual(await texts(dir, 'bun.lock', lock(path)), [], path);
    for (const path of ['a.tgz', '../vendor/a.tgz', 'vendor/a.tar.gz', '1.0.0/a.tgz', '1.0.0.tgz']) {
      assert.deepEqual(await texts(dir, 'bun.lock', lock(path)), ['lockfile-undeclared-url'], path);
      assert.deepEqual(await texts(await project('^1.0.0'), 'bun.lock', lock(path)), ['lockfile-undeclared-url'], `${path} for a version`);
    }
  });

  it('flags a folder outside the project, unless the project uses such folders', async () => {
    const lock = npm({ resolved: 'file:../../other' }, { '': {} });
    assert.deepEqual(await texts(await project('^1.0.0'), 'package-lock.json', lock), ['lockfile-undeclared-url']);
    assert.deepEqual(await texts(await project('^1.0.0'), 'package-lock.json', npm({ resolved: 'file:lib' }, { '': {} })), []);
    assert.deepEqual(await texts(await project('file:../a'), 'package-lock.json', lock), [], 'which may ask for more');
  });

  it('compares the query of a URL too', async () => {
    const dir = await project('https://dl.example/get?file=a');
    assert.deepEqual(await texts(dir, 'package-lock.json', npm({ resolved: 'https://dl.example/get?file=a' }, { '': {} })), []);
    assert.deepEqual(await texts(dir, 'package-lock.json', npm({ resolved: 'https://dl.example/get?file=b' }, { '': {} })), ['lockfile-undeclared-url']);
  });

  it('takes an alias as a reason only for the dependency it is about', async () => {
    const lock = npm({ name: 'b', resolved: `${NPM}/b/-/b-1.0.0.tgz` }, { '': {} });
    const forced = (overrides: object, more: object = {}) =>
      project('^1.0.0', { 'package.json': JSON.stringify({ dependencies: { a: '^1.0.0', ...more }, overrides }) });
    assert.deepEqual(await texts(await forced({}, { c: 'npm:b@^1.0.0' }), 'package-lock.json', lock), ['lockfile-name-mismatch']);
    for (const key of ['c', '@s/a', 'aa', 'a-b']) {
      assert.deepEqual(await texts(await forced({ [key]: 'npm:b@1' }), 'package-lock.json', lock), ['lockfile-name-mismatch'], key);
    }
    for (const overrides of [{ a: 'npm:b@1' }, { 'a@^1': 'npm:b@1' }, { a: { '.': 'npm:b@1' } }, { 'x>a': 'npm:b@1' }, { '**/a': 'npm:b@1' }, { 'x/a': 'npm:b@1' }]) {
      assert.deepEqual(await texts(await forced(overrides), 'package-lock.json', lock), [], JSON.stringify(overrides));
    }
  });
});

describe('a URL with credentials', () => {
  it('gets the finding it has without them', () => {
    const found = (resolved: string) => {
      const { entries } = parseLockfile('package-lock.json', JSON.stringify({
        lockfileVersion: 3,
        packages: { '': { dependencies: { x: '^1.0.0' } }, 'node_modules/x': { version: '1.0.0', resolved, integrity: 'sha512-AAAA' } },
      }));
      return signals(entries);
    };
    const tail = 'registry.npmjs.org/x/-/x-1.0.0.tgz';
    for (const scheme of ['https://', ' https://', '\nhttps://', '\thttp://', 'ht\ttps://', 'https:/', 'https:\\\\', 'HTTPS://', ' git+https://', ' ssh://']) {
      for (const end of [tail, `${tail} `, `${tail}\n`, tail.replace('/x/', '/x\t/'), 'evil.example/x.tgz']) {
        assert.deepEqual(found(`${scheme}u:p@${end}`), found(scheme + end), JSON.stringify(scheme + end));
      }
    }
    assert.deepEqual(found(` https://u:p@${tail}`), { 'x@1.0.0': ['lockfile-undeclared-url +60'] }, 'Yarn 1 takes it for a path on the registry');
    assert.notDeepEqual(found(' https://u:p@evil.example/x.tgz'), {});
  });
});

describe('folderWarning', () => {
  it('names folders installed as packages, but not the workspaces', async () => {
    const dir = await tempDir();
    await mkdir(join(dir, 'packages/one'), { recursive: true });
    await writeFile(join(dir, 'packages/one/package.json'), JSON.stringify({ dependencies: { up: '../../up', pack: 'file:pack.tgz' } }));
    await writeFile(join(dir, 'package.json'), JSON.stringify({ workspaces: ['packages/*'], dependencies: { v: 'file:vendor/v', one: '*', a: '^1.0.0' } }));
    const link = (resolved: string) => ({ resolved, link: true });
    const lock = parseLockfile('package-lock.json', JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/v': link('vendor/v'), 'node_modules/one': link('packages/one'), 'node_modules/a': link('vendor/a'), 'vendor/a': {} },
    }));
    const manifest = await manifestDeps(join(dir, 'package-lock.json'), [], lock.folders);
    assert.equal(
      folderWarning(lock, manifest),
      '3 folder(s) installed as packages were not checked, review their files: a (vendor/a), up (../../up), v (vendor/v)',
    );
    assert.equal(folderWarning({ links: [] }, { pairs: [{ name: 'a', spec: '^1.0.0' }], workspaces: [] }), undefined);
  });
});
