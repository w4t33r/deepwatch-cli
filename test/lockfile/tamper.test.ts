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
  allowedRegistries,
  DEFAULT_REGISTRIES,
  lockfileSignals,
  folderWarning,
  manifestDeps,
  projectDeps,
  namesPackage,
  npmrcRegistries,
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
    assert.deepEqual(signals([entry(), { ...bare, bundled: true }]), {});
  });

  it('checks every copy, not only the first one', () => {
    const clean = entry();
    const tampered = entry({ path: 'node_modules/a/node_modules/lodash', resolved: `${NPM}/@evil/lodash/-/lodash-4.17.21.tgz` });
    assert.deepEqual(signals([clean, tampered]), { 'lodash@4.17.21': ['lockfile-url-mismatch +60'] });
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
      'node_modules/a': { version: '1.0.0', resolved: `${NPM}/a/-/a-1.0.0.tgz`, integrity: 'sha512-b', dependencies: { evil: 'https://evil.example/e.tgz' } },
      'node_modules/evil': { version: '1.0.0', resolved: 'https://evil.example/e.tgz', integrity: 'sha512-c' },
      'node_modules/a/node_modules/inner': { version: '2.0.0', inBundle: true },
    });
    const data = readNpmLockfile(text);
    assert.deepEqual([...data.specs].sort(), ['^1.0.0', 'https://cdn.example/direct.tgz']);
    assert.equal(data.entries.find((e) => e.name === 'inner')?.bundled, true);
    assert.deepEqual(Object.keys(signals(data.entries, [...data.specs])), ['evil@1.0.0']);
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

describe('npmrcRegistries', () => {
  it('reads registry and @scope:registry, expanding ${VAR} like npm', () => {
    const text = [
      '; a comment',
      '# another',
      'registry=https://npm.internal.example/',
      '@acme:registry = "https://npm.pkg.github.com"',
      '//npm.pkg.github.com/:_authToken=${TOKEN}',
      'registry=${MIRROR}/npm/',
      'registry=${MISSING}',
      'registry=${OPTIONAL?}',
    ].join('\n');
    assert.deepEqual(npmrcRegistries(text, { MIRROR: 'https://mirror.example' }), {
      urls: ['https://npm.internal.example/', 'https://npm.pkg.github.com', 'https://mirror.example/npm/'],
      problems: ['line 7: registry uses ${MISSING}, which is not set; ignored'],
      scopes: [{ scope: '@acme', url: 'https://npm.pkg.github.com' }],
    });
  });
});

describe('allowedRegistries', () => {
  it('adds the .npmrc next to the lockfile, the user config, the environment and --registry', async () => {
    const dir = await tempDir();
    await writeFile(join(dir, '.npmrc'), 'registry=https://project.example/npm\nregistry=not a url\n');
    const user = join(dir, 'user.npmrc');
    await writeFile(user, '@acme:registry=https://npm.pkg.github.com/\n');
    const got = await allowedRegistries(join(dir, 'package-lock.json'), ['https://flag.example'], {
      npm_config_registry: 'https://env.example/',
      npm_config_userconfig: user,
    });
    assert.deepEqual(got.registries, [
      ...DEFAULT_REGISTRIES,
      'https://flag.example/',
      'https://env.example/',
      'https://npm.pkg.github.com/',
      'https://project.example/npm/',
    ]);
    assert.equal(got.warnings[0], `${join(dir, '.npmrc')}: a registry is not an http(s) URL; ignored`);
    assert.match(got.warnings[1] ?? '', /only because a file of the project names it: https:\/\/project\.example\/\.\.\. \(\.npmrc\);/);
    assert.equal(got.warnings.length, 2);
    assert.deepEqual(got.privateScopes, ['@acme']);
  });

  it('reads .yarnrc.yml for a yarn.lock, and warns about registries only the project names', async () => {
    const dir = await tempDir();
    const yarnrc = (text: string) => writeFile(join(dir, '.yarnrc.yml'), text);
    const read = (file: string, extra: string[] = [], env = {}) => allowedRegistries(join(dir, file), extra, env);
    await yarnrc("npmRegistryServer: 'https://${HOST:-a.example}'\nnpmScopes:\n  jsr:\n    npmRegistryServer: 'https://npm.jsr.io'\n");
    const got = await read('yarn.lock');
    assert.deepEqual(got.registries, [...DEFAULT_REGISTRIES, 'https://a.example/', 'https://npm.jsr.io/']);
    assert.deepEqual(got.privateScopes, ['@jsr']);
    assert.equal(got.warnings.length, 1);
    assert.match(got.warnings[0] ?? '', /names it: one set by a variable \(\.yarnrc\.yml\), https:\/\/npm\.jsr\.io\/ \(\.yarnrc\.yml\);/);
    assert.deepEqual((await read('yarn.lock', ['https://a.example', 'https://npm.jsr.io/'])).warnings, [], 'confirmed');
    const secret = await read('yarn.lock', ['https://npm.jsr.io'], { HOST: 'secret.example' });
    assert.deepEqual(secret.registries, [...DEFAULT_REGISTRIES, 'https://npm.jsr.io/', 'https://secret.example/']);
    assert.match(secret.warnings.join(), /names it: one set by a variable \(\.yarnrc\.yml\);/);
    for (const url of ['https://r.example/s3cret/npm/', 'https://u:s3cret@r.example/', '//u:s3cret@r.example/']) {
      await writeFile(join(dir, '.npmrc'), `registry=${url}\n`);
      const { warnings } = await read('package-lock.json');
      assert.equal(warnings.length, 1);
      assert.doesNotMatch(warnings.join(), /s3cret/);
    }
    await writeFile(join(dir, '.npmrc'), '');
    assert.deepEqual(await read('package-lock.json'), { registries: DEFAULT_REGISTRIES, privateScopes: [], privateDefault: false, warnings: [] }, 'npm does not read it');
    await yarnrc("npmRegistryServer: 'https://registry.npmjs.org'\n");
    assert.deepEqual((await read('yarn.lock')).warnings, []);
    for (const [text, warning] of [["npmRegistryServer: '${NONE}'", /uses \$\{NONE\}, which is not set/], ['npmRegistryServer: *a', /its registries are not trusted/]] as const) {
      await yarnrc(text);
      const bad = await read('yarn.lock');
      assert.deepEqual(bad.registries, DEFAULT_REGISTRIES);
      assert.match(bad.warnings.join(), warning);
    }
  });

  it('keeps lockfile-http for a registry that .yarnrc.yml names, and quotes nothing from the file', async () => {
    const dir = await tempDir();
    const file = join(dir, 'yarn.lock');
    await writeFile(join(dir, '.yarnrc.yml'), "npmRegistryServer: 'http://r.example'\n");
    const codes = async (extra: string[]) => {
      const { registries } = await allowedRegistries(file, extra, {});
      const signals = lockfileSignals([entry({ resolved: 'http://r.example/lodash/-/lodash-4.17.21.tgz' })], new Set(), registries);
      return [...signals.values()].flat().map((s) => s.code);
    };
    assert.deepEqual(await codes([]), ['lockfile-http']);
    assert.deepEqual(await codes(['http://r.example']), [], 'confirmed');
    for (const line of ['npmAuthToken:s3cret', 'npmAuthToken: "a" s3cret', 'npmAuthToken: |s3cret']) {
      await writeFile(join(dir, '.yarnrc.yml'), `npmRegistryServer: 'https://r.example'\n${line}\n`);
      const { registries, warnings } = await allowedRegistries(file, [], {});
      assert.deepEqual(registries, DEFAULT_REGISTRIES);
      assert.match(warnings.join(), /line 2: YAML that deepwatch does not read; its registries are not trusted/);
      assert.doesNotMatch(warnings.join(), /s3cret/);
    }
  });

  it('never prints the value of a variable', async () => {
    const dir = await tempDir();
    const env = { TOK: 's3cret', npm_config_userconfig: join(dir, 'user.npmrc') };
    const values = ['https://host.example/${TOK}/npm/', 'https://${TOK}.example/', 'https://host.example/?t=${TOK}', 'https://u:${TOK}@host.example/', 'ftp://host.example/${TOK}', '${TOK}'];
    for (const value of values) {
      await writeFile(join(dir, '.npmrc'), `@a:registry=${value}\n`);
      await writeFile(join(dir, 'user.npmrc'), `registry=${value}\n`);
      await writeFile(join(dir, '.yarnrc.yml'), `npmRegistryServer: '${value}'\n`);
      const { warnings } = await allowedRegistries(join(dir, 'yarn.lock'), [], env);
      assert.doesNotMatch(warnings.join('\n'), /s3cret/i, value);
      await writeFile(join(dir, 'user.npmrc'), '');
      const own = await allowedRegistries(join(dir, 'yarn.lock'), [], env);
      assert.ok(own.warnings.length > 0, value);
      assert.doesNotMatch(own.warnings.join('\n'), /s3cret/i, value);
    }
  });

  it('warns about an .npmrc it cannot read, and rejects a bad --registry', async () => {
    const dir = await tempDir();
    await mkdir(join(dir, '.npmrc'));
    const got = await allowedRegistries(join(dir, 'yarn.lock'), [], {});
    assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
    assert.match(got.warnings[0] ?? '', /cannot read .*\.npmrc: .*its registries are not trusted/);
    await assert.rejects(allowedRegistries(join(dir, 'yarn.lock'), ['ftp://x'], {}), InputError);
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
    assert.deepEqual(await manifestSpecs(join(dir, 'yarn.lock'), warnings), []);
    assert.equal(warnings.length, 1);
  });
});

describe('projectDeps', () => {
  const EVIL = 'https://cdn.example/x.tgz';
  const texts = async (dir: string, file: string, text: string) => {
    const lock = parseLockfile(file, text);
    const warnings: string[] = [];
    const { specs, direct } = projectDeps(lock, await manifestDeps(join(dir, file), warnings, lock.folders));
    assert.deepEqual(warnings, []);
    return [...lockfileSignals(lock.entries, specs, DEFAULT_REGISTRIES, direct).values()].flat().map((s) => s.code);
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
      const said: string[] = [];
      await manifestDeps(join(dir, 'yarn.lock'), said);
      assert.match(said.join(), /package\.json: not valid JSON/);
      assert.doesNotMatch(said.join(), /s3cret/);
    }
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
