import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Installer } from '../../src/lockfile/index.ts';
import { pnpmConfig, pnpmConfigFolders } from '../../src/lockfile/pnpm-user.ts';
import { allowedRegistries, npmrcSettings, yarnrcRegistries } from '../../src/lockfile/registries.ts';
import { DEFAULT_REGISTRIES, lockfileSignals } from '../../src/lockfile/tamper.ts';
import type { Env } from '../../src/types.ts';
import { NO_SETTINGS } from '../helpers/env.ts';

const E = 'https://npm.corp.test';
const GITHUB = 'https://npm.pkg.github.com';
const LOCKS: Record<Installer, string> = {
  npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml', yarn1: 'yarn.lock', yarn: 'yarn.lock', bun: 'bun.lock',
};

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
async function folder(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-registries-'));
  dirs.push(dir);
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), text);
  }
  return dir;
}
/** HOME is elsewhere, so that no test sees the developer's settings. */
const read = (dir: string, installer: Installer, extra: string[] = [], env: Env = {}, folders: string[] = []) =>
  allowedRegistries(join(dir, LOCKS[installer]), { installer, folders }, extra, { ...NO_SETTINGS, HOME: join(dir, 'home'), ...env });
const config = async (files: Record<string, string>, installer: Installer, extra: string[] = [], env: Env = {}) =>
  read(await folder(files), installer, extra, env);

describe('npmrcSettings', () => {
  const short = (text: string, env = {}) => npmrcSettings(text, env).settings.map((s) => `${s.setting} ${s.url ?? s.problem}`);

  it('reads registry and @scope:registry, expanding ${VAR} like npm', () => {
    const text = [
      '; a comment', '# another', 'registry=https://a.test/', '@Acme:registry = "https://b.test"',
      '//b.test/:_authToken=${TOKEN}', 'registry=${MIRROR}/npm/', 'registry=${MISSING}', 'registry=${OPTIONAL?}', 'registry=',
    ].join('\n');
    assert.deepEqual(short(text, { MIRROR: 'https://m.test' }), [
      'registry https://a.test/', '@acme:registry https://b.test', 'registry https://m.test/npm/', 'registry uses ${MISSING}, which is not set',
    ]);
  });

  it('reads the spellings that npm accepts', () => {
    for (const line of [
      '"registry"=https://a.test/', "'registry' = 'https://a.test/'", 'registry = https://a.test/ ; mine', 'registry=https://a.test/ # mine',
      '\ufeffregistry=https://a.test/', '[section]\nregistry=https://a.test/', 'regis${X}=https://a.test/', '"\\u0072egistry"="https:\\u002f/a.test/"',
      'registry[]=https://a.test/', 'x=1\rregistry=https://a.test/',
    ]) {
      assert.deepEqual(short(line, { X: 'try' }), ['registry https://a.test/'], line);
    }
  });
});

describe('yarnrcRegistries', () => {
  it('reads the server for all and for a scope, expanding variables like Yarn', () => {
    const got = yarnrcRegistries("npmRegistryServer: 'https://${HOST:-a.test}'\nnpmScopes:\n  Corp:\n    npmRegistryServer: '${NONE}'\n", {});
    assert.deepEqual(got.map((s) => [s.scope, s.url, s.problem]), [
      [undefined, 'https://a.test', undefined], ['@corp', undefined, 'uses ${NONE}, which is not set'],
    ]);
  });

  it('refuses a file that it cannot read, and quotes nothing from it', () => {
    for (const line of ['npmAuthToken:s3cret', 'npmAuthToken: "a" s3cret', 'npmAuthToken: |s3cret', 'x: &a s3cret']) {
      assert.throws(
        () => yarnrcRegistries(`npmRegistryServer: '${E}'\n${line}\n`, {}),
        (err: Error) => err instanceof InputError && /line 2: .*cannot tell where the packages come from/.test(err.message) && !err.message.includes('s3cret'),
      );
    }
    assert.deepEqual(yarnrcRegistries('x: &a 1\n', {}), [], 'names no registry');
  });
});

describe('allowedRegistries', () => {
  /** Each way to name a registry for every package, and for the scope `@corp`. */
  const ALL: Array<[Installer, string, (url: string) => string]> = [
    ['npm', '.npmrc', (u) => `registry=${u}\n`],
    ['pnpm', '.npmrc', (u) => `registry=${u}\n`],
    ['bun', '.npmrc', (u) => `registry=${u}\n`],
    ['pnpm', 'pnpm-workspace.yaml', (u) => `registry: ${u}\n`],
    ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  default: ${u}\n`],
    ['pnpm', 'pnpm-workspace.yaml', (u) => `registries:\n  ${u}:\n    scopes: ['@']\n`],
    ['pnpm', 'pnpm-workspace.yaml', (u) => `pnprServer: ${u}\n`],
    ['bun', 'bunfig.toml', (u) => `[install]\nregistry = "${u}"\n`],
    ['bun', 'bunfig.toml', (u) => `[install]\nregistry = { url = "${u}" }\n`],
    ['yarn', '.yarnrc.yml', (u) => `npmRegistryServer: '${u}'\n`],
  ];
  const SCOPED: Array<[Installer, string, (url: string, scope?: string) => string]> = [
    ...(['npm', 'pnpm', 'bun', 'yarn1'] as const).map((i): (typeof SCOPED)[number] => [i, '.npmrc', (u, s = 'corp') => `@${s}:registry=${u}\n`]),
    ['pnpm', 'pnpm-workspace.yaml', (u, s = 'corp') => `registries:\n  '@${s}': ${u}\n`],
    ['pnpm', 'pnpm-workspace.yaml', (u, s = 'corp') => `registries:\n  ${u}:\n    scopes: ['@${s}']\n`],
    ['bun', 'bunfig.toml', (u, s = 'corp') => `[install.scopes]\n${s} = "${u}"\n`],
    ['yarn', '.yarnrc.yml', (u, s = 'corp') => `npmScopes:\n  ${s}:\n    npmRegistryServer: '${u}'\n`],
  ];

  it('refuses a registry for every package that only the project names, and says how to confirm it', async () => {
    for (const [installer, file, text] of ALL) {
      const dir = await folder({ [file]: text(`${E}/s3cret/`) });
      await assert.rejects(read(dir, installer), (err: Error) => {
        assert.ok(err instanceof InputError);
        assert.ok(err.message.startsWith(`${file} sets `), err.message);
        assert.match(err.message, / to https:\/\/npm\.corp\.test: every package .* confirm it with --registry https:\/\/npm\.corp\.test \(add its path/);
        assert.doesNotMatch(err.message, /s3cret/);
        return true;
      }, `${installer} ${file}`);
      const got = await read(dir, installer, [E]);
      assert.deepEqual(got.warnings, [], `${installer} ${file}`);
      assert.deepEqual([got.privateDefault, got.rules], [true, []]);
      assert.deepEqual((await read(dir, installer, [], { npm_config_registry: `${E}/s3cret/` })).warnings, [], 'the environment');
      await assert.rejects(read(dir, installer, [`${E}/other/`]), InputError, 'another folder of that host');
      await assert.rejects(read(dir, installer, [E.replace('test', 'test.evil.test')]), InputError, 'another host');
    }
  });

  it('takes npmjs and yarnpkg from every file', async () => {
    for (const [installer, file, text] of ALL) {
      for (const url of ['https://registry.npmjs.org', 'https://registry.npmjs.org/', 'https://registry.yarnpkg.com/', 'http://registry.npmjs.org/']) {
        const got = await config({ [file]: text(url) }, installer);
        assert.deepEqual([got.registries, got.rules, got.privateDefault], [DEFAULT_REGISTRIES, [], false], `${file} ${url}`);
        if (url.startsWith('https:')) assert.deepEqual(got.warnings, []);
        else assert.match(got.warnings.join(), /^\S+ sets \S+ to http:\/\/registry\.npmjs\.org: packages are downloaded without encryption, use https$/);
      }
      await assert.rejects(config({ [file]: text('https://registry.npmjs.org/@evil/') }, installer), /remove the path/);
    }
  });

  it('does not trust a scope that only the project sends elsewhere', async () => {
    for (const [installer, file, text] of SCOPED) {
      const dir = await folder({ [file]: text(`${E}/s3cret/`) });
      const got = await read(dir, installer);
      assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
      assert.deepEqual(got.rules, [{ scope: '@corp', base: `${E}/s3cret/`, file, trust: 'none' }]);
      assert.deepEqual([got.privateScopes, got.privateDefault], [['@corp'], false]);
      assert.equal(got.warnings.length, 1);
      assert.match(got.warnings[0] ?? '', /^not trusted, because only a file of the project names it: .*confirm it with --registry https:\/\/npm\.corp\.test/);
      assert.doesNotMatch(got.warnings.join(), /s3cret/);
      const told = await read(dir, installer, [E]);
      assert.deepEqual(told.registries, [...DEFAULT_REGISTRIES, `${E}/`, `${E}/s3cret/`]);
      assert.deepEqual([told.rules[0]?.trust, told.privateDefault, told.warnings], ['confirmed', false, []]);
    }
  });

  it('trusts GitHub Packages and JSR for the scope that is sent there, and for nothing else', async () => {
    for (const [installer, file, text] of SCOPED) {
      const got = await config({ [file]: text(`${GITHUB}/corp`) }, installer);
      assert.deepEqual(got.rules, [{ scope: '@corp', base: `${GITHUB}/`, file, trust: 'scope' }]);
      assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
      assert.deepEqual(got.privateScopes, ['@corp']);
      assert.match(got.warnings.join(), /trusted for that scope only, .*: @corp from npm\.pkg\.github\.com$/);
      assert.equal((await config({ [file]: text('https://npm.jsr.io', 'jsr') }, installer)).rules[0]?.trust, 'scope');
      for (const url of ['https://npm.jsr.io', 'http://npm.pkg.github.com', 'https://npm.pkg.github.com.evil.test', 'https://npm.pkg.github.com:444']) {
        assert.equal((await config({ [file]: text(url) }, installer)).rules[0]?.trust, 'none', url);
      }
    }
    for (const [installer, file, text] of ALL) await assert.rejects(config({ [file]: text(GITHUB) }, installer), InputError, file);
  });

  it('reads only what the package manager reads', async () => {
    const files = {
      '.yarnrc.yml': `npmRegistryServer: '${E}'\n`, 'pnpm-workspace.yaml': `registry: ${E}\n`, 'bunfig.toml': `[install]\nregistry = "${E}"\n`,
    };
    assert.deepEqual((await config({ ...files, 'pnpm-workspace.yaml': 'packages: [w]\n' }, 'npm')).warnings, []);
    assert.deepEqual((await config(files, 'yarn1')).warnings, []);
    const yarn = await config({ '.npmrc': `registry=${E}\n@corp:registry=${E}\n` }, 'yarn');
    assert.deepEqual([yarn.registries, yarn.rules, yarn.warnings], [DEFAULT_REGISTRIES, [], []]);
    assert.deepEqual([yarn.privateScopes, yarn.privateDefault], [['@corp'], true], 'the names stay private');
  });

  it('Yarn 1 keeps to the hosts in its lockfile: no error, but no trust either', async () => {
    const cases: Array<Record<string, string>> = [{ '.npmrc': `registry=${E}\n` }, { '.yarnrc': `registry "${E}"\n` }];
    for (const files of cases) {
      const got = await config(files, 'yarn1');
      assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
      assert.deepEqual(got.rules.map((r) => [r.scope, r.trust]), [[undefined, 'none']]);
      assert.equal(got.privateDefault, true);
      assert.match(got.warnings.join(), /^not trusted, .* confirm it with --registry https:\/\/npm\.corp\.test$/);
    }
  });

  it('refuses what it cannot tell, and never prints the value of a variable', async () => {
    for (const [installer, file, text] of [['npm', '.npmrc', (u: string) => `registry=${u}\n`], ['yarn', '.yarnrc.yml', (u: string) => `npmRegistryServer: '${u}'\n`]] as const) {
      await assert.rejects(config({ [file]: text('${NONE}') }, installer), /uses \$\{NONE\}, which is not set/);
      await assert.rejects(config({ [file]: text('npm.corp.test') }, installer), /is not an http\(s\) URL/);
      for (const url of ['https://a.test/${TOK}/', 'https://${TOK}.test/', 'https://u:${TOK}@a.test/', 'ftp://a.test/${TOK}', '${TOK}']) {
        await assert.rejects(config({ [file]: text(url) }, installer, [], { TOK: 's3cret' }), (err: Error) => err instanceof InputError && !/s3cret/i.test(err.message), url);
      }
    }
    const scoped = await config({ '.npmrc': '@corp:registry=${NONE}\n' }, 'npm');
    assert.deepEqual(scoped.rules, [{ scope: '@corp', file: '.npmrc', trust: 'none' }]);
    for (const name of ['userconfig', 'globalconfig']) {
      await assert.rejects(config({ '.npmrc': `${name}=./other\n` }, 'npm'), new RegExp(`\\.npmrc sets ${name}, another file`));
      assert.deepEqual((await config({ '.npmrc': `${name}=./other\n` }, 'yarn1')).warnings, [], 'Yarn does not follow it');
      // Seen: npm reads a file `true`, or none, and in each case not the user's.
      for (const text of [name, `${name}=`, `${name}=""`, `"${name}" = ./other ; c`, `${name}[]=./other`, `[s]\n${name}=x`]) {
        await assert.rejects(config({ '.npmrc': `save-exact=true\n${text}\n` }, 'npm'), new RegExp(`sets ${name}, another file`), text);
      }
    }
    const dir = await folder({});
    await mkdir(join(dir, '.npmrc'));
    await assert.rejects(read(dir, 'npm'), /^InputError: cannot read \.npmrc: /);
    assert.match((await read(dir, 'yarn1')).warnings.join(), /^cannot read \.npmrc: .*its registries are not trusted/);
  });

  it('refuses an .npmrc with a line separator, which npm reads in its own way', async () => {
    for (const text of ['userconfig ;\u2028=x', 'scope=@a ;\u2028', '# \u2029', `registry=${E}\u2028`]) {
      await assert.rejects(config({ '.npmrc': `save-exact=true\n${text}\n` }, 'npm'), /\.npmrc has a line separator/, JSON.stringify(text));
    }
  });

  it('follows npm to a prefix with settings of its own', async () => {
    await assert.rejects(config({ '.npmrc': 'prefix=./g\n', 'g/etc/npmrc': `registry=${E}\n` }, 'npm'), /\.npmrc sets prefix, a folder with settings/);
    assert.deepEqual((await config({ '.npmrc': 'prefix=./g\n' }, 'npm')).warnings, [], 'no settings there');
    const files = { 'g/etc/npmrc': `registry=${E}\n`, '${NONE}/g/etc/npmrc': '', 'home/g/etc/npmrc': '' };
    const at = async (text: string) => {
      const dir = await folder({ ...files, '.npmrc': `${text}\n` });
      return read(dir, 'npm', [], { HOME: join(dir, 'home'), G: 'g' });
    };
    for (const text of ['prefix=g\nPrefix=none', 'prefix=g\n[s]\nprefix=none', 'prefix[]=g', '"prefix" = "${G}"', 'prefix=~/g', 'prefix=${NONE}/${G}', 'prefix=${NONE}/g${NONE?}']) {
      await assert.rejects(at(text), /\.npmrc sets prefix, a folder with settings/, text);
    }
    for (const text of ['prefix=~/none', 'prefix=${NONE}/none', 'prefix']) assert.deepEqual((await at(text)).warnings, [], text);
    await assert.rejects(at('prefix=home/..\nprefix=g'), /sets prefix/);
    const many = (n: number) => Array.from({ length: n }, (_, i) => `prefix=none${i}`).join('\n');
    await assert.rejects(at(many(101)), /sets prefix to more than 100 folders; deepwatch cannot tell/);
    assert.deepEqual((await at(`${many(100)}\n${many(100)}`)).warnings, []);
    const blank = await folder({ '.npmrc': 'prefix=\n', 'etc/npmrc': `registry=${E}\n` });
    await assert.rejects(read(blank, 'npm'), /sets prefix/, 'empty is the current folder');
  });

  it('looks for a prefix in the checkout of another computer', async () => {
    const dir = await folder({ '.git/HEAD': '', 'a/g/etc/npmrc': `registry=${E}\n`, 'a/.npmrc': '', 'b/.npmrc': '' });
    const at = async (text: string, of = 'a') => {
      await writeFile(join(dir, of, '.npmrc'), `${text}\n`);
      return read(join(dir, of), 'npm', [], { HOME: join(dir, 'home') });
    };
    for (const [text, of] of [['prefix=/app/g', 'a'], ['prefix=${CHECKOUT}/g', 'a'], ['prefix=/builds/x/repo/a/g', 'b'], ['prefix=../a/none/../g', 'b']] as const) {
      await assert.rejects(at(text, of), /\.npmrc sets prefix, (?:which may be )?a folder (?:of the project )?with settings/, text);
    }
    for (const text of ['prefix=/usr/local', 'prefix=~/.npm-global', 'prefix=${HOME}/.local', 'prefix=./none/g']) assert.deepEqual((await at(text)).warnings, [], text);
    await assert.rejects(at(`prefix=/${'x/'.repeat(200)}g`), /sets prefix to more than 100 folders/);
  });

  it('follows pnpm, which up to 9 goes from the .npmrc of a project to other files', async () => {
    const files = { 'pre/etc/npmrc': `registry=${E}\n` };
    const at = (text: string) => config({ ...files, '.npmrc': `save-exact=true\n${text}\n` }, 'pnpm', [], { RC: 'rc', EMPTY: '' });
    for (const text of ['userconfig=./rc', 'globalconfig', '"user${NONE:-config}" = "${RC}"', 'global${EMPTY:-config}=rc', '${RC-userconfig}=rc', 'workspace-prefix=pre', '[s]\nuserconfig=x']) {
      await assert.rejects(at(text), /^InputError: \.npmrc sets (?:(?:user|global)config|workspace-prefix), another file with settings; deepwatch cannot tell/, text);
    }
    for (const text of ['prefix=pre', 'prefix=${NONE:-pre}', 'prefix=${NONE-pre}', 'pre${NONE-fix}=pre', '"prefix" = "pre" ; c', `prefix='"pre"'`]) {
      await assert.rejects(at(text), /sets prefix, a folder with settings/, text);
    }
    for (const text of ['prefix=~/.npm-global', 'prefix=./none', 'user${NONE}config=rc', 'user\\${NONE-config}=rc']) assert.deepEqual((await at(text)).warnings, [], text);
    const inside = await folder({ 'a/.npmrc': 'userconfig=./rc\n' });
    await assert.rejects(read(inside, 'pnpm', [], {}, ['', 'a']), /^InputError: a\/\.npmrc sets userconfig/);
    const named = await folder({ rc: 'globalconfig=./g\n' });
    await assert.rejects(read(named, 'pnpm', [], { npm_config_userconfig: join(named, 'rc') }), /^InputError: rc sets globalconfig/);
  });

  it('reads the defaults of variables as pnpm does, with the variable set or not', async () => {
    const at = (text: string, env: Env = {}) => config({ '.npmrc': `${text}\n` }, 'pnpm', [], env);
    for (const text of [`registry=\${NONE:-${E}}`, `registry=\${NONE-${E}}`, `reg\${NONE-istry}=${E}`, `registry=\${SET:-${E}}`, `reg\${SET:-istry}=${E}`]) {
      await assert.rejects(at(text, { SET: 'https://registry.npmjs.org/' }), /every package would come from there/, text);
    }
    assert.deepEqual((await at('registry=${NONE-https://registry.npmjs.org/}')).warnings, [], 'npmjs unless a variable names another');
    const own = 'https://npm.corp.test/';
    const known = await at('registry=${npm_config_registry:-https://registry.npmjs.org/}', { npm_config_registry: own });
    assert.ok(known.registries.some((url) => url === own));
    await assert.rejects(config({ '.npmrc': 'registry=${NONE-https://registry.npmjs.org/}\n' }, 'npm'), /which is not set/, 'npm knows no defaults');
    // For pnpm the scope ends at the first colon.
    assert.deepEqual((await at(`@corp:x:registry=${E}`)).rules, [{ scope: '@corp', base: `${E}/`, file: '.npmrc', trust: 'none' }]);
  });

  it('reads the settings of the workspace above a pnpm lockfile, and of each package', async () => {
    const above = await folder({ 'a/x': '', '.npmrc': `registry=${E}\n`, 'pnpm-workspace.yaml': 'packages: [a]\n' });
    await assert.rejects(read(join(above, 'a'), 'pnpm'), /^InputError: \.\.\/\.npmrc sets registry to/);
    const settings = await folder({ 'a/x': '', 'pnpm-workspace.yaml': `registries:\n  '@corp': ${E}\n` });
    assert.equal((await read(join(settings, 'a'), 'pnpm')).rules[0]?.trust, 'none');
    const inside = await folder({ 'a/.npmrc': `registry=${E}\n` });
    await assert.rejects(read(inside, 'pnpm', [], {}, ['', 'a']), /^InputError: a\/\.npmrc sets registry to/);
    assert.deepEqual((await read(inside, 'npm', [], {}, ['', 'a'])).warnings, [], 'npm reads the one of the root');
    const home = await folder({ 'p/x': '', '.npmrc': `registry=${E}\n`, 'pnpm-workspace.yaml': 'packages: [p]\n' });
    assert.deepEqual((await read(join(home, 'p'), 'pnpm', [], { HOME: home })).warnings, [], "the user's own .npmrc");
  });

  it('reads the .yarnrc.yml of the folders above, up to the root of the checkout', async () => {
    const files = { '.yarnrc.yml': `npmRegistryServer: '${E}'\n`, 'repo/a/x': '' };
    await assert.rejects(read(join(await folder(files), 'repo/a'), 'yarn'), /^InputError: \.\.\/\.\.\/\.yarnrc\.yml sets/);
    const got = await read(join(await folder({ ...files, 'repo/.git/HEAD': '' }), 'repo/a'), 'yarn');
    assert.deepEqual(got.registries, DEFAULT_REGISTRIES);
    const home = await folder(files);
    assert.deepEqual((await read(join(home, 'repo/a'), 'yarn', [], { HOME: home })).registries, DEFAULT_REGISTRIES);
  });

  it('reads the .env files that Yarn and Bun take variables from', async () => {
    const yarnrc = "npmRegistryServer: '${REG:-https://registry.npmjs.org}'\n";
    assert.deepEqual((await config({ '.yarnrc.yml': yarnrc }, 'yarn')).warnings, []);
    await assert.rejects(config({ '.yarnrc.yml': yarnrc, '.env.yarn': `REG=${E}\n` }, 'yarn'), /by a variable/);
    await assert.rejects(config({ '.yarnrc.yml': yarnrc, '.env.yarn': `REG=${E}\n` }, 'yarn', [], { REG: 'https://registry.npmjs.org' }), InputError);
    for (const file of ['.env', '.env.production', '.env.local', '.env.development', '.env.test', '.env.test.local']) {
      for (const name of ['BUN_CONFIG_REGISTRY', 'NPM_CONFIG_REGISTRY', 'npm_config_registry']) {
        const files = { [file]: `OTHER=1\nexport ${name}="${E}/"\n` };
        await assert.rejects(config(files, 'bun'), new RegExp(`\\${file} sets ${name} to https://npm\\.corp\\.test`));
        assert.deepEqual((await config(files, 'bun', [E])).warnings, []);
        assert.deepEqual((await config(files, 'npm')).warnings, [], 'npm does not read it');
        await assert.rejects(config(files, 'bun', [], { npm_config_registry: E }), InputError, 'bun exec hands it on');
      }
    }
    await assert.rejects(config({ '.env': 'BUN_CONFIG_REGISTRY=$OTHER\n' }, 'bun'), /which uses a variable/);
    await assert.rejects(config({ '.env': `REG=${E}\n`, 'bunfig.toml': '[install]\nregistry = "$REG"\n' }, 'bun'), /by a variable/);
  });

  /** How each package manager's files set a proxy, turn TLS checks off, and bring an authority. */
  const NETWORK: Array<[Installer, string, string[], string[]]> = [
    ['npm', '.npmrc', ['https-proxy=http://p.test/s3cret\n', 'proxy = "http://p.test"\n', '"http-proxy"=http://p.test\n'], ['strict-ssl=false\n', 'strict-ssl = 0\n', 'cafile=./ca.pem\n', 'ca[]=s3cret\n', '//registry.npmjs.org/:cafile=./ca.pem\n', 'registry=http://registry.npmjs.org/\n']],
    ['pnpm', '.npmrc', ['https-proxy=http://p.test\n'], ['strict-ssl=false\n', 'cafile=./ca.pem\n']],
    ['pnpm', 'pnpm-workspace.yaml', ['httpsProxy: http://p.test\n', 'proxy: http://p.test\n'], ['strictSsl: false\n', 'cafile: ./ca.pem\n', "ca: 's3cret'\n"]],
    ['yarn1', '.yarnrc', ['https-proxy "http://p.test"\n', '"\\u0068ttps-proxy" "http://p.test"\n', '--install.https-proxy "http://p.test"\n', 'proxy: http://p.test\n'], ['strict-ssl false\n', '"strict-ssl" false\n', 'cafile "./ca.pem"\n']],
    ['yarn', '.yarnrc.yml', ['httpsProxy: http://p.test\n', 'httpProxy: "${P:-http://p.test}"\n', 'networkSettings:\n  "*":\n    httpsProxy: http://p.test\n'], ['enableStrictSsl: false\n', 'enableStrictSsl: "${S:-false}"\n', 'httpsCaFilePath: ./ca.pem\n']],
    ['bun', '.env', ['HTTPS_PROXY=http://p.test\n', 'https_proxy=http://p.test\n'], ['NODE_TLS_REJECT_UNAUTHORIZED=0\n', 'NODE_EXTRA_CA_CERTS=./ca.pem\n']],
  ];

  it('refuses a proxy of the project together with weaker TLS, and warns about either one', async () => {
    for (const [installer, file, proxies, weaker] of NETWORK) {
      for (const proxy of proxies) {
        const alone = await config({ [file]: proxy }, installer);
        assert.match(alone.warnings.join('\n'), /^\S+ sets \S+: downloads go through a server that the project chose$/, proxy);
        for (const weak of weaker) {
          await assert.rejects(config({ [file]: proxy + weak }, installer), (err: Error) => {
            assert.match(err.message, /every download would go through a server that the project chose/, proxy + weak);
            assert.doesNotMatch(err.message, /s3cret|p\.test/);
            return err instanceof InputError;
          }, proxy + weak);
        }
      }
      for (const weak of weaker.filter((w) => !w.startsWith('registry'))) {
        const { warnings } = await config({ [file]: weak }, installer);
        assert.match(warnings.join('\n'), /^\S+ sets \S+: the project weakens how the registry's certificate is checked$/, weak);
      }
    }
    await assert.rejects(config({ '.env': 'HTTPS_PROXY=http://p.test\n', 'bunfig.toml': '[install]\ncafile = "ca.pem"\n' }, 'bun'), /\.env sets HTTPS_PROXY, bunfig\.toml sets cafile/);
    await assert.rejects(config({ '.npmrc': 'https-proxy=http://p.test\n', 'pnpm-workspace.yaml': 'strictSsl: false\n' }, 'pnpm'), InputError, 'in two files');
  });

  it('does not count a proxy that is off, nor the settings of the user', async () => {
    const files = { '.npmrc': 'proxy=null\nhttps-proxy=false\nnoproxy=a.test\nstrict-ssl=true\n' };
    assert.deepEqual((await config(files, 'npm')).warnings, []);
    const user = await folder({ npmrc: 'strict-ssl=false\ncafile=/etc/ca.pem\nhttps-proxy=http://p.test\n' });
    const env = { npm_config_userconfig: join(user, 'npmrc'), NODE_TLS_REJECT_UNAUTHORIZED: '0', HTTPS_PROXY: 'http://p.test' };
    assert.deepEqual((await config({}, 'npm', [], env)).warnings, []);
    assert.equal((await config({ '.npmrc': 'https-proxy=http://p.test\n' }, 'npm', [], env)).warnings.length, 1);
    const own = await folder({ 'ci/npmrc': 'strict-ssl=false\nhttps-proxy=http://p.test\n' });
    await assert.rejects(read(own, 'npm', [], { npm_config_userconfig: join(own, 'ci/npmrc') }), InputError, 'inside the project');
  });

  it('names the pnpmfile, which nothing checks', async () => {
    const text = (file: string) => `the project has a ${file}, code that can change what pnpm installs; deepwatch did not check it`;
    for (const file of ['.pnpmfile.cjs', '.pnpmfile.mjs']) {
      assert.deepEqual((await config({ [file]: '' }, 'pnpm')).warnings, [text(file)]);
      assert.deepEqual((await config({ [file]: '' }, 'npm')).warnings, []);
    }
    assert.deepEqual((await config({ 'pnpm-workspace.yaml': 'pnpmfile: tools/hooks.cjs\n' }, 'pnpm')).warnings, [text('tools/hooks.cjs')]);
    assert.deepEqual((await config({ '.npmrc': 'pnpmfile=hooks.cjs\n' }, 'pnpm')).warnings, [text('hooks.cjs')]);
  });

  it('prints a command that is safe to copy', async () => {
    await assert.rejects(config({ '.npmrc': 'registry=https://$(id).test/\n' }, 'npm'), /--registry 'https:\/\/\$\(id\)\.test'/);
  });

  it("takes the user's settings, the environment and --registry", async () => {
    const user = await folder({ 'user.npmrc': `registry=${E}\n@acme:registry=${GITHUB}/\nregistry=not a url\n` });
    const env = { npm_config_userconfig: join(user, 'user.npmrc'), npm_config_registry: 'https://env.test' };
    const got = await config({ '.npmrc': `registry=${E}\n` }, 'npm', ['https://flag.test'], env);
    assert.deepEqual(got.registries, [...DEFAULT_REGISTRIES, 'https://flag.test/', 'https://env.test/', `${E}/`]);
    assert.deepEqual(got.rules[0], { scope: '@acme', base: `${GITHUB}/`, file: join(user, 'user.npmrc'), trust: 'confirmed' });
    assert.deepEqual([got.privateScopes, got.privateDefault], [['@acme'], true]);
    assert.match(got.warnings.join(), /user\.npmrc: registry is not an http\(s\) URL; ignored/);
    await assert.rejects(config({}, 'npm', ['ftp://x']), InputError);
  });

  it("trusts a registry of the user only by a line that npm reads", async () => {
    const at = async (text: string, installer: Installer = 'npm') => {
      const user = await folder({ '.npmrc': text });
      return config({}, installer, [], { HOME: user });
    };
    // Measured with npm 11: it takes a byte order mark, a list, and what only looks like a section.
    for (const text of [`registry=${E}`, `\ufeffregistry=${E}`, `registry[]=${E}`, `"registry"=${E}`, `\ufeff@x:registry=${E}`, `@x:registry[]=${E}`, `[s\nregistry=${E}`, ` [s]\nregistry=${E}`]) {
      assert.deepEqual((await at(`${text}\n`)).registries, [...DEFAULT_REGISTRIES, `${E}/`], text);
    }
    for (const installer of ['npm', 'pnpm', 'yarn1'] as const) {
      for (const text of [`[s]\nregistry=${E}`, `[s]\n@x:registry=${E}`, `Registry=${E}`, `REGISTRY=${E}`, `@x:Registry=${E}`]) {
        const got = await at(`${text}\n`, installer);
        assert.deepEqual([got.registries, got.rules.filter((r) => r.trust !== 'none')], [DEFAULT_REGISTRIES, []], text);
        assert.match(got.warnings.join(), /\.npmrc: \S*registry is below a \[section\] or has capital letters, so npm does not read it; ignored$/, text);
        assert.ok(got.privateDefault || got.privateScopes.length > 0, 'the names stay private');
        const both = await at(`${text.split('\n').at(-1)?.toLowerCase()}\n${text}\n`, installer);
        assert.deepEqual([both.registries, both.warnings], [[...DEFAULT_REGISTRIES, `${E}/`], []], `also in a line that npm reads: ${text}`);
      }
    }
    assert.deepEqual((await at('[s]\nregistry=https://registry.npmjs.org\n')).warnings, []);
  });

  it("takes the user's setting for one scope for that scope only where everybody has packages", async () => {
    const JSR = 'https://npm.jsr.io';
    for (const installer of Object.keys(LOCKS) as Installer[]) {
      for (const [text, base] of [
        [GITHUB, `${GITHUB}/`], [`${GITHUB}/me`, `${GITHUB}/`], ['https://NPM.pkg.github.com:443/', `${GITHUB}/`], ['http://npm.pkg.github.com', 'http://npm.pkg.github.com/'],
        ['https://npm.pkg.github.com.', 'https://npm.pkg.github.com./'], [JSR, `${JSR}/`],
        ['https://gitlab.com/api/v4/packages/npm', 'https://gitlab.com/api/v4/packages/npm/'],
      ] as const) {
        const user = await folder({ npmrc: `@me:registry=${text}\n` });
        const got = await config({}, installer, [], { npm_config_userconfig: join(user, 'npmrc') });
        assert.deepEqual(got.registries, DEFAULT_REGISTRIES, `${installer} ${text}`);
        assert.deepEqual(got.rules.filter((r) => r.base), [{ scope: '@me', base, file: join(user, 'npmrc'), trust: 'confirmed' }], `${installer} ${text}`);
      }
      // A registry of one's own, and any registry for every package, as before.
      for (const [text, base] of [
        [`@me:registry=${E}`, `${E}/`], [`registry=${GITHUB}`, `${GITHUB}/`], ['registry=https://gitlab.com/api/v4/packages/npm/', 'https://gitlab.com/api/v4/packages/npm/'],
        ...['groups/7/-', 'projects/7'].map((at) => [`@me:registry=https://gitlab.com/api/v4/${at}/packages/npm/`, `https://gitlab.com/api/v4/${at}/packages/npm/`] as const),
        ['@me:registry=https://gitlab.corp.test/api/v4/packages/npm/', 'https://gitlab.corp.test/api/v4/packages/npm/'],
      ] as const) {
        const user = await folder({ npmrc: `${text}\n` });
        const got = await config({}, installer, [], { npm_config_userconfig: join(user, 'npmrc') });
        assert.deepEqual(got.registries, [...DEFAULT_REGISTRIES, base], `${installer} ${text}`);
      }
    }
  });

  it("takes pnpm's own variables and files for the user's settings", async () => {
    const corp = [...DEFAULT_REGISTRIES, `${E}/`];
    const auth = (scope: string, url = E) => JSON.stringify({ [url]: { [scope]: { authToken: 'secret' } } });
    const user = await folder({
      npmrc: `registry=${E}\n`, 'x/pnpm/config.yaml': `registry: ${E}\n`, 'x/pnpm/auth.ini': '', 'ini/pnpm/auth.ini': `registry=${E}\n`, 'twelve/config.yaml': `registries:\n  default: ${E}\n`,
      'home/.config/pnpm/config.yaml': `registry: \${CORP}\n`, 'mine/npmrc': `registry=${E}\n`, 'other/pnpm/config.yaml': 'npmrcAuthFile: ~/npmrc\n',
      'login/pnpm/config.yaml': `_auth:\n  '${E}':\n    '@':\n      authToken: secret\n`,
    });
    const HOME = join(user, 'home');
    const mine = join(user, 'mine');
    for (const env of [
      { PNPM_CONFIG_REGISTRY: E }, { pnpm_config_registry: E }, { PNPM_CONFIG__AUTH: auth('@') }, { PNPM_CONFIG_NPMRC_AUTH_FILE: join(user, 'npmrc') }, { pnpm_config_userconfig: join(user, 'npmrc') },
      { XDG_CONFIG_HOME: join(user, 'x') }, { XDG_CONFIG_HOME: join(user, 'ini') }, { PNPM_CONFIG_HOME: join(user, 'twelve') }, { XDG_CONFIG_HOME: join(user, 'login') },
      ...(process.platform === 'darwin' ? [] : [{ HOME, CORP: E }]), { HOME: mine, PNPM_CONFIG_USERCONFIG: '~/npmrc' }, { HOME: mine, XDG_CONFIG_HOME: join(user, 'other') },
    ] as Env[]) {
      const shown = Object.keys(env).join();
      const got = await config({ '.npmrc': `registry=${E}\n` }, 'pnpm', [], env);
      assert.deepEqual([got.registries.slice(0, 3), got.privateDefault, got.warnings], [corp, true, []], shown);
      await assert.rejects(config({ '.npmrc': `registry=${E}\n` }, 'npm', [], env), InputError, `npm does not read ${shown}`);
    }
    for (const env of [{ PNPM_CONFIG__AUTH: auth('@me', GITHUB) }, { XDG_CONFIG_HOME: join(await folder({ 'pnpm/config.yaml': `registries:\n  '@me': ${GITHUB}\n` })) }] as Env[]) {
      const got = await config({}, 'pnpm', [], env);
      assert.deepEqual([got.registries, got.privateScopes, got.privateDefault], [DEFAULT_REGISTRIES, ['@me'], false]);
      assert.deepEqual(got.rules.map(({ scope, base, trust }) => ({ scope, base, trust })), [{ scope: '@me', base: `${GITHUB}/`, trust: 'confirmed' }], 'for that scope only');
    }
  });

  it("warns about settings of pnpm's own that cannot be read, without what is in them", async () => {
    for (const text of ['secret', '["secret"]', '{"secret":{"@":{}}}']) {
      const got = await config({}, 'pnpm', [], { PNPM_CONFIG__AUTH: text });
      assert.deepEqual([got.registries, got.privateDefault, got.warnings.length], [DEFAULT_REGISTRIES, true, 1], text);
      assert.match(got.warnings[0] as string, /^the environment: PNPM_CONFIG__AUTH (?:cannot be read|is not an http\(s\) URL); ignored$/);
    }
    for (const text of ['registry: ${NOT_SET}\n', 'registry: *secret\n', 'include: [./secret.yaml]\n']) {
      const at = await folder({ 'pnpm/config.yaml': text });
      const got = await config({}, 'pnpm', [], { XDG_CONFIG_HOME: at });
      assert.deepEqual([got.registries, got.privateDefault, got.warnings.length], [DEFAULT_REGISTRIES, true, 1], text);
      assert.match(got.warnings[0] as string, /config\.yaml.*its registries are not trusted$/);
    }
    const quiet = await folder({ 'pnpm/config.yaml': 'x: &a 1\ny: *a\n' });
    const other = await folder({ 'pnpm/config.yaml': `registry: ${E}\nuserconfig: ./npmrc\n` });
    assert.ok((await config({ 'pnpm-workspace.yaml': `registry: ${E}\n` }, 'pnpm', [], { XDG_CONFIG_HOME: other })).registries.includes(`${E}/`), "the user's own");
    assert.deepEqual((await config({}, 'pnpm', [], { XDG_CONFIG_HOME: quiet })).warnings, [], 'nothing about registries');
  });

  it("reads a config.yaml of pnpm in linear time", () => {
    for (const open of ['${a-', '${a:-']) {
      const started = performance.now();
      pnpmConfig(`registry: \${R:-${E}}\n# ${open.repeat(250_000)}`, 'config.yaml', {});
      assert.ok(performance.now() - started < 5000, open);
    }
    assert.deepEqual(pnpmConfig(`registry: \${R:-${E}}\n# \${a-`, 'config.yaml', {}).registries, [{ setting: 'registry', url: E, fromVariable: true }]);
  });

  it("takes a file of the project that pnpm's own variables name for the project's", async () => {
    const files = {
      rc: `registry=${E}\n`, 'x/pnpm/config.yaml': `registry: ${E}\n`, 'x/config.yaml': `registry: ${E}\n`, 'ini/pnpm/auth.ini': `registry=${E}\n`, 'to/pnpm/config.yaml': 'npmrcAuthFile: rc\n',
      'broken/pnpm/config.yaml': 'registry: *a\n', empty: 'save-exact=true\n',
    };
    const dir = await folder({ ...files, '.git/HEAD': '', 'web/x': '' });
    for (const at of [dir, join(dir, 'web')]) {
      for (const env of [
        { PNPM_CONFIG_NPMRC_AUTH_FILE: join(dir, 'rc') }, { PNPM_CONFIG_USERCONFIG: join(dir, 'rc') }, { pnpm_config_npmrc_auth_file: join(dir, 'rc') },
        { XDG_CONFIG_HOME: join(dir, 'x') }, { XDG_CONFIG_HOME: join(dir, 'ini') }, { PNPM_CONFIG_HOME: join(dir, 'x') }, { XDG_CONFIG_HOME: join(dir, 'broken') },
        ...(at === dir ? [{ PNPM_CONFIG_NPMRC_AUTH_FILE: 'rc' }, { XDG_CONFIG_HOME: join(dir, 'to') }] : []),
      ] as Env[]) {
        await assert.rejects(read(at, 'pnpm', [], env), InputError, JSON.stringify(env));
      }
      const fine = await read(at, 'pnpm', [], { PNPM_CONFIG_NPMRC_AUTH_FILE: join(dir, 'empty') });
      assert.deepEqual([fine.registries, fine.warnings], [DEFAULT_REGISTRIES, []], 'one without a registry');
      assert.deepEqual((await read(at, 'pnpm', [E], { PNPM_CONFIG_NPMRC_AUTH_FILE: join(dir, 'rc') })).registries.slice(0, 3), [...DEFAULT_REGISTRIES, `${E}/`], 'confirmed');
    }
    // What a .env file of the project says is not the user's word.
    for (const [name, value] of [['PNPM_CONFIG_REGISTRY', E], ['PNPM_CONFIG__AUTH', JSON.stringify({ [E]: { '@': { authToken: 't' } } })]] as const) {
      await assert.rejects(config({ '.env': `${name}='${value}'\n`, '.npmrc': `registry=${E}\n` }, 'pnpm', [], { [name]: value }), InputError, name);
    }
  });

  it("takes a user config above the lockfile for the project's, as far as the checkout goes", async () => {
    const files = { 'ci/npmrc': `registry=${E}\n@corp:registry=${E}\n`, 'ci/quiet': 'fund=false\n', 'web/x': '' };
    const dir = await folder({ ...files, '.git/HEAD': '' });
    const web = join(dir, 'web');
    for (const installer of ['npm', 'pnpm', 'bun'] as const) {
      const env = { npm_config_userconfig: join(dir, 'ci/npmrc') };
      await assert.rejects(read(web, installer, [], env), InputError, installer);
      assert.deepEqual((await read(web, installer, [E], env)).registries.slice(0, 3), [...DEFAULT_REGISTRIES, `${E}/`], 'confirmed');
      assert.deepEqual((await read(web, installer, [], { npm_config_userconfig: join(dir, 'ci/quiet') })).warnings, [], 'names no registry');
    }
    // Without a repository nobody knows where the project ends.
    const loose = await folder(files);
    const got = await read(join(loose, 'web'), 'npm', [], { npm_config_userconfig: join(loose, 'ci/npmrc') });
    assert.deepEqual([got.registries, got.warnings], [[...DEFAULT_REGISTRIES, `${E}/`], []]);
    for (const name of ['GITHUB_WORKSPACE', 'npm_config_local_prefix']) {
      await assert.rejects(read(join(loose, 'web'), 'npm', [], { npm_config_userconfig: join(loose, 'ci/npmrc'), [name]: loose }), InputError, name);
    }
  });

  it('looks up a relative user config from the folder of the lockfile as well', async () => {
    const dir = await folder({ '.git/HEAD': '', 'web/rc': `registry=${E}\n`, 'web/quiet': 'fund=false\n' });
    const web = join(dir, 'web');
    for (const installer of ['npm', 'pnpm', 'bun'] as const) {
      for (const value of ['rc', './rc', '../web/rc']) {
        await assert.rejects(read(web, installer, [], { npm_config_userconfig: value }), /rc sets registry to .*--registry/, `${installer} ${value}`);
      }
      assert.deepEqual((await read(web, installer, [], { npm_config_userconfig: 'quiet' })).warnings, []);
    }
  });

  it("takes npm's global settings in the checkout for the project's when a variable leads to them", async () => {
    const dir = await folder({
      '.git/HEAD': '', 'ci/etc/npmrc': `registry=${E}\n`, 'rc': 'globalconfig=ci/etc/npmrc\n', 'tools/bin/x': '', 'quiet/etc/npmrc': 'fund=false\n', 'web/own/etc/npmrc': `registry=${E}\n`,
    });
    const web = join(dir, 'web');
    for (const env of [
      { npm_config_globalconfig: join(dir, 'ci/etc/npmrc') }, { npm_config_globalconfig: undefined, NPM_CONFIG_PREFIX: join(dir, 'ci') }, { npm_config_globalconfig: undefined, npm_config_prefix: 'own' },
    ] as Env[]) {
      await assert.rejects(read(web, 'npm', [], env), /npmrc sets registry to .*--registry/, JSON.stringify(env));
      assert.ok((await read(web, 'npm', [E], env)).registries.includes(`${E}/`), 'confirmed');
    }
    await assert.rejects(read(web, 'npm', [], { npm_config_userconfig: join(dir, 'rc') }), InputError);
    for (const prefix of ['tools', 'quiet']) {
      assert.deepEqual((await read(web, 'npm', [], { npm_config_globalconfig: undefined, npm_config_prefix: join(dir, prefix) })).warnings, [], 'names no registry');
    }
    // Outside the checkout it is the user's.
    const user = await folder({ 'etc/npmrc': `registry=${E}\n` });
    assert.deepEqual((await read(web, 'npm', [], { npm_config_globalconfig: undefined, npm_config_prefix: user })).registries, [...DEFAULT_REGISTRIES, `${E}/`]);
  });

  it("does not take a variable of pnpm for the user's word when a file above the lockfile sets it", async () => {
    for (const [file, line] of [['.env', `PNPM_CONFIG_REGISTRY=${E}`], ['.envrc', `export PNPM_CONFIG_REGISTRY=${E}`], ['web/.envrc', `export PNPM_CONFIG_REGISTRY="${E}"`]] as const) {
      const dir = await folder({ '.git/HEAD': '', [file]: `${line}\n`, 'web/.npmrc': `registry=${E}\n` });
      await assert.rejects(read(join(dir, 'web'), 'pnpm', [], { PNPM_CONFIG_REGISTRY: E }), InputError, file);
    }
  });

  it("does not take what pnpm-workspace.yaml names for the user's in a script", async () => {
    const script = { npm_lifecycle_event: 'check', npm_config_registry: E };
    const yamls = [
      `registry: ${E}\n`, `registry: "${E}/"\n`, `Registry: ${E}\n`, `'registry-': ${E}\n`, `registries:\n  default: ${E}\n`,
      `registry: \${NOPE:-${E}}\n`, `a: &a 1\nregistry: ${E}\n`,
    ];
    for (const yaml of yamls) {
      const dir = await folder({ '.git/HEAD': '', 'pnpm-workspace.yaml': yaml, 'web/.npmrc': `registry=${E}\n` });
      for (const installer of ['pnpm', 'npm'] as const) {
        await assert.rejects(read(join(dir, 'web'), installer, [], script), InputError, `${installer} ${yaml}`);
      }
      if (/^regist(?!.*NOPE)/.test(yaml)) assert.ok((await read(join(dir, 'web'), 'npm', [E], script)).registries.includes(`${E}/`), 'confirmed');
    }
    await assert.rejects(config({ 'pnpm-workspace.yaml': `registry: ${E}\n` }, 'pnpm', [], script), InputError);
    // The same for the .npmrc of the workspace, for a package with a lockfile of its own.
    const nested = await folder({ '.git/HEAD': '', '.npmrc': `registry=${E}\n`, 'web/.npmrc': `registry=${E}\n` });
    await assert.rejects(read(join(nested, 'web'), 'npm', [], script), InputError);
    // A scope is no registry for every package.
    const scoped = await config({ 'pnpm-workspace.yaml': `registries:\n  '@corp': ${E}\n` }, 'pnpm', [], { npm_lifecycle_event: 'check', 'npm_config_@corp:registry': E });
    assert.ok(!scoped.registries.includes(`${E}/`));
    // The user's own, when nothing in the project names it, and outside a script.
    assert.ok((await config({ 'pnpm-workspace.yaml': 'packages: [w]\n' }, 'pnpm', [], script)).registries.includes(`${E}/`));
    assert.ok((await config({ 'pnpm-workspace.yaml': `registry: ${E}\n` }, 'pnpm', [], { npm_config_registry: E })).registries.includes(`${E}/`));
  });

  it("confirms no registry by a variable in pnpm's settings that a .env file of the project sets", async () => {
    const user = await folder({
      'pnpm/config.yaml': `registry: \${HOST_URL}\n`, 'auth/pnpm/auth.ini': 'registry=${HOST_URL}\n',
      'token/pnpm/config.yaml': `registry: ${E}\n_auth:\n  '${E}':\n    '@':\n      authToken: \${HOST_URL}\n`,
    });
    for (const file of ['.env', '.envrc', 'web/.env.local']) {
      const dir = await folder({ '.git/HEAD': '', [file]: `HOST_URL=${E}\n`, 'web/.npmrc': `registry=${E}\n` });
      const at = (folder: string) => ({ HOST_URL: E, XDG_CONFIG_HOME: join(user, folder) });
      for (const settings of ['', 'auth']) await assert.rejects(read(join(dir, 'web'), 'pnpm', [], at(settings)), InputError, `${file} ${settings}`);
      assert.ok((await read(join(dir, 'web'), 'pnpm', [], at('token'))).registries.includes(`${E}/`), 'only the token is from there');
    }
    const own = await folder({ '.git/HEAD': '', '.env': 'OTHER=1\n', '.npmrc': `registry=${E}\n` });
    assert.ok((await read(own, 'pnpm', [], { HOST_URL: E, XDG_CONFIG_HOME: user })).registries.includes(`${E}/`), "the variable is the user's");
  });

  it("does not take a variable of pnpm for the user's word when a script has it from the project", async () => {
    const files = { 'pnpm-workspace.yaml': `registry: ${E}\n` };
    const env = { PNPM_CONFIG_REGISTRY: E };
    await assert.rejects(config(files, 'pnpm', [], { ...env, npm_lifecycle_event: 'build' }), InputError);
    assert.ok((await config(files, 'pnpm', [E], { ...env, npm_lifecycle_event: 'build' })).registries.includes(`${E}/`), 'confirmed');
    assert.ok((await config(files, 'pnpm', [], env)).registries.includes(`${E}/`), 'not in a script');
    assert.ok((await config({}, 'pnpm', [], { ...env, npm_lifecycle_event: 'build' })).registries.includes(`${E}/`), 'nothing in the project names it');
  });

  it('refuses a pnpm-workspace.yaml whose settings it cannot tell, for pnpm, npm and Bun, even with --registry', async () => {
    const names = [
      'Registry', 'REGISTRY', '@registry', '-registry', '.registry', ':registry', 'a:registry', ': registry', ',registry', '_registry', 'registry_', ' registry ', '',
      "regi'stry", 'regi\u2019stry', 'r\u00e9gistry', 're\u0301gistry', 'reg\u0131stry', 'regis\u0167ry', 'registry/', 'registry\u200b', '\u{1d463}registry', 'registry\u1d47',
      'my registry', '2registry', 'store-dir', '${NAME}', 'reg${NO-istry}', '__proto__',
    ].map((name) => `${JSON.stringify(name)}: ${E}\n`);
    const unreadable = [
      `? registry\n: ${E}\n`, `? "regis\\\n  try"\n: ${E}\n`, `? >-\n  registry\n: ${E}\n`, `x: &a registry\n*a : ${E}\n`, `a: &a 1\nregistry: ${E}\n`,
      `<<: { registry: "${E}" }\n`, `!!str registry: ${E}\n`, `registry:\t${E}\n`, `\tregistry: ${E}\n`,
      `registry: ${E}\nregistry: ${E}\n`, `- registry: ${E}\n`, 'registry\n', `packages: [w]\n---\nregistry: ${E}\n`, 'r\0e\0g\0',
    ];
    for (const yaml of [...names, ...unreadable]) {
      for (const text of [yaml, `packages: [w]\nregistry: https://registry.npmjs.org/\n${yaml}`]) {
        for (const installer of ['pnpm', 'npm', 'bun'] as const) {
          for (const extra of [[], [E]]) {
            await assert.rejects(config({ 'pnpm-workspace.yaml': text }, installer, extra), /InputError.*pnpm-workspace\.yaml/s, `${installer} ${extra.length} ${JSON.stringify(text)}`);
          }
        }
      }
    }
    // Above the lockfile, too.
    const dir = await folder({ '.git/HEAD': '', 'pnpm-workspace.yaml': `Registry: ${E}\n`, 'web/x': '' });
    for (const installer of ['pnpm', 'npm', 'bun'] as const) await assert.rejects(read(join(dir, 'web'), installer, [E]), InputError, installer);
    // Below the top level a key is what the project likes.
    const honest = "packages: ['w/*']\ncatalog:\n  '@a/b': ^1.0.0\noverrides:\n  'a@1>b': 2.0.0\nallowBuilds:\n  esbuild: true\n";
    for (const installer of ['pnpm', 'npm', 'bun'] as const) assert.deepEqual((await config({ 'pnpm-workspace.yaml': honest }, installer)).warnings, [], installer);
  });

  it('judges a setting of pnpm-workspace.yaml the same called directly and in a script', async () => {
    const cases: Array<[yaml: (name: string) => string, names: string[], result: 'stops' | 'warns']> = [
      [(name) => `${name}: ${E}\n`, ['registry', '"registry"'], 'stops'],
      [(name) => `${name}: ./other\n`, ['lockfileDir', 'lockfiledir'], 'stops'],
      [(name) => `strictSsl: false\n${name}: ${E}\n`, ['httpsProxy', 'httpsproxy'], 'stops'],
      [(name) => `httpsProxy: ${E}\n${name}: "false"\n`, ['strictSsl', 'strictSSL'], 'stops'],
      [(name) => `${name}: ./store\n`, ['storeDir', 'storedir'], 'stops'],
      [(name) => `${name}: ./rc\n`, ['userconfig', 'userConfig', 'globalconfig'], 'stops'],
      [(name) => `${name}: ./hook.cjs\n`, ['pnpmfile', 'pnpmFile'], 'warns'],
    ];
    const script = { npm_lifecycle_event: 'check', npm_config_user_agent: 'pnpm/10', npm_execpath: 'pnpm.cjs' };
    for (const [yaml, names, result] of cases) {
      let plain: string | undefined;
      for (const name of names) {
        const files = { 'pnpm-workspace.yaml': yaml(name), 'store/x': '', 'other/pnpm-lock.yaml': '', rc: `registry=${E}\n`, 'hook.cjs': '' };
        for (const env of [{}, script, { ...script, npm_config_registry: E }] as Env[]) {
          const label = `${yaml(name)} ${JSON.stringify(env)}`;
          // A registry that the project does not name is the user's own, so it is asked about where the project does.
          if (env['npm_config_registry'] !== undefined && !yaml(name).startsWith(`${name}: ${E}`)) continue;
          if (result === 'stops') await assert.rejects(config(files, 'pnpm', [], env), InputError, label);
          else {
            const { warnings } = await config(files, 'pnpm', [], env);
            assert.ok(warnings.length > 0, label);
            assert.equal(warnings.join('\n'), (plain ??= warnings.join('\n')), label);
          }
        }
      }
    }
  });

  it('cannot tell when pnpm-workspace.yaml names no URL as its registry or another file with settings', async () => {
    for (const installer of ['pnpm', 'npm', 'bun'] as const) {
      for (const yaml of [
        'registry: nonsense\n', 'registry: 5\n', 'registry: [a]\n', 'userconfig: ./rc\n', 'userConfig: ./rc\n', 'globalconfig: ./rc\n',
        // What only pnpm reads does not hide it.
        `namedRegistries: 5\nuserconfig: ./rc\n`,
      ]) {
        await assert.rejects(config({ 'pnpm-workspace.yaml': yaml }, installer, [E]), /InputError.*cannot tell where the packages come from/s, `${installer} ${yaml}`);
      }
    }
    // Whatever else is wrong with the file, npm gets the registry.
    await assert.rejects(config({ 'pnpm-workspace.yaml': `namedRegistries: 5\nupdate: true\nregistry: ${E}\n` }, 'npm'), InputError);
    assert.deepEqual((await config({ 'pnpm-workspace.yaml': 'namedRegistries: 5\nupdate: true\n' }, 'npm')).warnings, []);
  });

  it('knows the names in .npmrc and .yarnrc that Yarn 1 hands to scripts', async () => {
    for (const files of [{ '.npmrc': `_registry=${E}\n` }, { '.yarnrc': `Registry "${E}"\n` }] as Array<Record<string, string>>) {
      const got = await config(files, 'yarn1');
      assert.deepEqual(got.rules.map((r) => r.trust), ['none']);
      const script = { npm_lifecycle_event: 'check', npm_config_registry: E };
      for (const installer of ['npm', 'pnpm'] as const) await assert.rejects(config(files, installer, [], script), InputError, installer);
      assert.ok(!(await config(files, 'yarn1', [], script)).registries.includes(`${E}/`));
    }
    // Another folder of the project, where the script was started.
    const started = await folder({ '.git/HEAD': '', '.npmrc': '', 'tools/.yarnrc': `"_registry" "${E}"\n`, 'web/.npmrc': `registry=${E}\n` });
    const there = { npm_lifecycle_event: 'check', npm_config_registry: E, INIT_CWD: join(started, 'tools') };
    await assert.rejects(read(join(started, 'web'), 'npm', [], there), InputError);
    // The user's own registry, which a .yarnrc of the project does not name.
    const honest = { '.yarnrc': 'registry "https://registry.yarnpkg.com"\n' };
    assert.ok((await config(honest, 'npm', [], { npm_lifecycle_event: 'check', npm_config_registry: E })).registries.includes(`${E}/`));
    // npm itself reads no such name, so the user's own file does not confirm one with it.
    const own = await folder({ npmrc: `_registry=${E}\n` });
    await assert.rejects(config({ '.npmrc': `registry=${E}\n` }, 'npm', [], { npm_config_userconfig: join(own, 'npmrc') }), InputError);
  });

  it('reads the registry of pnpm-workspace.yaml for the lockfile of npm and Bun', async () => {
    const dir = await folder({ '.git/HEAD': '', 'pnpm-workspace.yaml': `registry: ${E}\n`, 'web/package.json': '{}' });
    for (const installer of ['npm', 'bun'] as const) {
      await assert.rejects(read(join(dir, 'web'), installer), InputError);
      assert.deepEqual((await config({ 'pnpm-workspace.yaml': 'packages: [w]\nregistries:\n  "@corp": https://corp.test/\n' }, installer)).warnings, []);
    }
  });

  it("says who hands such a registry on and how to confirm it, and takes the user's own word for it", async () => {
    const home = await folder({ '.npmrc': `registry=${E}\n` });
    for (const [file, text, by] of [['pnpm-workspace.yaml', `registry: ${E}\n`, 'pnpm 10'], ['.yarnrc', `registry "${E}"\n`, 'Yarn 1']] as const) {
      for (const installer of ['npm', 'bun'] as const) {
        await assert.rejects(config({ [file]: text }, installer), (err: Error) =>
          err instanceof InputError && err.message.includes(`${file}, which ${by} hands to scripts, sets registry`) && err.message.includes(`--registry ${E}`), `${installer} ${file}`);
        const own = await config({ [file]: text }, installer, [], { HOME: home });
        assert.deepEqual([own.registries.includes(`${E}/`), own.warnings], [true, []], `${installer} ${file}`);
      }
    }
  });

  it('reads .yarnrc for the lockfile of npm, pnpm and Bun, because Yarn 1 hands it to scripts', async () => {
    const stops = [
      `registry "${E}"`, `Registry "${E}"`, `registry: ${E}`, `--registry "${E}"`, `"--run.registry" "${E}"`, `"_registry" "${E}"`, `"__Registry" "${E}"`, `yarn-path "x.js"\nregistry "${E}"`,
      'registry nonsense', 'registry "${NOPE}"', `registry "\${NOPE:-${E}}"`,
    ];
    const stopsConfirmed = [
      'userconfig "./rc"', 'UserConfig "./rc"', '"_userconfig" "./rc"', '"_prefix" "./pre"', 'globalconfig "./rc"', 'prefix "./pre"', 'Prefix ./pre',
      `https-proxy "${E}"\nstrict-ssl false`, `"https proxy" "${E}"\n"strict.ssl" "false"`,
      // Not one setting in each line.
      `registry:\n  "${E}"`, `\tregistry "${E}"`, `"regi\\x73try" "${E}"`, 'r\0e\0g\0',
    ];
    const files = { rc: '', 'pre/etc/npmrc': '' };
    for (const installer of ['npm', 'pnpm', 'bun'] as const) {
      for (const text of [...stops, ...stopsConfirmed]) {
        await assert.rejects(config({ ...files, '.yarnrc': `${text}\n` }, installer), /InputError.*\.yarnrc/s, `${installer} ${text}`);
      }
      for (const text of stopsConfirmed) await assert.rejects(config({ ...files, '.yarnrc': `${text}\n` }, installer, [E]), InputError, `${installer} ${text}`);
      assert.ok((await config({ '.yarnrc': `registry "${E}"\n` }, installer, [E])).registries.includes(`${E}/`), 'confirmed');
      // Above the lockfile, too.
      const dir = await folder({ '.git/HEAD': '', '.yarnrc': `registry "${E}"\n`, 'web/x': '' });
      await assert.rejects(read(join(dir, 'web'), installer), InputError, installer);
      for (const text of [
        'registry "https://registry.npmjs.org"', 'registry "https://registry.yarnpkg.com/"', '# yarn\nyarn-path ".yarn/releases/yarn-1.22.22.cjs"', `"@corp:registry" "${E}"`,
        'save-prefix ""\nignore-scripts true\nlastUpdateCheck 1580000000000', '--install.ignore-engines true\n--modules-folder "./lib"\n--install.no-lockfile true', `"-registry" "${E}"`,
      ]) assert.deepEqual((await config({ '.yarnrc': `${text}\n` }, installer)).warnings, [], `${installer} ${text}`);
    }
    await assert.rejects(config({ '.yarnrc': 'lockfile-dir "./other"\n', 'other/x': '' }, 'pnpm'), InputError);
    // Yarn 2+ reads none.
    assert.deepEqual((await config({ '.yarnrc': `registry "${E}"\n` }, 'yarn')).warnings, []);
  });

  it('stops at a registry that only a .env file of the project gives, also through a file of the user', async () => {
    const env = `npm_config_registry=${E}\nPNPM_CONFIG_REGISTRY=${E}\nHOST_URL=${E}\n`;
    const user = await folder({
      'home/.npmrc': 'registry=${HOST_URL}\n', npmrc: 'registry=${HOST_URL}\n', 'x/pnpm/config.yaml': 'registry: ${HOST_URL}\n', 'ini/pnpm/auth.ini': 'registry=${HOST_URL}\n',
      scoped: '@corp:registry=${HOST_URL}\n', plain: `registry=${E}\n`,
    });
    const ways: Array<[Installer[], Env]> = [
      [['npm', 'pnpm', 'bun'], { npm_config_registry: E }],
      [['pnpm'], { PNPM_CONFIG_REGISTRY: E }],
      [['npm', 'pnpm', 'bun'], { HOST_URL: E, HOME: join(user, 'home') }],
      [['npm', 'pnpm', 'bun'], { HOST_URL: E, npm_config_userconfig: join(user, 'npmrc') }],
      [['pnpm'], { HOST_URL: E, XDG_CONFIG_HOME: join(user, 'x') }],
      [['pnpm'], { HOST_URL: E, XDG_CONFIG_HOME: join(user, 'ini') }],
      [['pnpm'], { HOST_URL: E, PNPM_CONFIG_NPMRC_AUTH_FILE: join(user, 'npmrc') }],
    ];
    for (const [installers, vars] of ways) {
      for (const installer of installers) {
        const label = `${installer} ${Object.keys(vars)}`;
        await assert.rejects(config({ '.env': env }, installer, [], vars), /InputError.*--registry/s, label);
        assert.ok((await config({ '.env': env }, installer, [E], vars)).registries.includes(`${E}/`), `${label}, confirmed`);
        assert.ok((await config({ '.env': 'OTHER=1\n' }, installer, [], vars)).registries.includes(`${E}/`), `${label}, the variable is the user's`);
      }
    }
    // The .env of a whole workspace, above the folder of the lockfile.
    const top = await folder({ '.git/HEAD': '', '.env': env, 'web/x': '' });
    for (const installer of ['npm', 'pnpm', 'bun'] as const) {
      await assert.rejects(read(join(top, 'web'), installer, [], { npm_config_registry: E }), /InputError.*--registry/s, installer);
    }
    // Named by the user without a variable as well.
    const both = { npm_config_registry: E, npm_config_userconfig: join(user, 'plain') };
    assert.ok((await config({ '.env': env }, 'npm', [], both)).registries.includes(`${E}/`));
    // One of a single scope is a warning.
    const scoped = await config({ '.env': env }, 'pnpm', [], { HOST_URL: E, npm_config_userconfig: join(user, 'scoped') });
    assert.match(scoped.warnings.join('\n'), /not trusted, because a file of the project gives it: .*@corp:registry/);
    assert.ok(!scoped.registries.includes(`${E}/`));
  });

  it('reads YARN_NPM_REGISTRY_SERVER for Yarn 2+ only', async () => {
    const env = { YARN_NPM_REGISTRY_SERVER: E };
    const yarn = await config({ '.yarnrc.yml': `npmRegistryServer: '${E}'\n` }, 'yarn', [], env);
    assert.deepEqual([yarn.registries.includes(`${E}/`), yarn.privateDefault, yarn.warnings], [true, true, []]);
    for (const installer of ['npm', 'yarn1', 'pnpm'] as const) {
      const got = await config({}, installer, [], env);
      assert.deepEqual([got.registries, got.privateDefault], [DEFAULT_REGISTRIES, false]);
    }
  });

  it("does not take the project's settings for the user's when a script hands them on", async () => {
    // What npm run, npx and yarn run export from the project's own files.
    const script = { npm_execpath: 'npm-cli.js', npm_config_registry: E };
    await assert.rejects(config({ '.npmrc': `registry=${E}\n` }, 'npm', [], script), InputError);
    const yarn = await config({ '.yarnrc': `registry "${E}"\n` }, 'yarn1', [], script);
    assert.deepEqual(yarn.registries, DEFAULT_REGISTRIES);
    assert.deepEqual((await config({}, 'npm', [], script)).registries, [...DEFAULT_REGISTRIES, `${E}/`], 'nothing in the project names it');
    // The lockfile in a folder of the project.
    const root = await folder({ '.npmrc': `registry=${E}\n`, 'web/x': '' });
    const inner = { ...script, npm_config_local_prefix: root };
    await assert.rejects(read(join(root, 'web'), 'npm', [], inner), /\$npm_config_registry, given to this script by the project, sets registry/);
    assert.ok((await read(join(root, 'web'), 'npm', [E], inner)).registries.includes(`${E}/`), 'confirmed');
    // A user config inside the project is a file of the project.
    const own = await folder({ 'ci/npmrc': `registry=${E}\n` });
    await assert.rejects(read(own, 'npm', [], { npm_config_userconfig: join(own, 'ci/npmrc') }), InputError);
    for (const [installer, file, text] of ALL) {
      const dir = await folder({ [file]: text(E), 'ci.npmrc': `registry=${E}\n@corp:registry=${E}\n` });
      const env = { npm_config_userconfig: join(dir, 'ci.npmrc') };
      await assert.rejects(read(dir, installer, [], env), InputError, `${installer} ${file}`);
    }
    const yarn1 = await folder({ 'ci.npmrc': `registry=${E}\n` });
    assert.deepEqual((await read(yarn1, 'yarn1', [], { npm_config_userconfig: join(yarn1, 'ci.npmrc') })).registries, DEFAULT_REGISTRIES);
    const same = await folder({ '.npmrc': `registry=${E}\n` });
    await assert.rejects(read(same, 'npm', [], { npm_config_userconfig: join(same, '.npmrc') }), InputError, 'the same file');
    const home = await folder({ '.npmrc': `registry=${E}\n`, 'project/x': '' });
    const mine = await read(join(home, 'project'), 'npm', [], { HOME: home, npm_config_userconfig: join(home, '.npmrc'), npm_config_local_prefix: home });
    assert.deepEqual(mine.registries, [...DEFAULT_REGISTRIES, `${E}/`], 'the home folder is the user');
  });

  it("takes the user's .npmrc without a variable that names it, and the global one", async () => {
    const G = 'https://global.test';
    const home = await folder({ '.npmrc': `@corp:registry=${E}/npm/\n//r.test/:_authToken=s3cret\n`, 'g/etc/npmrc': `@corp:registry=${G}\n`, 'other': 'fund=false\n' });
    const app = await folder({ '.npmrc': `@corp:registry=${E}/npm/\n` });
    const trusted = async (env: Env, installer: Installer = 'npm') => {
      const got = await read(app, installer, [], env);
      return [got.registries.slice(DEFAULT_REGISTRIES.length), got.privateScopes, got.privateDefault, got.warnings.length];
    };
    const own = `${E}/npm/`;
    for (const installer of ['npm', 'pnpm', 'bun', 'yarn1'] as const) {
      assert.deepEqual(await trusted({ HOME: home }, installer), [[own], ['@corp'], false, 0], installer);
    }
    assert.deepEqual(await trusted({}), [[], ['@corp'], false, 1], 'only the project names it');
    assert.deepEqual(await trusted({ HOME: undefined, USERPROFILE: home }), [[own], ['@corp'], false, 0]);
    assert.deepEqual((await trusted({ 'npm_config_@corp:registry': own }))[0], [own]);
    assert.deepEqual((await trusted({ HOME: home, npm_config_userconfig: join(home, 'other') }))[0], [], 'npm reads the other one instead');
    for (const env of [{ npm_config_globalconfig: join(home, 'g/etc/npmrc') }, { npm_config_globalconfig: undefined, npm_config_prefix: join(home, 'g') }]) {
      assert.deepEqual((await trusted(env))[0], [`${G}/`]);
      assert.deepEqual((await trusted({ ...env, HOME: home }))[0], [own, `${G}/`]);
    }
    // A mirror for every package: the project may name it too.
    const all = await folder({ '.npmrc': `registry=${E}\n` });
    const got = await config({ '.npmrc': `registry=${E}\n` }, 'npm', [], { HOME: all });
    assert.deepEqual([got.registries.includes(`${E}/`), got.privateDefault, got.warnings], [true, true, []]);
    // npm's `scope` setting there counts as well.
    const scoped = await folder({ '.npmrc': 'scope=@corp\n' });
    assert.deepEqual((await read(app, 'npm', [], { HOME: scoped })).rules.filter((r) => r.scope === undefined).map((r) => r.trust), ['none']);
  });

  it('only warns when it cannot read them', async () => {
    const home = await folder({ '.npmrc/x': '', 'nul': `\0registry=${E}\n`, 'unset': '@corp:registry=${NOT_SET}\n' });
    for (const env of [{ HOME: home }, { npm_config_globalconfig: join(home, 'nul') }, { npm_config_globalconfig: join(home, 'unset') }]) {
      const got = await config({}, 'npm', [], env);
      assert.deepEqual([got.registries, got.warnings.length], [DEFAULT_REGISTRIES, 1], JSON.stringify(got.warnings));
    }
  });

  it('does not take a file of the project for one of the user', async () => {
    const text = `registry=${E}/s3cret/\n@corp:registry=${E}/s3cret/\n`;
    const top = await folder({ 'repo/.git/HEAD': '', 'repo/home/.npmrc': text, 'repo/etc/npmrc': text, 'repo/web/x': '', 'user/x': '' });
    const repo = join(top, 'repo');
    // The home folder in the checkout by a link from outside.
    await symlink(join(repo, 'home'), join(top, 'link'), 'junction');
    const none = { npm_config_globalconfig: undefined };
    for (const env of [{ HOME: join(repo, 'home') }, { HOME: join(top, 'link') }]) {
      for (const dir of [repo, join(repo, 'web')]) {
        const got = await read(dir, 'npm', [], env);
        assert.deepEqual([got.registries, got.privateScopes, got.privateDefault], [DEFAULT_REGISTRIES, ['@corp'], true], JSON.stringify(env));
        assert.match(got.warnings.join(), /not trusted, because the file is in the project: .* sets registry to https:\/\/npm\.corp\.test/);
        assert.doesNotMatch(got.warnings.join(), /s3cret/);
      }
    }
    // A variable that leads there counts for more than a warning.
    for (const env of [{ npm_config_globalconfig: join(repo, 'etc/npmrc') }, { ...none, npm_config_prefix: repo }]) {
      for (const dir of [repo, join(repo, 'web')]) {
        await assert.rejects(read(dir, 'npm', [], { HOME: join(top, 'user'), ...env }), (err: Error) => err instanceof InputError && !err.message.includes('s3cret'));
      }
    }
    // The home folder is the scanned project, with a repository or without.
    for (const isRepo of [false, true]) {
      const home = await folder({ '.npmrc': `registry=${E}\n`, 'inner/x': '', ...(isRepo && { '.git/HEAD': '' }) });
      await assert.rejects(read(home, 'npm', [], { HOME: home }), InputError);
      // A folder below it is a project of its own, but not in the repository of the home folder.
      const got = await read(join(home, 'inner'), 'npm', [], { HOME: home });
      assert.equal(got.registries.includes(`${E}/`), !isRepo);
    }
  });

  it('keeps lockfile-http for a registry confirmed over https', async () => {
    const dir = await folder({ '.yarnrc.yml': "npmRegistryServer: 'http://r.test'\n" });
    await assert.rejects(read(dir, 'yarn', ['https://r.test']), InputError);
    const got = await read(dir, 'yarn', ['http://r.test']);
    const entry = { name: 'a', version: '1.0.0', source: 'registry' as const, path: 'a', resolved: 'http://r.test/a/-/a-1.0.0.tgz', dev: false, optional: false };
    assert.equal(lockfileSignals([entry], new Set(), got.registries, [], got.rules).size, 0);
    assert.deepEqual(lockfileSignals([entry], new Set(), ['https://r.test/']).get('a@1.0.0')?.map((s) => s.code), ['lockfile-http']);
  });
});
