import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import type { Installer } from '../../src/lockfile/index.ts';
import { allowedRegistries, npmrcSettings, yarnrcRegistries } from '../../src/lockfile/registries.ts';
import { DEFAULT_REGISTRIES, lockfileSignals } from '../../src/lockfile/tamper.ts';
import type { Env } from '../../src/types.ts';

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
  allowedRegistries(join(dir, LOCKS[installer]), { installer, folders }, extra, { HOME: join(dir, 'home'), ...env });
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
    assert.deepEqual((await config(files, 'npm')).warnings, []);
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
      assert.deepEqual((await config({ '.npmrc': `${name}=./other\n` }, 'pnpm')).warnings, [], 'pnpm does not follow it');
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
    assert.deepEqual(got.registries, [...DEFAULT_REGISTRIES, 'https://flag.test/', 'https://env.test/', `${E}/`, `${GITHUB}/`]);
    assert.deepEqual([got.privateScopes, got.privateDefault], [['@acme'], true]);
    assert.match(got.warnings.join(), /user\.npmrc: registry is not an http\(s\) URL; ignored/);
    await assert.rejects(config({}, 'npm', ['ftp://x']), InputError);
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
    const inner = await read(join(root, 'web'), 'npm', [], { ...script, npm_config_local_prefix: root });
    assert.deepEqual(inner.registries, DEFAULT_REGISTRIES);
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

  it('keeps lockfile-http for a registry confirmed over https', async () => {
    const dir = await folder({ '.yarnrc.yml': "npmRegistryServer: 'http://r.test'\n" });
    await assert.rejects(read(dir, 'yarn', ['https://r.test']), InputError);
    const got = await read(dir, 'yarn', ['http://r.test']);
    const entry = { name: 'a', version: '1.0.0', source: 'registry' as const, path: 'a', resolved: 'http://r.test/a/-/a-1.0.0.tgz', dev: false, optional: false };
    assert.equal(lockfileSignals([entry], new Set(), got.registries, [], got.rules).size, 0);
    assert.deepEqual(lockfileSignals([entry], new Set(), ['https://r.test/']).get('a@1.0.0')?.map((s) => s.code), ['lockfile-http']);
  });
});
