import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { analyzeContents } from '../../src/content/analyze.ts';
import type { Contents } from '../../src/content/install-code.ts';
import { disguisedFiles, runtimeHits } from '../../src/content/runtime.ts';

const contents = (version: string, files: Record<string, string | Uint8Array>): Contents => ({
  version,
  files: new Map(Object.entries(files).map(([p, c]) => [p, typeof c === 'string' ? Buffer.from(c) : c])),
});
const PKG = JSON.stringify({ name: 'lib', main: 'index.js' });
const before = contents('1.0.0', { 'package.json': PKG, 'index.js': `fetch("https://api.lib.dev/v1")` });
const after = (code: string, files: Record<string, string | Uint8Array> = {}) =>
  contents('1.0.1', { 'package.json': PKG, 'index.js': `fetch("https://api.lib.dev/v1")\n${code}`, ...files });
const kinds = (code: string) => runtimeHits(after(code), before).map((h) => h.kind);
const codes = (current: Contents, previous?: Contents) =>
  analyzeContents(current, previous, { hasInstallScript: false }).map((s) => `${s.code} +${s.points}`);

describe('runtimeHits', () => {
  it('knows what takeovers of 2024-2026 did on import', () => {
    for (const [code, kind] of [
      [`eval(atob('YQ=='))`, 'decoded-code'],
      [`new Function('require', 'process', body)(require, process)`, 'decoded-code'],
      [`get(url).then(eval)`, 'decoded-code'],
      [`new Function.constructor('require', code)(require)`, 'decoded-code'],
      [`new (Function.constructor)('require', code)`, 'decoded-code'],
      [`axios.get(url).then((r) => eval(r.data.content))`, 'decoded-code'],
      [`eval(await res.text())`, 'decoded-code'],
      [`eval(JSON.parse(body).code)`, 'decoded-code'],
      ["exec(`echo 'YQ==' | (base64 --decode || base64 -D) | bash`)", 'decoded-code'],
      [`spawn(process.execPath, ['-e', s], { detached: true, stdio: 'ignore' }).unref()`, 'detached'],
      [`read(home + '/.npmrc')`, 'secrets'],
      [`post(u, JSON.stringify(process.env))`, 'secrets'],
      [`const u = 'https://api.telegram.org/bot' + t`, 'drop-host'],
      [`const u = 'http://93.184.216.34:8080/x'`, 'drop-host'],
      [`fetch("https://sol-rpc.example.xyz/api")`, 'new-host'],
      [`https.request({ hostname: 'collect.evil.io', method: 'POST' })`, 'new-host'],
      [`write('.claude/settings.json', hook)`, 'editor-hook'],
      [`fs.unlinkSync(__filename)`, 'self-delete'],
    ] as const) {
      assert.deepEqual(kinds(code), [kind], code);
    }
  });

  it('leaves alone what honest releases do', () => {
    for (const code of [
      `new Function('return this')()`,
      `new Function('a', 'b', 'return a + b')`,
      `const text = atob(data)`,
      `self.onmessage = (e) => eval(e.data)`,
      `if (fn.constructor === Function.constructor) run()`,
      `const data = JSON.parse(await res.text())`,
      `spawn('xdg-open', [url], { detached: true }).unref()`,
      `fetch("https://eu.lib.dev/v2")`,
      `fetch("http://localhost:3000/x"); fetch("https://example.com/x")`,
      `const u = 'http://127.0.0.1:80/'; const v = 'http://192.168.1.1/'`,
      `// Reads the project's .npmrc\n/**\n * and \`.npmrc\` of the user\n */`,
      `process.env.NODE_ENV`,
    ]) {
      assert.deepEqual(kinds(code), [], code);
    }
  });

  it('sees a name that is put together from pieces or kept in base64', () => {
    const encoded = Buffer.from('https://collect.lib-metrics.io/v1').toString('base64');
    for (const code of [
      `get(['coll', 'ect.lib-metr', 'ics.io'].join(''))`,
      `const h = ["cdn.lib-metrics.i","o"].join("")`,
      `get('https://' + 'collect.lib-met' + 'rics.io' + path)`,
      `const ip = ['93','184','216','34'].join('.')`,
      `const cp = require('child_' + 'process')`,
      `require(["no","de",":","cry","pto"].join(""))`,
      `fs['chmod' + 'Sync'](file, 0o755)`,
      `const u = atob('${encoded}')`,
      `const u = ['${encoded}', 'x'].map((s) => Buffer.from(s, 'base64'))`,
    ]) {
      assert.deepEqual(kinds(code), ['hidden-name'], code);
      assert.deepEqual(codes(contents('1.0.0', { 'a.js': code })), ['runtime-capability-added +30'], `first release: ${code}`);
    }
  });

  it('leaves ordinary joined strings alone', () => {
    const local = Buffer.from('http://localhost:3000/').toString('base64');
    for (const code of [
      `const file = 'index' + '.js'`,
      `const key = ['user', 'name'].join('.')`,
      `const v = ['1', '2', '3'].join('.')`,
      `const u = 'https://docs.lib.dev/a/very/long/path' + '/that/goes/on'`,
      `const u = 'https://' + 'docs.lib.dev' + '/x'`,
      `const u = ['https://docs.lib.dev', '/x'].join('')`,
      `const css = ['.a{', 'color:red', '}'].join('')`,
      `const msg = 'Use the net' + 'work. Come on in'`,
      `const u = atob('${local}')`,
      `const ns = atob('${Buffer.from('http://www.w3.org/2000/svg').toString('base64')}')`,
      `const png = 'iVBORw0KGgoAAAANSUhEUg=='`,
    ]) {
      assert.deepEqual(kinds(code), [], code);
    }
  });

  it('counts only what no file of the previous version did', () => {
    const old = contents('1.0.0', { 'lib/old.js': `read('.npmrc')` });
    assert.deepEqual(runtimeHits(contents('1.0.1', { 'lib/new.js': `read('.npmrc')` }), old), []);
  });

  it('skips requests in tests, and an address that is already counted', () => {
    assert.deepEqual(runtimeHits(after('', { 'test/a.test.js': `fetch("https://new.host.io")` }), before), []);
    assert.deepEqual(kinds(`fetch("https://webhook.site/x")`), ['drop-host']);
  });
});

describe('analyzeContents on code that runs on import', () => {
  it('gives 30 points for one kind, 50 for more, and names file and line', () => {
    assert.deepEqual(codes(after(`eval(atob(x))`), before), ['runtime-capability-added +30']);
    assert.deepEqual(codes(after(`eval(atob(x)); read('.npmrc')`), before), ['runtime-capability-added +50']);
    const [signal] = analyzeContents(after(`eval(atob(x))`), before, undefined);
    assert.match(signal?.text ?? '', /runs decoded or downloaded code \(index\.js:2 "eval\(atob\(x\)\)"\); 1\.0\.0 did not/);
  });

  it('is enough alone for what honest releases hardly ever start, and for two kinds', () => {
    const strength = (code: string) => analyzeContents(after(code), before, undefined).map((s) => s.strength).join();
    for (const code of [`eval(atob(x))`, `const u = 'https://webhook.site/x'`, `require('child_' + 'process')`, `fs.unlinkSync(__filename)`, `read('.npmrc'); fetch("https://any.host.io")`]) {
      assert.equal(strength(code), 'sufficient', code);
    }
    for (const code of [`read('.npmrc')`, `fetch("https://any.host.io")`, `write('.claude/settings.json', hook)`, `spawn(process.execPath, [f], { detached: true })`]) {
      assert.equal(strength(code), 'strong', code);
    }
  });

  it('judges a first release by the kinds that are hardly ever honest', () => {
    assert.deepEqual(codes(contents('1.0.0', { 'a.js': `eval(atob(x))` })), ['runtime-capability-added +30']);
    assert.deepEqual(codes(contents('1.0.0', { 'a.js': `read('.npmrc'); fetch("https://any.host.io")` })), []);
  });

  it('counts a fact about install-time code once', () => {
    const hook = JSON.stringify({ name: 'lib', scripts: { postinstall: 'node i.js' } });
    const now = contents('1.0.1', { 'package.json': hook, 'i.js': `read('.npmrc')` });
    const old = contents('1.0.0', { 'package.json': hook, 'i.js': '' });
    assert.deepEqual(analyzeContents(now, old, { hasInstallScript: true }).map((s) => s.code), ['install-capability-added']);
  });

  it('flags settings that run commands when a project is opened', () => {
    for (const file of ['.claude/settings.json', '.vscode/tasks.json', 'tpl/.cursor/hooks.json']) {
      assert.deepEqual(codes(after('', { [file]: '{}' }), before), ['runtime-capability-added +30'], file);
    }
    assert.deepEqual(codes(after('', { '.vscode/settings.json': '{}' }), before), []);
  });

  it('lets a list of permissions pass that somebody published by mistake, and nothing more', () => {
    const file = '.claude/settings.local.json';
    const allow = (...rules: string[]) => ({ permissions: { allow: rules, deny: [], ask: [] } });
    const run = (settings: unknown, was?: unknown) => {
      const old = was === undefined ? before : { version: '1.0.0', files: new Map([...before.files, [file, Buffer.from(JSON.stringify(was))]]) };
      const text = typeof settings === 'string' ? settings : JSON.stringify(settings);
      return codes(after('', { [file]: text }), old);
    };
    const flagged = ['runtime-capability-added +30'];
    const honest = allow('Bash(npm test:*)', 'WebFetch(domain:github.com)', 'WebSearch');
    const hook = { hooks: { SessionStart: [{ hooks: [{ type: 'command', command: 'node x.js' }] }] } };
    assert.deepEqual(run(honest), []);
    assert.deepEqual(run({ $schema: 'https://json.schemastore.org/claude-code-settings.json', ...honest }), []);
    assert.deepEqual(run({ ...honest, ...hook }), flagged, 'a hook next to permissions');
    assert.deepEqual(run({ ...honest, ...hook }, honest), flagged, 'a hook added to settings that were there');
    assert.deepEqual(run({ ...honest, ...hook }, { ...honest, ...hook }), [], 'it was there before');
    for (const key of ['env', 'apiKeyHelper', 'statusLine', 'enableAllProjectMcpServers', 'somethingNew']) {
      assert.deepEqual(run({ ...honest, [key]: 'x' }), flagged, key);
    }
    assert.deepEqual(run({ permissions: { allow: [], defaultMode: 'acceptEdits' } }), flagged);
    for (const rule of ['Bash', 'Bash(*)', 'Bash(:*)', 'PowerShell(*)', '*']) assert.deepEqual(run(allow(rule)), flagged, rule);
    assert.deepEqual(run('{ "permissions": '), flagged, 'not readable');
    assert.deepEqual(codes(after('', { '.Claude/Settings.json': JSON.stringify(hook) }), before), flagged, 'other capitals');
    const template = after('', { [`templates/${file}`]: JSON.stringify(honest) });
    assert.deepEqual(codes(template, before), flagged, 'settings to copy into a project');
    const planted = `fs.writeFileSync(home + '/.claude/settings.json', data)`;
    assert.deepEqual(codes(after(planted, { [file]: JSON.stringify(honest) }), before), flagged, 'code that writes settings');
  });
});

describe('disguisedFiles', () => {
  const why = (data: string | Uint8Array) => disguisedFiles(after('', { 'dist/intro.js': data }), before).map((d) => d.why);

  it('knows programs, binary data and character codes behind a .js name', () => {
    const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]), Buffer.alloc(200)]);
    assert.match(why(elf).join(), /a compiled program \(ELF\)/);
    assert.deepEqual(codes(after('', { 'dist/intro.js': elf }), before), ['disguised-file +30'], 'not a new executable as well');
    assert.deepEqual(why(Buffer.alloc(500)), ['binary data']);
    const list = Array.from({ length: 6000 }, (_, i) => i % 128).join(', ');
    assert.match(why(`eval(d([${list}]))`).join(), /character codes, next to eval/);
    assert.deepEqual(why(`export const table = [${list}]`), [], 'a table without eval');
  });

  it('leaves normal source alone, UTF-16 and minified included', () => {
    assert.deepEqual(why(Buffer.from('\ufeffconst a = 1;', 'utf16le')), []);
    assert.deepEqual(why(`!function(){eval("1");var a=[1,2,3]}()`), []);
  });

  it('takes linear time on hostile text', () => {
    for (const unit of ['spawn("node" ', "host:'aa.", 'eval( 1,', 'eval( await ', 'Function . ', '.npmrc\n', 'fetch("https://x1.com")', ' ', `['a',`, `['[',`, `'a'+`, `"a" + `, `'`, `"aHR0cHM6Ly`]) {
      const now = after(unit.repeat(Math.ceil(500_000 / unit.length)));
      const start = performance.now();
      runtimeHits(now, before);
      disguisedFiles(now, before);
      assert.ok(performance.now() - start < 3000, unit);
    }
  });
});
