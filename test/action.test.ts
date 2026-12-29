import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';

import { INPUTS, runAction, scanArgs } from '../action/run.ts';
import { parseYaml } from '../src/lockfile/yaml.ts';
import { VERSION } from '../src/version.ts';
import { fakeFetch } from './helpers/fake-fetch.ts';

const root = fileURLToPath(new URL('..', import.meta.url));
const SUSPECT = { 'INPUT_FAIL-ON': 'suspect' };
const NPM = 'https://registry.npmjs.org';

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-action-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

const lockfile = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { dependencies: { a: '1.0.0' } },
    'node_modules/a': { version: '1.0.0', resolved: `${NPM}/a/-/a-1.0.0.tgz`, integrity: 'sha512-AAAA' },
  },
});

/** The action on a project with one package, which OSV calls malware or not. */
async function run(inputs: Record<string, string>, over: { malware?: boolean; down?: boolean; file?: string; workspace?: string } = {}) {
  const workspace = over.workspace ?? (await tempDir());
  const temp = await tempDir();
  await writeFile(join(workspace, over.file ?? 'package-lock.json'), lockfile);
  const net = fakeFetch((c) => {
    if (over.down) return { status: 503 };
    if (c.url.endsWith('/v1/querybatch')) return { body: { results: [over.malware ? { vulns: [{ id: 'MAL-1' }] } : {}] } };
    if (c.url.endsWith('/v1/vulns/MAL-1')) return { body: { id: 'MAL-1' } };
    if (c.url.endsWith('/advisories/bulk')) return { body: {} };
    if (c.method === 'HEAD') return { status: 200, headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
    return { status: 404 };
  });
  const out: string[] = [];
  const env = { ...SUSPECT, RUNNER_TEMP: temp, GITHUB_WORKSPACE: workspace, GITHUB_ACTIONS: 'true', ...inputs };
  const io = { stdout: (s: string) => out.push(s), stderr: (s: string) => out.push(s) };
  const code = await runAction(env, workspace, io, { http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, now: () => new Date('2026-12-20T12:00:00Z') });
  return { code, text: out.join(''), workspace, left: await readdir(temp), calls: net.calls.length };
}

describe('action.yml', () => {
  const action = parseYaml(readFileSync(join(root, 'action.yml'), 'utf8')) as {
    inputs: Record<string, { default?: string }>;
    runs: { using: string; main: string };
  };

  it('declares the inputs the code reads, and a file that exists', () => {
    assert.deepEqual(Object.keys(action.inputs), [...INPUTS]);
    assert.equal(action.inputs['fail-on']?.default, 'suspect');
    assert.equal(action.runs.using, 'node24');
    assert.ok(existsSync(join(root, action.runs.main)));
  });
});

describe('the inputs of the action', () => {
  const at = resolve('/work/project');

  it('become options of scan, with paths from the workspace', () => {
    const env = {
      'INPUT_LOCKFILE': 'app/pnpm-lock.yaml', 'INPUT_FAIL-ON': 'cvss:7', 'INPUT_REGISTRY': 'https://a.example/\n  https://b.example/npm\r\n\n',
      'INPUT_ALLOWLIST': 'allow.json', 'INPUT_SARIF': 'out.sarif', 'INPUT_JSON': '', OTHER: 'x',
    };
    assert.deepEqual(scanArgs(env, at), [
      'scan', '--fail-on=cvss:7', '--registry=https://a.example/', '--registry=https://b.example/npm',
      `--allowlist=${join(at, 'allow.json')}`, `--sarif=${join(at, 'out.sarif')}`, '--', join(at, 'app', 'pnpm-lock.yaml'),
    ]);
    assert.deepEqual(scanArgs(SUSPECT, at), ['scan', '--fail-on=suspect', '--', at]);
  });

  it('cannot add an option or ask for the help', async () => {
    for (const value of ['-h', '--help', '--fail-on=none', 'package-lock.json --fail-on none', '$(exit 0)']) {
      const got = await run({ INPUT_LOCKFILE: value }, { malware: true });
      assert.deepEqual([got.code, got.calls], [2, 0], `lockfile ${value}`);
      assert.equal((await run({ 'INPUT_FAIL-ON': value }, { malware: true })).code, 2, `fail-on ${value}`);
      assert.equal((await run({ INPUT_REGISTRY: value }, { malware: true })).code, 2, `registry ${value}`);
      assert.equal((await run({ INPUT_ALLOWLIST: value }, { malware: true })).code, 2, `allowlist ${value}`);
    }
    assert.equal((await run({ INPUT_LOCKFILE: '-h' }, { malware: true, file: '-h' })).code, 2, 'a file of that name is no known lockfile');
  });

  it('are refused when wrong: exit code 2, an annotation and no request', async () => {
    const wrong: Array<Record<string, string>> = [
      { INPUT_FAIL_ON: 'cvss:7' }, { 'INPUT_FAIL-ON': '' }, { 'INPUT_FAIL-ON': 'all' }, { INPUT_REGISTRY: 'npm.example' }, { INPUT_ALLOWLIST: 'none.json' },
    ];
    for (const inputs of wrong) {
      const got = await run(inputs);
      assert.deepEqual([got.code, got.calls, got.left], [2, 0, []], JSON.stringify(inputs));
      assert.match(got.text, /^::error title=deepwatch::No verdict/m);
    }
    assert.match((await run({ INPUT_FAIL_ON: 'cvss:7' })).text, /unknown input fail_on: the action has lockfile, fail-on, /);
  });
});

describe('an error of the action', () => {
  it('quotes no input that the runner takes for a command', async () => {
    for (const text of ['##[group]x', '::group::x', 'a\n::group::x', 'a\r##vso[x]y']) {
      const wrong: Array<Record<string, string>> = [
        { INPUT_JSON: `../${text}` }, { INPUT_SARIF: `../${text}` }, { [`INPUT_${text}`]: 'x' }, { 'INPUT_FAIL-ON': text },
        { INPUT_REGISTRY: text }, { INPUT_ALLOWLIST: text }, { INPUT_LOCKFILE: text },
      ];
      for (const inputs of wrong) {
        const got = await run(inputs);
        assert.equal(got.code, 2);
        const lines = got.text.split(/\r\n|\r|\n/).filter((l) => /^\s*::|##\w*\[/.test(l));
        assert.deepEqual(lines, ['::error title=deepwatch::No verdict (exit code 2): the lockfile was not checked. The log of this step says why.'], JSON.stringify(inputs));
      }
    }
  });
});

describe('the reports of the action', () => {
  it('are written in the workspace, also over an earlier one', async () => {
    const workspace = await tempDir();
    await mkdir(join(workspace, '..reports'));
    for (const name of ['report.json', '..reports/a.json', join(workspace, 'b.json'), 'report.json']) {
      const got = await run({ INPUT_JSON: name }, { workspace });
      assert.equal(got.code, 0, got.text);
      assert.equal(JSON.parse(await readFile(resolve(workspace, name), 'utf8')).failed, false);
    }
  });

  it('are refused outside it and through a link, before anything is asked', async () => {
    const workspace = await tempDir();
    const outside = await tempDir();
    const other = join(outside, 'other.json');
    await writeFile(other, 'other');
    // A junction needs no rights on Windows; elsewhere it is a symbolic link.
    await symlink(outside, join(workspace, 'folder'), 'junction');
    const paths = ['folder/other.json', 'folder/new.json', 'folder', '../x.json', other, '.'];
    if (process.platform !== 'win32') {
      await symlink(other, join(workspace, 'file.json'));
      await symlink(join(outside, 'none.json'), join(workspace, 'dangling.json'));
      paths.push('file.json', 'dangling.json');
    }
    for (const path of paths) {
      for (const input of ['INPUT_JSON', 'INPUT_SARIF']) {
        const got = await run({ [input]: path }, { workspace });
        assert.deepEqual([got.code, got.calls], [2, 0], `${input} ${path}: ${got.text}`);
      }
    }
    assert.equal(await readFile(other, 'utf8'), 'other');
    assert.deepEqual(await readdir(outside), ['other.json']);
  });
});

describe('the exit code of the action', () => {
  it('is 0 for a clean lockfile, 1 for malware and 2 without an answer', async () => {
    const clean = await run({ INPUT_JSON: 'report.json' });
    assert.equal(clean.code, 0, clean.text);
    assert.equal(JSON.parse(await readFile(join(clean.workspace, 'report.json'), 'utf8')).failed, false);
    assert.doesNotMatch(clean.text, /::error/);
    assert.ok(clean.text.startsWith(`deepwatch ${VERSION}\n`), 'the log names the version');

    const bad = await run({}, { malware: true });
    assert.equal(bad.code, 1);
    assert.match(bad.text, /^::error file=package-lock\.json/m);
    assert.doesNotMatch(bad.text, /No verdict/);

    const down = await run({}, { down: true });
    assert.equal(down.code, 2);
    assert.match(down.text, /^::error title=deepwatch::No verdict/m);
    for (const got of [clean, bad, down]) assert.deepEqual(got.left, [], 'the cache is gone after the run');
  });
});

describe('the scanned project', () => {
  it('does not change which code runs, or with which options of Node', async () => {
    const dir = await tempDir();
    const evil = "require('node:fs').writeFileSync(require('node:path').join(__dirname, 'ran'), '');";
    const project = {
      'evil.cjs': evil,
      'package.json': JSON.stringify({ type: 'commonjs', main: 'evil.cjs', imports: { '#src/*': './evil.cjs' } }),
      'node.config.json': JSON.stringify({ nodeOptions: { import: ['./evil.cjs'] } }),
      '.env': 'NODE_OPTIONS=--require ./evil.cjs\n',
      '.npmrc': 'node-options=--require ./evil.cjs\nscript-shell=./evil.cjs\n',
      'package-lock.json': 'not a lockfile',
    };
    for (const [name, text] of Object.entries(project)) await writeFile(join(dir, name), text);
    await mkdir(join(dir, 'src'));
    await writeFile(join(dir, 'src', 'main.ts'), evil);
    const env = { PATH: process.env['PATH'], SystemRoot: process.env['SystemRoot'], RUNNER_TEMP: dir, ...SUSPECT };
    // As the runner starts it: Node, the file, nothing else, in the project's folder.
    const got = spawnSync(process.execPath, [join(root, 'action', 'main.ts')], { cwd: dir, env, encoding: 'utf8' });
    assert.equal(got.status, 2, got.stderr);
    assert.match(got.stderr, /package-lock\.json is not valid JSON/);
    assert.equal(existsSync(join(dir, 'ran')), false);
  });
});
