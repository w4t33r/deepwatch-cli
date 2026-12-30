import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, describe, it } from 'node:test';

import { InputError } from '../../src/errors.ts';
import { inspect } from '../../src/inspect.ts';
import { scan } from '../../src/scan.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';

/** pnpm 10 installs `configDependencies` first and runs their pnpmfile, but names them only in the settings. */

const HASH = `sha512-${Buffer.alloc(64, 1).toString('base64')}`;
const OSV = 'https://osv.test';
const NOW = () => new Date('2026-12-29T12:00:00Z');
const LOCK = `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      good:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  good@1.0.0:\n    resolution: {integrity: ${HASH}}\n\nsnapshots:\n\n  good@1.0.0: {}\n`;
const NPM_LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': {} } });

const dirs: string[] = [];
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

/** Every version of `evil` is known malware. */
const net = () =>
  fakeFetch((call) => {
    if (call.url.endsWith('/querybatch')) {
      const { queries } = call.body as { queries: Array<{ package: { name: string } }> };
      return { body: { results: queries.map((q) => (q.package.name === 'evil' ? { vulns: [{ id: 'MAL-1' }] } : {})) } };
    }
    if (call.url.endsWith('/vulns/MAL-1')) return { body: { id: 'MAL-1', affected: [{ package: { name: 'evil', ecosystem: 'npm' } }] } };
    if (call.method === 'HEAD') return { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };
    return call.url.endsWith('/bulk') ? { body: {} } : { status: 404 };
  });

async function project(files: Record<string, string>) {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-config-'));
  dirs.push(dir);
  for (const [name, text] of Object.entries({ '.git/HEAD': '', 'package.json': '{"dependencies":{"good":"1.0.0"}}', 'pnpm-lock.yaml': LOCK, ...files })) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await writeFile(join(dir, name), text);
  }
  return dir;
}

async function check(files: Record<string, string>, lockfile = 'pnpm-lock.yaml') {
  return checkIn(await project(files), lockfile);
}

async function checkIn(dir: string, lockfile = 'pnpm-lock.yaml') {
  const report = await scan({
    lockfile: join(dir, lockfile), failOn: 'suspect', cacheDir: join(dir, 'cache'), osvUrl: OSV, content: false, now: NOW,
    env: { HOME: join(dir, 'home') }, http: { fetch: net().fetch, attempts: 1, backoffMs: 0 },
  });
  return { failed: report.failed, codes: report.findings.flatMap((f) => f.signals.map((s) => s.code)), warnings: report.warnings.filter((w) => /configDependencies/.test(w)) };
}

const yaml = (value: string, name = 'evil') => ({ 'pnpm-workspace.yaml': `configDependencies:\n  ${name}: ${value}\n` });
const manifest = (value: unknown) => ({ 'package.json': JSON.stringify({ pnpm: { configDependencies: { evil: value } } }) });

describe('configDependencies of pnpm that the lockfile does not have', () => {
  it('are checked like every other package', async () => {
    for (const files of [
      yaml(`1.0.0+${HASH}`), yaml(`\n    integrity: 1.0.0+${HASH}`), manifest(`1.0.0+${HASH}`), manifest({ integrity: `1.0.0+${HASH}` }),
      { 'pnpm-workspace.yaml': `"config\\u0044ependencies":\n  evil: 1.0.0+${HASH}\n` },
    ]) {
      assert.equal((await check(files)).failed, true, JSON.stringify(files));
    }
    assert.deepEqual(await check(yaml(`1.0.0+${HASH}`, 'fine')), { failed: false, codes: [], warnings: [] });
  });

  it('are found in the workspace above, and in the package.json of the project below it', async () => {
    const lock = { 'a/pnpm-lock.yaml': LOCK, 'a/package.json': '{}' };
    assert.equal((await check({ ...yaml(`1.0.0+${HASH}`), ...lock }, 'a/pnpm-lock.yaml')).failed, true);
    assert.equal((await check({ ...manifest(`1.0.0+${HASH}`), 'pnpm-workspace.yaml': 'packages: [a]\n', ...lock }, 'a/pnpm-lock.yaml')).failed, true);
  });

  it('may not come from another host', async () => {
    const got = await check(yaml(`\n    integrity: 1.0.0+${HASH}\n    tarball: https://other.test/fine/-/fine-1.0.0.tgz`, 'fine'));
    assert.deepEqual([got.failed, got.codes], [true, ['lockfile-foreign-host']]);
  });

  it('are checked without a hash, or an error for a range, unless the lockfile has them for the same spec', async () => {
    assert.deepEqual((await check(yaml('1.0.0', 'evil'))).failed, true);
    // The project uses another version of it, or the same one: pnpm 11 asks the registry anew.
    for (const version of ['2.0.0', '1.0.0']) {
      assert.deepEqual((await check(yaml(version, 'good'))).codes, ['lockfile-no-integrity'], version);
    }
    for (const spec of ['^1.0.0', 'latest', '"*"']) await assert.rejects(check(yaml(spec, 'fine')), InputError, spec);
    for (const spec of ['1.0.0', '^1.0.0']) {
      const env = LOCK.replace('    dependencies:', '    configDependencies:').replaceAll('good', 'fine').replace('specifier: 1.0.0', `specifier: ${spec}`);
      const both = { 'pnpm-lock.yaml': `---\n${env}\n---\n${LOCK}` };
      assert.deepEqual(await check({ ...yaml(spec, 'fine'), ...both }), { failed: false, codes: [], warnings: [] }, spec);
      await assert.rejects(check({ ...yaml('~1.0.0', 'fine'), ...both }), InputError, 'locked for another spec');
      // pnpm 11 reads them from the first of two documents only, in a file that begins with a bare `---`.
      for (const text of [env, `---\n${env}`, `---\n${LOCK}\n---\n${env}`, `${env}\n---\n${LOCK}`, `# x\n---\n${env}\n---\n${LOCK}`, `--- \n${env}\n---\n${LOCK}`]) {
        const other = check({ ...yaml(spec, 'fine'), 'pnpm-lock.yaml': text });
        if (spec === '1.0.0') assert.deepEqual((await other).codes, ['lockfile-no-integrity'], text);
        else await assert.rejects(other, InputError, text);
      }
    }
  });

  it('are found in the other two files that pnpm takes for a manifest', async () => {
    const text = `name: app\npnpm:\n  configDependencies:\n    evil: 1.0.0+${HASH}\n`;
    const dir = async (files: Record<string, string>) => {
      const at = await project(files);
      await rm(join(at, 'package.json'));
      return at;
    };
    assert.equal((await checkIn(await dir({ 'package.yaml': text }))).failed, true);
    for (const name of ['configDependencies', "'config\\u0044ependencies'", "'config\\Dependencies'", ...['\n', '\r', '\r\n', '\u2028', '\u2029'].map((end) => `'config\\${end}Dependencies'`)]) {
      await assert.rejects(checkIn(await dir({ 'package.json5': `{ pnpm: { ${name}: {} } }` })), InputError, name);
    }
    // Neither is any other JSON5, but JSON is JSON5 too.
    await assert.rejects(checkIn(await dir({ 'package.json5': "{ scripts: { a: 'x' } }" })), InputError);
    assert.equal((await checkIn(await dir({ 'package.json5': JSON.stringify({ name: 'app', dependencies: { good: '1.0.0' } }) }))).failed, false);
    assert.equal((await checkIn(await dir({ 'package.json5': JSON.stringify({ pnpm: { configDependencies: { evil: `1.0.0+${HASH}` } } }) }))).failed, true);
    // package.json goes first.
    assert.equal((await check({ 'package.yaml': text })).failed, false);
  });

  it('are an error when they cannot be read', async () => {
    for (const files of [yaml('[a]'), yaml(`x+${HASH}`), yaml('1.0.0+none'), { 'pnpm-workspace.yaml': 'configDependencies: [a]\n' }, { 'pnpm-workspace.yaml': 'a: &x 1\nconfigDependencies: *x\n' }]) {
      await assert.rejects(check(files), InputError, JSON.stringify(files));
    }
  });

  it('are left alone for other package managers', async () => {
    assert.equal((await check({ ...yaml(`1.0.0+${HASH}`), 'package-lock.json': NPM_LOCK, 'package.json': '{}' }, 'package-lock.json')).failed, false);
  });

  it('are in the lockfile for inspect too', async () => {
    const dir = await project(yaml(`1.0.0+${HASH}`));
    const got = await inspect({
      spec: 'evil@1.0.0', lockfile: join(dir, 'pnpm-lock.yaml'), failOn: 'suspect', cacheDir: join(dir, 'cache'), osvUrl: OSV, content: false, now: NOW,
      env: { HOME: join(dir, 'home') }, http: { fetch: net().fetch, attempts: 1, backoffMs: 0 },
    });
    assert.deepEqual(got.lockfile?.copies.map((c) => c.path), ['configDependencies/evil']);
  });
});
