import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';

import { PackageCollector } from '../src/lockfile/collect.ts';
import { DEFAULT_REGISTRIES, lockfileSignals } from '../src/lockfile/tamper.ts';
import { main, type Deps } from '../src/main.ts';
import type { Report } from '../src/scan.ts';
import { NO_SETTINGS } from './helpers/env.ts';
import { fakeFetch, type Call, type Reply } from './helpers/fake-fetch.ts';

const fixture = (path: string) => fileURLToPath(new URL(`./fixtures/${path}`, import.meta.url));
const LOCK = fixture('scan/package-lock.json');
const CLEAN = fixture('scan/clean-lock.json');

const OSV = 'https://osv.test';
const KEV = 'https://kev.test/kev.json';
const EPSS = 'https://epss.test';
const epssGz = (date: string, rows: string[]) =>
  gzipSync([`#model_version:v1,score_date:${date}T12:00:00Z`, 'cve,epss,percentile', ...rows, ''].join('\n'));
const kevBytes = readFileSync(fixture('intel/kev-sample.json'));

const NPM = 'https://registry.npmjs.org';
const OLD_UPLOAD = { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } };

/**
 * OSV from recordings (2026-12-20); KEV and EPSS from fixtures. Every tarball is old,
 * so the registry check adds no signals unless a test overrides it.
 */
function network(override: (call: Call) => Reply | undefined = () => undefined) {
  return fakeFetch((call) => {
    const special = override(call);
    if (special) return special;
    if (call.method === 'HEAD' && call.url.startsWith(NPM)) return OLD_UPLOAD;
    if (call.url === `${NPM}/-/npm/v1/security/advisories/bulk`) return { body: {} };
    if (call.url === `${OSV}/v1/querybatch`) {
      // Answer in the order of the request; the recording covers these four packages.
      const recorded = JSON.parse(readFileSync(fixture('osv/querybatch.json'), 'utf8')).results;
      const order = ['lodash', 'ua-parser-js', 'flatmap-stream', 'left-pad'];
      const queries = (call.body as { queries: Array<{ package: { name: string } }> }).queries;
      return { body: { results: queries.map((q) => recorded[order.indexOf(q.package.name)] ?? {}) } };
    }
    if (call.url.startsWith(`${OSV}/v1/vulns/`)) {
      const id = decodeURIComponent(call.url.slice(`${OSV}/v1/vulns/`.length));
      return { raw: readFileSync(fixture(`osv/vulns/${id}.json`), 'utf8') };
    }
    if (call.url === KEV) return { bytes: kevBytes };
    if (call.url === `${EPSS}/epss_scores-current.csv.gz`) {
      return { bytes: epssGz('2026-12-20', ['CVE-2021-23337,0.20608,0.97642']) };
    }
    if (call.url === `${EPSS}/epss_scores-2026-11-20.csv.gz`) {
      return { bytes: epssGz('2026-11-20', ['CVE-2021-23337,0.1,0.9']) };
    }
    return { status: 404 };
  });
}

const dirs: string[] = [];
async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'deepwatch-cli-'));
  dirs.push(dir);
  return dir;
}
after(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

async function run(args: string[], net = network(), env: Record<string, string> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: Deps = {
    http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
    kevUrls: [KEV],
    epssBaseUrl: EPSS,
    now: () => new Date('2026-12-20T13:00:00Z'),
    // The developer's ~/.npmrc must not change the result.
    // No GITHUB_ACTIONS either, even when the tests run in GitHub Actions.
    env: { ...NO_SETTINGS, ...env },
  };
  const withDefaults = args[0] === 'scan' || args[0] === 'update'
    ? [...args, '--cache-dir', join(await tempDir(), 'cache'), ...(args[0] === 'scan' ? ['--osv-url', OSV] : [])]
    : args;
  const code = await main(withDefaults, { stdout: (s) => out.push(s), stderr: (s) => err.push(s) }, deps);
  return { code, stdout: out.join(''), stderr: err.join(''), calls: net.calls };
}

describe('deepwatch scan', () => {
  it('fails (exit 1) on malware with the default --fail-on suspect, and explains each row', async () => {
    const { code, stdout, stderr } = await run(['scan', LOCK]);
    assert.equal(code, 1);
    assert.match(stdout, /\n  ✖ Advisories  3 packages with known problems: 2 with malware\n/);
    assert.match(stdout, /\n  ✔ Registry    nothing unusual/);
    assert.match(
      stdout,
      /\nDoes not block  1 package\n  lodash@4\.17\.20  4 vulnerabilities, up to CVSS 8\.1 HIGH and EPSS 21%, fixed in 4\.18\.0\n/,
    );
    assert.match(stdout, /\n✖ FAIL  2 of 5 packages block this install; 1 not checked\n/);
    assert.match(stderr, /warning: 1 package\(s\) not from the registry were not checked: from-git@1\.0\.0 \(git\)/);
    assert.match(stdout, /\n✖ MALWARE  2 packages: [^\n]*\n\n  flatmap-stream@0\.1\.1 \(dev\)\n/);
    assert.match(stdout, /\n  ua-parser-js@0\.7\.29\n[^]*Upgrade to 0\.7\.30, or drop the package that depends on it/);
    assert.doesNotMatch(stdout + stderr, /\u001b/, 'no color unless asked');
  });

  it('reports progress, and clears it before a result or an error', async () => {
    for (const [args, code] of [[['scan', LOCK], 1], [['scan', LOCK, '--fail-on', 'x'], 2], [['scan', LOCK, '--osv-url', 'https://down.test'], 2]] as const) {
      const events: string[] = [];
      const net = network((c) => (c.url.startsWith('https://down.test') ? { status: 503 } : undefined));
      const io = { stdout: () => events.push('OUT'), stderr: () => events.push('OUT'), progress: (t: string | undefined) => events.push(t ?? 'CLEAR') };
      const deps: Deps = { http: { fetch: net.fetch, attempts: 1, backoffMs: 0 }, kevUrls: [KEV], epssBaseUrl: EPSS, now: () => new Date('2026-12-20T13:00:00Z'), env: NO_SETTINGS };
      const osv = (args as readonly string[]).includes('--osv-url') ? [] : ['--osv-url', OSV];
      assert.equal(await main([...args, ...osv, '--cache-dir', join(await tempDir(), 'cache')], io, deps), code);
      const cleared = events.lastIndexOf('CLEAR');
      assert.ok(events.indexOf('OUT') > cleared, events.join(' | '));
      assert.ok(events.slice(cleared + 1).every((e) => e === 'OUT'), events.join(' | '));
      if (code === 1) assert.ok(events.includes('Checking releases on the registry: 1 of 4'), events.join(' | '));
    }
  });

  it('prints no credentials of a lockfile URL, whatever it does with the entry', async () => {
    const dir = await tempDir();
    const lock = join(dir, 'package-lock.json');
    const entry = (resolved: string, version = '1.0.0') => JSON.stringify({
      lockfileVersion: 3,
      packages: { '': { dependencies: { a: '1' } }, 'node_modules/a': { version, resolved, integrity: `sha512-${'A'.repeat(86)}==` } },
    });
    const git = `git+https://u:s3cret@git.example/o/r.git#${'a'.repeat(40)}`;
    const odd = ['git+ssh://u:s3cret@', 'ssh://s3cret@', 'git://u:s3cret@', 'https://u:a(s3cret@', 'https://u:a"s3cret@', 'https://u:a s3cret@', 'https://u:a\\s3cret@']
      .map((start) => entry(`${start}git.example/o/r.git#${'a'.repeat(40)}`));
    for (const text of [...odd, entry(git), entry(`${NPM.replace('//', '//u:s3cret@')}/a/-/a-1.0.0.tgz`), entry(git, git), '{"a": s3cret}']) {
      await writeFile(lock, text);
      for (const args of [['--verbose'], ['--json', '-'], ['--registry', 's3cret']]) {
        const { code, stdout, stderr } = await run(['scan', lock, ...args], network((c) => (c.url.endsWith('/querybatch') ? { body: { results: [{}] } } : undefined)));
        assert.notEqual(stdout + stderr, '');
        assert.doesNotMatch(stdout + stderr, /s3cret/, `${args.join(' ')} (exit ${code})`);
      }
    }
  });

  it('reads two lockfile keys that differ only in their credentials as two packages', async () => {
    const dir = await tempDir();
    const lock = join(dir, 'package-lock.json');
    const entry = (name: string, version: string) => ({ name, version, resolved: `${NPM}/${name}/-/${name}-${version}.tgz`, integrity: `sha512-${'A'.repeat(86)}==` });
    await writeFile(lock, JSON.stringify({
      lockfileVersion: 3,
      packages: { '': {}, 'node_modules/https://x@b': entry('evil-pkg', '6.6.6'), 'node_modules/https://b': entry('left-pad', '1.3.0') },
    }));
    const net = network((c) => (c.url.endsWith('/querybatch') ? { body: { results: [{}, {}] } } : undefined));
    const { stdout } = await run(['scan', lock, '--json', '-'], net);
    assert.equal((JSON.parse(stdout) as Report).summary.packages, 2);
  });

  it('applies --fail-on', async () => {
    assert.equal((await run(['scan', LOCK, '--fail-on', 'none'])).code, 0);
    assert.equal((await run(['scan', LOCK, '--fail-on', 'high'])).code, 2);
    const old = await run(['scan', LOCK, '--fail-on', '40']);
    assert.equal(old.code, 2, 'a policy that no longer exists must not pass');
    assert.match(old.stderr, /cvss:<number up to 10> or epss:<number up to 1>, got "40" \(the 0-100 score is gone/);
    const failing = async (policy: string) =>
      (JSON.parse((await run(['scan', LOCK, '--fail-on', policy, '--json', '-'])).stdout) as Report).findings.filter((f) => f.failing).map((f) => f.name);
    assert.deepEqual(await failing('cvss:8.1'), ['flatmap-stream', 'ua-parser-js', 'lodash']);
    assert.deepEqual(await failing('cvss:8.2'), ['flatmap-stream', 'ua-parser-js']);
    assert.deepEqual(await failing('epss:0.2'), ['flatmap-stream', 'ua-parser-js', 'lodash']);
    assert.deepEqual(await failing('epss:0.5'), ['flatmap-stream', 'ua-parser-js']);
  });

  it('passes a clean lockfile without loading KEV/EPSS', async () => {
    const { code, stdout, calls } = await run(['scan', CLEAN]);
    assert.equal(code, 0);
    assert.match(
      stdout,
      /✔ Lockfile    1 package, no sign of tampering\n  ✔ Advisories  none known for these versions\n  ✔ Registry    nothing unusual about these releases\n\n✔ PASS  nothing blocks this install \(1 package\)\n/,
    );
    assert.ok(calls.every((c) => c.url !== KEV && !c.url.startsWith(EPSS)));
  });

  describe('registry hijack signals', () => {
    // left-pad@1.3.0 shaped like a takeover: published 3 h before "now", adds a
    // postinstall that 1.2.0 did not have.
    const hijacked = (call: Call): Reply | undefined => {
      if (call.url === `${NPM}/left-pad/-/left-pad-1.3.0.tgz`) {
        return { headers: { 'last-modified': 'Sun, 20 Dec 2026 10:00:00 GMT' } };
      }
      if (call.url === `${NPM}/left-pad` && call.accept?.startsWith('application/vnd.npm')) {
        return {
          body: {
            versions: {
              '1.2.0': { version: '1.2.0', dist: { unpackedSize: 9_000 } },
              '1.3.0': { version: '1.3.0', hasInstallScript: true, dist: { unpackedSize: 9_500 } },
            },
          },
        };
      }
      if (call.url === `${NPM}/left-pad/1.3.0`) return { body: { scripts: { postinstall: 'node x.js' } } };
      if (call.url === `${NPM}/left-pad`) return { body: { time: { '1.3.0': '2026-12-20T10:00:00.000Z' } } };
      return undefined;
    };

    it('fails the default policy on a fresh release with a new install script', async () => {
      const { code, stdout } = await run(['scan', CLEAN], network(hijacked));
      assert.equal(code, 1);
      assert.match(stdout, /✖ HIJACK\?  1 package: [^\n]*\n\n  left-pad@1\.3\.0  a strong signal and another one\n[^]*Hold it back: pin 1\.2\.0 [^]*\n +npm diff --diff=left-pad@1\.2\.0 --diff=left-pad@1\.3\.0/);
      assert.match(
        stdout,
        /\n    why    published 3 h ago \[timing\]\n +new install script: postinstall "node x\.js" \[strong\]\n/,
      );
      assert.match(stdout, /\n  ✖ Registry    1 package with something unusual: 1 likely taken over\n/);
    });

    it('reports but does not fail it under --fail-on kev', async () => {
      const { code, stdout } = await run(['scan', CLEAN, '--fail-on', 'kev'], network(hijacked));
      assert.equal(code, 0);
      assert.match(stdout, /^  left-pad@1\.3\.0  [^]*\(enough for\s+--fail-on suspect\)/m);
    });

    it('fails on a version removed from the registry', async () => {
      const time = { '1.3.0': '2018-04-09T00:00:00.000Z' };
      const removed = (c: Call): Reply | undefined => {
        if (c.method === 'HEAD') return { status: 404 };
        return c.url === `${NPM}/left-pad` ? { body: { versions: {}, time } } : undefined;
      };
      const { code, stdout } = await run(['scan', CLEAN], network(removed));
      assert.equal(code, 1);
      assert.match(stdout, /✖ MALWARE [^]*\n  left-pad@1\.3\.0\n[^]*why    version removed from the npm registry\n/);
    });

    it('fails on a version npm never had, but does not call it malware', async () => {
      const never = (c: Call): Reply | undefined => {
        if (c.method === 'HEAD') return { status: 404 };
        return c.url === `${NPM}/left-pad` ? { body: { versions: { '1.2.0': {} }, time: { '1.2.0': '2018-01-01T00:00:00.000Z' } } } : undefined;
      };
      const { code, stdout } = await run(['scan', CLEAN], network(never));
      assert.equal(code, 1);
      assert.match(stdout, /\n  ✖ Registry    1 package with something unusual: 1 never published\n/);
      assert.match(stdout, /✖ NOT ON NPM [^]*\n  left-pad@1\.3\.0\n[^]*why    npm has no such version, and no record that it ever had\n/);
      assert.doesNotMatch(stdout, /MALWARE|rotate/);
    });

    it('exits 2 when the registry is down', async () => {
      const down = (c: Call): Reply | undefined => (c.url.startsWith(NPM) ? { status: 503 } : undefined);
      const { code, stderr } = await run(['scan', CLEAN], network(down));
      assert.equal(code, 2);
      assert.match(stderr, /HTTP 503/);
    });

    it('rejects a bad --cooldown', async () => {
      assert.equal((await run(['scan', CLEAN, '--cooldown', '0'])).code, 2);
      assert.equal((await run(['scan', CLEAN, '--cooldown', 'soon'])).code, 2);
    });
  });

  describe('lockfile tampering', () => {
    /** A lockfile whose left-pad entry was edited to fetch `resolved` instead. */
    async function tampered(resolved: string): Promise<string> {
      const path = join(await tempDir(), 'package-lock.json');
      const lock = {
        name: 'app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'app', dependencies: { 'left-pad': '^1.3.0' } },
          'node_modules/left-pad': { version: '1.3.0', resolved, integrity: 'sha512-AAAA' },
        },
      };
      await writeFile(path, JSON.stringify(lock));
      return path;
    }

    it('fails on a URL for another package, and never fetches it', async () => {
      const lock = await tampered(`${NPM}/@evil/left-pad/-/left-pad-1.3.0.tgz`);
      const { code, stdout, calls } = await run(['scan', lock]);
      assert.equal(code, 1);
      assert.match(
        stdout,
        /\n  @evil\/left-pad@1\.3\.0  one signal is enough\n    where  package-lock\.json:1, a direct dependency\n    why    lockfile URL is for another package or version than left-pad@1\.3\.0:\n +registry\.npmjs\.org\/@evil\/left-pad\/-\/left-pad-1\.3\.0\.tgz \[conclusive\]\n/,
      );
      assert.match(stdout, /\n  ✖ Lockfile    1 package with a wrong or unverifiable source\n/);
      assert.ok(calls.every((c) => !c.url.includes('@evil')), 'the tampered URL is not requested');
    });

    describe('with an entry whose source no package manager writes', () => {
      const hash = `sha512-${'A'.repeat(86)}==`;
      const yarn = (resolved: string, spec = '^4', more = '') =>
        `# yarn lockfile v1\n\n\n"lodash@${spec}"${more}:\n  version "4.17.21"\n${resolved && `  resolved ${resolved}\n`}  integrity ${hash}\n`;
      const pnpm = (resolution: string, key = '4.17.21') => [
        "lockfileVersion: '9.0'", '', 'importers:', '  .:', '    dependencies:', '      lodash:', '        specifier: ^4', `        version: ${key}`,
        '', 'packages:', `  lodash@${key}:`, `    resolution: {integrity: ${hash}${resolution}}`, '    version: 4.17.21', '', 'snapshots:', `  lodash@${key}: {}`, '',
      ].join('\n');
      const pnpm6 = (resolution: string) =>
        `lockfileVersion: '6.0'\n\ndependencies:\n  lodash:\n    specifier: ^4\n    version: 4.17.21\n\npackages:\n  /lodash@4.17.21:\n    resolution: {integrity: ${hash}${resolution}}\n`;
      const scanned = async (name: string, text: string, spec = '^4') => {
        const dir = await tempDir();
        await writeFile(join(dir, name), text);
        await writeFile(join(dir, 'package.json'), JSON.stringify({ dependencies: { lodash: spec } }));
        // OSV knows nothing: only the entry itself can fail the scan.
        const net = network((c) => c.url === `${OSV}/v1/querybatch` ? { body: { results: (c.body as { queries: unknown[] }).queries.map(() => ({})) } } : undefined);
        const { code, stderr, calls } = await run(['scan', join(dir, name), '--json', join(dir, 'r.json')], net);
        const report = code === 2 ? undefined : JSON.parse(await readFile(join(dir, 'r.json'), 'utf8')) as Report;
        return { code, stderr, calls, codes: report?.findings.flatMap((f) => f.signals.map((s) => s.code)) };
      };

      it('fails, and still asks OSV for the package (pnpm)', async () => {
        for (const lock of [pnpm, pnpm6]) {
          assert.equal((await scanned('pnpm-lock.yaml', lock(''))).code, 0);
          for (const odd of ["tarball: ''", "tarball: '', gitHosted: true", 'tarball: null', 'gitHosted: true', 'directory: x', 'type: git', 'type: directory, directory: x', 'repo: https://github.com/a/b.git, type: git']) {
            const { code, codes, calls } = await scanned('pnpm-lock.yaml', lock(`, ${odd}`));
            assert.deepEqual([code, codes], [1, ['lockfile-undeclared-url']], odd);
            assert.match(JSON.stringify(calls.find((c) => c.url.endsWith('/querybatch'))?.body), /lodash/, odd);
          }
        }
        assert.deepEqual((await scanned('pnpm-lock.yaml', pnpm(', directory: x', 'file:x'))).codes, ['lockfile-undeclared-url'], 'a folder needs its type');
        assert.equal((await scanned('pnpm-lock.yaml', pnpm(', directory: x, type: directory', 'file:x'), 'file:x')).code, 0);
      });

      it('shows that source without its password (pnpm)', async () => {
        for (const user of ['u:S3CRET', 'u:a S3CRET', 'u:a"S3CRET', 'S3CRET']) {
          const repo = JSON.stringify(`https://${user}@git.example/a/b.git`);
          for (const odd of [`repo: ${repo}, type: git`, `tarball: [${repo}]`, `directory: {url: ${repo}}`]) {
            const dir = await tempDir();
            await writeFile(join(dir, 'pnpm-lock.yaml'), pnpm(`, ${odd}`));
            const { code, stdout, stderr } = await run(['scan', join(dir, 'pnpm-lock.yaml'), '--json', join(dir, 'r.json')]);
            assert.equal(code, 1, odd);
            assert.match(stdout, /git\.example/, odd);
            assert.doesNotMatch(stdout + stderr + (await readFile(join(dir, 'r.json'), 'utf8')), /S3CRET/, odd);
          }
        }
      });

      it('fails on a tarball of another name in the project', async () => {
        assert.deepEqual((await scanned('pnpm-lock.yaml', pnpm(', tarball: file:vendor/a.bin'))).codes, ['lockfile-undeclared-url']);
        assert.deepEqual((await scanned('yarn.lock', yarn('"file:vendor/a.bin"'))).codes, ['lockfile-undeclared-url']);
      });

      it('takes a file name for an offline mirror only if it is this package (Yarn 1)', async () => {
        for (const file of ['lodash-4.17.21.tgz', 'lodash-4.17.21.tgz#679591c564c3bffaae8454cf0b3df370c3d6911c']) {
          const { code, calls } = await scanned('yarn.lock', yarn(`"${file}"`));
          assert.equal(code, 0, file);
          assert.match(JSON.stringify(calls.find((c) => c.url.endsWith('/querybatch'))?.body), /lodash/, 'OSV is asked');
        }
        for (const file of ['evil\\\\-\\\\evil-1.0.0.tgz', 'evil%2f-%2fevil-1.0.0.tgz', 'lodash-4.17.20.tgz', 'evil-4.17.21.tgz', 'x']) {
          const { code, codes, calls } = await scanned('yarn.lock', yarn(`"${file}"`));
          assert.deepEqual([code, codes], [1, ['lockfile-url-mismatch']], file);
          assert.ok(calls.every((c) => !c.url.includes('evil')), 'never fetched');
        }
      });

      it('refuses an entry that Yarn 1 resolves anew', async () => {
        for (const resolved of ['', '""', 'false', 'falsey', '0', 'true']) {
          const { code, stderr } = await scanned('yarn.lock', yarn(resolved));
          assert.equal(code, 2, resolved);
          assert.match(stderr, /yarn\.lock: line \d+: /);
        }
      });

      it('fails when a git or remote entry gives no address, whatever the parser', async () => {
        const entry = { name: 'lodash', version: '4.17.21', path: 'x', dev: false, optional: false };
        for (const source of ['git', 'remote'] as const) {
          for (const resolved of [undefined, '']) {
            const out = new PackageCollector();
            out.add({ ...entry, source, ...(resolved !== undefined && { resolved }) });
            const { entries, packages } = out.data();
            assert.equal(packages[0]?.source, 'registry');
            assert.deepEqual([...lockfileSignals(entries, new Set(), DEFAULT_REGISTRIES).values()].flat().map((s) => s.code), ['lockfile-undeclared-url']);
          }
        }
        const npm = (resolved: string) =>
          JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { lodash: '^4' } }, 'node_modules/lodash': { version: '4.17.21', resolved, integrity: hash } } });
        assert.deepEqual((await scanned('package-lock.json', npm(''))).codes, ['lockfile-undeclared-url']);
      });

      it('judges an entry without a URL by its spec (Yarn 1)', async () => {
        for (const spec of ['github:evil/x', 'https://evil.example/x.tgz']) {
          for (const resolved of ['', '""', 'x.git-abc']) {
            assert.equal((await scanned('yarn.lock', yarn(resolved, spec))).code, 1, `${spec} ${resolved}`);
            assert.equal((await scanned('yarn.lock', yarn(resolved, 'file:x', `, "lodash@${spec}"`))).code, 1, `second: ${spec} ${resolved}`);
            assert.equal((await scanned('yarn.lock', yarn(resolved, spec), spec)).code, 0, `asked for: ${spec} ${resolved}`);
          }
        }
        assert.equal((await scanned('yarn.lock', yarn('', 'file:x'), 'file:x')).code, 0, 'a folder');
      });
    });

    it('reports the signal code in the JSON report', async () => {
      const lock = await tampered(`${NPM}/@evil/left-pad/-/left-pad-1.3.0.tgz`);
      const report = JSON.parse((await run(['scan', lock, '--json', '-'])).stdout) as Report;
      assert.equal(report.summary.lockfileIssues, 1);
      assert.deepEqual(report.findings[0]?.signals.map((s) => s.code), ['lockfile-url-mismatch']);
    });

    it('fails on an unknown registry until --registry names it', async () => {
      const lock = await tampered('https://npm.internal.example/left-pad/-/left-pad-1.3.0.tgz');
      const before = await run(['scan', lock]);
      assert.equal(before.code, 1);
      assert.match(before.stdout, /lockfile URL on npm\.internal\.example, not a configured registry \[conclusive\]/);
      assert.match(before.stderr, /pass --registry <url> or name it in your own npm settings/);

      const internal = (c: Call): Reply | undefined =>
        c.method === 'HEAD' && c.url.startsWith('https://npm.internal.example/') ? OLD_UPLOAD : undefined;
      const after = await run(['scan', lock, '--registry', 'https://npm.internal.example'], network(internal));
      assert.equal(after.code, 0);
      assert.match(after.stdout, /✔ PASS  nothing blocks this install/);
    });

    describe('in GitHub Actions', () => {
      const actions = (dir: string) => ({
        GITHUB_ACTIONS: 'true',
        GITHUB_WORKSPACE: dir,
        GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
      });

      it('annotates the lockfile line on stderr and appends a step summary', async () => {
        const lock = await tampered(`${NPM}/@evil/left-pad/-/left-pad-1.3.0.tgz`);
        const env = actions(dirname(lock));
        const first = await run(['scan', lock], network(), env);
        assert.equal(first.code, 1);
        assert.match(first.stderr, /^::error file=package-lock\.json,line=1,title=deepwatch%3A LOCKFILE @evil\/left-pad@1\.3\.0::/m);
        assert.doesNotMatch(first.stdout, /^::/m, 'stdout keeps the table');
        const json = await run(['scan', lock, '--json', '-'], network(), env);
        assert.equal((JSON.parse(json.stdout) as Report).findings[0]?.line, 1, 'stdout keeps the JSON valid');
        const summary = await readFile(env.GITHUB_STEP_SUMMARY, 'utf8');
        assert.equal(summary.match(/^## deepwatch: FAIL$/gm)?.length, 2, 'appended, not overwritten');
        assert.match(summary, /\*\*LOCKFILE\*\* `@evil\/left-pad@1\.3\.0`/);
      });

      it('stays quiet with --no-github, and annotates with --github outside Actions', async () => {
        const lock = await tampered(`${NPM}/@evil/left-pad/-/left-pad-1.3.0.tgz`);
        const env = actions(dirname(lock));
        const off = await run(['scan', lock, '--no-github'], network(), env);
        assert.doesNotMatch(off.stderr, /^::/m);
        await assert.rejects(readFile(env.GITHUB_STEP_SUMMARY, 'utf8'), { code: 'ENOENT' });
        const on = await run(['scan', lock, '--github']);
        assert.match(on.stderr, /^::error /m);
      });

      it('lets no text of the lockfile give the runner a command', async () => {
        const evil = ['##[stop-commands]x', '##vso[task.prependpath]x', '::stop-commands::x'];
        // On npmjs the URL would give the name.
        const at = { version: '1.0.0', resolved: 'https://npm.internal.example/a/-/a-1.0.0.tgz', integrity: 'sha512-AAAA' };
        const packages = Object.fromEntries(evil.map((text, i) => [`node_modules/b${i}`, { ...at, version: text }]));
        const lock = join(await tempDir(), 'package-lock.json');
        await writeFile(lock, JSON.stringify({ lockfileVersion: 3, packages: { '': {}, ...packages } }));
        const named = join(await tempDir(), 'package-lock.json');
        await writeFile(named, JSON.stringify({ lockfileVersion: 3, packages: { [`node_modules/${evil[0]}`]: at } }));
        const broken = join(await tempDir(), 'pnpm-lock.yaml');
        await writeFile(broken, `lockfileVersion: '9.0'\n"${evil[0]}": 1\n"${evil[0]}": 2\n`);
        const net = () => network((c) => {
          const queries = (c.body as { queries?: unknown[] } | undefined)?.queries;
          return queries ? { body: { results: queries.map(() => ({})) } } : undefined;
        });
        const files = [join(dirname(lock), 'r.json'), join(dirname(lock), 'r.sarif'), join(dirname(lock), 'r.csv')] as const;
        const runs: Array<[string, number, string[]]> = [[lock, 1, ['--json', files[0], '--sarif', files[1], '--csv', files[2]]], [lock, 1, ['--json', '-']], [named, 2, []], [broken, 2, []]];
        for (const [file, code, args] of runs) {
          const got = await run(['scan', file, ...args], net(), actions(dirname(file)));
          assert.equal(got.code, code, got.stderr);
          if (args[1] === '-') assert.ok((JSON.parse(got.stdout) as Report).findings.some((f) => f.version === evil[0]), 'JSON keeps the version');
          for (const line of `${got.stdout}\n${got.stderr}`.split(/\r?\n/)) {
            assert.doesNotMatch(line, /##\w*\[/);
            if (/^\s*::/.test(line)) assert.match(line, /^::(error|warning) (file|title)=/);
          }
        }
        // A later step may print the reports.
        for (const file of files) {
          const text = await readFile(file, 'utf8');
          assert.doesNotMatch(text, /##\w*\[/);
          assert.doesNotMatch(text, /^\s*::/m);
          // SARIF texts are Markdown, with a backslash before each bracket.
          if (file === files[0]) assert.ok(JSON.stringify(JSON.parse(text)).includes(evil[0] as string), 'the value stays');
        }
      });

      it('warns when the summary cannot be written, and keeps the verdict', async () => {
        const lock = await tampered(`${NPM}/@evil/left-pad/-/left-pad-1.3.0.tgz`);
        const env = { ...actions(dirname(lock)), GITHUB_STEP_SUMMARY: dirname(lock) };
        const { code, stderr } = await run(['scan', lock], network(), env);
        assert.equal(code, 1);
        assert.match(stderr, /warning: cannot write the GitHub step summary: /);
      });
    });

    it('rejects a --registry that is not a URL', async () => {
      const { code, stderr } = await run(['scan', CLEAN, '--registry', 'nope']);
      assert.equal(code, 2);
      assert.match(stderr, /--registry must be an http\(s\) URL/);
    });

    it('does not print the value of --registry, which may hold a password', async () => {
      const bad = ['s3cret', 'ftp://u:s3cret@npm.corp.test/', 'https://u:s3cret@', 'https://u:s3cret@npm.corp.test:port/', '//u:s3cret@npm.corp.test/'];
      for (const command of [['scan', CLEAN], ['inspect', 'left-pad@1.3.0']]) {
        for (const value of bad) {
          const { code, stdout, stderr } = await run([...command, '--registry', value]);
          assert.equal(code, 2, `${command[0]} ${value}`);
          assert.match(stderr, /http\(s\) URL/, `${command[0]} ${value}`);
          assert.doesNotMatch(stdout + stderr, /s3cret/, `${command[0]} ${value}`);
        }
        for (const json of [[], ['--json', '-']]) {
          const { stdout, stderr } = await run([...command, ...json, '--registry', 'https://u:s3cret@npm.corp.test/']);
          assert.notEqual(stdout + stderr, '');
          assert.doesNotMatch(stdout + stderr, /s3cret/, `${command[0]} ${json.join(' ')}`);
        }
      }
    });
  });

  it('prints the JSON report with --json -', async () => {
    const { code, stdout, stderr } = await run(['scan', LOCK, '--json', '-']);
    assert.equal(code, 1);
    const report = JSON.parse(stdout) as Report;
    assert.equal(report.failed, true);
    assert.deepEqual(report.summary, {
      packages: 5,
      checked: 4,
      notChecked: 1,
      vulnerable: 3,
      flagged: 0,
      lockfileIssues: 0,
      contentChecked: 0,
      failing: 2,
      allowed: 0,
    });
    assert.equal(report.intel?.epss.pastScoreDate, '2026-11-20');
    const lodash = report.findings.find((f) => f.name === 'lodash');
    assert.deepEqual([lodash?.cvss, lodash?.epss], [8.1, Math.max(...(lodash?.advisories ?? []).map((a) => a.epss?.epss ?? 0))]);
    assert.equal(lodash?.advisories.find((a) => a.id === 'GHSA-35jh-r3h4-6jhm')?.epssDelta30d, 0.10608);
    assert.match(stderr, /FAIL/);
  });

  it('writes --json and --csv files', async () => {
    const dir = await tempDir();
    const json = join(dir, 'report.json');
    const csv = join(dir, 'report.csv');
    await run(['scan', LOCK, '--json', json, '--csv', csv]);
    assert.equal((JSON.parse(await readFile(json, 'utf8')) as Report).findings.length, 3);
    const lines = (await readFile(csv, 'utf8')).trim().split('\r\n');
    assert.equal(
      lines[0],
      'failing,package,version,dev,malicious,kev,max_cvss,max_epss,severity,fix,advisories,hijack_score,signals,introduced_by,allowed,hijack_level',
    );
    assert.equal(lines.length, 4);
  });

  it('keeps the cache out of the scanned folder, and ignores one left there', async () => {
    const [cwd, xdg] = [await tempDir(), await tempDir()];
    const cached = `${NPM}/left-pad/-/left-pad-1.3.0.tgz`;
    await mkdir(join(cwd, '.deepwatch-cache'));
    await writeFile(join(cwd, '.deepwatch-cache/registry.json'), JSON.stringify({
      v: 5,
      entries: { [cached]: { checkedAt: '2026-12-20T12:59:00Z', facts: { uploadedAt: '2020-01-01T00:00:00.000Z', old: true } } },
    }));
    const net = network();
    const err: string[] = [];
    const back = process.cwd();
    process.chdir(cwd);
    try {
      await main(['scan', LOCK, '--osv-url', OSV], { stdout: () => {}, stderr: (s) => err.push(s) }, {
        http: { fetch: net.fetch, attempts: 1, backoffMs: 0 },
        kevUrls: [KEV],
        epssBaseUrl: EPSS,
        now: () => new Date('2026-12-20T13:00:00Z'),
        env: { XDG_CACHE_HOME: xdg, LOCALAPPDATA: xdg },
      });
    } finally {
      process.chdir(back);
    }
    assert.match(err.join(''), /warning: \.deepwatch-cache in this folder is no longer used/);
    assert.ok(net.calls.some((c) => c.method === 'HEAD' && c.url === cached), 'the committed cache is not read');
    assert.equal((await readdir(xdg)).length > 0 || process.platform === 'darwin', true);
  });

  it('writes --sarif, also when the scan fails', async () => {
    const file = join(await tempDir(), 'deepwatch.sarif');
    assert.equal((await run(['scan', LOCK, '--sarif', file])).code, 1);
    const { runs } = JSON.parse(await readFile(file, 'utf8')) as { runs: Array<{ results: Array<{ level: string; message: { text: string } }> }> };
    assert.ok(runs[0]?.results.some((r) => r.level === 'error' && r.message.text.startsWith('flatmap-stream@0.1.1 (dev): ')));
  });

  it('takes accepted risk from --allowlist, and only from there', async () => {
    const file = join(await tempDir(), 'allow.json');
    const id = 'GHSA-35jh-r3h4-6jhm';
    const lodash = { package: 'lodash@4.17.20', ids: [id], reason: 'template() is not used', expires: '2027-03-01' };
    await writeFile(file, JSON.stringify({ allow: [lodash] }));
    const { code, stdout, stderr } = await run(['scan', LOCK, '--allowlist', file, '--json', '-']);
    assert.equal(code, 1, 'malware still fails');
    const report = JSON.parse(stdout) as Report;
    const f = report.findings.find((x) => x.name === 'lodash');
    assert.deepEqual(f?.allowed, [{ id, reason: 'template() is not used', expires: '2027-03-01' }], stderr);
    await writeFile(file, '{"allow": [{}]}');
    assert.equal((await run(['scan', LOCK, '--allowlist', file])).code, 2, 'a broken allowlist is no verdict');
    assert.equal((await run(['scan', LOCK, '--allowlist', `${file}.missing`])).code, 2);
  });

  it('exits 2 when OSV is down', async () => {
    const net = network((c) => (c.url.startsWith(OSV) ? { status: 503 } : undefined));
    const { code, stderr } = await run(['scan', LOCK], net);
    assert.equal(code, 2);
    assert.match(stderr, /querybatch: HTTP 503/);
  });

  it('exits 2 offline without a cache', async () => {
    const { code, stderr } = await run(['scan', LOCK, '--offline']);
    assert.equal(code, 2);
    assert.match(stderr, /deepwatch update/);
  });

  it('passes a Bun project with a tarball of its own, not one that nothing asks for', async () => {
    const scan = async (asked: string, path: string) => {
      const dir = await tempDir();
      const hash = `sha512-${Buffer.alloc(64, 1).toString('base64')}`;
      const dependencies = { 'left-pad': '1.3.0', loc: asked };
      await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'app', dependencies }));
      await writeFile(join(dir, 'bun.lock'), JSON.stringify({
        lockfileVersion: 1,
        workspaces: { '': { name: 'app', dependencies } },
        packages: { 'left-pad': ['left-pad@1.3.0', '', {}, hash], loc: [`loc@${path}`, {}, hash] },
      }));
      const net = network();
      const { code, stdout, stderr } = await run(['scan', dir, '--json', '-'], net);
      assert.ok(!net.calls.some((c) => c.url.includes('loc')), path);
      const report = JSON.parse(stdout) as Report;
      return { code, codes: report.findings.flatMap((f) => f.signals.map((s) => s.code)), stderr };
    };
    for (const [asked, path] of [['file:vendor/loc-1.0.0.tgz', 'vendor/loc-1.0.0.tgz'], ['./vendor/loc.tgz', './vendor/loc.tgz'], ['file:1.0.0/loc.tgz', '1.0.0/loc.tgz']] as const) {
      const got = await scan(asked, path);
      assert.deepEqual([got.code, got.codes], [0, []], `${path}: ${got.stderr}`);
      assert.match(got.stderr, /1 package\(s\) not from the registry were not checked/, path);
      const swapped = await scan('^1.0.0', path);
      assert.deepEqual([swapped.code, swapped.codes], [1, ['lockfile-undeclared-url']], path);
    }
  });

  it('exits 2 on a binary bun.lockb and says how to get bun.lock', async () => {
    const { code, stderr } = await run(['scan', 'bun.lockb']);
    assert.equal(code, 2);
    assert.match(stderr, /--save-text-lockfile/);
  });
});

describe('deepwatch scan <folder>', () => {
  it('scans the lockfile in the folder', async () => {
    const { code, stdout } = await run(['scan', fixture('scan')]);
    assert.equal(code, 1);
    assert.match(stdout, /package-lock\.json/);
  });

  it('exits 2 and names the right file when given package.json', async () => {
    const { code, stdout, stderr } = await run(['scan', fixture('lockfiles/package.json')]);
    assert.equal(code, 2);
    assert.equal(stdout, '');
    assert.match(stderr, /package\.json is not a lockfile: pass the lockfile next to it \(package-lock\.json, /);
    assert.doesNotMatch(stderr, /lockfileVersion/);
  });

  it('exits 2 with a clear error when the folder has no lockfile', async () => {
    const { code, stderr, calls } = await run(['scan', await tempDir()]);
    assert.equal(code, 2);
    assert.match(stderr, /no lockfile in/);
    assert.doesNotMatch(stderr, /EISDIR/);
    assert.equal(calls.length, 0);
  });
});

describe('--help after a command', () => {
  for (const command of ['scan', 'update', 'inspect'] as const) {
    for (const flag of ['--help', '-h']) {
      it(`prints the usage and exits 0 for ${command} ${flag}`, async () => {
        const { code, stdout, calls } = await run([command, flag]);
        assert.equal(code, 0);
        assert.match(stdout, /^Usage:/);
        assert.equal(calls.length, 0, 'nothing should be requested from the network');
      });
    }
  }
});

describe('deepwatch --version', () => {
  it('prints the package.json version', async () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    for (const flag of ['--version', '-v', 'version']) {
      const { code, stdout } = await run([flag]);
      assert.equal(code, 0);
      assert.equal(stdout, `${pkg.version}\n`);
    }
  });
});

describe('deepwatch update', () => {
  it('downloads KEV and EPSS and reports what it got', async () => {
    const { code, stdout } = await run(['update']);
    assert.equal(code, 0);
    assert.match(stdout, /^KEV 2026\.12\.18 \(2 CVEs\), EPSS 2026-12-20 \(1 CVEs, trend from 2026-11-20\)/);
  });

  it('exits 2 when the download fails', async () => {
    const net = fakeFetch(() => new TypeError('fetch failed'));
    assert.equal((await run(['update'], net)).code, 2);
  });
});

describe('the real process', () => {
  const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
  const exec = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });

  it('exits 0 on --help', () => {
    const r = exec('--help');
    assert.equal(r.status, 0);
    assert.match(r.stdout, /^Usage:/);
  });

  it('takes --help after -- for a file or a package: the help would exit 0 without a check', () => {
    for (const flag of ['-h', '--help']) {
      for (const command of ['scan', 'inspect', 'update']) {
        const r = exec(command, '--', flag);
        assert.equal(r.status, 2, `${command} -- ${flag}`);
        assert.equal(r.stdout, '');
      }
    }
    assert.match(exec('scan', '--', '-h').stderr, /lockfile not found/);
    assert.equal(exec('scan', '-h', '--', 'x').status, 0, 'before -- it is the option');
  });

  it('exits 2 on a usage error and on a missing lockfile', () => {
    assert.equal(exec('scan', '--no-such-flag').status, 2);
    const missing = exec('scan', 'definitely-missing-lock.json');
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /lockfile not found/);
  });
});
