import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import type { Entry } from '../../src/lockfile/collect.ts';
import { checkScopeOwners } from '../../src/registry/owner.ts';
import { fakeFetch } from '../helpers/fake-fetch.ts';

const GITHUB = 'https://npm.pkg.github.com/';
const RULES = [{ scope: '@corp', base: GITHUB, file: '.npmrc', trust: 'scope' as const }];
const SHASUM = '01'.repeat(20);
const SHA1 = `sha1-${Buffer.from(SHASUM, 'hex').toString('base64')}`;
const hash = (algorithm: string, bytes: number, fill: number) => `${algorithm}-${Buffer.alloc(bytes, fill).toString('base64')}`;
const SHA512 = hash('sha512', 64, 1);

/** Whether a package with these hashes passes, when npmjs has that version with SHA512 and SHASUM. */
async function passes(integrity: string | undefined, resolved?: string): Promise<boolean> {
  const { fetch } = fakeFetch(() => ({ body: { versions: { '1.0.0': { version: '1.0.0', dist: { integrity: SHA512, shasum: SHASUM } } } } }));
  const entry: Entry = {
    name: '@corp/lib', version: '1.0.0', source: 'registry', path: 'node_modules/@corp/lib', dev: false, optional: false,
    ...(integrity !== undefined && { integrity }), ...(resolved !== undefined && { resolved }),
  };
  return (await checkScopeOwners([entry], RULES, { http: { fetch, attempts: 1, backoffMs: 0 } })).size === 0;
}

describe('the owner of a scope on GitHub Packages', () => {
  it('is no question when every hash of the lockfile is one of npmjs', async () => {
    for (const integrity of [SHA512, SHA1, `${SHA512} ${SHA1}`, ` ${SHA1}  ${SHA512}?opt `]) assert.equal(await passes(integrity), true, integrity);
    assert.equal(await passes(undefined, `${GITHUB}download/@corp/lib/1.0.0/x#${SHASUM}`), true, 'in the URL');
  });

  it('is one when a hash is another, or cannot be compared', async () => {
    const others = [
      hash('sha512', 64, 2), hash('sha384', 48, 2), hash('sha256', 32, 2), hash('sha224', 28, 2), hash('sha512-256', 32, 2),
      hash('md5', 16, 2), hash('sha1', 20, 2), 'sha512-', 'unreadable', SHA512.toUpperCase(),
    ];
    for (const other of others) {
      for (const own of [SHA1, SHA512]) {
        for (const integrity of [`${own} ${other}`, `${other} ${own}`]) assert.equal(await passes(integrity), false, integrity);
      }
      assert.equal(await passes(other), false, other);
    }
    for (const none of ['', ' ', undefined]) assert.equal(await passes(none), false);
  });
});
