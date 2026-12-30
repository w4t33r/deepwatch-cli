import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';

const src = fileURLToPath(new URL('../src/', import.meta.url));

/** They read and write what is the user's, never a file of the project that is checked. */
const OWN_FILES: Record<string, string> = {
  'allowlist.ts': 'the file of --allowlist',
  'content/check.ts': 'the cache',
  'intel/cache.ts': 'the cache',
  'main.ts': 'the reports',
  'registry/confusion.ts': 'the cache',
  'registry/published.ts': 'the cache',
  'registry/registry.ts': 'the cache',
  'version.ts': 'the version of deepwatch',
};

describe('files.ts', () => {
  it('is the only way to the files of a project', () => {
    const files = readdirSync(src, { recursive: true, encoding: 'utf8' }).map((f) => f.replaceAll('\\', '/')).filter((f) => f.endsWith('.ts'));
    const direct = files.filter((f) => /(?:from|import|import\(|require\() ?['"](?:node:)?(?:fs|child_process)(?:\/promises)?['"]/.test(readFileSync(`${src}${f}`, 'utf8')));
    assert.deepEqual(direct.filter((f) => f !== 'files.ts').sort(), Object.keys(OWN_FILES).sort());
  });
});
