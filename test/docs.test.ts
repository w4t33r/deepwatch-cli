import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { posix } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const read = (path: string) => readFileSync(`${root}/${path}`, 'utf8');
const list = (dir: string, end: string) =>
  readdirSync(`${root}/${dir}`, { recursive: true, encoding: 'utf8' })
    .map((f) => f.replaceAll('\\', '/'))
    .filter((f) => f.endsWith(end))
    .sort();

const REPO = 'https://github.com/w4t33r/deepwatch-cli/blob/main/';
const PAGES = [
  ...readdirSync(root).filter((f) => f.endsWith('.md') && !f.endsWith('.local.md')),
  ...list('docs', '.md').map((f) => `docs/${f}`),
  ...list('.github', '.md').map((f) => `.github/${f}`),
];

const withoutCode = (text: string) => text.replace(/^```.*?^```/gms, '').replace(/`[^`\n]*`/g, (c) => c.replaceAll('](', '] ('));

/** The anchors GitHub gives a page: one per heading, and the ids it sets itself. */
function anchors(path: string): Set<string> {
  const text = withoutCode(read(path));
  const headings = [...text.matchAll(/^#+ (.+)$/gm)].map((m) =>
    (m[1] as string).trim().toLowerCase().replace(/[^\p{L}\p{N}_\- ]/gu, '').replaceAll(' ', '-'));
  return new Set([...headings, ...[...text.matchAll(/<a id="([^"]+)">/g)].map((m) => m[1] as string)]);
}

/** Why a link of `page` leads nowhere; undefined when it does, or goes to another site. */
function dead(page: string, link: string): string | undefined {
  const own = link.startsWith(REPO) ? link.slice(REPO.length) : link;
  if (/^[a-z]+:/i.test(own)) return undefined;
  const [path = '', anchor] = own.split('#');
  const file = path === '' ? page : link.startsWith(REPO) ? path : posix.join(posix.dirname(page), path);
  if (!existsSync(`${root}/${file}`)) return `${page}: ${link}: no such file`;
  if (anchor !== undefined && !anchors(file).has(anchor)) return `${page}: ${link}: no such heading`;
  return undefined;
}

describe('links in the documentation', () => {
  it('lead to files and headings that exist', () => {
    const problems = PAGES.flatMap((page) =>
      [...withoutCode(read(page)).matchAll(/\]\(([^)\s]+)\)/g)].flatMap((m) => dead(page, m[1] as string) ?? []));
    assert.deepEqual(problems, []);
  });

  it('are full URLs from the README into docs/, which the npm package does not have', () => {
    assert.deepEqual([...read('README.md').matchAll(/\]\((?:\.\/)?docs\/[^)]*\)/g)].map((m) => m[0]), []);
  });

  it('still work with the anchors the README had until 0.5.2: sarif.ts and published versions use them', () => {
    const old = [
      'install', 'usage', 'lockfiles', 'options', 'vulnerability-ratings', 'hijack-signals', 'package-contents', 'accepted-risk',
      'inspect-a-package', 'lockfile-checks', 'typosquatting', 'dependency-confusion', 'in-ci', 'code-scanning',
      'data-sources-and-cache', 'what-leaves-your-machine', 'versions-and-releases', 'contributing', 'license',
    ];
    const now = anchors('README.md');
    assert.deepEqual(old.filter((a) => !now.has(a)), []);
  });
});

describe('docs/architecture.md', () => {
  const files = list('src', '.ts');
  const imports = new Map(files.map((f) => [f, [...read(`src/${f}`).matchAll(/^(?:import|export)\b[^'"=;]*'(\.[^']+)'/gm)]
    .map((m) => posix.join(posix.dirname(f), m[1] as string))]));
  const level3 = read('docs/architecture.md').split('## Level 3')[1]?.split('\n## ')[0] ?? '';
  const rows = [...level3.matchAll(/^\| (\w+) \| ([^|]+) \|/gm)].filter((m) => m[1] !== 'Component');
  const parts = rows.flatMap((m) => [...(m[2] as string).matchAll(/`([^`]+)`/g)].map((p) => ({ component: m[1] as string, path: p[1] as string })));
  /** The component of a file: the longest path of the table that covers it. */
  const componentOf = (file: string) =>
    parts.filter((p) => p.path === file || (p.path.endsWith('/') && file.startsWith(p.path)))
      .sort((a, b) => b.path.length - a.path.length)[0]?.component;

  /** The first cycle in a graph, as a path. */
  function cycle(graph: ReadonlyMap<string, Iterable<string>>): string[] | undefined {
    const done = new Set<string>();
    const visit = (node: string, path: string[]): string[] | undefined => {
      if (path.includes(node)) return [...path.slice(path.indexOf(node)), node];
      if (done.has(node)) return undefined;
      for (const next of graph.get(node) ?? []) {
        const found = visit(next, [...path, node]);
        if (found) return found;
      }
      done.add(node);
      return undefined;
    };
    for (const node of graph.keys()) {
      const found = visit(node, []);
      if (found) return found;
    }
    return undefined;
  }

  it('has every file of src/ in one component, and no file that is gone', () => {
    assert.deepEqual(files.filter((f) => componentOf(f) === undefined), []);
    assert.deepEqual(parts.filter((p) => !existsSync(`${root}/src/${p.path}`) || statSync(`${root}/src/${p.path}`).isDirectory() !== p.path.endsWith('/')), []);
    assert.equal(new Set(parts.map((p) => p.path)).size, parts.length, 'a path is listed twice');
  });

  it('draws the arrows that the imports have', () => {
    const real = new Set<string>();
    for (const [file, targets] of imports) {
      for (const target of targets) {
        assert.ok(imports.has(target), `${file} imports ${target}, which this test does not find`);
        const [from, to] = [componentOf(file), componentOf(target)];
        if (from !== to && (to !== 'base' || from === 'base')) real.add(`${from} --> ${to}`);
        assert.ok(from !== 'base' || to === 'base', `${file} is in base and imports ${target}`);
      }
    }
    const drawn = [...level3.matchAll(/^ {2}(\w+ --> \w+)$/gm)].map((m) => m[1] as string);
    assert.ok(real.size > 0 && imports.get('scan.ts')?.includes('score.ts'), 'the imports were read');
    assert.deepEqual([...drawn].sort(), [...real].sort());
  });

  it('has no cycle, between components or files', () => {
    const drawn = new Map<string, string[]>();
    for (const [, from, to] of level3.matchAll(/^ {2}(\w+) --> (\w+)$/gm)) drawn.set(from as string, [...(drawn.get(from as string) ?? []), to as string]);
    assert.equal(cycle(drawn), undefined);
    assert.equal(cycle(imports), undefined);
    assert.deepEqual(cycle(new Map([['a', ['b']], ['b', ['c']], ['c', ['b']]])), ['b', 'c', 'b'], 'a cycle is found');
  });
});
