// Fails unless `npm pack` would ship the built CLI and nothing but the intended files.
// .npmrc sets ignore-scripts, so no prepack hook builds dist/: run `npm run build` first.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

// Run as `npm run check-pack`: npm passes its own entry point in npm_execpath.
const npmCli = process.env.npm_execpath;
if (!npmCli) throw new Error('run this as `npm run check-pack`');
const packed = JSON.parse(
  execFileSync(process.execPath, [npmCli, 'pack', '--dry-run', '--json'], { encoding: 'utf8' }),
);
// npm 11 and older print an array of results; npm 12 an object keyed by package name.
const [result] = Array.isArray(packed) ? packed : Object.values(packed);
const files = result.files.map((f) => f.path);
const allowed = /^(dist\/.+\.js|package\.json|README\.md|LICENSE|CHANGELOG\.md)$/;
const problems = [
  ...(files.includes('dist/cli.js') ? [] : ['dist/cli.js is missing: run `npm run build` first']),
  ...files.filter((f) => !allowed.test(f)).map((f) => `unexpected file in the package: ${f}`),
];
if (problems.length === 0) {
  // Judged as a first release: patterns written so that they match themselves make other scanners suspect the package too.
  const { analyzeContents } = await import('../dist/content/analyze.js');
  const contents = { version: result.version, files: new Map(files.map((f) => [f, readFileSync(f)])) };
  problems.push(...analyzeContents(contents, undefined, undefined).map((s) => `our own contents check says: ${s.text}`));
  const scores = 'dist/advisories/cvss4-scores.js';
  if (!readFileSync(scores, 'utf8').includes('Copyright (c) 2023 FIRST.ORG')) problems.push(`${scores} has lost its license notice`);
}
if (problems.length > 0) {
  for (const p of problems) console.error(`check-pack: ${p}`);
  process.exit(1);
}
console.log(`check-pack: ${result.name}@${result.version}, ${files.length} files, ${result.size} bytes`);
