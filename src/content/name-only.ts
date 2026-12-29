import { comments } from './comments.ts';
import { readManifest, type Contents } from './install-code.ts';
import { CODE, loadedCode } from './loaded.ts';
import { readText } from './modules.ts';
import { readTar } from './tar.ts';

/**
 * Many packages begin with an empty `0.0.0` or `0.0.0-stage` that only reserves the name. It
 * says nothing about what is usual for the package: next to it, every dependency and every
 * byte of the first real release looks new. Whether a version is such a one is read from its
 * tarball, not from the sizes and dependencies that its publisher sent to the registry.
 */

/** A larger archive is not read: it holds more than a name. */
export const NAME_ONLY_BYTES = 16 * 1024;
const MAX_CONTENT = 10_000;
const MAX_FILES = 10;
/** Characters of code, comments and spaces left out: an empty export, or a line that says the name is taken. */
const MAX_CODE = 200;
/** Documentation, unless the package loads it: Node runs a file of any name. */
const DOCS = /(?:^|\/)(?:readme|licen[cs]e|changelog)[^/]*$|\.md$/i;
/** What a line that does nothing has no need of: other code, the network, the environment, or a spelling that hides them. */
const DOES_SOMETHING = /\b(?:require|import|from|fetch|process|eval|Function|constructor|globalThis|global|WebSocket|XMLHttpRequest)\b|:\/\/|\\[ux]/;

/** `0.0.0` and its prereleases: no other version is taken for a reserved name. */
export function mayHoldNameOnly(version: string): boolean {
  return /^0\.0\.0(?:-|$)/.test(version);
}

/**
 * Whether a tarball has next to no content, installs nothing and runs nothing, whoever reads it.
 * Throws a TarError for one it cannot read.
 */
export function holdsNameOnly(bytes: Uint8Array): boolean {
  const { files, odd } = readTar(bytes, { maxUnpacked: 256 * 1024, maxEntries: MAX_FILES });
  if (odd.length > 0) return false;
  const contents: Contents = { version: '0.0.0', files };
  const manifest = readManifest(contents);
  const size = [...contents.files.values()].reduce((n, data) => n + data.length, 0);
  return (
    manifest !== undefined &&
    size <= MAX_CONTENT &&
    hasNoProgram(contents) &&
    manifest.dependencies.length === 0 &&
    !manifest.implicitBuild &&
    Object.keys(manifest.hooks).length === 0
  );
}

/** Whether the files hold no code to compare a release with. Next to a program, however small, only what is new counts. */
function hasNoProgram(contents: Contents): boolean {
  const loaded = loadedCode(contents);
  if (loaded.unread.length > 0) return false;
  let length = 0;
  for (const [path, data] of contents.files) {
    if (path === 'package.json' || (DOCS.test(path) && !CODE.test(path) && !loaded.files.has(path))) continue;
    const code = CODE.test(path) ? withoutComments(readText(data)) : readText(data);
    length += code.replace(/\s+/g, '').length;
    if (length > MAX_CODE || DOES_SOMETHING.test(code)) return false;
  }
  return true;
}

function withoutComments(text: string): string {
  let out = '';
  let from = 0;
  for (const [start, end] of comments(text)) {
    out += `${text.slice(from, start)} `;
    from = end;
  }
  return out + text.slice(from);
}
