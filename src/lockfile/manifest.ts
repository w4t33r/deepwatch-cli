import { basename, join } from 'node:path';

import { InputError } from '../errors.ts';
import { readFile } from '../files.ts';
import { parseJsonc } from './bun.ts';
import type { Installer } from './index.ts';
import { parseYaml, whereUnreadable } from './yaml.ts';

/** The files that pnpm takes for the manifest of a folder: the first one that is there. The others know only package.json. */
const PNPM_FILES = ['package.json', 'package.json5', 'package.yaml'];

export interface Manifest {
  /** Its name, such as `package.json`. */
  file: string;
  data: Record<string, unknown>;
}

/**
 * The package.json of a project folder, or undefined when there is none. One that is there and
 * cannot be read is an error: what the project asks for is then unknown, and the lockfile's own
 * word for it is not to be trusted. A BOM is fine, as it is for the package managers.
 */
export async function readManifest(folder: string, installer?: Installer): Promise<Manifest | undefined> {
  for (const file of installer === 'pnpm' ? PNPM_FILES : PNPM_FILES.slice(0, 1)) {
    const path = join(folder, file);
    let text: string;
    try {
      text = await readFile(path, 'utf8');
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      throw unreadable(path, code ?? 'unknown error');
    }
    const data = parse(path, text.replace(/^\uFEFF/, ''), installer === 'bun');
    if (typeof data !== 'object' || data === null || Array.isArray(data)) throw unreadable(path, 'not an object');
    return { file, data: data as Record<string, unknown> };
  }
  return undefined;
}

function parse(path: string, text: string, isBun: boolean): unknown {
  const isYaml = path.endsWith('.yaml');
  try {
    return isYaml ? parseYaml(text, basename(path)) : JSON.parse(text);
  } catch (err) {
    // Bun takes comments and trailing commas in it, the others do not.
    if (isBun) return parseJsonc(text, path);
    // The message itself quotes the file, which may hold a URL with a token.
    if (isYaml) throw unreadable(path, err instanceof InputError ? whereUnreadable(err) : 'not valid YAML');
    throw unreadable(path, path.endsWith('5') ? 'JSON5 is supported only where it is plain JSON' : 'not valid JSON');
  }
}

function unreadable(path: string, why: string): InputError {
  return new InputError(`cannot read ${path}: ${why}; deepwatch cannot tell what the project asks for`);
}
