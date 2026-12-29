import { lstat, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';

import { InputError } from '../src/errors.ts';
import { EXIT, main, type Deps, type Io } from '../src/main.ts';
import { clean, withoutCommands } from '../src/text.ts';
import type { Env } from '../src/types.ts';
import { VERSION } from '../src/version.ts';

/** The inputs of action.yml. Another one is an error: the runner itself only warns about it. */
export const INPUTS = ['lockfile', 'fail-on', 'registry', 'allowlist', 'sarif', 'json'] as const;

/**
 * The arguments of `deepwatch scan` for the action's inputs, which the runner passes as
 * `INPUT_<NAME>`. A value can never become an option: each is in one argument with its name,
 * and a path is made absolute (a lockfile called `-h` would print the help and pass).
 */
export function scanArgs(env: Env, workspace: string): string[] {
  const names = new Set<string>(INPUTS.map(variable));
  const unknown = Object.keys(env).filter((k) => /^INPUT_/i.test(k) && !names.has(k.toUpperCase()));
  if (unknown.length > 0) {
    const list = unknown.map((k) => k.slice('INPUT_'.length).toLowerCase()).sort().join(', ');
    throw new InputError(`unknown input ${list}: the action has ${INPUTS.join(', ')}`);
  }
  const input = (name: (typeof INPUTS)[number]) => env[variable(name)]?.trim() ?? '';
  // Empty is an error here, not the default: an expression without a value must not decide what fails.
  const args = ['scan', `--fail-on=${input('fail-on')}`];
  for (const url of input('registry').split(/\r?\n/)) {
    if (url.trim() !== '') args.push(`--registry=${url.trim()}`);
  }
  for (const name of ['allowlist', 'sarif', 'json'] as const) {
    if (input(name) !== '') args.push(`--${name}=${resolve(workspace, input(name))}`);
  }
  return [...args, '--', resolve(workspace, input('lockfile'))];
}

function variable(name: string): string {
  return `INPUT_${name.toUpperCase()}`;
}

/**
 * Refuses a report that would not be written to a file of its own in the workspace: a path that
 * leads outside, or through a link, which the checked out project may contain.
 */
async function checkReports(env: Env, workspace: string): Promise<void> {
  for (const name of ['sarif', 'json'] as const) {
    const value = env[variable(name)]?.trim();
    if (!value) continue;
    const parts = relative(workspace, resolve(workspace, value)).split(sep);
    if (parts[0] === '' || parts[0] === '..' || isAbsolute(parts.join(sep))) {
      throw new InputError(`${name}: ${value} is not a file in the workspace`);
    }
    let path = workspace;
    for (const part of parts) {
      path = join(path, part);
      const found = await lstat(path).catch((err: NodeJS.ErrnoException) => {
        if (err.code === 'ENOENT') return undefined;
        throw new InputError(`${name}: cannot look at ${value}: ${err.code ?? 'unknown error'}`);
      });
      if (found === undefined) break;
      if (found.isSymbolicLink()) throw new InputError(`${name}: ${value} leads through a link, so the report would be written elsewhere`);
    }
  }
}

/** Runs the scan for the action and returns the exit code. The runner fails the step unless it is 0. */
export async function runAction(env: Env, workspace: string, io: Io, deps: Deps = {}): Promise<number> {
  let code: number = EXIT.error;
  let cache: string | undefined;
  // Who pins a commit sees nowhere else which version that is.
  io.stdout(`deepwatch ${VERSION}\n`);
  try {
    const args = scanArgs(env, workspace);
    await checkReports(env, workspace);
    // A new folder per run: on a runner that is kept, or with actions/cache, code from another
    // job could leave a cache that calls a malicious version checked.
    cache = await mkdtemp(join(env['RUNNER_TEMP'] || tmpdir(), 'deepwatch-'));
    code = await main([args[0] as string, `--cache-dir=${cache}`, ...args.slice(1)], io, { ...deps, env });
  } catch (err) {
    // It can quote an input, which the workflow may take from the title of a pull request.
    io.stderr(withoutCommands(`deepwatch: ${clean((err as Error).message)}\n`));
  } finally {
    if (cache !== undefined) await rm(cache, { recursive: true, force: true }).catch(() => {});
  }
  if (code === EXIT.error) {
    io.stderr('::error title=deepwatch::No verdict (exit code 2): the lockfile was not checked. The log of this step says why.\n');
  }
  return code;
}
