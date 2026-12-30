import { AsyncLocalStorage } from 'node:async_hooks';
import * as disk from 'node:fs/promises';

/**
 * The only way to the files of the project that is checked: whether one is there, what is in it,
 * what a folder holds. Code that judges a project imports these instead of `node:fs`
 * (`test/files.test.ts` sees to it), so that a project that is not on this disk can take their
 * place: within `readFrom`, every one of them asks that project, whatever the path.
 */
export interface Files {
  readFile(path: string): Promise<Buffer>;
  stat(path: string): Promise<{ isFile(): boolean; isDirectory(): boolean; size: number }>;
  readdir(path: string): Promise<FileEntry[]>;
  realpath(path: string): Promise<string>;
  glob(pattern: string, options: GlobOptions): Promise<string[]>;
  /** Told what is read next, one after the other. A file that is not there is no error. */
  prefetch(paths: readonly string[]): Promise<void>;
  /** The files that are in the repository, links and submodules too, from the top folder with `/`. */
  tracked(): Iterable<string>;
}

export interface FileEntry {
  name: string;
  isFile(): boolean;
}

interface GlobOptions {
  cwd: string;
  exclude: (path: string) => boolean;
}

const elsewhere = new AsyncLocalStorage<Files | undefined>();

/** Runs `fn` with the files of a project that is not on this disk. */
export function readFrom<T>(files: Files, fn: () => Promise<T>): Promise<T> {
  return elsewhere.run(files, fn);
}

/** Runs `fn` with this disk, also within `readFrom`: for the user's own settings. */
export function readFromDisk<T>(fn: () => Promise<T>): Promise<T> {
  return elsewhere.run(undefined, fn);
}

/** Whether the project is on this disk. */
export function isOnDisk(): boolean {
  return elsewhere.getStore() === undefined;
}

export function readFile(path: string): Promise<Buffer>;
export function readFile(path: string, encoding: 'utf8'): Promise<string>;
export async function readFile(path: string, encoding?: 'utf8'): Promise<Buffer | string> {
  const files = elsewhere.getStore();
  if (files === undefined) return encoding === undefined ? disk.readFile(path) : disk.readFile(path, encoding);
  const data = await files.readFile(path);
  return encoding === undefined ? data : data.toString(encoding);
}

export function stat(path: string): ReturnType<Files['stat']> {
  return (elsewhere.getStore() ?? disk).stat(path);
}

/** As `stat`, but of a link itself. A project that is not on this disk has none. */
export function lstat(path: string): ReturnType<Files['stat']> {
  return elsewhere.getStore()?.stat(path) ?? disk.lstat(path);
}

export function readdir(path: string): Promise<string[]>;
export function readdir(path: string, options: { withFileTypes: true }): Promise<FileEntry[]>;
export async function readdir(path: string, options?: { withFileTypes: true }): Promise<string[] | FileEntry[]> {
  const files = elsewhere.getStore();
  if (files === undefined) return options === undefined ? disk.readdir(path) : disk.readdir(path, options);
  const entries = await files.readdir(path);
  return options === undefined ? entries.map((e) => e.name) : entries;
}

export function realpath(path: string): Promise<string> {
  return (elsewhere.getStore() ?? disk).realpath(path);
}

export async function* glob(pattern: string, options: GlobOptions): AsyncGenerator<string> {
  const files = elsewhere.getStore();
  if (files === undefined) yield* disk.glob(pattern, options);
  else yield* await files.glob(pattern, options);
}

/** The files in the repository of a project that is not on this disk. On the disk, git's index lists them. */
export function tracked(): Iterable<string> | undefined {
  return elsewhere.getStore()?.tracked();
}

export async function prefetch(paths: readonly string[]): Promise<void> {
  await elsewhere.getStore()?.prefetch(paths);
}
