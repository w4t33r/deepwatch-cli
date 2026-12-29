import { clean } from '../text.ts';

/**
 * Settings that put another server between the package manager and the registry. Through a
 * proxy the URL stays the one in the lockfile, and TLS is what keeps the proxy from changing
 * the contents: not when its checks are off, or when the project brings its own authority.
 */
export interface NetworkSetting {
  file: string;
  setting: string;
  kind: 'proxy' | 'tls';
}

const PROXY = new Set(['proxy', 'httpproxy', 'httpsproxy', 'allproxy']);
const STRICT = new Set(['strictssl', 'enablestrictssl', 'nodetlsrejectunauthorized']);
const AUTHORITY = new Set(['ca', 'cafile', 'httpscafilepath', 'nodeextracacerts', 'sslcertfile', 'sslcertdir']);
const OFF = /^(?:|false|0|no|null|off|undefined)$/i;

/** What a setting does to the connection, however its package manager spells it. Never holds the value. */
export function networkSetting(file: string, name: string, value: unknown): NetworkSetting | undefined {
  // `--install.https-proxy` (Yarn 1), `//host/:ca`, `ca[]`.
  const setting = name.replace(/^--(?:[^.\s]+\.)?/, '').replace(/^\/\/.*:/, '').replace(/\[\]$/, '');
  const key = setting.toLowerCase().replace(/[-_]/g, '').replace(/^(?:npm|bun)config/, '');
  const text = Array.isArray(value) ? value.join() : String(value ?? '').trim();
  const found = (kind: NetworkSetting['kind']) => ({ file, setting: clean(setting, 40), kind });
  if (PROXY.has(key)) return OFF.test(text) ? undefined : found('proxy');
  if (AUTHORITY.has(key)) return OFF.test(text) ? undefined : found('tls');
  // A variable that is left in may turn it off on another machine.
  if (STRICT.has(key)) return (text !== '' && OFF.test(text)) || text.includes('$') ? found('tls') : undefined;
  return undefined;
}

/** The same for each setting of a mapping, such as the top level of a settings file. */
export function networkSettings(file: string, settings: Iterable<[string, unknown]>): NetworkSetting[] {
  return [...settings].flatMap(([name, value]) => networkSetting(file, name, value) ?? []);
}

/** `.npmrc sets https-proxy and strict-ssl`. */
export function describeNetwork(list: readonly NetworkSetting[]): string {
  const files = new Map<string, Set<string>>();
  for (const { file, setting } of list) files.set(file, (files.get(file) ?? new Set()).add(setting));
  return [...files].map(([file, names]) => `${clean(file, 60)} sets ${[...names].join(' and ')}`).join(', ');
}
