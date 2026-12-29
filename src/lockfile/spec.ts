import { withoutEnd } from '../text.ts';

/**
 * Split `name@spec` where the name may be scoped: `@s/n@1.0.0` -> { @s/n, 1.0.0 },
 * `is-number@https://x` -> { is-number, https://x }. Undefined when there is no spec.
 */
export function splitNameSpec(text: string): { name: string; spec: string } | undefined {
  const at = text.indexOf('@', text.startsWith('@') ? 1 : 0);
  if (at <= 0) return undefined;
  const name = text.slice(0, at);
  const spec = text.slice(at + 1);
  if (spec === '' || (name.startsWith('@') && !name.includes('/'))) return undefined;
  return { name, spec };
}

/**
 * The real package behind a dependency spec: `npm:ms@2.0.0` (an alias) -> ms; anything
 * else keeps the given name, including Yarn 2+'s `npm:^4.3.4`, which is only a range.
 */
export function realName(name: string, spec: string): string {
  if (!spec.startsWith('npm:')) return name;
  const rest = spec.slice(4);
  // Only an alias has a second `@`; without one, a range or a bare name.
  const alias = splitNameSpec(rest);
  if (alias) return alias.name;
  return rest === '' || /^(?:[\d^~<>=*]|v\d)/.test(rest) ? name : rest;
}

/**
 * An http(s) URL as installers read it, or undefined: `https:/host`, `https:\\host` and spaces around
 * it are fine (`trim` takes more of them than `URL`). Never tell one by how its text starts.
 */
export function webUrl(text: string): URL | undefined {
  const url = URL.parse(text.trim());
  return url !== null && /^https?:$/.test(url.protocol) ? url : undefined;
}

/**
 * A dependency spec that fetches code from outside the registry: a URL, git, or GitHub's
 * `owner/repo`. npm runs the `prepare` script of a git dependency, whatever install
 * scripts the registry shows.
 */
export function isRemoteSpec(spec: string): boolean {
  return isGitSpec(spec) || webUrl(spec) !== undefined || /^[\w-][\w.-]*\/[\w.-]+(?:#.*)?$/.test(spec);
}

/** git, GitHub shorthand or a git URL. */
export function isGitSpec(spec: string): boolean {
  return /^(git\+|git:|github:|gitlab:|bitbucket:|ssh:\/\/git@)/.test(spec) || /\.git(#|$)/.test(spec);
}

/**
 * The repository a git spec or URL points to, as `host/owner/repo`, whatever its form:
 * `owner/repo`, `github:owner/repo#v1`, `git+ssh://git@github.com/owner/repo.git#sha`,
 * `git@github.com:owner/repo.git`, or an archive URL of GitHub, GitLab or Bitbucket.
 * Undefined for what cannot be one.
 */
export function repoKey(spec: string): string | undefined {
  const text = spec.trim().replace(/^git\+/, '').replace(/#.*$/s, '');
  const hosted = /^(?:(github|gitlab|bitbucket):)?([\w.-]+(?:\/[\w.-]+)+)$/.exec(text);
  const scp = /^(?:ssh:\/\/)?(?:[\w.-]+@)([\w.-]+):(?!\d+\/)(.+)$/.exec(text);
  let host: string;
  let path: string;
  if (hosted && !text.startsWith('.')) {
    host = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org' }[hosted[1] ?? 'github'] as string;
    path = hosted[2] as string;
    // Without a host only `owner/repo` is a repository.
    if (hosted[1] === undefined && path.split('/').length !== 2) return undefined;
  } else if (scp) {
    [host, path] = [scp[1] as string, scp[2] as string];
  } else {
    let url: URL;
    try {
      url = new URL(text);
    } catch {
      return undefined;
    }
    if (!/^(?:https?|ssh|git|file):$/.test(url.protocol)) return undefined;
    host = url.host.replace(/^(?:www|codeload)\.(?=github\.com$)/, '');
    path = url.pathname;
  }
  // GitLab's archive API names the project as one encoded segment.
  const api = /^\/?api\/v4\/projects\/([^/]+)\//.exec(path);
  if (api) path = (api[1] as string).replace(/%2f/gi, '/');
  path = withoutEnd(path.replace(/^\/+/, ''), '/').replace(/\/-\/.*$/s, '');
  // On these hosts whatever follows owner/repo is an archive path.
  if (host === 'github.com' || host === 'bitbucket.org') path = path.split('/').slice(0, 2).join('/');
  return `${host}/${path.replace(/\.git$/, '')}`.toLowerCase();
}

/**
 * Whether an installer reads the address of an entry as a file on this computer. Yarn 1 and pnpm
 * ask the registry for any other text without a scheme: `a/-/a-1.0.0.tgz` is the package `a` there.
 */
export function isLocalAddress(resolved: string): boolean {
  return /^(?:file:|\.{0,2}[\\/])/.test(resolved);
}

/**
 * Whether an address leads elsewhere than its start says: an installer that joins it to the
 * registry's URL follows the dots, so `github:o/r/../../a/-/a-1.0.0.tgz` is no repository of `o`.
 */
export function hasDotSegments(address: string): boolean {
  return !address.startsWith('file:') && /\\|(?:^|[/:])(?:\.|%2e){1,2}(?:[/?#]|$)/i.test(address);
}

/** A tarball on disk: `file:../pkgs/a.tgz` -> `pkgs/a.tgz`; undefined for a folder or anything else. */
export function tarballPath(spec: string): string | undefined {
  const path = spec.replace(/^file:/, '').replace(/#.*$/s, '').replace(/^(?:\.{0,2}\/)+/, '');
  if (/^[a-z][a-z0-9+.-]*:/i.test(path) || !/\.(?:tgz|tar\.gz|tar)$/i.test(path)) return undefined;
  return path;
}

/** A folder on disk: `file:vendor/a`, `link:../a`, `./a`; not a tarball. */
export function isFolderSpec(spec: string): boolean {
  return /^(?:file:|link:|portal:|\.{0,2}\/|~\/)/.test(spec) && tarballPath(spec) === undefined;
}

/**
 * A name that npm allows, old ones included: what a URL holds unchanged, `encodeURIComponent`
 * leaves it as it is. For `lodash/` or `%6codash` installers may still fetch lodash, while
 * a lookup under the name as written finds nothing.
 */
export function isPackageName(name: string): boolean {
  return /^(?:@[\w.~!*'()-]+\/)?(?![.])[\w.~!*'()-]+$/.test(name);
}

/** `1.0.0`, `2.0.0-rc.1+build`: one version as npm writes it, not a range, a tag or `v1.0.0`. */
export function isExactVersion(text: string): boolean {
  return /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/.test(text);
}

/** A spec the registry answers: a version, range or tag, or an `npm:` alias. */
export function isRegistrySpec(spec: string): boolean {
  return spec.startsWith('npm:') || (!/[:/]/.test(spec) && tarballPath(spec) === undefined);
}

/**
 * pnpm: a dependency reference to a snapshot key: `4.3.4(peer@1.0.0)` -> `name@4.3.4(peer@1.0.0)`,
 * an alias `ms@2.0.0` as is, a URL -> `name@url`; `link:` (workspace) has no node.
 */
export function nodeId(name: string, ref: string): string | undefined {
  if (ref.startsWith('link:')) return undefined;
  const base = stripPeers(ref);
  if (/^[a-z][a-z0-9+.-]*:/i.test(base)) return `${name}@${ref}`;
  return base.includes('@') ? ref : `${name}@${ref}`;
}

/** pnpm: `debug@4.3.4(supports-color@7.2.0)` -> `debug@4.3.4`. */
export function stripPeers(key: string): string {
  const at = key.indexOf('(');
  return at === -1 ? key : key.slice(0, at);
}

/**
 * The URL of an entry without its credentials. Cutting text out of a URL can make it another
 * one: `https://a.example\@b.example/` is on a.example, without the first part on b.example,
 * and a tampered entry would look clean. So what is left has to point where the URL did, as
 * the checks read it; otherwise only its scheme is kept, which no registry or project asks for.
 */
export function withoutUserInfo(url: string): string {
  const m = /^(\s*(?:(?:git\+)?https?:[/\\]*|[a-z][a-z0-9+.-]*:\/\/+))([^/?#]*)@/i.exec(url);
  if (m === null ? !hasUserInfo(url) : m[2] === 'git' && !hasUserInfo(url)) return url;
  const start = m?.[1] ?? '';
  const rest = m === null ? url : url.slice(m[0].length);
  // `ssh://git@host:owner/repo` needs a user to be read as a repository.
  for (const shorter of [start + rest, `${start}git@${rest}`, cleared(url)]) {
    if (shorter !== undefined && !hasUserInfo(shorter) && target(shorter) === target(url)) return shorter;
  }
  return `${/^(\s*[a-z][a-z0-9+.-]*:)/i.exec(url)?.[1] ?? ''}//[hidden]`;
}

/** The URL as it is, and as git gets it. */
function readings(url: string): Array<URL | undefined> {
  return [url, url.trim().replace(/^git\+/i, '')].map((text) => (URL.canParse(text) ? new URL(text) : undefined));
}

function hasUserInfo(url: string): boolean {
  return readings(url).some((u) => u !== undefined && (u.password !== '' || (u.username !== '' && u.username !== 'git')));
}

/** Where a URL points. The start of one that is not http(s) counts as written. */
function target(url: string): string {
  const start = webUrl(url) ? undefined : /^[a-z][a-z0-9+.-]*:\/\//i.exec(url)?.[0].toLowerCase();
  return JSON.stringify([start, repoKey(url), ...readings(url).map((u) => u && [u.protocol, u.host, u.pathname, u.search, u.hash])]);
}

function cleared(url: string): string | undefined {
  if (!URL.canParse(url)) return undefined;
  const u = new URL(url);
  u.username = '';
  u.password = '';
  // Written anew, an odd address would look like a usual one: the space keeps it odd.
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? u.href : ` ${u.href}`;
}
