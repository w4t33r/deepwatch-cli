/**
 * Install hook commands that do what a package rarely needs at install time and malware
 * usually does: fetch something and run it, run inline code that reaches out, decode a
 * payload. Only the command line in package.json is read here; the files it runs are not.
 */

import { withoutQuotes } from '../text.ts';

export interface RiskyScript {
  /** `preinstall`, `install` or `postinstall`. */
  hook: string;
  /** The command as published. Comes from the package author: clean() it before printing. */
  command: string;
  /** What about it is risky, e.g. "pipes a download into a shell". */
  why: string;
  /** The previous version that had the very same command: nothing new, so it does not count. */
  unchanged?: string;
}

/** What inline code (`node -e "..."`) must mention to count: plain `require('./x')` does not. */
const REACHES_OUT = /https?:|child_process|\bexec|\beval\b|new Function|Buffer\.from|base64|atob\(|process\.env|fetch\(|require\(['"](?:node:)?(?:https?|net|dns|tls)['"]\)/;

const DOWNLOADER = /\b(?:curl|wget)\b/;
const INTO_SHELL = /\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|node)\b/y;

/**
 * `curl ... | sh`. One command at a time, as in the next one: a pattern that looks for the end from every
 * `curl` takes a minute for a long row of them, and the command comes from whoever published the package.
 */
function pipesDownload(command: string): boolean {
  let from = 0;
  for (const { index } of command.matchAll(/[|;&]/g)) {
    INTO_SHELL.lastIndex = index;
    if (INTO_SHELL.test(command) && DOWNLOADER.test(command.slice(from, index))) return true;
    from = index + 1;
  }
  return false;
}

function decodesWithCertutil(command: string): boolean {
  return command.split(/[\r\n]/).some((line) => {
    const at = line.search(/\bcertutil\b/i);
    return at !== -1 && /-decode/i.test(line.slice(at));
  });
}

const RULES: ReadonlyArray<{ why: string; test: (command: string) => boolean }> = [
  { why: 'pipes a download into a shell', test: pipesDownload },
  {
    // What npx fetches is not in the lockfile, so nothing pins or checks it. `only-allow`
    // is a guard for the package's own developers that many publish by mistake.
    why: 'runs a package that is not in the lockfile',
    test: (c) =>
      /\b(?:npx|bunx|pnpx)\s|\b(?:pnpm|yarn)\s+dlx\s|\bnpm\s+(?:exec|x)\s|\bbun\s+x\s/.test(c) &&
      !/\s--no(?:-install)?\s|\bonly-allow\b|\bnode-gyp\b/.test(c),
  },
  {
    why: 'installs packages that are not in the lockfile',
    test: (c) => /\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\s+(?:-\S+\s+)*[@\w]/.test(c),
  },
  { why: 'downloads a file', test: (c) => /\b(?:curl|wget|Invoke-WebRequest|iwr)\b/i.test(c) },
  { why: 'runs PowerShell', test: (c) => /\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(c) },
  { why: 'opens a raw TCP connection', test: (c) => /\/dev\/tcp\//.test(c) },
  { why: 'decodes an encoded payload', test: (c) => /\bbase64\s+(?:-d|--decode)\b/i.test(c) || decodesWithCertutil(c) },
  { why: 'evaluates code from a string', test: (c) => /(?:^|[;&|\s])eval\s/.test(c) },
  {
    why: 'runs inline code that reaches out',
    test: (c) => {
      const m = /\bnode\s+(?:-e|--eval|-p|--print)\s+(.+)$/s.exec(c);
      return m !== null && REACHES_OUT.test(m[1] as string);
    },
  },
];

/**
 * The install hooks whose command matches a rule; the first rule that matches gives `why`. The command as
 * published goes first, then without its quotes: `cu"r"l` runs curl.
 */
export function riskyScripts(hooks: Readonly<Record<string, string>>): RiskyScript[] {
  const out: RiskyScript[] = [];
  for (const [hook, command] of Object.entries(hooks)) {
    for (const reading of new Set([command, withoutQuotes(command), withoutQuotes(command, false)])) {
      const rule = RULES.find((r) => r.test(reading));
      if (!rule) continue;
      out.push({ hook, command, why: rule.why });
      break;
    }
  }
  return out;
}
