import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { hijackOf, hijackRank, hijackScore, hijackText, isSuspect, signal, TIERS } from '../src/tiers.ts';
import type { SignalCode } from '../src/types.ts';

/** `fresh new-dependency` as signals. */
const signals = (codes: string) => codes.split(' ').map((c) => signal(c as SignalCode, c));
const fails = (codes: string) => isSuspect(hijackOf(signals(codes)));

describe('hijackOf', () => {
  it('fails on documented takeovers', () => {
    // The signals follow from the published post-mortems: npm has removed the versions.
    const cases: Record<string, string> = {
      'eslint-scope@3.7.2': 'fresh new-install-script install-capability-added',
      'ua-parser-js@0.7.29': 'fresh publish-burst new-install-script',
      'coa@2.0.3': 'fresh dormant-revived new-install-script',
      'rc@1.2.9': 'fresh dormant-revived new-install-script',
      'nx@21.5.0': 'fresh new-install-script install-capability-added provenance-dropped',
      'eslint-config-prettier@10.1.6': 'fresh publish-burst new-install-script new-binary',
      'chalk@5.6.1': 'fresh obfuscated-code',
      'debug@4.4.2': 'fresh obfuscated-code',
      'axios@1.14.1': 'fresh new-dependency trusted-publisher-dropped',
      '@ctrl/tinycolor@4.1.1': 'fresh dormant-revived new-install-script install-capability-added size-jump',
      'posthog-js@1.297.3': 'fresh new-install-script install-capability-added size-jump',
      '@tanstack/react-router@1.169.5': 'fresh remote-dependency obfuscated-code',
      '@antv/g6@5.2.1': 'fresh new-install-script obfuscated-code',
      'is@3.3.1': 'fresh dormant-revived obfuscated-code',
      '@solana/web3.js@1.95.6': 'fresh runtime-capability-added',
      '@rspack/core@1.1.7': 'fresh obfuscated-code',
      'rand-user-agent@2.0.83': 'fresh obfuscated-code',
      'easy-day-js@1.11.22': 'fresh new-package new-install-script obfuscated-code',
    };
    for (const [name, codes] of Object.entries(cases)) assert.equal(fails(codes), true, name);
    // The same account had published the version before, so only the new dependency shows.
    assert.equal(fails('fresh new-dependency'), false, 'event-stream@3.3.6');
  });

  it('takes one conclusive signal, a strong one with another, or weak ones of two groups', () => {
    const failing = [
      'removed', 'never-published', 'bin-shadows-command', 'manifest-mismatch', 'content-integrity-mismatch',
      'lockfile-url-mismatch', 'lockfile-foreign-host', 'lockfile-undeclared-url', 'lockfile-name-mismatch',
      'fresh install-capability-added', 'fresh risky-install-script', 'new-install-script obfuscated-code',
      'fresh provenance-dropped', 'dormant-revived provenance-dropped', 'provenance-dropped new-dependency',
      'fresh typosquat new-package', 'fresh new-dependency new-publisher', 'new-publisher provenance-source-changed',
      'size-jump new-binary', 'lockfile-http lockfile-no-integrity', 'typosquat lockfile-no-integrity',
    ];
    for (const codes of failing) assert.equal(fails(codes), true, codes);
  });

  it('takes one content signal alone, at any age, but as a suspicion and not a fact', () => {
    for (const code of ['obfuscated-code', 'runtime-capability-added', 'install-capability-added', 'risky-build-file', 'disguised-file']) {
      const hijack = hijackOf(signals(code));
      assert.deepEqual(hijack, { level: 'suspect', because: [code] });
      assert.equal(hijack && hijackText(hijack, signals(code)), 'suspicious code, not proven malware');
    }
    assert.equal(fails('new-binary'), false, 'honest packages ship executables');
    const table = signal('disguised-file', 'numbers and an eval', { strength: 'strong' });
    assert.equal(hijackOf([table])?.level, 'review', 'honest bundles hold long tables of numbers');
    assert.equal(hijackOf([table, ...signals('fresh')])?.level, 'suspect');
    const less = signal('runtime-capability-added', 'a new address', { strength: 'strong' });
    assert.equal(hijackOf([less])?.level, 'review');
    assert.equal(hijackOf([less, ...signals('fresh')])?.level, 'suspect');
  });

  it('counts the growth of a young package once', () => {
    const ordinary = signal('new-dependency', 'x', { group: 'growth' });
    assert.equal(fails('fresh new-package size-jump'), false);
    assert.equal(hijackOf([ordinary, ...signals('fresh new-package size-jump')])?.level, 'review');
    assert.equal(fails('new-dependency size-jump'), true, 'in a patch release of an older package');
    for (const other of ['new-publisher', 'new-binary', 'typosquat', 'provenance-source-changed', 'new-install-script']) {
      assert.equal(isSuspect(hijackOf([ordinary, ...signals(other)])), true, other);
    }
  });

  it('does not take growth for a confirmation of a strong signal about the contents', () => {
    // prisma 8.0.1: a major release with new packages, and code that starts a process.
    const ordinary = signal('new-dependency', 'x', { group: 'growth' });
    const code = signal('runtime-capability-added', 'x', { strength: 'strong' });
    const table = signal('disguised-file', 'x', { strength: 'strong' });
    assert.deepEqual(hijackOf([ordinary, code]), { level: 'review', because: ['new-dependency', 'runtime-capability-added'] });
    for (const strong of [code, table]) {
      assert.equal(hijackOf([ordinary, strong, ...signals('size-jump new-package')])?.level, 'review', strong.code);
      for (const other of ['fresh', 'new-binary', 'new-publisher', 'new-dependency', 'provenance-dropped']) {
        assert.equal(isSuspect(hijackOf([strong, ...signals(`size-jump ${other}`)])), true, `${strong.code} ${other}`);
      }
    }
    assert.equal(isSuspect(hijackOf([ordinary, code, table])), true, 'two strong ones');
    assert.deepEqual(hijackOf([ordinary, code, ...signals('fresh')]), { level: 'suspect', because: ['runtime-capability-added', 'fresh'] });
    assert.equal(fails('obfuscated-code size-jump'), true, 'needs no confirmation');
  });

  it('takes growth for a confirmation of any other strong signal, which it does not explain', () => {
    const ordinary = signal('new-dependency', 'x', { group: 'growth' });
    for (const strong of ['new-install-script', 'risky-install-script', 'remote-dependency', 'public-name-clash', 'provenance-dropped', 'trusted-publisher-dropped']) {
      assert.equal(fails(`${strong} size-jump`), true, strong);
      assert.deepEqual(hijackOf([...signals(strong), ordinary]), { level: 'suspect', because: [strong, 'new-dependency'] });
    }
  });

  it('only reports a signal that nothing confirms', () => {
    const review = [
      'fresh', 'typosquat', 'fresh typosquat', 'fresh new-dependency', 'fresh new-publisher', 'lockfile-http',
      'lockfile-no-integrity', 'new-install-script', 'risky-install-script', 'new-binary',
      'provenance-dropped', 'public-name-clash',
    ];
    for (const codes of review) assert.equal(hijackOf(signals(codes))?.level, 'review', codes);
  });

  it('on purpose, lets timing confirm strong signals only', () => {
    const review = [
      'fresh dormant-revived publish-burst', 'fresh dormant-revived new-publisher', 'fresh dormant-revived new-dependency',
      'fresh new-dependency publish-burst', 'fresh provenance-source-changed', 'fresh dormant-revived size-jump', 'fresh lockfile-http',
    ];
    for (const codes of review) assert.equal(hijackOf(signals(codes))?.level, 'review', codes);
  });

  it('says which signals decided', () => {
    assert.deepEqual(hijackOf(signals('fresh removed')), { level: 'conclusive', because: ['removed'] });
    assert.deepEqual(hijackOf(signals('fresh new-dependency new-install-script')), { level: 'suspect', because: ['fresh', 'new-dependency', 'new-install-script'] });
    assert.deepEqual(hijackOf(signals('fresh new-binary obfuscated-code')), { level: 'suspect', because: ['obfuscated-code'] });
    assert.deepEqual(hijackOf(signals('fresh new-dependency new-publisher')), { level: 'suspect', because: ['new-dependency', 'new-publisher'] });
    assert.deepEqual(hijackOf(signals('fresh')), { level: 'review', because: ['fresh'] });
    assert.equal(hijackOf([]), undefined);
  });

  it('counts a signal once, and one that is only shown not at all', () => {
    assert.equal(hijackOf([...signals('new-install-script'), ...signals('new-install-script')])?.level, 'review');
    const shown = signal('risky-install-script', 'as before', { strength: 'info', points: 0 });
    assert.equal(hijackOf([shown]), undefined);
    assert.equal(hijackOf([shown, ...signals('fresh')])?.level, 'review');
  });
});

describe('signal', () => {
  it('has the strength of its code, and a group only when it is weak', () => {
    assert.deepEqual(signal('typosquat', 't'), { code: 'typosquat', text: 't', strength: 'weak', group: 'name', points: 25 });
    assert.deepEqual(signal('lockfile-url-mismatch', 't', { url: 'x/y' }), {
      code: 'lockfile-url-mismatch', text: 't', strength: 'conclusive', points: 60, url: 'x/y',
    });
    for (const [code, tier] of Object.entries(TIERS)) assert.equal('group' in tier, tier.strength === 'weak', code);
  });
});

it('orders by level first, then by how many signals of each strength there are', () => {
  const rank = (codes: string) => hijackRank(signals(codes)).join();
  const order = ['removed', 'fresh new-install-script obfuscated-code', 'obfuscated-code', 'fresh new-install-script', 'new-dependency new-publisher', 'new-install-script', 'fresh typosquat', 'fresh'];
  assert.deepEqual([...order].sort((a, b) => (rank(a) < rank(b) ? 1 : -1)), order);
});

it('keeps the old score until 0.7.0, capped at 100', () => {
  assert.equal(hijackScore(signals('fresh new-install-script')), 60);
  assert.equal(hijackScore(signals('removed never-published')), 100);
});
