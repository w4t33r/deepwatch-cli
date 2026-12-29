import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { gzipSync } from 'node:zlib';

import { readTar, readTgz, TarError } from '../../src/content/tar.ts';
import { header, tar, tgz } from '../helpers/tarball.ts';

const text = (files: Map<string, Uint8Array>, path: string) => Buffer.from(files.get(path) ?? []).toString('utf8');

describe('readTgz', () => {
  it('reads regular files and drops the first path segment, as npm does', () => {
    const files = readTgz(tgz({ 'package.json': '{"name":"x"}', 'lib/index.js': 'module.exports = 1' }));
    assert.deepEqual([...files.keys()], ['package.json', 'lib/index.js']);
    assert.equal(text(files, 'lib/index.js'), 'module.exports = 1');
    assert.equal(text(readTgz(tgz({ 'a.js': 'x' }, { prefix: 'whatever/' })), 'a.js'), 'x');
  });

  it('reads long names from pax headers and GNU long-name entries', () => {
    const long = `${'d/'.repeat(60)}deep.js`;
    assert.equal(text(readTgz(tgz({ [long]: 'pax' })), long), 'pax');
    assert.equal(text(readTgz(tgz({ [long]: 'gnu' }, { longNames: 'gnu' })), long), 'gnu');
  });

  it('keeps hostile paths as plain strings that cannot leave the package', () => {
    const { files, odd } = readTar(tgz({ '../../etc/passwd': 'x', './a/../b.js': 'y', './c.js': 'z' }));
    assert.deepEqual([...files.keys()], ['c.js'], 'npm leaves out names that go up');
    assert.deepEqual(odd, ['a name that goes up']);
  });

  it('refuses a gzip bomb, too many entries and a truncated archive', () => {
    const bomb = gzipSync(Buffer.alloc(4 * 1024 * 1024));
    assert.throws(() => readTgz(bomb, { maxUnpacked: 1024 * 1024, maxEntries: 10 }), TarError);
    const many = Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`f${i}.js`, '']));
    assert.throws(() => readTgz(tgz(many), { maxUnpacked: 1 << 20, maxEntries: 10 }), /more than 10 entries/);
    const cut = Buffer.concat([header('package/a.js', 5000, '0'), Buffer.alloc(512)]);
    assert.throws(() => readTgz(gzipSync(cut)), /truncated/);
    assert.throws(() => readTgz(new Uint8Array([1, 2, 3])), /not a gzip file/);
  });
});

/** An entry with any header field changed after `header()`, its checksum made right again. */
function entry(name: string, data: string, type = '0', change: (h: Buffer) => void = () => {}): Buffer {
  const body = Buffer.from(data);
  const h = header(name, body.length, type);
  change(h);
  h.write('        ', 148);
  h.write(`${h.reduce((a, b) => a + b, 0).toString(8).padStart(6, '0')}\0 `, 148);
  return Buffer.concat([h, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
}
const pax = (key: string, value: string, off = 0) => {
  const body = ` ${key}=${value}\n`;
  let length = body.length + 1;
  while (`${length}${body}`.length !== length) length = `${length}${body}`.length;
  return `${length + off}${body}`;
};
const ZERO = Buffer.alloc(512);
const END = Buffer.alloc(1024);
const HIDDEN = entry('package/index.js', 'installed');

describe('archives that readers understand differently', () => {
  // The files are what npm's own `tar` package extracts from the same bytes.
  const cases: Array<[name: string, blocks: Buffer[], files: Record<string, string>, odd: string[]]> = [
    ['an empty block between entries', [entry('package/index.js', 'shown'), ZERO, HIDDEN], { 'index.js': 'installed' }, ['entries after an empty block', 'two different files of one name']],
    ['a name that goes up', [HIDDEN, entry('package/lib/../index.js', 'shown')], { 'index.js': 'installed' }, ['a name that goes up']],
    ['a name that starts with ./', [HIDDEN, entry('./index.js', 'shown'), entry('./package/index.js', 'deeper')], { 'index.js': 'shown', 'package/index.js': 'deeper' }, ['a name that starts at another place', 'two different files of one name']],
    ['a header record with a wrong length', [entry('x', pax('path', 'package/readme', 1), 'x'), HIDDEN], { 'index.js': 'installed' }, ['a header record with a wrong length']],
    ['a header record that is shorter than it says', [entry('x', pax('mtime', '1', 1) + pax('path', 'package/index.js'), 'x'), entry('package/readme', 'installed')], { 'index.js': 'installed' }, ['a header record with a wrong length']],
    ['a value with another record in it', [entry('x', pax('a', `b\n${pax('path', 'package/index.js')}c`), 'x'), entry('package/readme', 'installed')], { 'index.js': 'installed' }, ['header records that can be read in two ways']],
    ['a value with a size in it', [entry('x', pax('a', `b\n${pax('size', '9')}c`), 'x'), entry('package/index.js', 'installed and more')], { 'index.js': 'installed' }, ['header records that can be read in two ways']],
    ['a value with a name for every file in it', [entry('g', pax('a', `b\n${pax('path', 'package/index.js')}c`), 'g'), entry('package/readme', 'installed')], { readme: 'installed' }, ['header records that can be read in two ways', 'a name for every file']],
    ['a name with a line break in its record', [entry('x', pax('path', 'package/a\nb'), 'x'), HIDDEN], { 'index.js': 'installed' }, ['header records that can be read in two ways']],
    ['a length with a zero in front', [entry('x', '028 path=package/index.js\n', 'x'), HIDDEN], { 'index.js': 'installed' }, ['a header record with a wrong length']],
    ['a name with a NUL in its record', [entry('x', pax('path', 'package/index.js\0x'), 'x'), entry('package/readme', 'installed')], { 'index.js\0x': 'installed' }, ['header records that can be read in two ways', 'a control character in a name']],
    ['a name with a line end', [entry('package/index.js\r', 'shown'), HIDDEN], { 'index.js\r': 'shown', 'index.js': 'installed' }, ['a control character in a name']],
    ['a folder icon with contents', [entry('package/Icon\r', 'shown')], { 'Icon\r': 'shown' }, ['a control character in a name']],
    ['two sizes for one file', [entry('x', pax('size', '4') + pax('size', '9'), 'x'), entry('package/index.js', 'installed and more')], { 'index.js': 'installed' }, ['header records that can be read in two ways']],
    ['two pax headers in a row', [entry('x', pax('path', 'package/index.js'), 'x'), entry('x', pax('mtime', '1'), 'x'), entry('package/readme', 'installed')], { 'index.js': 'installed' }, ['several headers for one file']],
    ['a long name after a pax header with a name', [entry('x', pax('path', 'package/readme'), 'x'), entry('L', 'package/index.js\0', 'L'), entry('package/a', 'installed')], { 'index.js': 'installed' }, ['several headers for one file']],
    ['a long link name between a long name and its file', [entry('L', 'package/index.js\0', 'L'), entry('K', 'q\0', 'K'), entry('package/readme', 'installed')], { 'index.js': 'installed' }, ['an entry of type K']],
    ['a folder with data', [entry('package/a', HIDDEN.toString('latin1'), '5')], { 'index.js': 'installed' }, ['a folder with data']],
    ['a folder in an old format, a file whose name ends with a slash', [entry('package/a/', HIDDEN.toString('latin1'))], { 'index.js': 'installed' }, ['a folder with data']],
    ['a size for every file', [entry('g', pax('size', '9'), 'g'), entry('package/index.js', 'installed and more')], { 'index.js': 'installed' }, ['a size for every file']],
    ['a folder where the magic is not that of ustar', [entry('package/index.js', 'installed', '0', (h) => { h.write('ustar  \0', 257); h.write('package/docs', 345); })], { 'index.js': 'installed' }, ['a folder in an old format']],
    ['a header with a wrong checksum', [Buffer.concat([Buffer.from('?'), entry('package/readme', '').subarray(1)]), HIDDEN], { 'index.js': 'installed' }, ['a header with a wrong checksum']],
    ['a name of digits only, which npm fails on', [entry('x', pax('path', '123'), 'x'), entry('package/readme', '')], {}, ['a name of digits only']],
  ];
  for (const [name, blocks, files, odd] of cases) {
    it(`reads ${name} as npm does, and says so`, () => {
      const read = readTar(gzipSync(Buffer.concat([...blocks, END])));
      const got = Object.fromEntries([...read.files].map(([path, data]) => [path, Buffer.from(data).toString()]));
      assert.deepEqual(got, files);
      assert.deepEqual(read.odd, odd);
    });
  }

  it('reads an archive without compression, which npm installs too, but not a web page', () => {
    const read = readTar(tar({ 'index.js': 'installed' }));
    assert.equal(text(read.files, 'index.js'), 'installed');
    assert.deepEqual(read.odd, ['no compression']);
    assert.throws(() => readTar(Buffer.from('<!doctype html>'.repeat(100))), (err) => err instanceof TarError && !err.malformed);
  });

  it('has nothing to say about what packers write', () => {
    const long = `${'d/'.repeat(60)}deep.js`;
    for (const longNames of ['pax', 'gnu'] as const) {
      assert.deepEqual(readTar(tgz({ 'package.json': '{}', [long]: 'x' }, { longNames })).odd, []);
    }
    // File attributes of macOS: any bytes, line breaks and what looks like a length included.
    const attributes = pax('LIBARCHIVE.xattr.com.apple.provenance', 'AQI\n12 b\n\n=x') + pax('path', 'package/index.js') + pax('SCHILY.xattr.a', '\n');
    for (const type of ['x', 'g']) {
      const read = readTar(gzipSync(Buffer.concat([entry('x', type === 'x' ? attributes : pax('a', '\n\n1'), type), entry(type === 'x' ? 'package/readme' : 'package/index.js', 'installed'), END])));
      assert.deepEqual([text(read.files, 'index.js'), read.odd], ['installed', []]);
    }
    const bytes = Buffer.from('30 SCHILY.xattr.a=\x01\xc3\x28\xff\n\x80\xfe\x00\xe2\x82b\n', 'latin1');
    assert.equal(bytes.length, 30);
    assert.deepEqual(readTar(gzipSync(Buffer.concat([header('x', 30, 'x'), bytes, Buffer.alloc(482), HIDDEN, END]))).odd, []);
    const folders = [entry('package/', '', '5'), entry('package/lib/', '', '5'), entry('package/lib/Icon\r', ''), HIDDEN, END];
    assert.deepEqual(readTar(gzipSync(Buffer.concat(folders))).odd, []);
  });
});
