import { createHash } from 'node:crypto';

/** An index of format 2 with these paths, which must be sorted. */
export function index(paths: readonly string[]): Buffer {
  const head = Buffer.alloc(12);
  head.write('DIRC');
  head.writeUInt32BE(2, 4);
  head.writeUInt32BE(paths.length, 8);
  const body = Buffer.concat([head, ...paths.map((path) => {
    const entry = Buffer.alloc((62 + path.length + 8) & ~7);
    entry.writeUInt32BE(0o100644, 24);
    entry.writeUInt16BE(Math.min(path.length, 0xfff), 60);
    entry.write(path, 62);
    return entry;
  })]);
  return Buffer.concat([body, createHash('sha1').update(body).digest()]);
}
