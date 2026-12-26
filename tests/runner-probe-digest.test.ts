/**
 * CodeQL js/file-system-race (#4): the capability probe's cached digest must describe the bytes of
 * the file whose metadata keys the cache. Key and bytes come from one descriptor; a file modified
 * while it is measured is refused and not cached; a path swapped mid-probe never pairs the new
 * file's key with the old file's digest.
 */
import { createHash } from 'node:crypto';
import { mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { sha256FileCached } from '../src/runner/vm/firecracker.js';

const digestOf = (bytes: string): string => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

describe('sha256FileCached (probe digest)', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'probe-digest-'));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it('returns the sha256 of the file and serves the unchanged file from the cache', () => {
    const path = join(dir, 'rootfs');
    writeFileSync(path, 'pinned-bytes');
    expect(sha256FileCached(path)).toBe(digestOf('pinned-bytes'));
    let readAgain = false;
    expect(sha256FileCached(path, () => (readAgain = true))).toBe(digestOf('pinned-bytes'));
    expect(readAgain).toBe(false);
  });

  it('refuses a file modified while it is measured, and caches nothing', () => {
    const path = join(dir, 'kernel');
    writeFileSync(path, 'aaaaaaaa');
    // A different length: file timestamps use the kernel's coarse clock, so a same-size rewrite
    // inside one tick is invisible to fstat (documented limit; the per-run sha256FileAsync re-measures).
    expect(() => sha256FileCached(path, () => writeFileSync(path, 'bbbbbbbbbbbb'))).toThrow(/changed while it was being measured/);
    // Nothing stale was cached: the next probe measures the current bytes.
    expect(sha256FileCached(path)).toBe(digestOf('bbbbbbbbbbbb'));
  });

  it('a path swapped mid-probe never pairs the new file with the old digest', () => {
    const path = join(dir, 'firecracker');
    const other = join(dir, 'other');
    writeFileSync(path, 'approved');
    writeFileSync(other, 'swapped!');
    // Renaming over the path unlinks the approved file under the open descriptor (its link count drops
    // to 0), so this probe is refused instead of caching anything for the path.
    expect(() => sha256FileCached(path, () => renameSync(other, path))).toThrow(/changed while it was being measured/);
    // The swapped file has another inode, so the cache does not answer for it.
    expect(sha256FileCached(path)).toBe(digestOf('swapped!'));
  });
});
