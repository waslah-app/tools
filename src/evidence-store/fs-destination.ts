/**
 * Destination 1: a directory on WASLA-owned infrastructure.
 *
 * Layout under `root` (created 0700):
 *   objects/<2 hex>/<64 hex>   one file per object, mode 0400, never rewritten
 *   tmp/                        staging for in-flight writes
 *
 * Write: stage into `tmp/` (O_EXCL, fsync, chmod 0400), then `link()` into
 * place. `link` fails with EEXIST instead of replacing, so an existing object
 * is never overwritten — not by a retry, not by a race, not by a bug. The
 * directory is fsynced and the final file is read back and hashed before the
 * receipt says `stored`.
 *
 * Tamper and delete: a POSIX directory cannot refuse its owner. This adapter
 * makes overwriting impossible through its own API and detects the rest:
 * every read re-hashes the bytes (`tampered`), and an acknowledged object
 * that is gone reads as `missing`, which `DualEvidenceStore.audit()` reports.
 * Preventing deletion is the job of the second (WORM) destination; see
 * `docs/EVIDENCE_STORAGE.md` §4 for the host-side hardening (dedicated uid).
 */

import { constants as fsc } from 'node:fs';
import { link, lstat, mkdir, open, statfs, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { join, resolve } from 'node:path';
import {
  assertObject,
  digestHex,
  safeError,
  sha256Digest,
  type DestinationHealth,
  type Digest,
  type EvidenceDestination,
  type EvidenceObject,
  type HealthCheck,
  type ReadResult,
  type WriteReceipt,
} from './contracts.js';

export interface FsDestinationOptions {
  id: string;
  /** Absolute directory owned by the evidence writer's uid. */
  root: string;
  /** Health is `down` below this many free bytes. */
  minFreeBytes?: number;
  now?: () => Date;
}

export class FsEvidenceDestination implements EvidenceDestination {
  readonly kind = 'wasla-host' as const;
  readonly id: string;
  private readonly root: string;
  private readonly minFreeBytes: number;
  private readonly now: () => Date;

  constructor(options: FsDestinationOptions) {
    if (!options.id) throw new Error('fs destination needs an id');
    if (!options.root || resolve(options.root) !== options.root) throw new Error('fs destination root must be an absolute, normalised path');
    this.id = options.id;
    this.root = options.root;
    this.minFreeBytes = options.minFreeBytes ?? 64 * 1024 * 1024;
    this.now = options.now ?? (() => new Date());
  }

  credentialScope(): string {
    return `posix:uid=${process.getuid?.() ?? 'unknown'}:${this.root}`;
  }

  private keyFor(digest: Digest): string {
    const hex = digestHex(digest);
    return `objects/${hex.slice(0, 2)}/${hex}`;
  }

  private receipt(digest: Digest, status: WriteReceipt['status'], error?: string): WriteReceipt {
    return {
      destination: this.id,
      kind: this.kind,
      digest,
      status,
      key: this.keyFor(digest),
      at: this.now().toISOString(),
      ...(error ? { error } : {}),
    };
  }

  /**
   * tmp/ is where bytes sit before link(2): it must be a real directory (not a symlink), private
   * (no group/other bits) and owned by the writer. mkdir's mode is ignored for a pre-existing dir.
   */
  private async ensurePrivateTmp(): Promise<string> {
    const tmpDir = join(this.root, 'tmp');
    await mkdir(tmpDir, { recursive: true, mode: 0o700 });
    const st = await lstat(tmpDir);
    const uid = process.getuid?.();
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('tmp/ is not a directory');
    if ((st.mode & 0o077) !== 0) throw new Error(`tmp/ mode ${(st.mode & 0o777).toString(8)} is not private`);
    if (uid !== undefined && st.uid !== uid) throw new Error(`tmp/ owner ${st.uid} is not the writer uid`);
    return tmpDir;
  }

  /** Reads without following a symlink at the final component. */
  private async readExisting(path: string): Promise<Buffer | null> {
    let handle;
    try {
      handle = await open(path, fsc.O_RDONLY | fsc.O_NOFOLLOW);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
    try {
      return await handle.readFile();
    } finally {
      await handle.close();
    }
  }

  async put(object: EvidenceObject): Promise<WriteReceipt> {
    assertObject(object);
    const key = this.keyFor(object.digest);
    const final = join(this.root, key);
    try {
      const existing = await this.readExisting(final);
      if (existing) {
        return sha256Digest(existing) === object.digest
          ? this.receipt(object.digest, 'already-present')
          : this.receipt(object.digest, 'conflict', `bytes under ${key} hash to ${sha256Digest(existing)}; not overwritten`);
      }
      const dir = join(this.root, key.slice(0, key.lastIndexOf('/')));
      await mkdir(dir, { recursive: true, mode: 0o700 });
      const tmpDir = await this.ensurePrivateTmp();
      const tmp = join(tmpDir, `${digestHex(object.digest)}.${randomUUID()}`);
      const handle = await open(tmp, 'wx', 0o600);
      try {
        await handle.writeFile(object.bytes);
        await handle.sync();
        await handle.chmod(0o400);
      } finally {
        await handle.close();
      }
      let raced = false;
      try {
        await link(tmp, final);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        raced = true;
      } finally {
        await unlink(tmp).catch(() => undefined);
      }
      const dirHandle = await open(dir, 'r');
      try {
        await dirHandle.sync();
      } finally {
        await dirHandle.close();
      }
      const back = await this.readExisting(final);
      if (!back) return this.receipt(object.digest, 'failed', `${key} not present after write`);
      if (sha256Digest(back) !== object.digest) {
        return this.receipt(object.digest, raced ? 'conflict' : 'failed', `read-back of ${key} hashes to ${sha256Digest(back)}`);
      }
      return this.receipt(object.digest, raced ? 'already-present' : 'stored');
    } catch (error) {
      return this.receipt(object.digest, 'failed', safeError(error));
    }
  }

  async read(digest: Digest): Promise<ReadResult> {
    const base = { destination: this.id, kind: this.kind, digest } as const;
    try {
      const bytes = await this.readExisting(join(this.root, this.keyFor(digest)));
      if (!bytes) return { ...base, status: 'missing', detail: `${this.keyFor(digest)} does not exist` };
      const actual = sha256Digest(bytes);
      if (actual !== digest) return { ...base, status: 'tampered', detail: `bytes hash to ${actual}` };
      return { ...base, status: 'intact', bytes: new Uint8Array(bytes) };
    } catch (error) {
      return { ...base, status: 'failed', detail: safeError(error) };
    }
  }

  async health(): Promise<DestinationHealth> {
    const checks: HealthCheck[] = [];
    const add = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, ...(detail ? { detail } : {}) });
    try {
      const st = await lstat(this.root);
      add('root is a directory (not a symlink)', st.isDirectory() && !st.isSymbolicLink());
      add('root not writable by group or others', (st.mode & 0o022) === 0, `mode ${(st.mode & 0o777).toString(8)}`);
      const uid = process.getuid?.();
      add('root owned by the writer uid', uid === undefined || st.uid === uid, `owner ${st.uid}`);
    } catch (error) {
      add('root exists', false, safeError(error));
    }
    if (checks.every((c) => c.ok)) {
      try {
        const probe = join(await this.ensurePrivateTmp(), `health.${randomUUID()}`);
        // CodeQL js/file-system-race #3: write, fsync and read back through ONE descriptor
        // (O_EXCL|O_NOFOLLOW); the path is never re-opened, so a swapped file cannot be read.
        const handle = await open(probe, fsc.O_RDWR | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600);
        let ok = false;
        try {
          const want = Buffer.from('probe');
          await handle.write(want, 0, want.length, 0);
          await handle.sync();
          const got = Buffer.alloc(want.length + 1);
          const { bytesRead } = await handle.read(got, 0, got.length, 0);
          ok = bytesRead === want.length && got.subarray(0, bytesRead).equals(want);
        } finally {
          await handle.close();
          await unlink(probe);
        }
        add('write probe (tmp/, fsync, read back)', ok);
      } catch (error) {
        add('write probe (tmp/, fsync, read back)', false, safeError(error));
      }
      try {
        const fsStat = await statfs(this.root);
        const free = Number(fsStat.bavail) * Number(fsStat.bsize);
        add('free space', free >= this.minFreeBytes, `${free} bytes free, minimum ${this.minFreeBytes}`);
      } catch (error) {
        add('free space', false, safeError(error));
      }
    }
    return {
      destination: this.id,
      kind: this.kind,
      status: checks.every((c) => c.ok) ? 'healthy' : 'down',
      checkedAt: this.now().toISOString(),
      checks,
    };
  }
}
