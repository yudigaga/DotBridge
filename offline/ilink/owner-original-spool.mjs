import { createHash } from 'node:crypto';
import { closeSync, constants, fsyncSync, fstatSync, lstatSync, mkdirSync, openSync,
  readSync, realpathSync, renameSync, unlinkSync, writeSync } from 'node:fs';
import { join, relative } from 'node:path';

import { eventArtifactBytes, inboundOriginalBytes, largeInboundLifetimeMs } from './attachment-limits.mjs';

const maxStoredBytes = 256 * 1024 * 1024;
const maxRecords = 32_768;
const writeFlags = constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | (constants.O_NOFOLLOW ?? 0);
const readFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
const idPattern = /^[a-f0-9]{64}(?![\s\S])/u;
const unavailable = () => new Error('Owner original spool unavailable');
const fileKey = id => createHash('sha256').update('inbound\0' + id).digest('hex');

function privateMode(info, mode) {
  return typeof process.geteuid !== 'function' || (info.uid === BigInt(process.geteuid()) && (info.mode & 0o7777n) === mode);
}

function regular(info) {
  return info.isFile() && info.nlink === 1n && privateMode(info, 0o600n);
}

function sameFile(left, right) {
  return regular(left) && regular(right) && ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs']
    .every(field => left[field] === right[field]);
}

function storedIdentity(info) {
  return [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs].join(':');
}

function unlinkPrivateFile(path) {
  const info = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (!info) return;
  if (!regular(info)) throw unavailable();
  unlinkSync(path);
}

function readRange(fd, offset, length) {
  const bytes = Buffer.alloc(length);
  let used = 0;
  while (used < length) {
    const count = readSync(fd, bytes, used, length - used, offset + used);
    if (!count) throw unavailable();
    used += count;
  }
  return bytes;
}

export function openOwnerOriginalSpool({ db, directory, now, knownLegacy, validate, validReference }) {
  const folder = join(directory, 'owner-originals');
  try { mkdirSync(folder, { mode: 0o700 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }

  function checkFolder() {
    const info = lstatSync(folder, { bigint: true });
    if (!info.isDirectory() || !privateMode(info, 0o700n) || relative(folder, realpathSync(folder))) throw unavailable();
  }

  function flushDirectory() {
    if (process.platform === 'win32') return;
    const fd = openSync(folder, constants.O_RDONLY | (constants.O_DIRECTORY ?? 0) | (constants.O_NOFOLLOW ?? 0));
    try { fsyncSync(fd); }
    finally { closeSync(fd); }
  }

  function pathFor(key, suffix) {
    if (!idPattern.test(key)) throw unavailable();
    return join(folder, key + suffix);
  }

  checkFolder();
  db.exec(`
    CREATE TABLE IF NOT EXISTS owner_original_files (
      id_digest TEXT PRIMARY KEY,
      binding_key TEXT NOT NULL,
      name TEXT,
      byte_count INTEGER NOT NULL,
      sha256 TEXT,
      identity TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS owner_original_expiry ON owner_original_files(expires_at) WHERE byte_count > 0;
  `);
  const record = db.prepare('SELECT * FROM owner_original_files WHERE id_digest = ?');
  const usage = db.prepare('SELECT count(*) AS count, coalesce(sum(byte_count), 0) AS bytes FROM owner_original_files');
  const expired = db.prepare('SELECT id_digest, identity FROM owner_original_files WHERE byte_count > 0 AND expires_at <= ?');
  const tombstone = db.prepare(`UPDATE owner_original_files SET name = NULL, byte_count = 0, sha256 = NULL, identity = NULL
    WHERE id_digest = ? AND identity IS NOT NULL`);
  const dropPending = db.prepare('DELETE FROM owner_original_files WHERE id_digest = ? AND identity IS NULL');
  const prepare = db.prepare('INSERT INTO owner_original_files VALUES (?, ?, ?, ?, NULL, NULL, ?, ?)');
  const commit = db.prepare(`UPDATE owner_original_files SET byte_count = ?, sha256 = ?, identity = ?, expires_at = ?
    WHERE id_digest = ? AND binding_key = ? AND identity IS NULL AND expires_at > ?`);

  function transaction(work) {
    const at = now();
    if (!Number.isSafeInteger(at) || at <= 0 || !Number.isSafeInteger(at + largeInboundLifetimeMs)) throw unavailable();
    checkFolder();
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const row of expired.all(at)) {
        unlinkPrivateFile(pathFor(row.id_digest, '.part'));
        unlinkPrivateFile(pathFor(row.id_digest, '.original'));
        if (row.identity === null) dropPending.run(row.id_digest);
        else tombstone.run(row.id_digest);
      }
      const result = work(at);
      db.exec('COMMIT');
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec('ROLLBACK');
      throw error;
    }
  }

  function lookup(ref) {
    return ref?.direction === 'inbound' && validReference(ref.bindingKey, ref.direction, ref.id) ? fileKey(ref.id) : null;
  }

  function read(ref, offset, length) {
    const key = lookup(ref);
    if (!key) return null;
    return transaction(at => {
      const row = record.get(key);
      if (!row?.identity || row.binding_key !== ref.bindingKey || row.expires_at <= at) return null;
      const path = pathFor(key, '.original');
      const before = lstatSync(path, { bigint: true });
      if (!regular(before) || storedIdentity(before) !== row.identity || before.size !== BigInt(row.byte_count)) return null;
      const result = { id: ref.id, name: row.name, sha256: row.sha256, byteCount: row.byte_count, expiresAt: row.expires_at };
      if (offset === undefined) return result;
      if (!Number.isSafeInteger(offset) || offset < 0 || offset >= row.byte_count ||
          !Number.isSafeInteger(length) || length < 1 || length > 1024 * 1024) return null;
      const fd = openSync(path, readFlags);
      try {
        if (!sameFile(before, fstatSync(fd, { bigint: true }))) return null;
        const bytes = readRange(fd, offset, Math.min(length, row.byte_count - offset));
        return sameFile(before, fstatSync(fd, { bigint: true })) && sameFile(before, lstatSync(path, { bigint: true }))
          ? { ...result, bytes } : null;
      } finally { closeSync(fd); }
    });
  }

  return Object.freeze({
    has(ref) {
      const key = lookup(ref);
      return Boolean(key && transaction(() => record.get(key)));
    },
    read,
    async stage(ref, { name, byteCount, writeOriginal, stillAuthorized, nativeVideo = false }) {
      const key = lookup(ref);
      if (!key || !Number.isSafeInteger(byteCount) || byteCount <= eventArtifactBytes || byteCount > inboundOriginalBytes ||
          typeof writeOriginal !== 'function' || typeof stillAuthorized !== 'function') return null;
      const reservedAt = transaction(at => {
        const limits = usage.get();
        if (knownLegacy(key) || record.get(key) || limits.count >= maxRecords || limits.bytes + byteCount > maxStoredBytes) return null;
        prepare.run(key, ref.bindingKey, name, byteCount, at, at + largeInboundLifetimeMs);
        return at;
      });
      if (reservedAt === null) return null;
      const part = pathFor(key, '.part');
      const final = pathFor(key, '.original');
      let fd;
      let written = 0;
      let saved = false;
      try {
        fd = openSync(part, writeFlags, 0o600);
        const digest = createHash('sha256');
        // The verified downloader awaits each call and never retains its plaintext buffers.
        const amount = await writeOriginal(bytes => {
          if (!(bytes instanceof Uint8Array) || bytes.length > byteCount - written) throw unavailable();
          let offset = 0;
          while (offset < bytes.length) {
            const count = writeSync(fd, bytes, offset, bytes.length - offset, written + offset);
            if (!count) throw unavailable();
            offset += count;
          }
          digest.update(bytes);
          written += bytes.length;
        });
        // For native video only the padded ciphertext length is known before streaming.
        if (nativeVideo === true && name === 'video.mp4') byteCount = written;
        if (!written || written !== byteCount || amount !== byteCount) return null;
        const sha256 = digest.digest('hex');
        const initial = fstatSync(fd, { bigint: true });
        if (!regular(initial) || initial.size !== BigInt(byteCount) || !validate(fd, name, byteCount, sha256, nativeVideo) ||
            await stillAuthorized() !== true || !sameFile(initial, fstatSync(fd, { bigint: true }))) return null;
        fsyncSync(fd);
        closeSync(fd);
        fd = undefined;
        const result = transaction(at => {
          const existing = record.get(key);
          if (!existing || existing.created_at !== reservedAt || existing.binding_key !== ref.bindingKey || existing.identity !== null ||
              existing.expires_at <= at || !sameFile(initial, lstatSync(part, { bigint: true })) ||
              lstatSync(final, { throwIfNoEntry: false })) return null;
          renameSync(part, final);
          // Publish the index only after the renamed file can survive a restart.
          flushDirectory();
          const after = lstatSync(final, { bigint: true });
          if (!regular(after) || after.dev !== initial.dev || after.ino !== initial.ino ||
              after.size !== initial.size || after.mtimeNs !== initial.mtimeNs) throw unavailable();
          const expiresAt = at + largeInboundLifetimeMs;
          if (commit.run(byteCount, sha256, storedIdentity(after), expiresAt, key, ref.bindingKey, at).changes !== 1) throw unavailable();
          return { id: ref.id, name, byteCount, sha256, expiresAt };
        });
        saved = result !== null;
        return result;
      } finally {
        if (fd !== undefined) closeSync(fd);
        if (!saved) transaction(() => {
          const pending = record.get(key);
          if (!pending || pending.created_at !== reservedAt || pending.identity !== null) return;
          unlinkPrivateFile(part);
          unlinkPrivateFile(final);
          dropPending.run(key);
        });
      }
    },
  });
}
