import { createHash } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { attachmentChunkBytes, selectedOriginalBytes } from '../offline/ilink/attachment-limits.mjs';

// The API writes one row per acknowledged chunk. The Peer opens the same private
// database read-only and only materializes an original for an in-flight submission.
export function createUploadCheckpoint(db, { role, now, signal }) {
  if (role === 'api') {
    db.exec(`CREATE TABLE IF NOT EXISTS owner_attachment_chunks (
      file_id TEXT NOT NULL, byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
      payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND ${attachmentChunkBytes}),
      PRIMARY KEY(file_id,byte_offset)
    ) STRICT, WITHOUT ROWID`);
  }
  const tail = db.prepare(`SELECT byte_offset AS offset,length(payload) AS size FROM owner_attachment_chunks
    WHERE file_id=? ORDER BY byte_offset DESC LIMIT 1`);
  const read = db.prepare('SELECT payload FROM owner_attachment_chunks WHERE file_id=? AND byte_offset=?');
  function position(fileId) {
    const last = tail.get(fileId);
    return { offset: last?.offset ?? 0, end: last ? last.offset + last.size : 0 };
  }
  async function verify(permit, authorized, destination) {
    const hash = createHash('sha256');
    let offset = 0, count = 0;
    while (offset < permit.byteCount) {
      if (signal?.aborted || now() >= permit.expiresAt || !authorized()) return false;
      const bytes = read.get(permit.fileId, offset)?.payload;
      if (!bytes) return false;
      try {
        if (!bytes.length || bytes.length > attachmentChunkBytes || offset + bytes.length > permit.byteCount) return false;
        hash.update(bytes);
        destination?.set(bytes, offset);
        offset += bytes.length;
      } finally {
        bytes.fill(0);
        // SQLite returns a dedicated ArrayBuffer. Release it before reading the next row.
        bytes.buffer.transfer(0);
      }
      if (++count % 16 === 0) await setImmediate();
    }
    return !signal?.aborted && now() < permit.expiresAt && authorized() && hash.digest('hex') === permit.sha256;
  }

  if (role === 'peer') return {
    position,
    async read(permit, authorized) {
      if (!authorized() || !Number.isSafeInteger(permit.byteCount) || permit.byteCount < 1 ||
          permit.byteCount > selectedOriginalBytes || position(permit.fileId).end !== permit.byteCount) return null;
      const bytes = Buffer.alloc(permit.byteCount);
      let valid = false;
      try {
        valid = await verify(permit, authorized, bytes);
        return valid ? bytes : null;
      } finally { if (!valid) bytes.fill(0); }
    },
  };

  const append = db.prepare('INSERT INTO owner_attachment_chunks VALUES(?,?,?)');
  const discard = db.prepare('DELETE FROM owner_attachment_chunks WHERE file_id=?');
  const expired = db.prepare(`DELETE FROM owner_attachment_chunks WHERE file_id NOT IN (
    SELECT u.file_id FROM owner_attachment_uploads u LEFT JOIN owner_attachment_submissions s
      ON u.file_id=s.file_id AND u.event_id=s.event_id
    WHERE u.state IN ('staging','staged') AND u.expires_at>? AND
      (s.event_id IS NULL OR (s.outcome='submitting' AND ?=0)))`);
  const earliest = db.prepare(`SELECT MIN(expires_at) AS deadline FROM owner_attachment_uploads u
    WHERE EXISTS (SELECT 1 FROM owner_attachment_chunks c WHERE c.file_id=u.file_id)`);
  let timer;
  function schedule() {
    clearTimeout(timer);
    const { deadline } = earliest.get();
    if (deadline != null) {
      timer = setTimeout(sweep, Math.max(1, deadline - now()));
      timer.unref();
    }
  }
  function sweep(startup = 0) {
    expired.run(now(), startup);
    schedule();
  }
  function close() {
    clearTimeout(timer);
    signal?.removeEventListener('abort', close);
  }
  sweep(1);
  signal?.addEventListener('abort', close, { once: true });
  return {
    position, verify, schedule, close,
    append(fileId, offset, bytes) { append.run(fileId, offset, bytes); },
    matches(fileId, offset, bytes) {
      const prior = read.get(fileId, offset)?.payload;
      try { return Boolean(prior && bytes.equals(prior)); }
      finally { prior?.fill(0); }
    },
    discard(fileId) { discard.run(fileId); },
  };
}
