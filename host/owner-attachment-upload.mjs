import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { closeSync, lstatSync, openSync, realpathSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { inlineAttachmentBytes, selectedOriginalBytes, selectedLargeStageThresholdBytes,
  selectedStagingBudgetMs, selectedHandoffBudgetMs, selectedRetryBudgetMs } from '../offline/ilink/attachment-limits.mjs';
import { isAttachmentName } from '../offline/ilink/private-file-store.mjs';
import { isUuid, matchesKeys } from '../src/http.js';
import { createUploadCheckpoint } from './selected-upload-checkpoint.mjs';

const selectionKeys = ['eventId', 'fileId', 'versionId', 'bindingKey', 'grantId', 'subscriptionId'];
const permitKeys = [...selectionKeys, 'byteCount', 'sha256', 'expiresAt'];
const beginKeys = ['eventId', 'bindingKey', 'grantId', 'subscriptionId', 'sourceId', 'fileName', 'byteCount', 'sha256', 'expiresAt'];
const permitColumns = `event_id AS eventId, file_id AS fileId, 'sha256-' || sha256 AS versionId,
  binding_key AS bindingKey, grant_id AS grantId, subscription_id AS subscriptionId,
  byte_count AS byteCount, sha256, expires_at AS expiresAt`;
const uploadSchema = `CREATE TABLE IF NOT EXISTS owner_attachment_uploads (
  event_id TEXT PRIMARY KEY NOT NULL, file_id TEXT NOT NULL,
  binding_key TEXT NOT NULL, grant_id TEXT NOT NULL, subscription_id TEXT NOT NULL,
  file_name TEXT NOT NULL, byte_count INTEGER NOT NULL, sha256 TEXT NOT NULL,
  expires_at INTEGER NOT NULL, token_sha256 TEXT UNIQUE NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('issued', 'staging', 'staged', 'failed'))
) STRICT;
CREATE INDEX IF NOT EXISTS owner_attachment_uploads_expiry ON owner_attachment_uploads (expires_at);
CREATE TABLE IF NOT EXISTS owner_attachment_submissions (
  event_id TEXT PRIMARY KEY NOT NULL, file_id TEXT NOT NULL, outcome TEXT NOT NULL,
  created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS owner_attachment_reservations (
  event_id TEXT PRIMARY KEY NOT NULL, binding_key TEXT NOT NULL, subscription_id TEXT NOT NULL,
  grant_id TEXT NOT NULL, source_id TEXT NOT NULL, expires_at INTEGER NOT NULL
) STRICT`;
const retainAfterExpiryMs = 2 * 60 * 60_000;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value);
const id = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value);
const subscription = value => typeof value === 'string' && /^sub_[a-f0-9]{64}$(?![\s\S])/u.test(value);
const tokenHash = value => createHash('sha256').update(value).digest('hex');
const present = (row, fields) => Object.freeze(Object.fromEntries(fields.map(field => [field, row[field]])));
const same = (left, right, fields) => Boolean(left && fields.every(field => left[field] === right[field]));
const unavailable = () => new Error('attachment_upload_unavailable');

export function createOwnerAttachmentUpload({ db, role, bindingKey, now = Date.now, signal } = {}) {
  if (!['api', 'peer'].includes(role) || !hex(bindingKey) || typeof now !== 'function' || !db?.prepare) throw unavailable();
  if (role === 'api') {
    db.exec(uploadSchema);
    if (!db.prepare('PRAGMA table_info(owner_attachment_uploads)').all().some(row => row.name === 'source_id')) {
      db.exec('ALTER TABLE owner_attachment_uploads ADD COLUMN source_id TEXT');
    }
  }
  const lookup = db.prepare(`SELECT ${permitColumns}, source_id AS sourceId, file_name AS name, state
    FROM owner_attachment_uploads WHERE event_id = ? AND binding_key = ?`);
  const submission = db.prepare('SELECT outcome FROM owner_attachment_submissions WHERE event_id=? AND file_id=?');
  const reserved = db.prepare(`SELECT 1 FROM owner_attachment_reservations
    WHERE event_id=? AND binding_key=? AND subscription_id=? AND source_id=? AND expires_at>?`);
  const live = row => !signal?.aborted && row && row.expiresAt > now();
  const chunks = createUploadCheckpoint(db, { role, now, signal });
  function inFlight(scope) {
    const row = lookup.get(scope.eventId, bindingKey);
    return Boolean(live(row) && row.state === 'staged' && same(row, scope, selectionKeys) &&
      submission.get(row.eventId, row.fileId)?.outcome === 'submitting');
  }
  if (role === 'peer') return Object.freeze({
    isReserved(eventId, { sourceId, subscriptionId }) {
      return !signal?.aborted && Boolean(reserved.get(eventId, bindingKey, subscriptionId, sourceId, now()));
    },
    readApprovedIntent(scope) {
      if (signal?.aborted || !matchesKeys(scope, selectionKeys) || scope.bindingKey !== bindingKey) return null;
      const row = lookup.get(scope.eventId, bindingKey);
      if (!live(row) || !id(row.sourceId) || !['staging', 'staged'].includes(row.state) || !same(row, scope, selectionKeys)) return null;
      return Object.freeze({ ...present(row, permitKeys), sourceId: row.sourceId, approvalId: row.fileId, name: row.name });
    },
    inFlight,
    checkpoint: Object.freeze({
      has(intent) {
        const row = lookup.get(intent.eventId, bindingKey);
        const send = row && submission.get(row.eventId, row.fileId);
        return Boolean(live(row) && row.state === 'staged' && same(row, intent, permitKeys) &&
          (!send || send.outcome === 'submitting') && chunks.position(row.fileId).end === row.byteCount);
      },
      async read(intent, operation) {
        const authorized = () => !operation?.aborted && inFlight(intent) &&
          same(lookup.get(intent.eventId, bindingKey), intent, permitKeys);
        return chunks.read(intent, authorized);
      },
    }),
  });

  const insert = db.prepare(`INSERT OR IGNORE INTO owner_attachment_uploads
    (event_id, file_id, binding_key, grant_id, subscription_id, source_id, file_name, byte_count, sha256, expires_at, token_sha256, state)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued')`);
  const claimSubmission = db.prepare(`INSERT OR IGNORE INTO owner_attachment_submissions
    SELECT event_id, file_id, 'submitting', ? FROM owner_attachment_uploads
    WHERE event_id=? AND file_id=? AND binding_key=? AND state='staged' AND expires_at>?`);
  const finishSubmission = db.prepare(`UPDATE owner_attachment_submissions SET outcome=?
    WHERE event_id=? AND file_id=? AND outcome='submitting'`);
  const pruneSubmissions = db.prepare(`DELETE FROM owner_attachment_submissions WHERE event_id IN
    (SELECT event_id FROM owner_attachment_submissions WHERE created_at<? ORDER BY created_at LIMIT 32)`);
  const reserve = db.prepare(`INSERT OR IGNORE INTO owner_attachment_reservations
    VALUES (?, ?, ?, ?, ?, ?)`);
  const priorReservation = db.prepare(`SELECT 1 FROM owner_attachment_reservations WHERE event_id=?
    AND binding_key=? AND subscription_id=? AND grant_id=? AND source_id=? AND expires_at>?`);
  const prune = db.prepare(`DELETE FROM owner_attachment_uploads WHERE event_id IN (
    SELECT event_id FROM owner_attachment_uploads WHERE expires_at <= ? ORDER BY expires_at LIMIT 32
  )`);
  const byToken = db.prepare(`SELECT ${permitColumns} FROM owner_attachment_uploads
    WHERE token_sha256 = ? AND binding_key = ? AND state IN ('issued', 'staging') AND expires_at > ?`);
  const checkpointByToken = db.prepare(`SELECT ${permitColumns} FROM owner_attachment_uploads
    WHERE token_sha256=? AND binding_key=? AND state IN ('issued','staging','staged') AND expires_at>?`);
  const claim = db.prepare(`UPDATE owner_attachment_uploads AS target SET state = 'staging'
    WHERE event_id = ? AND file_id = ? AND binding_key = ? AND state = 'issued' AND expires_at > ?
    AND NOT EXISTS (
      SELECT 1 FROM owner_attachment_uploads AS other
        LEFT JOIN owner_attachment_submissions send ON send.event_id=other.event_id AND send.file_id=other.file_id
      WHERE other.binding_key=target.binding_key AND other.event_id<>target.event_id
        AND MAX(other.byte_count, target.byte_count)>? AND other.expires_at>?
        AND other.state IN ('staging', 'staged') AND (send.event_id IS NULL OR send.outcome='submitting')
    )`);
  const limitHandoff = db.prepare(`UPDATE owner_attachment_uploads SET expires_at = ?
    WHERE event_id = ? AND file_id = ? AND binding_key = ? AND state = 'staging' AND expires_at = ? AND expires_at > ?`);
  const finish = db.prepare(`UPDATE owner_attachment_uploads SET state = ?
    WHERE event_id = ? AND file_id = ? AND binding_key = ? AND state = 'staging' AND (? = 'failed' OR expires_at > ?)`);

  function selected(permit) {
    if (signal?.aborted || !matchesKeys(permit, permitKeys) || permit.bindingKey !== bindingKey) return null;
    const row = lookup.get(permit.eventId, bindingKey);
    return same(row, permit, permitKeys) ? row : null;
  }

  function resumable(permit, reservedOnly) {
    const row = selected(permit);
    return live(row) && ['issued', 'staging', 'staged'].includes(row.state) &&
      !submission.get(row.eventId, row.fileId) &&
      (!reservedOnly || priorReservation.get(row.eventId, bindingKey, row.subscriptionId, row.grantId, row.sourceId, now()))
      ? row : null;
  }

  function acceptChunk(permit, offset, bytes, reservedOnly) {
    const row = resumable(permit, reservedOnly);
    if (!row || !bytes.length || offset + bytes.length > row.byteCount) return null;
    const { end } = chunks.position(row.fileId);
    if (offset < end) return chunks.matches(row.fileId, offset, bytes) ? row.state : null;
    if (offset !== end || row.state === 'staged') return null;
    // Keep the single pending original limit across API restarts.
    if (row.state === 'issued' && !claim.run(row.eventId, row.fileId, bindingKey, now(), 0, now()).changes) return null;
    chunks.append(row.fileId, offset, bytes);
    return 'staging';
  }

  return Object.freeze({
    close: chunks.close,
    readChunkPermit(uploadToken, reservedOnly) {
      if (signal?.aborted || typeof uploadToken !== 'string' || !/^dbu_[A-Za-z0-9_-]{43}$(?![\s\S])/u.test(uploadToken)) return null;
      const row = checkpointByToken.get(tokenHash(uploadToken), bindingKey, now());
      return row && resumable(row, reservedOnly) ? present(row, permitKeys) : null;
    },
    progress(permit, reservedOnly) {
      const row = resumable(permit, reservedOnly);
      if (!row) return null;
      const { offset, end } = chunks.position(row.fileId);
      if (row.state === 'staged') return end === row.byteCount ? { outcome: 'staged_not_sent', nextOffset: end } : null;
      // A crash during the final hash check leaves the last block unacknowledged.
      return { outcome: 'receiving', nextOffset: end === row.byteCount ? offset : end };
    },
    writeChunk(permit, offset, bytes, reservedOnly) {
      db.exec('BEGIN IMMEDIATE');
      let state;
      try {
        state = acceptChunk(permit, offset, bytes, reservedOnly);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      if (state && offset === 0) chunks.schedule();
      return state;
    },
    verifyChunks(permit, reservedOnly) {
      return chunks.verify(permit, () => resumable(permit, reservedOnly)?.state === 'staging');
    },
    hasReservation({ eventId, grantId, subscriptionId, sourceId }) {
      return !signal?.aborted && Boolean(priorReservation.get(eventId, bindingKey, subscriptionId, grantId, sourceId, now()));
    },
    reserveResult(scope) {
      if (signal?.aborted || scope.bindingKey !== bindingKey || scope.expiresAt <= now()) return 'rejected';
      db.prepare('DELETE FROM owner_attachment_reservations WHERE expires_at<=?').run(now());
      const fields = [scope.eventId, bindingKey, scope.subscriptionId, scope.grantId, scope.sourceId];
      if (reserve.run(...fields, scope.expiresAt).changes === 1) return 'reserved';
      return priorReservation.get(...fields, now()) ? 'duplicate' : 'rejected';
    },
    begin(input) {
      const at = now();
      if (signal?.aborted || !matchesKeys(input, beginKeys) || input.bindingKey !== bindingKey ||
          !isUuid(input.eventId) || input.eventId.length !== 36 || !id(input.grantId) || !subscription(input.subscriptionId) ||
          !id(input.sourceId) || !isAttachmentName(input.fileName, { allowApk: true, allowMp4: true }) || !hex(input.sha256) ||
          !Number.isSafeInteger(input.byteCount) || input.byteCount < 1 || input.byteCount > selectedOriginalBytes ||
          !Number.isSafeInteger(at) || !Number.isSafeInteger(input.expiresAt) || input.expiresAt <= at) return null;
      const image = /\.(png|jpg|jpeg)$/iu.test(input.fileName);
      if (image && input.byteCount > inlineAttachmentBytes) return null;
      const expiresAt = Math.min(input.expiresAt, at + (image ? 120_000 : selectedStagingBudgetMs(input.byteCount)));
      const uploadToken = 'dbu_' + randomBytes(32).toString('base64url');
      // An expired ticket still prevents a replacement while its original event could be active.
      prune.run(at - retainAfterExpiryMs);
      pruneSubmissions.run(at - 24 * 60 * 60_000);
      const added = insert.run(input.eventId, randomUUID(), bindingKey, input.grantId, input.subscriptionId,
        input.sourceId, input.fileName, input.byteCount, input.sha256, expiresAt, tokenHash(uploadToken));
      return added.changes === 1 ? Object.freeze({ uploadToken, expiresAt }) : null;
    },
    readForUpload(request) {
      const token = request?.headers?.get('authorization')?.match(/^Bearer (dbu_[A-Za-z0-9_-]{43})$(?![\s\S])/u)?.[1];
      if (signal?.aborted || !token) return null;
      const row = byToken.get(tokenHash(token), bindingKey, now());
      return row ? present(row, permitKeys) : null;
    },
    claim(permit) {
      const row = selected(permit);
      if (!live(row)) return false;
      const at = now();
      return claim.run(row.eventId, row.fileId, bindingKey, at, selectedLargeStageThresholdBytes, at).changes === 1;
    },
    isStaging(permit) {
      const row = selected(permit);
      return Boolean(live(row) && row.state === 'staging');
    },
    preparePeerHandoff(permit) {
      const row = selected(permit);
      const at = now();
      if (!live(row) || row.state !== 'staging' || row.expiresAt <= at) return null;
      const expiresAt = Math.min(row.expiresAt, at + selectedHandoffBudgetMs(row.byteCount));
      if (expiresAt < row.expiresAt && limitHandoff.run(expiresAt, row.eventId, row.fileId, bindingKey,
        row.expiresAt, at).changes !== 1) return null;
      if (expiresAt < row.expiresAt) chunks.schedule();
      return Object.freeze({ ...permit, expiresAt });
    },
    finish(permit, outcome) {
      if (outcome !== 'staged' && outcome !== 'failed') return false;
      const row = selected(permit);
      if (!row || finish.run(outcome, row.eventId, row.fileId, bindingKey, outcome, now()).changes !== 1) return false;
      if (outcome === 'failed') chunks.discard(row.fileId);
      return true;
    },
    async submitOnce(scope, sha256, check, send) {
      const row = lookup.get(scope.eventId, bindingKey);
      if (!row || !id(row.sourceId) || row.state !== 'staged' || row.sha256 !== sha256 ||
          !same(row, scope, ['eventId', 'bindingKey', 'subscriptionId', 'sourceId', 'grantId'])) return 'rejected';
      if (submission.get(row.eventId, row.fileId)) return 'duplicate';
      const permit = present(row, permitKeys);
      if (!live(row) || await check(permit) !== true || !resumable(permit, true)) return 'rejected';
      if (claimSubmission.run(now(), row.eventId, row.fileId, bindingKey, now()).changes !== 1) return 'duplicate';
      let outcome = 'unknown';
      try {
        if (await check(permit) !== true || !live(row)) outcome = 'rejected';
        else {
          const response = await send(present(row, selectionKeys),
            Math.min(row.expiresAt, now() + selectedRetryBudgetMs(row.byteCount)));
          if (['submitted', 'duplicate', 'rejected', 'native_attachment_unavailable'].includes(response?.outcome)) {
            outcome = response.outcome;
          }
        }
      } catch { outcome = 'unknown'; }
      try { return finishSubmission.run(outcome, row.eventId, row.fileId).changes === 1 ? outcome : 'unknown'; }
      catch { return 'unknown'; }
      finally { chunks.discard(row.fileId); }
    },
  });
}

function openMetadataDatabase(path, readOnly) {
  if (!readOnly) {
    try { closeSync(openSync(path, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
  }
  for (const suffix of ['', '-journal', '-wal', '-shm']) {
    let info;
    try { info = lstatSync(path + suffix); }
    catch (error) { if (suffix && error.code === 'ENOENT') continue; throw error; }
    if (!info.isFile() || info.nlink !== 1 || info.uid !== process.geteuid() || (info.mode & 0o7777) !== 0o600) {
      throw unavailable();
    }
  }
  const db = new DatabaseSync(path, { readOnly, timeout: 2000 });
  try {
    if (!readOnly) db.exec(`
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
    `);
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function openOwnerAttachmentUpload({ role, directory, bindingKey, signal } = {}) {
  if (process.platform !== 'linux' || !['api', 'peer'].includes(role) || !hex(bindingKey) || signal?.aborted ||
      typeof directory !== 'string' || !isAbsolute(directory) || resolve(directory) !== directory ||
      realpathSync(directory) !== directory) throw unavailable();
  const info = lstatSync(directory);
  if (!info.isDirectory() || info.uid !== process.geteuid() || (info.mode & 0o7777) !== 0o700) throw unavailable();
  const path = join(directory, 'owner-attachment-uploads.sqlite');
  let db, core, closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    core?.close?.();
    db?.close();
  };
  function initialize() {
    db = openMetadataDatabase(path, role === 'peer');
    try { core = createOwnerAttachmentUpload({ db, role, bindingKey, signal }); }
    catch (error) { db.close(); db = undefined; throw error; }
  }
  if (role === 'peer') return Object.freeze({
    checkpoint: Object.freeze({
      has: intent => !closed && core?.checkpoint.has(intent),
      read: (intent, operation) => !closed && core?.checkpoint.read(intent, operation),
    }),
    isReserved(eventId, source) {
      if (closed || signal?.aborted) return false;
      try { if (!core) initialize(); return core.isReserved(eventId, source); }
      catch { return false; }
    },
    readApprovedIntent(scope) {
      if (closed || signal?.aborted) return null;
      try { if (!core) initialize(); return core.readApprovedIntent(scope); }
      catch { return null; }
    },
    inFlight(scope) {
      return !closed && !signal?.aborted && core?.inFlight(scope) === true;
    },
    close,
  });
  initialize();
  return Object.freeze({ ...core, close });
}
