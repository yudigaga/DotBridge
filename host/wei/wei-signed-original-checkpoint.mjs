import { createHash, randomUUID } from 'node:crypto';
import { closeSync, lstatSync, openSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createHostLocalAttachmentReceiptReader, createHostLocalAttachmentWriter } from './local-attachment.mjs';
import { batchedChunkBytes, validateSegmentInput } from '../attachment-handoff-format.mjs';
import { eventArtifactBytes } from '../../offline/ilink/attachment-limits.mjs';

const maxPendingBytes = 32 * 1024 * 1024;
const maxTransfers = 256;
const checkpointLifetimeMs = 5 * 60_000;
const routeFields = ['hostId', 'projectId', 'threadId'];
const hash = value => createHash('sha256').update(value).digest('hex');
const isTime = value => Number.isSafeInteger(value) && value > 0;
const approvedMode = (info, mode) => typeof process.geteuid !== 'function' ||
  (info.uid === process.geteuid() && (info.mode & 0o777) === mode);

function checkDatabaseFile(path, optional = false) {
  let info;
  try { info = lstatSync(path); }
  catch (error) {
    if (optional && error.code === 'ENOENT') return false;
    throw error;
  }
  if (!info.isFile() || info.nlink !== 1 || !approvedMode(info, 0o600)) {
    throw new Error('Invalid checkpoint database file');
  }
  return true;
}

function withDatabase(directory, work, create = false) {
  const info = lstatSync(directory);
  if (!info.isDirectory() || !approvedMode(info, 0o700) || relative(directory, realpathSync(directory))) {
    throw new Error('Invalid checkpoint directory');
  }
  const path = join(directory, 'original-checkpoints.sqlite');
  if (!checkDatabaseFile(path, true)) {
    if (!create) return undefined;
    try { closeSync(openSync(path, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    checkDatabaseFile(path);
  }
  for (const suffix of ['-journal', '-wal', '-shm']) checkDatabaseFile(path + suffix, true);
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      PRAGMA busy_timeout = 500;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
      PRAGMA max_page_count = 12288;
    `);
    if (create) db.exec(`
      PRAGMA journal_mode = DELETE;
      CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY,
        original TEXT NOT NULL,
        byte_count INTEGER NOT NULL CHECK (byte_count BETWEEN 1 AND ${eventArtifactBytes}),
        next_offset INTEGER NOT NULL CHECK (next_offset BETWEEN 0 AND byte_count),
        expires_at INTEGER NOT NULL,
        publishing TEXT,
        publish_until INTEGER,
        saved INTEGER NOT NULL DEFAULT 0 CHECK (saved IN (0, 1))
      ) STRICT;
      CREATE TABLE IF NOT EXISTS batches (
        id TEXT NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
        offset INTEGER NOT NULL CHECK (offset BETWEEN 0 AND ${eventArtifactBytes - 1}),
        bytes BLOB NOT NULL CHECK (length(bytes) BETWEEN 1 AND ${batchedChunkBytes}),
        PRIMARY KEY (id, offset)
      ) STRICT;
    `);
    return work(db);
  } finally { db.close(); }
}

function transaction(db, work, authorized) {
  db.exec('BEGIN IMMEDIATE');
  let result;
  try {
    if (authorized()) result = work();
    if (!authorized()) {
      result?.bytes?.fill(0);
      db.exec('ROLLBACK');
      return null;
    }
    db.exec('COMMIT');
    return result;
  } catch (error) {
    result?.bytes?.fill(0);
    db.exec('ROLLBACK');
    throw error;
  }
}

function batchSize(byteCount, offset) {
  return Math.min(batchedChunkBytes, byteCount - offset);
}

function finalOffset(byteCount) {
  return Math.floor((byteCount - 1) / batchedChunkBytes) * batchedChunkBytes;
}

function readBatch(db, id, offset, length) {
  return db.prepare('SELECT bytes FROM batches WHERE id = ? AND offset = ? AND length(bytes) = ?')
    .get(id, offset, length)?.bytes;
}

function assembled(db, id, byteCount, sha256) {
  const bytes = Buffer.alloc(byteCount);
  let complete = false;
  try {
    for (let offset = 0; offset < bytes.length; offset += batchedChunkBytes) {
      const batch = readBatch(db, id, offset, batchSize(byteCount, offset));
      if (!batch) return null;
      bytes.set(batch, offset);
      batch.fill(0);
    }
    if (hash(bytes) !== sha256) return null;
    complete = true;
    return bytes;
  } finally {
    if (!complete) bytes.fill(0);
  }
}

export function createSignedOriginalCheckpoint({ directory, target, ticketFor, verifyPrivateDirectory, onStage,
  now = Date.now } = {}) {
  if (typeof directory !== 'string' || !isAbsolute(directory) || typeof ticketFor !== 'function' ||
      typeof verifyPrivateDirectory !== 'function' || typeof now !== 'function' ||
      (onStage !== undefined && typeof onStage !== 'function') ||
      !target || !routeFields.every(field => typeof target[field] === 'string' && target[field])) {
    throw new TypeError('Trusted checkpoint host unavailable');
  }
  const root = resolve(directory);
  const route = Object.freeze(Object.fromEntries(routeFields.map(field => [field, target[field]])));

  async function scope(ticket, signal) {
    if (typeof ticket !== 'string' || signal?.aborted) return null;
    const claims = ticketFor(ticket);
    const at = now();
    if (!claims || !isTime(at) || !isTime(claims.expiresAt) || claims.expiresAt <= at ||
        !Number.isSafeInteger(claims.byteCount) || claims.byteCount < 1 || claims.byteCount > eventArtifactBytes ||
        !routeFields.every(field => claims[field] === route[field])) return null;

    const ticketDeadline = AbortSignal.timeout(claims.expiresAt - at);
    const lease = signal ? AbortSignal.any([signal, ticketDeadline]) : ticketDeadline;
    const { eventId, attachmentId, pageId, name, byteCount, sha256, expiresAt } = claims;
    const lookup = Object.freeze({ eventId, attachmentId });
    const metadata = Object.freeze({ name, byteCount, sha256 });
    const id = hash(JSON.stringify([eventId, attachmentId]));
    const original = hash(JSON.stringify([eventId, attachmentId, ...routeFields.map(field => route[field]),
      pageId, name, byteCount, sha256]));
    const trace = hash('dotbridge:personal-receipt:v1\n' + eventId).slice(0, 16);
    const ticketValid = () => !ticketDeadline.aborted && now() < expiresAt && Boolean(ticketFor(ticket));
    const authorized = () => !lease.aborted && ticketValid();
    if (await verifyPrivateDirectory(root, { signal: lease }) !== true || !authorized()) return null;
    const settings = { enabled: true, directory: root, target: route, now,
      async readApproval(request, { signal: checking } = {}) {
        if (request.eventId !== eventId || request.attachmentId !== attachmentId || checking?.aborted || !authorized() ||
            await verifyPrivateDirectory(root, { signal: checking }) !== true || checking?.aborted || !authorized()) return null;
        return { ...lookup, ...route, ...metadata, expiresAt };
      },
    };
    return { id, original, trace, expiresAt, lease, lookup, metadata, ticketDeadline, ticketValid, authorized, settings };
  }

  async function committed(selection) {
    const read = createHostLocalAttachmentReceiptReader(selection.settings);
    const receipt = await read(selection.lookup, selection.metadata, { signal: selection.lease });
    return receipt && selection.authorized() ? { outcome: 'saved', ...receipt } : null;
  }

  function pending(db, selection) {
    return db.prepare('SELECT * FROM transfers WHERE id = ?').get(selection.id);
  }

  async function progress(input, { signal } = {}) {
    if (!input || Object.keys(input).length !== 1 || !Object.hasOwn(input, 'ticket')) return null;
    try {
      const selection = await scope(input.ticket, signal);
      if (!selection) return null;
      const saved = await committed(selection);
      if (saved) return saved;
      const entry = withDatabase(root, db => pending(db, selection));
      if (!selection.authorized()) return null;
      const at = now();
      if (!entry) return { outcome: 'ready', nextOffset: 0 };
      if (entry.original !== selection.original || entry.saved || entry.publish_until > at) return null;
      if (entry.expires_at <= at) return { outcome: 'ready', nextOffset: 0 };
      const nextOffset = entry.next_offset < entry.byte_count ? entry.next_offset : finalOffset(entry.byte_count);
      return { outcome: 'ready', nextOffset };
    } catch { return null; }
  }

  function store(db, selection, offset, chunk) {
    const { id, original, metadata: { byteCount, sha256 }, authorized } = selection;
    return transaction(db, () => {
      const at = now();
      db.prepare('DELETE FROM transfers WHERE expires_at <= ? AND (publish_until IS NULL OR publish_until <= ?)').run(at, at);
      let entry = pending(db, selection);
      if (entry && entry.original !== original) return null;
      if (entry?.saved) return { committed: true };
      if (entry?.publish_until > at) return null;
      const started = !entry;
      if (started) {
        if (offset !== 0) return null;
        const usage = db.prepare('SELECT COUNT(*) AS count, COALESCE(SUM(CASE WHEN saved = 0 THEN byte_count ELSE 0 END), 0) AS bytes FROM transfers').get();
        if (usage.count >= maxTransfers || usage.bytes + byteCount > maxPendingBytes) return null;
        db.prepare('INSERT INTO transfers (id, original, byte_count, next_offset, expires_at) VALUES (?, ?, ?, 0, ?)')
          .run(id, original, byteCount, at + checkpointLifetimeMs);
        entry = { next_offset: 0 };
      }
      if (offset > entry.next_offset) return null;
      let nextOffset = entry.next_offset;
      if (offset === nextOffset) {
        db.prepare('INSERT INTO batches VALUES (?, ?, ?)').run(id, offset, chunk);
        nextOffset += chunk.length;
        db.prepare('UPDATE transfers SET next_offset = ? WHERE id = ?').run(nextOffset, id);
      } else {
        const previous = readBatch(db, id, offset, chunk.length);
        if (!previous) return null;
        try {
          if (!chunk.equals(previous)) return null;
        } finally { previous.fill(0); }
      }
      if (nextOffset < byteCount) return { nextOffset, started };
      if (offset + chunk.length !== byteCount) return { nextOffset: finalOffset(byteCount) };
      const bytes = assembled(db, id, byteCount, sha256);
      if (!bytes) throw new Error('Checkpoint original does not match');
      const publication = randomUUID();
      try {
        db.prepare('UPDATE transfers SET publishing = ?, publish_until = ? WHERE id = ?')
          .run(publication, selection.expiresAt, id);
        return { publication, bytes, started };
      } catch (error) {
        bytes.fill(0);
        throw error;
      }
    }, authorized);
  }

  function report(stage, trace) {
    try { onStage?.(stage, trace); } catch { /* Diagnostics cannot change the committed outcome. */ }
  }

  async function publish(selection, staged) {
    let saved;
    try {
      const write = createHostLocalAttachmentWriter(selection.settings);
      const receipt = await write(selection.lookup, { ...selection.metadata, bytes: staged.bytes }, { signal: selection.lease });
      if (receipt && selection.authorized()) {
        report('receiver_saved', selection.trace);
        saved = { outcome: 'saved', ...receipt };
      } else saved = await committed(selection);
    } finally { staged.bytes.fill(0); }
    // A settled cancellation can release only its own publication marker while the ticket remains valid.
    if (selection.ticketValid()) {
      try {
        if (await verifyPrivateDirectory(root, { signal: selection.ticketDeadline }) === true) {
          withDatabase(root, db => transaction(db, () => {
            const current = pending(db, selection);
            if (current?.publishing !== staged.publication) return;
            if (saved) db.prepare('DELETE FROM batches WHERE id = ?').run(selection.id);
            db.prepare('UPDATE transfers SET saved = ?, publishing = NULL, publish_until = NULL WHERE id = ?')
              .run(Number(Boolean(saved)), selection.id);
          }, selection.ticketValid));
        }
      } catch { /* The committed file is still readable if checkpoint cleanup is interrupted. */ }
    }
    return selection.authorized() ? saved ?? null : null;
  }

  async function batch(input, { signal } = {}) {
    if (!validateSegmentInput(input, batchedChunkBytes) || signal?.aborted) return null;
    let chunk;
    try {
      const selection = await scope(input.ticket, signal);
      if (!selection || input.offset >= selection.metadata.byteCount ||
          input.data.length !== 4 * Math.ceil(batchSize(selection.metadata.byteCount, input.offset) / 3)) return null;
      chunk = Buffer.from(input.data, 'base64');
      if (chunk.length !== batchSize(selection.metadata.byteCount, input.offset) || chunk.toString('base64') !== input.data) return null;
      const staged = withDatabase(root, db => store(db, selection, input.offset, chunk), input.offset === 0);
      if (!staged) return null;
      if (staged.started) report('receiver_started', selection.trace);
      if (staged.publication) return await publish(selection, staged);
      if (staged.committed) return await committed(selection);
      return selection.authorized() ? { outcome: 'accepted', nextOffset: staged.nextOffset } : null;
    } catch { return null; }
    finally { chunk?.fill(0); }
  }

  return { batch, progress };
}
