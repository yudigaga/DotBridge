import { createHash, KeyObject } from 'node:crypto';
import { closeSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdirSync, openSync, readSync,
  realpathSync, renameSync, rmdirSync, unlinkSync, writeSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute, join, relative } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { commonAttachmentType } from '../../offline/ilink/attachment-types.mjs';
import { inboundOriginalBytes } from '../../offline/ilink/attachment-limits.mjs';
import { isInboundHandoffInbox, verifyInboundHandoffTicketV2 } from '../../runtime/inbound-handoff-ticket.mjs';
import { batchedChunkBytes, validateSegmentInput } from '../attachment-handoff-format.mjs';

const maxTransfers = 64;
const maxReceipts = 1024;
const maxPendingBytes = 4 * inboundOriginalBytes;
const checkpointLifetimeMs = 2 * 60 * 60_000;
const digest = value => createHash('sha256').update(value).digest('hex');
const key = values => digest(JSON.stringify(values));
const metadataFields = ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'];
const same = (fields, left, right) => Boolean(left && right && fields.every(field => left[field] === right[field]));
const ready = nextOffset => ({ outcome: 'ready', nextOffset });
const finalOffset = size => Math.floor((size - 1) / batchedChunkBytes) * batchedChunkBytes;

function pathStat(path, directory = false) {
  let stat;
  try { stat = lstatSync(path, { bigint: true }); }
  catch (error) { if (error.code === 'ENOENT') return null; throw error; }
  if (stat.isSymbolicLink() || (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1n) ||
      relative(path, realpathSync(path)) || (typeof process.geteuid === 'function' &&
      (stat.uid !== BigInt(process.geteuid()) || (stat.mode & 0o077n) !== 0n))) throw new Error('Invalid private original path');
  return stat;
}

function ensureDirectory(path) {
  if (!pathStat(path, true)) {
    try { mkdirSync(path, { mode: 0o700 }); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    if (!pathStat(path, true)) throw new Error('Private original directory unavailable');
  }
}

function inDatabase(directory, write, work) {
  if (!pathStat(directory, true)) return null;
  const path = join(directory, 'original-checkpoints-v2.sqlite');
  if (!pathStat(path)) {
    if (!write) return work();
    try { closeSync(openSync(path, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    if (!pathStat(path)) return null;
  }
  for (const suffix of ['-wal', '-shm', '-journal']) pathStat(path + suffix);
  const db = new DatabaseSync(path, { readOnly: !write });
  try {
    db.exec('PRAGMA busy_timeout=500;');
    if (!write) {
      db.exec('BEGIN');
      const exists = db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='transfers'").get();
      return work(exists ? db : undefined);
    }
    db.exec(`PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; PRAGMA max_page_count=1024;
      BEGIN IMMEDIATE;
      CREATE TABLE IF NOT EXISTS jobs (
        job_id TEXT PRIMARY KEY,
        scope TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS transfers (
        id TEXT PRIMARY KEY,
        job_original TEXT NOT NULL UNIQUE,
        extension TEXT NOT NULL,
        byte_count INTEGER NOT NULL CHECK(byte_count BETWEEN 1 AND ${inboundOriginalBytes}),
        next_offset INTEGER NOT NULL CHECK(next_offset BETWEEN 0 AND byte_count),
        expires_at INTEGER NOT NULL,
        saved INTEGER NOT NULL DEFAULT 0 CHECK(saved IN (0,1))
      ) STRICT`);
    const result = work(db);
    db.exec('COMMIT');
    return result;
  } finally { db.close(); }
}

function batchInFile(path, committedOffset, offset, chunk) {
  let existing = pathStat(path);
  if (!existing && committedOffset === 0) {
    try { closeSync(openSync(path, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }
    existing = pathStat(path);
  }
  if (!existing) return false;
  const handle = openSync(path, 'r+');
  try {
    if (!same(metadataFields, fstatSync(handle, { bigint: true }), existing) || existing.size < BigInt(committedOffset)) return false;
    if (offset < committedOffset) {
      if (offset + chunk.length > committedOffset) return false;
      const prior = Buffer.alloc(chunk.length);
      try {
        for (let read = 0; read < prior.length;) {
          const count = readSync(handle, prior, read, prior.length - read, offset + read);
          if (count === 0) return false;
          read += count;
        }
        return prior.equals(chunk);
      } finally { prior.fill(0); }
    }
    // A crash can leave bytes on disk whose offset has not committed yet.
    if (existing.size > BigInt(committedOffset)) ftruncateSync(handle, committedOffset);
    for (let written = 0; written < chunk.length;) {
      const count = writeSync(handle, chunk, written, chunk.length - written, offset + written);
      if (count === 0) throw new Error('Incomplete private batch write');
      written += count;
    }
    fsyncSync(handle);
    return true;
  } finally { closeSync(handle); }
}

async function verifiedFile(path, byteCount, sha256, authorized) {
  const before = pathStat(path);
  if (before?.size !== BigInt(byteCount)) return null;
  const handle = await open(path, 'r');
  try {
    if (!same(metadataFields, await handle.stat({ bigint: true }), before)) return null;
    const hash = createHash('sha256');
    const buffer = Buffer.alloc(batchedChunkBytes);
    try {
      for (let offset = 0; offset < byteCount;) {
        if (!authorized()) return null;
        const length = Math.min(buffer.length, byteCount - offset);
        const { bytesRead } = await handle.read(buffer, 0, length, offset);
        if (bytesRead === 0) return null;
        hash.update(buffer.subarray(0, bytesRead));
        offset += bytesRead;
      }
      return hash.digest('hex') === sha256 && same(metadataFields, before, await handle.stat({ bigint: true })) &&
        same(metadataFields, before, pathStat(path)) ? before : null;
    } finally { buffer.fill(0); }
  } finally { await handle.close(); }
}

export function createWeiFileCheckpoint({ directory, publicKey, inbox, verifyPrivateDirectory,
  inboxActive = () => true, onStage, now = Date.now } = {}) {
  if (typeof directory !== 'string' || !isAbsolute(directory) || !(publicKey instanceof KeyObject) ||
      publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519' ||
      !isInboundHandoffInbox(inbox) || typeof inboxActive !== 'function' ||
      typeof verifyPrivateDirectory !== 'function') throw new TypeError('Trusted large-original receiver unavailable');
  const pinned = Object.freeze({ ...inbox });
  const inboxKey = key([pinned.hostId, pinned.inboxId]);

  async function scope(ticket, signal) {
    const claims = verifyInboundHandoffTicketV2(publicKey, ticket, now());
    if (!claims || claims.hostId !== pinned.hostId || claims.inboxId !== pinned.inboxId || signal?.aborted) return null;
    const authorized = () => !signal?.aborted && claims.expiresAt > now();
    const currentInbox = async () => authorized() && await verifyPrivateDirectory(directory, { signal }) === true &&
      await inboxActive(pinned, { signal }) === true && authorized();
    if (!await currentInbox()) return null;
    const { eventId, attachmentId, commandEventId, jobId, name, byteCount, sha256 } = claims;
    const extension = commonAttachmentType(name)?.extension;
    if (!extension) return null;
    const job = key([inboxKey, jobId]);
    const jobScope = key([job, commandEventId]);
    const jobOriginal = key([job, eventId, attachmentId]);
    const id = key([jobOriginal, commandEventId, name, byteCount, sha256]);
    const inboxDirectory = join(directory, 'inbox-' + inboxKey);
    const staged = join(directory, '.original-v2-' + id);
    const final = join(inboxDirectory, id);
    const child = 'original' + extension;
    return { id, job, jobScope, jobOriginal, extension, name, byteCount, sha256, inboxDirectory, staged, final, child,
      path: join(final, child), authorized, currentInbox, trace: digest('dotbridge:personal-receipt:v1\n' + eventId).slice(0, 16) };
  }

  function report(stage, selection) {
    try { onStage?.(stage, selection.trace); } catch { /* Diagnostics must preserve the original receipt. */ }
  }

  function cleanExpired(db, at) {
    const rows = db.prepare('SELECT id, extension FROM transfers WHERE expires_at <= ?').all(at);
    for (const { id, extension } of rows) {
      if (!/^[a-f0-9]{64}$/u.test(id) || commonAttachmentType('original' + extension)?.extension !== extension) {
        throw new Error('Invalid private checkpoint identity');
      }
      const staging = join(directory, '.original-v2-' + id);
      if (pathStat(staging, true)) {
        const file = join(staging, 'original' + extension);
        if (pathStat(file)) unlinkSync(file);
        rmdirSync(staging);
      }
      db.prepare('DELETE FROM transfers WHERE id=?').run(id);
    }
    db.prepare('DELETE FROM jobs WHERE expires_at <= ?').run(at);
  }

  function entry(db, selection) {
    return db?.prepare('SELECT id, next_offset, expires_at FROM transfers WHERE job_original = ?').get(selection.jobOriginal);
  }

  function frozenJob(db, selection) {
    return db?.prepare('SELECT scope FROM jobs WHERE job_id=? AND expires_at>?').get(selection.job, now())?.scope;
  }

  function reserve(selection) {
    return inDatabase(directory, true, db => {
      const at = now();
      if (!selection.authorized() || pathStat(selection.final, true)) return false;
      cleanExpired(db, at);
      const frozen = frozenJob(db, selection);
      if (frozen && frozen !== selection.jobScope) return null;
      const previous = entry(db, selection);
      if (previous) return previous.id === selection.id ? { started: false } : null;
      const usage = db.prepare(`SELECT COUNT(*) AS total, COALESCE(SUM(1-saved),0) AS pending,
        COALESCE(SUM(CASE WHEN saved=0 THEN byte_count ELSE 0 END),0) AS bytes FROM transfers`).get();
      if (usage.total >= maxReceipts || usage.pending >= maxTransfers || usage.bytes + selection.byteCount > maxPendingBytes) return null;
      if (!frozen) db.prepare('INSERT INTO jobs VALUES (?,?,?)').run(selection.job, selection.jobScope, at + checkpointLifetimeMs);
      db.prepare('INSERT INTO transfers (id, job_original, extension, byte_count, next_offset, expires_at) VALUES (?,?,?,?,0,?)')
        .run(selection.id, selection.jobOriginal, selection.extension, selection.byteCount, at + checkpointLifetimeMs);
      return { started: true };
    });
  }

  function committed(selection) {
    const { path, name, byteCount, sha256 } = selection;
    return { outcome: 'saved', path, name, byteCount, sha256 };
  }

  async function readSaved(selection) {
    if (!pathStat(selection.inboxDirectory, true) || !pathStat(selection.final, true)) return null;
    return await verifiedFile(selection.path, selection.byteCount, selection.sha256, selection.authorized) &&
      await selection.currentInbox() ? committed(selection) : null;
  }

  async function progress(input, { signal } = {}) {
    try {
      const selection = Object.keys(input ?? {}).length === 1 && await scope(input.ticket, signal);
      if (!selection) return null;
      if (pathStat(selection.final, true)) return await readSaved(selection);
      const position = inDatabase(directory, false, db => {
        const frozen = frozenJob(db, selection);
        if (frozen && frozen !== selection.jobScope) return null;
        const row = entry(db, selection);
        if (!row || row.expires_at <= now()) return ready(0);
        if (row.id !== selection.id) return null;
        if (row.next_offset > 0 && (!pathStat(selection.staged, true) ||
            !(pathStat(join(selection.staged, selection.child))?.size >= BigInt(row.next_offset)))) return null;
        return ready(Math.min(row.next_offset, finalOffset(selection.byteCount)));
      });
      if (pathStat(selection.final, true)) return await readSaved(selection);
      return selection.authorized() ? position : null;
    } catch { return null; }
  }

  async function batch(input, { signal } = {}) {
    let chunk;
    try {
      if (!validateSegmentInput(input, batchedChunkBytes, inboundOriginalBytes)) return null;
      const selection = await scope(input.ticket, signal);
      if (!selection || input.offset >= selection.byteCount) return null;
      const length = Math.min(batchedChunkBytes, selection.byteCount - input.offset);
      if (input.data.length !== 4 * Math.ceil(length / 3)) return null;
      chunk = Buffer.from(input.data, 'base64');
      if (chunk.length !== length || chunk.toString('base64') !== input.data) return null;
      if (pathStat(selection.final, true)) return await readSaved(selection);
      if (input.offset === 0) {
        const reserved = reserve(selection);
        if (reserved === false) return await readSaved(selection);
        if (!reserved) return null;
        if (reserved.started) report('receiver_started', selection);
      }
      const stagingFile = join(selection.staged, selection.child);
      const next = inDatabase(directory, true, db => {
        const row = entry(db, selection);
        if (pathStat(selection.final, true)) return false;
        if (!row || row.id !== selection.id || row.expires_at <= now() || input.offset > row.next_offset ||
            frozenJob(db, selection) !== selection.jobScope ||
            !selection.authorized()) return null;
        ensureDirectory(selection.staged);
        if (!batchInFile(stagingFile, row.next_offset, input.offset, chunk) || !selection.authorized()) return null;
        const offset = Math.max(row.next_offset, input.offset + chunk.length);
        db.prepare('UPDATE transfers SET next_offset=?,expires_at=? WHERE id=?')
          .run(offset, now() + checkpointLifetimeMs, selection.id);
        db.prepare('UPDATE jobs SET expires_at=? WHERE job_id=?').run(now() + checkpointLifetimeMs, selection.job);
        return offset;
      });
      if (next === false) return await readSaved(selection);
      if (next === null) return null;
      if (input.offset + length !== selection.byteCount) {
        return selection.authorized() ? { outcome: 'accepted', nextOffset: input.offset + length } : null;
      }
      const verified = await verifiedFile(stagingFile, selection.byteCount, selection.sha256, selection.authorized);
      if (!verified || !await selection.currentInbox()) return await readSaved(selection);
      const published = inDatabase(directory, true, db => {
        if (!selection.authorized() || !same(metadataFields, verified, pathStat(stagingFile)) ||
            entry(db, selection)?.next_offset !== selection.byteCount) return false;
        ensureDirectory(selection.inboxDirectory);
        if (pathStat(selection.final, true)) return false;
        renameSync(selection.staged, selection.final);
        db.prepare('UPDATE transfers SET saved=1 WHERE id=?').run(selection.id);
        return true;
      });
      if (!published) return await readSaved(selection);
      report('receiver_saved', selection);
      return selection.authorized() ? committed(selection) : null;
    } catch { return null; }
    finally { chunk?.fill(0); }
  }

  return { batch, progress, async receipt(input, request) {
    const status = await progress(input, request);
    return status?.outcome === 'saved' ? status : null;
  } };
}
