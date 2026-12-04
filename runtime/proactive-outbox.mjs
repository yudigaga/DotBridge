import { createHash, randomUUID } from 'node:crypto';
import { closeSync, lstatSync, openSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const lifetimeMs = 5 * 60_000;
const textLimit = 4096;
const requestIdPattern = /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u;
const bindingPattern = /^[0-9a-f]{64}$(?![\s\S])/u;
const grantPattern = /^[A-Za-z0-9_-]{16}$(?![\s\S])/u;
const tokenPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$(?![\s\S])/u;
const finishedStates = new Set(['submitted', 'rejected', 'pending_confirmation', 'cancelled']);

function matches(pattern, value) {
  return typeof value === 'string' && pattern.test(value);
}

function isReference(requestId, bindingFingerprint) {
  return matches(requestIdPattern, requestId) && matches(bindingPattern, bindingFingerprint);
}

function isPermit(requestId, bindingFingerprint, claimToken) {
  return isReference(requestId, bindingFingerprint) && matches(tokenPattern, claimToken);
}

function isText(text) {
  return typeof text === 'string' && text.isWellFormed() && Boolean(text.trim()) &&
    Buffer.byteLength(text, 'utf8') <= textLimit;
}

function openDatabase(filename) {
  try {
    closeSync(openSync(filename, 'wx', 0o600));
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const info = lstatSync(filename);
  if (!info.isFile() || info.nlink !== 1 || (process.platform !== 'win32' &&
      (info.uid !== process.geteuid() || (info.mode & 0o077) !== 0))) {
    throw new Error('Proactive outbox state is not private');
  }
  return new DatabaseSync(filename);
}

export function createProactiveOutbox(filename, { now = Date.now } = {}) {
  if (typeof filename !== 'string' || !isAbsolute(filename) || typeof now !== 'function') {
    throw new TypeError('Proactive outbox configuration unavailable');
  }
  const db = openDatabase(filename);
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS proactive_outbox (
        request_id TEXT PRIMARY KEY NOT NULL,
        binding_fingerprint TEXT NOT NULL,
        grant_id TEXT NOT NULL,
        text_digest TEXT NOT NULL,
        message_text TEXT,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        claim_token TEXT,
        status TEXT NOT NULL CHECK (status IN (
          'queued', 'claimed', 'pending_confirmation', 'submitted', 'rejected', 'cancelled', 'expired'
        ))
      ) STRICT;
      CREATE INDEX IF NOT EXISTS proactive_outbox_waiting
        ON proactive_outbox(binding_fingerprint, created_at, request_id) WHERE status = 'queued';
      CREATE INDEX IF NOT EXISTS proactive_outbox_expiry
        ON proactive_outbox(expires_at) WHERE status IN ('queued', 'claimed');
    `);
    const expire = db.prepare(`
      UPDATE proactive_outbox SET status = 'expired', message_text = NULL, claim_token = NULL
      WHERE status IN ('queued', 'claimed') AND expires_at <= ?
    `);
    const readJob = db.prepare(`
      SELECT binding_fingerprint AS bindingFingerprint, text_digest AS textDigest, status
      FROM proactive_outbox WHERE request_id = ?
    `);
    const enqueue = db.prepare(`
      INSERT INTO proactive_outbox(request_id, binding_fingerprint, grant_id, text_digest, message_text, created_at, expires_at, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'queued')
    `);
    const nextJob = db.prepare(`
      SELECT request_id AS requestId, binding_fingerprint AS bindingFingerprint, grant_id AS grantId,
        message_text AS text, expires_at AS expiresAt
      FROM proactive_outbox
      WHERE status = 'queued' AND binding_fingerprint = ? AND created_at <= ? AND expires_at > ?
      ORDER BY created_at, request_id LIMIT 1
    `);
    const take = db.prepare(`
      UPDATE proactive_outbox SET status = 'claimed', message_text = NULL, claim_token = ?
      WHERE request_id = ? AND status = 'queued'
    `);
    const eligible = db.prepare(`
      SELECT grant_id AS grantId FROM proactive_outbox
      WHERE request_id = ? AND claim_token = ? AND binding_fingerprint = ?
        AND status = 'claimed' AND created_at <= ? AND expires_at > ?
    `);
    const begin = db.prepare(`
      UPDATE proactive_outbox SET status = 'pending_confirmation'
      WHERE request_id = ? AND claim_token = ? AND binding_fingerprint = ?
        AND status = 'claimed' AND created_at <= ? AND expires_at > ?
    `);
    const finish = db.prepare(`
      UPDATE proactive_outbox SET status = ?, claim_token = NULL
      WHERE request_id = ? AND claim_token = ? AND binding_fingerprint = ?
        AND status = ? AND created_at <= ? AND expires_at > ?
    `);

    function transaction(operation) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const at = now();
        if (!Number.isSafeInteger(at) || at <= 0 || !Number.isSafeInteger(at + lifetimeMs)) {
          throw new Error('Proactive outbox clock unavailable');
        }
        expire.run(at);
        const result = operation(at);
        db.exec('COMMIT');
        return result;
      } catch (error) {
        if (db.isTransaction) db.exec('ROLLBACK');
        throw error;
      }
    }

    return {
      enqueue({ requestId, text, grantId, bindingFingerprint } = {}) {
        if (!isReference(requestId, bindingFingerprint) || !isText(text) || !matches(grantPattern, grantId)) return null;
        const textDigest = createHash('sha256').update(text, 'utf8').digest('hex');
        return transaction((at) => {
          const existing = readJob.get(requestId);
          if (existing) {
            return { status: existing.textDigest === textDigest && existing.bindingFingerprint === bindingFingerprint
              ? existing.status : 'conflict' };
          }
          enqueue.run(requestId, bindingFingerprint, grantId, textDigest, text, at, at + lifetimeMs);
          return { status: 'queued' };
        });
      },

      status({ requestId, bindingFingerprint } = {}) {
        if (!isReference(requestId, bindingFingerprint)) return null;
        return transaction(() => {
          const job = readJob.get(requestId);
          return job?.bindingFingerprint === bindingFingerprint ? { status: job.status } : null;
        });
      },

      claim(bindingFingerprint) {
        if (!matches(bindingPattern, bindingFingerprint)) return null;
        return transaction((at) => {
          const job = nextJob.get(bindingFingerprint, at, at);
          if (!job) return null;
          const claimToken = randomUUID();
          // Once claimed, no transition can put this request back in the queue.
          if (take.run(claimToken, job.requestId).changes !== 1) return null;
          return { ...job, claimToken };
        });
      },

      eligible({ requestId, claimToken, bindingFingerprint } = {}) {
        if (!isPermit(requestId, bindingFingerprint, claimToken)) return null;
        return transaction((at) => {
          const record = eligible.get(requestId, claimToken, bindingFingerprint, at, at);
          return record ? { grantId: record.grantId } : null;
        });
      },

      begin({ requestId, claimToken, bindingFingerprint } = {}) {
        if (!isPermit(requestId, bindingFingerprint, claimToken)) return false;
        // The caller only gets the send permit after this commit succeeds.
        return transaction((at) => begin.run(requestId, claimToken, bindingFingerprint, at, at).changes === 1);
      },

      finish({ requestId, claimToken, bindingFingerprint, outcome } = {}) {
        if (!isPermit(requestId, bindingFingerprint, claimToken) || !finishedStates.has(outcome)) return false;
        const previous = outcome === 'cancelled' ? 'claimed' : 'pending_confirmation';
        return transaction((at) => finish.run(
          outcome, requestId, claimToken, bindingFingerprint, previous, at, at,
        ).changes === 1);
      },

      close() { db.close(); },
    };
  } catch (error) {
    db.close();
    throw error;
  }
}
