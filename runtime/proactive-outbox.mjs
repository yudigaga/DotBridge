import { reminderCancellation, taskNoticeFor } from './task-notices.mjs';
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
const resultReasons = {
  submitted: new Set(['provider_accepted', 'provider_status_absent']),
  rejected: new Set(['provider_rejected']),
  cancelled: new Set(['grant_unavailable', 'local_recheck_failed', 'check_rejected', 'check_unavailable']),
  pending_confirmation: new Set(['provider_status_absent', 'invalid_fields', 'contradictory_status',
    'timeout', 'network_error', 'aborted', 'http_error', 'redirect_rejected', 'invalid_response', 'invalid_input', 'unclassified']),
};

function matches(pattern, value) {
  return typeof value === 'string' && pattern.test(value);
}

function isReference(requestId, bindingFingerprint) {
  return matches(requestIdPattern, requestId) && matches(bindingPattern, bindingFingerprint);
}

function isPermit(requestId, bindingFingerprint, claimToken) {
  return isReference(requestId, bindingFingerprint) && matches(tokenPattern, claimToken);
}

function validResult(outcome, reason, providerReceiptDigest) {
  if (!finishedStates.has(outcome)) return false;
  if (reason === undefined) return providerReceiptDigest === undefined;
  if (!resultReasons[outcome].has(reason)) return false;
  if (providerReceiptDigest === undefined) return outcome !== 'submitted' || reason !== 'provider_status_absent';
  return outcome === 'submitted' && matches(bindingPattern, providerReceiptDigest);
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
      CREATE TABLE IF NOT EXISTS proactive_schedule_runs (
        binding_fingerprint TEXT NOT NULL, grant_id TEXT NOT NULL, run_key TEXT NOT NULL,
        request_id TEXT UNIQUE NOT NULL REFERENCES proactive_outbox(request_id),
        PRIMARY KEY (binding_fingerprint, grant_id, run_key)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS proactive_results (
        request_id TEXT PRIMARY KEY NOT NULL REFERENCES proactive_outbox(request_id),
        reason TEXT NOT NULL,
        recorded_at INTEGER NOT NULL,
        provider_receipt_digest TEXT
      ) STRICT;
    `);
    const expire = db.prepare(`
      UPDATE proactive_outbox SET status = 'expired', message_text = NULL, claim_token = NULL
      WHERE status IN ('queued', 'claimed') AND expires_at <= ?
    `);
    const readJob = db.prepare(`
      SELECT binding_fingerprint AS bindingFingerprint, text_digest AS textDigest, status,
        reason, recorded_at AS recordedAt
      FROM proactive_outbox LEFT JOIN proactive_results USING (request_id) WHERE request_id = ?
    `);
    const scheduled = db.prepare(`SELECT o.request_id, o.created_at, o.status, o.expires_at, r.reason, r.recorded_at
      FROM proactive_schedule_runs s JOIN proactive_outbox o USING (request_id, binding_fingerprint, grant_id)
      LEFT JOIN proactive_results r USING (request_id)
      WHERE s.binding_fingerprint=? AND s.grant_id=? AND s.run_key=?`);
    const linkRun = db.prepare('INSERT INTO proactive_schedule_runs VALUES (?,?,?,?)');
    const enqueue = db.prepare(`
      INSERT INTO proactive_outbox(request_id, binding_fingerprint, grant_id, text_digest, message_text, created_at, expires_at, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'queued')
    `);
    const cancelReminders = reminderCancellation(db);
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
        AND status IN (?, ?) AND created_at <= ? AND expires_at > ?
    `);
    const saveResult = db.prepare(`
      INSERT INTO proactive_results(request_id, reason, recorded_at, provider_receipt_digest)
      VALUES (?, ?, ?, ?)
    `);

    function clock() {
      const at = now();
      if (!Number.isSafeInteger(at) || at <= 0 || !Number.isSafeInteger(at + lifetimeMs)) {
        throw new Error('Proactive outbox clock unavailable');
      }
      return at;
    }

    function transaction(operation) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const at = clock();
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
      scheduleStatus({ bindingFingerprint, grantId, runKey }) {
        // Looking up an occurrence must not expire or claim any queued send.
        const row = scheduled.get(bindingFingerprint, grantId, runKey);
        if (!row) return { matched: false, status: 'unknown' };
        const expired = (row.status === 'queued' || row.status === 'claimed') && row.expires_at <= clock();
        return { matched: true, queuedAt: row.created_at, status: expired ? 'expired' : row.status,
          reason: row.reason, recordedAt: row.recorded_at };
      },
      enqueue({ requestId, text, grantId, bindingFingerprint, runKey } = {}) {
        if (runKey !== undefined && !matches(bindingPattern, runKey)) return null;
        if (!isReference(requestId, bindingFingerprint) || !isText(text) || !matches(grantPattern, grantId)) return null;
        const textDigest = createHash('sha256').update(text, 'utf8').digest('hex');
        return transaction((at) => {
          const linked = runKey && scheduled.get(bindingFingerprint, grantId, runKey);
          if (linked && linked.request_id !== requestId) return { status: 'conflict' };
          const existing = readJob.get(requestId);
          if (existing && runKey && !linked) return { status: 'conflict' };
          if (existing) {
            return { status: existing.textDigest === textDigest && existing.bindingFingerprint === bindingFingerprint
              ? existing.status : 'conflict' };
          }
          enqueue.run(requestId, bindingFingerprint, grantId, textDigest, text, at, at + lifetimeMs);
          if (runKey) linkRun.run(bindingFingerprint, grantId, runKey, requestId);
          const notice = taskNoticeFor(requestId);
          if (notice?.final) cancelReminders(bindingFingerprint, grantId, notice.watchId);
          return { status: 'queued' };
        });
      },

      status({ requestId, bindingFingerprint } = {}) {
        if (!isReference(requestId, bindingFingerprint)) return null;
        return transaction(() => {
          const job = readJob.get(requestId);
          if (job?.bindingFingerprint !== bindingFingerprint) return null;
          const { status, reason, recordedAt } = job;
          return reason ? { status, reason, recordedAt } : { status };
        });
      },

      claim(bindingFingerprint, taskFinished) {
        if (!matches(bindingPattern, bindingFingerprint)) return null;
        return transaction((at) => {
          let job;
          for (;;) {
            job = nextJob.get(bindingFingerprint, at, at);
            if (!job) return null;
            const notice = taskNoticeFor(job.requestId);
            if (!notice || notice.final || !taskFinished(notice.watchId, job.grantId)) break;
            cancelReminders(bindingFingerprint, job.grantId, notice.watchId);
          }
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

      finish({ requestId, claimToken, bindingFingerprint, outcome, reason, providerReceiptDigest } = {}) {
        if (!isPermit(requestId, bindingFingerprint, claimToken) || !validResult(outcome, reason, providerReceiptDigest)) return false;
        const previous = outcome === 'cancelled' ? 'claimed' : 'pending_confirmation';
        // A lost check acknowledgement can leave a spent permit even though transport never ran.
        const beforeSend = outcome === 'cancelled' && reason && reason !== 'grant_unavailable';
        return transaction((at) => {
          const changed = finish.run(outcome, requestId, claimToken, bindingFingerprint,
            previous, beforeSend ? 'pending_confirmation' : previous, at, at);
          if (changed.changes !== 1) return false;
          if (reason) saveResult.run(requestId, reason, at, providerReceiptDigest ?? null);
          return true;
        });
      },

      close() { db.close(); },
    };
  } catch (error) {
    db.close();
    throw error;
  }
}
