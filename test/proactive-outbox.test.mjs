import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { Worker } from 'node:worker_threads';

const moduleURL = new URL('../runtime/proactive-outbox.mjs', import.meta.url);
const outbox = await import(moduleURL).catch((error) => {
  if (error.code === 'ERR_MODULE_NOT_FOUND' && error.url === moduleURL.href) return {};
  throw error;
});

const initialTime = 1_800_000_000_000;
const grantId = 'fixture-grant123';
const bindingFingerprint = 'a'.repeat(64);
const otherBinding = 'b'.repeat(64);
const job = Object.freeze({
  requestId: 'build-summary.2026-12-04',
  text: 'Approved synthetic outbox result marker',
  grantId,
  bindingFingerprint,
});
const reference = ({ requestId, bindingFingerprint }) => ({ requestId, bindingFingerprint });
const permit = ({ requestId, claimToken, bindingFingerprint }) => ({ requestId, claimToken, bindingFingerprint });

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'dotbridge-proactive-outbox-'));
  const filename = join(directory, 'outbox.sqlite');
  const connections = new Set();
  let clock = initialTime;
  t.after(() => {
    for (const connection of connections) connection.close();
    rmSync(directory, { recursive: true, force: true });
  });
  return {
    filename,
    advance(ms) { clock += ms; },
    open() {
      const connection = outbox.createProactiveOutbox(filename, { now: () => clock });
      connections.add(connection);
      return connection;
    },
    close(connection) {
      connections.delete(connection);
      connection.close();
    },
  };
}

test('exports the durable proactive outbox', () => {
  assert.equal(typeof outbox.createProactiveOutbox, 'function');
});

test('keeps the original grant and suppresses duplicate IDs across different grants and bindings', (t) => {
  const f = fixture(t);
  const db = f.open();
  assert.deepEqual(db.enqueue(job), { status: 'queued' });
  assert.deepEqual(db.enqueue({ ...job, grantId: 'differentgrant12' }), { status: 'queued' });
  assert.deepEqual(db.enqueue({ ...job, text: 'Changed task output' }), { status: 'conflict' });
  assert.deepEqual(db.enqueue({ ...job, bindingFingerprint: otherBinding }), { status: 'conflict' });
  assert.equal(db.status({ requestId: job.requestId, bindingFingerprint: otherBinding }), null);
  assert.equal(db.claim(otherBinding), null);
  assert.deepEqual(db.status(reference(job)), { status: 'queued' });

  const claimed = db.claim(bindingFingerprint);
  assert.equal(claimed.grantId, grantId);
  assert.equal(claimed.bindingFingerprint, bindingFingerprint);
  assert.equal(claimed.requestId, job.requestId);
  assert.equal(claimed.text, job.text);
  assert.equal(claimed.expiresAt, initialTime + 5 * 60_000);
  assert.match(claimed.claimToken, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
  assert.equal(db.claim(bindingFingerprint), null);
  assert.deepEqual(db.status(reference(job)), { status: 'claimed' });
  f.close(db);
  assert.equal(readFileSync(f.filename).includes(Buffer.from(job.text)), false);
});

test('terminal insertion and removal of only the matching queued reminders commit together', (t) => {
  const f = fixture(t);
  const db = f.open();
  const prefix = 'wxjob.420cce23-2ab7-4c77-b826-f12f0e677a41.';
  const progress = { ...job, requestId: prefix + 'progress.0', text: 'private progress text' };
  const approval = { ...job, requestId: prefix + 'approval.' + 'a'.repeat(64), text: 'private approval text' };
  const final = { ...job, requestId: prefix + 'final' };
  const others = [
    { ...job, requestId: prefix + 'progress.1', grantId: 'differentgrant12' },
    { ...job, requestId: prefix + 'progress.2', bindingFingerprint: otherBinding },
    { ...job, requestId: prefix.replace('7a41.', '7a40.') + 'progress.0' },
    job,
  ];
  for (const item of [progress, approval, ...others]) assert.equal(db.enqueue(item).status, 'queued');
  const audit = new DatabaseSync(f.filename);
  try {
    audit.exec(`CREATE TRIGGER interrupt BEFORE UPDATE OF status ON proactive_outbox
      WHEN NEW.status='cancelled' BEGIN SELECT RAISE(ABORT,'interrupted'); END`);
    assert.throws(() => db.enqueue(final), /interrupted/u);
    assert.equal(db.status(reference(final)), null);
    assert.equal(db.status(reference(progress)).status, 'queued');
    audit.exec('DROP TRIGGER interrupt');
    assert.equal(db.enqueue(final).status, 'queued');
    for (const item of [progress, approval]) {
      assert.equal(db.enqueue(item).status, 'cancelled');
      assert.equal(db.enqueue({ ...item, text: 'different' }).status, 'conflict');
      assert.equal(audit.prepare('SELECT message_text FROM proactive_outbox WHERE request_id=?').get(item.requestId).message_text, null);
    }
  } finally { audit.close(); }
  for (const item of others) assert.equal(db.status(reference(item)).status, 'queued');
});

test('commits the one-time provider permit before reporting any disposition', (t) => {
  const f = fixture(t);
  const db = f.open();
  db.enqueue(job);
  const claim = permit(db.claim(bindingFingerprint));
  const wrongToken = { ...claim, claimToken: '360df8e8-19d4-4efe-9dad-6b86f476e73e' };
  const wrongBinding = { ...claim, bindingFingerprint: otherBinding };
  for (const input of [wrongToken, wrongBinding]) {
    assert.equal(db.eligible(input), null);
    assert.equal(db.begin(input), false);
    assert.equal(db.finish({ ...input, outcome: 'cancelled' }), false);
  }
  assert.deepEqual(db.eligible(claim), { grantId });
  assert.equal(db.finish({ ...claim, outcome: 'submitted' }), false);
  assert.equal(db.begin(claim), true);
  assert.equal(db.eligible(claim), null);
  assert.equal(db.begin(claim), false);
  assert.deepEqual(db.status(reference(job)), { status: 'pending_confirmation' });
  assert.equal(db.finish({ ...claim, outcome: 'cancelled' }), false);
  assert.equal(db.finish({ ...claim, outcome: 'unrecognized' }), false);
  assert.equal(db.finish({ ...claim, outcome: 'submitted' }), true);
  assert.equal(db.finish({ ...claim, outcome: 'rejected' }), false);
  assert.deepEqual(db.enqueue(job), { status: 'submitted' });
});

test('restart retains both unknown attempts and claimed work that never began', (t) => {
  const f = fixture(t);
  const db = f.open();
  const second = { ...job, requestId: 'maintenance.2026-12-04' };
  db.enqueue(job);
  db.enqueue(second);
  const first = permit(db.claim(bindingFingerprint));
  assert.equal(db.begin(first), true);
  db.claim(bindingFingerprint);
  f.close(db);

  const restarted = f.open();
  assert.equal(restarted.claim(bindingFingerprint), null);
  assert.deepEqual(restarted.enqueue(job), { status: 'pending_confirmation' });
  assert.deepEqual(restarted.enqueue(second), { status: 'claimed' });
  assert.equal(restarted.begin(first), false);
  assert.equal(restarted.finish({ ...first, outcome: 'pending_confirmation' }), true);
  assert.equal(restarted.finish({ ...first, outcome: 'submitted' }), false);
  assert.equal(restarted.claim(bindingFingerprint), null);
});

test('a pre-send cancellation requires the current permit even if the check response was lost', (t) => {
  const db = fixture(t).open();
  for (const begun of [false, true]) {
    const input = { ...job, requestId: 'before-send-' + begun };
    db.enqueue(input);
    const claim = permit(db.claim(bindingFingerprint));
    if (begun) assert.equal(db.begin(claim), true);
    const result = { ...claim, outcome: 'cancelled', reason: 'check_unavailable' };
    assert.equal(db.finish({ ...result, claimToken: '360df8e8-19d4-4efe-9dad-6b86f476e73e' }), false);
    assert.equal(db.finish({ ...result, bindingFingerprint: otherBinding }), false);
    assert.equal(db.finish(result), true);
    assert.equal(db.finish({ ...claim, outcome: 'submitted' }), false);
    assert.deepEqual(db.status(reference(input)), { status: 'cancelled', reason: result.reason, recordedAt: initialTime });
    assert.deepEqual(db.enqueue(input), { status: 'cancelled' });
    assert.equal(db.claim(bindingFingerprint), null);
  }
});

test('a verified acknowledgement and its digest commit once with the original request', (t) => {
  const f = fixture(t);
  const db = f.open();
  db.enqueue(job);
  const claim = permit(db.claim(bindingFingerprint));
  const receipt = { ...claim, outcome: 'submitted', reason: 'provider_status_absent', providerReceiptDigest: 'c'.repeat(64) };
  assert.equal(db.finish(receipt), false);
  assert.equal(db.begin(claim), true);
  assert.equal(db.finish({ ...receipt, providerReceiptDigest: undefined }), false);
  assert.equal(db.finish({ ...receipt, providerReceiptDigest: '123456789' }), false);
  assert.equal(db.finish({ ...receipt, reason: job.text }), false);
  assert.equal(db.finish({ ...receipt, outcome: 'pending_confirmation' }), false);
  assert.equal(db.finish(receipt), true);
  assert.equal(db.finish(receipt), false);
  f.close(db);
  const restarted = f.open();
  assert.deepEqual(restarted.status(reference(job)), { status: 'submitted', reason: receipt.reason, recordedAt: initialTime });
  assert.equal(restarted.claim(bindingFingerprint), null);
  const inspection = new DatabaseSync(f.filename, { readOnly: true });
  try {
    assert.equal(inspection.prepare('SELECT provider_receipt_digest FROM proactive_results WHERE request_id = ?')
      .get(job.requestId).provider_receipt_digest, receipt.providerReceiptDigest);
  } finally { inspection.close(); }
});

test('revocation before begin permanently cancels the job and rejection after begin is terminal', (t) => {
  const f = fixture(t);
  const db = f.open();
  db.enqueue(job);
  const cancelled = permit(db.claim(bindingFingerprint));
  assert.equal(db.finish({ ...cancelled, outcome: 'cancelled' }), true);
  assert.equal(db.eligible(cancelled), null);
  assert.equal(db.begin(cancelled), false);
  assert.deepEqual(db.enqueue(job), { status: 'cancelled' });
  const second = { ...job, requestId: 'later.build-summary' };
  db.enqueue(second);
  const rejected = permit(db.claim(bindingFingerprint));
  assert.equal(db.begin(rejected), true);
  assert.equal(db.finish({ ...rejected, outcome: 'rejected' }), true);
  assert.deepEqual(db.enqueue(second), { status: 'rejected' });
  assert.equal(db.claim(bindingFingerprint), null);
});

test('expiry rejects unfinished work, removes queued text and retains unknown sends', (t) => {
  const f = fixture(t);
  const db = f.open();
  const notClaimed = { ...job, requestId: '03', text: 'Unique expired queued text fixture' };
  const claimed = { ...job, requestId: '02' };
  const begun = { ...job, requestId: '01' };
  for (const input of [notClaimed, claimed, begun]) db.enqueue(input);
  const first = permit(db.claim(bindingFingerprint));
  const second = permit(db.claim(bindingFingerprint));
  assert.equal(first.requestId, begun.requestId);
  assert.equal(second.requestId, claimed.requestId);
  assert.equal(db.begin(first), true);
  f.advance(5 * 60_000);

  assert.equal(db.claim(bindingFingerprint), null);
  assert.equal(db.eligible(second), null);
  assert.equal(db.begin(second), false);
  assert.equal(db.finish({ ...second, outcome: 'cancelled' }), false);
  assert.equal(db.finish({ ...first, outcome: 'submitted' }), false);
  assert.deepEqual(db.status(reference(begun)), { status: 'pending_confirmation' });
  assert.deepEqual(db.enqueue(notClaimed), { status: 'expired' });
  assert.deepEqual(db.enqueue(claimed), { status: 'expired' });
  f.close(db);
  assert.equal(readFileSync(f.filename).includes(Buffer.from(notClaimed.text)), false);
});

test('rejects invalid identities, missing jobs and text outside the UTF-8 limit', (t) => {
  const db = fixture(t).open();
  for (const changes of [
    { requestId: 'a\n' }, { requestId: 'a'.repeat(129) }, { grantId: 'missing' },
    { bindingFingerprint: 'f'.repeat(63) }, { text: 'é'.repeat(2049) }, { text: '\uD800' }, { text: '   ' },
  ]) assert.equal(db.enqueue({ ...job, ...changes }), null);
  assert.equal(db.status(reference(job)), null);
  assert.equal(db.claim(bindingFingerprint), null);
  assert.deepEqual(db.enqueue({ ...job, text: 'é'.repeat(2048) }), { status: 'queued' });
});

test('two simultaneous SQLite connections observe exactly one claim', { timeout: 15_000 }, async (t) => {
  const f = fixture(t);
  f.open().enqueue(job);
  const workers = Array.from({ length: 2 }, () => new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    import(workerData.moduleURL).then(({ createProactiveOutbox }) => {
      const db = createProactiveOutbox(workerData.filename, { now: () => workerData.now });
      parentPort.once('message', () => {
        let claimed;
        try { claimed = db.claim(workerData.bindingFingerprint); }
        finally { db.close(); }
        parentPort.postMessage(claimed);
        parentPort.close();
      });
      parentPort.postMessage('ready');
    }).catch((error) => { throw error; });
  `, { eval: true, workerData: { filename: f.filename, moduleURL: moduleURL.href, bindingFingerprint, now: initialTime } }));
  t.after(() => Promise.all(workers.map((worker) => worker.terminate())));
  const results = workers.map((worker) => new Promise((resolve, reject) => {
    worker.once('error', reject);
    worker.on('message', (message) => {
      if (message === 'ready') {
        ready++;
        if (ready === workers.length) for (const readyWorker of workers) readyWorker.postMessage('claim');
      } else resolve(message);
    });
  }));
  let ready = 0;
  const claims = await Promise.all(results);
  assert.equal(claims.filter(Boolean).length, 1);
  assert.equal(claims.find(Boolean).requestId, job.requestId);
});
