import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { batchedChunkBytes, validateSegmentInput } from '../host/attachment-handoff-format.mjs';
import { runOwnerAttachmentHandoff } from '../host/owner-attachment-handoff.mjs';
import { createWeiFileCheckpoint } from '../host/wei/wei-file-checkpoint.mjs';
import { inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';
import { signInboundHandoffTicketV2, verifyInboundHandoffTicketV2 } from '../runtime/inbound-handoff-ticket.mjs';

const target = { hostId: 'local', projectId: 'docs-project', threadId: 'review-thread' };
const inbox = { hostId: 'local', inboxId: 'owner-inbox' };
const text = '把我引用的文件发到文档项目的审核会话';
const start = 1_800_000_000_000;

function fixture({ byteCount = 2 * batchedChunkBytes + 1, received = 0, changeClaims, changeSource, maxBytes = inboundOriginalBytes,
  destination = target, lostOffset, lostProgress, changeProgress, group = false, directory,
  waitForReceipt = false, lateMatch = false } = {}) {
  const eventId = randomUUID();
  const item = { eventId: randomUUID(), attachmentId: randomUUID(), jobId: randomUUID() };
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const data = Buffer.alloc(batchedChunkBytes, 0x31);
  const digest = createHash('sha256');
  const verified = createHash('sha256');
  let committed = received;
  for (let offset = 0; offset < byteCount; offset += batchedChunkBytes) {
    const part = data.subarray(0, Math.min(batchedChunkBytes, byteCount - offset));
    digest.update(part);
    if (offset < committed) verified.update(part);
  }
  const metadata = { name: 'notes.log', byteCount, sha256: digest.digest('hex') };
  const response = structuredContent => ({ structuredContent });
  const reads = [];
  const progress = [];
  const waits = [];
  const writes = [];
  const tickets = [];
  let saved;
  let tick = start;
  let matches = 0;
  const receiver = () => createWeiFileCheckpoint({ directory, publicKey, inbox,
    verifyPrivateDirectory: path => path === directory, now: () => tick });
  let checkpoint = directory ? receiver() : null;
  const tools = {
    record_personal_receipt(args) {
      assert.deepEqual(args, { eventId });
      return response({ outcome: 'receipt_recorded', eventId });
    },
    match_personal_inbound_attachment(args) {
      assert.deepEqual(args, { eventId, outerText: text, target });
      if (waitForReceipt && matches++ === 0) return response({ outcome: 'waiting_for_receipts', expiresAt: start + 1500 });
      if (lateMatch) tick += 1000;
      return response({ outcome: 'matched', matchKind: group ? 'preceding_files' : 'native_quote',
        target: destination, inbox, expiresAt: start + 120_000,
        ...(group ? { files: [{ ...item, kind: 'archive' }] } : item) });
    },
    get_wechat_original_intake_status() {
      if (waitForReceipt) tick += 1000;
      return response({ outcome: 'ready_for_signed_original', mode: 'seoul_signed_original', ...inbox,
        batchBytes: batchedChunkBytes, resumable: true, maxBytes });
    },
    read_personal_attachment(args) {
      const { offset, expectedSha256 } = args;
      reads.push(offset);
      assert.deepEqual(args, { ...item, commandEventId: eventId, offset, rangeBytes: batchedChunkBytes, expectedSha256 });
      assert.equal(expectedSha256, reads.length === 1 ? null : metadata.sha256);
      const end = Math.min(offset + batchedChunkBytes, byteCount);
      const info = { ...metadata, attachmentId: item.attachmentId, mimeType: 'text/plain', offset, nextOffset: end < byteCount ? end : null };
      changeSource?.(info);
      return { ...response(info), content: [{ type: 'resource', resource: { mimeType: 'application/octet-stream',
        uri: `urn:dotbridge:private-attachment:${item.attachmentId}#${offset}`, blob: data.subarray(0, end - offset).toString('base64') } }] };
    },
    authorize_personal_inbound_handoff(args) {
      assert.deepEqual(args, { eventId, jobId: item.jobId, ...(group && { originalEventId: item.eventId }) });
      const issuedAt = ++tick;
      const claims = { ...inbox, ...metadata, ...item, commandEventId: eventId, issuedAt, expiresAt: issuedAt + 90_000 };
      changeClaims?.(claims);
      const ticket = signInboundHandoffTicketV2(privateKey, claims);
      tickets.push(ticket);
      return response({ outcome: 'authorized', ticket });
    },
    async get_wechat_original_handoff_progress({ ticket }) {
      assert.equal(verifyInboundHandoffTicketV2(publicKey, ticket, tick)?.inboxId, inbox.inboxId);
      progress.push(committed);
      if (lostProgress && progress.length === 2) return null;
      if (checkpoint) return response(await checkpoint.progress({ ticket }));
      return response(saved ?? { outcome: 'ready', nextOffset: changeProgress ? changeProgress(committed) : committed });
    },
    async collect_private_original_batch(args) {
      const claims = verifyInboundHandoffTicketV2(publicKey, args.ticket, tick);
      assert.equal(claims.inboxId, inbox.inboxId);
      assert.deepEqual({ eventId: claims.eventId, attachmentId: claims.attachmentId, jobId: claims.jobId }, item);
      assert.equal(claims.commandEventId, eventId);
      assert.equal(validateSegmentInput(args, batchedChunkBytes, inboundOriginalBytes), true);
      assert.equal(args.offset, committed);
      writes.push(args.offset);
      const bytes = Buffer.from(args.data, 'base64');
      assert.equal(bytes.length, Math.min(batchedChunkBytes, byteCount - committed));
      verified.update(bytes);
      committed += bytes.length;
      if (committed === byteCount) {
        assert.equal(verified.digest('hex'), claims.sha256);
        saved = { outcome: 'saved', path: '/private/notes.log', ...metadata };
      }
      if (checkpoint) {
        const result = await checkpoint.batch(args);
        assert.equal(result?.outcome, saved ? 'saved' : 'accepted');
        if (args.offset !== lostOffset) return response(result);
        checkpoint = receiver();
      }
      return args.offset === lostOffset ? null : response(saved ?? { outcome: 'accepted', nextOffset: committed });
    },
  };
  const options = { authoritativeRouting: true, resolveDestination: value => {
    assert.equal(value, text);
    return target;
  }, tools, eventId, text, now: () => tick, wait: async delay => { waits.push(delay); tick += delay; } };
  return { tools, options, eventId, item, metadata, reads, writes, progress, tickets, waits };
}

test('streams the final batches of a 100 MiB original from a durable checkpoint and reconciles a committed lost ACK', async () => {
  const received = inboundOriginalBytes - 3 * batchedChunkBytes;
  const f = fixture({ byteCount: inboundOriginalBytes, received, lostOffset: received, lostProgress: true });
  const result = await runOwnerAttachmentHandoff(f.options);
  assert.equal(result.status, 'saved', JSON.stringify(result));
  const tail = [received, received + batchedChunkBytes, received + 2 * batchedChunkBytes];
  assert.deepEqual(f.reads, [0, ...tail]);
  assert.deepEqual(f.writes, tail);
  assert.deepEqual(f.progress, [received, tail[1], tail[1]]);
  assert.deepEqual(f.waits, [1000]);
  assert.equal(f.tickets.length, 2);
  assert.deepEqual(result.target, target);
  assert.deepEqual(result.inbox, inbox);
  assert.deepEqual(result.files, [{ eventId: f.item.eventId, attachmentId: f.item.attachmentId,
    path: '/private/notes.log', ...f.metadata }]);
  assert.equal(result.outerDigest, createHash('sha256').update(f.eventId + '\n' + text).digest('hex'));
});

test('delivers an exact preceding-file job through the real WEI checkpoint after a receiver restart', async t => {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-routed-stream-test-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true });
  });
  const f = fixture({ directory, group: true, lostOffset: 0 });
  const result = await runOwnerAttachmentHandoff(f.options);
  assert.equal(result.status, 'saved', JSON.stringify(result));
  assert.equal(result.matchKind, 'preceding_files');
  assert.deepEqual(f.writes, [0, batchedChunkBytes, 2 * batchedChunkBytes]);
  assert.deepEqual(f.progress, [0, batchedChunkBytes]);
  assert.equal(f.tickets.length, 2);
  const delivered = await readFile(result.files[0].path);
  assert.equal(delivered.length, f.metadata.byteCount);
  assert.equal(createHash('sha256').update(delivered).digest('hex'), f.metadata.sha256);
});

test('a group frozen on time transfers within its job deadline after the receipt window', async () => {
  const f = fixture({ group: true, waitForReceipt: true });
  assert.equal((await runOwnerAttachmentHandoff(f.options)).status, 'saved');
  assert.deepEqual(f.waits, [1000]);
  const late = fixture({ group: true, waitForReceipt: true, lateMatch: true });
  assert.deepEqual(await runOwnerAttachmentHandoff(late.options), { status: 'blocked', phase: 'waiting_for_receipts' });
  assert.deepEqual(late.reads, []);
});

test('rejects an ambiguous or altered native destination before any original read', async () => {
  const f = fixture({ destination: { ...target, threadId: 'other-thread' } });
  assert.deepEqual(await runOwnerAttachmentHandoff({ ...f.options, target }), { status: 'blocked', phase: 'command' });
  assert.deepEqual(await runOwnerAttachmentHandoff({ ...f.options, resolveDestination: () => null }),
    { status: 'blocked', phase: 'ambiguous_route' });
  assert.deepEqual(await runOwnerAttachmentHandoff(f.options), { status: 'blocked', phase: 'route' });
  assert.deepEqual(f.reads, []);
  assert.deepEqual(f.tickets, []);
});

test('rejects a ticket for another inbox or changed source metadata before delivering bytes', async () => {
  const revised = fixture({ changeClaims(claims) { claims.inboxId = 'other-inbox'; } });
  const drift = fixture({ changeSource(info) {
    if (info.offset === 0 && drift.reads.length > 1) info.sha256 = 'e'.repeat(64);
  } });
  for (const [f, stage] of [[revised, 'ticket_verification_failed'], [drift, 'source_verification_failed']]) {
    assert.deepEqual(await runOwnerAttachmentHandoff(f.options),
      { status: 'blocked', phase: 'handoff', savedCount: 0, stages: [[stage]] });
    assert.deepEqual(f.writes, []);
  }
});

test('requires a ready receiver supporting the selected size and validates the checkpoint offset', async () => {
  const limited = fixture({ byteCount: inboundOriginalBytes, maxBytes: 10 * batchedChunkBytes });
  assert.deepEqual(await runOwnerAttachmentHandoff(limited.options), { status: 'blocked', phase: 'receiver_ready' });
  assert.deepEqual(limited.tickets, []);
  const invalid = fixture({ changeProgress: () => 17 });
  assert.deepEqual(await runOwnerAttachmentHandoff(invalid.options),
    { status: 'blocked', phase: 'handoff', savedCount: 0, stages: [['receiver_response_unavailable']] });
  assert.deepEqual(invalid.writes, []);
});
