import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, extname, join } from 'node:path';
import test from 'node:test';
import { strToU8, zipSync } from 'fflate';
import { commonAttachmentType } from '../offline/ilink/attachment-types.mjs';
import { createSignedOriginalCheckpoint } from '../host/wei/wei-signed-original-checkpoint.mjs';
import { batchedChunkBytes, segmentedChunkBytes } from '../host/attachment-handoff-format.mjs';
import { receiveAttachmentOriginal } from '../host/attachment-handoff-source.mjs';
import { signInboundHandoffTicket, verifyInboundHandoffTicket } from '../runtime/inbound-handoff-ticket.mjs';
import { runOwnerAttachmentHandoff, runPrecedingFilesHandoff, runQuotedInboundHandoff }
  from '../host/owner-attachment-handoff.mjs';

test('only a requested preview returns log context from the exact saved quote', async () => {
  const log = 'Application log fixture\nactivity restarted\n';
  const bytes = zipSync({ 'latest.log': strToU8(log) });
  const file = { name: 'quoted.zip', byteCount: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
  const target = { hostId: 'wei', projectId: 'project-fixture', threadId: 'original-thread', pageId: 'page_' + 'a'.repeat(32) };
  const selection = { eventId: randomUUID(), attachmentId: randomUUID() };
  const commandEventId = randomUUID();
  const { privateKey } = generateKeyPairSync('ed25519');
  const at = Date.now();
  const expiresAt = at + 90_000;
  const ticket = signInboundHandoffTicket(privateKey, { ...selection, ...target, ...file, issuedAt: at, expiresAt });
  const path = 'C:\\WEI\\private\\quoted.zip';
  let batches = 0;
  let progressReads = 0;
  let saved = false;
  const tools = {
    read_personal_attachment(args) {
      assert.deepEqual(args, { ...selection, offset: 0, expectedSha256: null });
      return { structuredContent: { ...file, attachmentId: selection.attachmentId, mimeType: 'application/zip',
        offset: 0, nextOffset: null }, content: [{ type: 'resource', resource: {
        uri: `urn:dotbridge:private-attachment:${selection.attachmentId}#0`, mimeType: 'application/octet-stream',
        blob: Buffer.from(bytes).toString('base64'),
      } }] };
    },
    authorize_personal_inbound_handoff(args) {
      assert.equal(args.eventId, commandEventId);
      return { structuredContent: args.diagnosticStage
        ? { outcome: 'diagnostic_recorded', diagnosticStage: args.diagnosticStage }
        : { outcome: 'authorized', ticket } };
    },
    collect_private_original_batch(args) {
      batches++;
      assert.deepEqual(args, { ticket, offset: 0, data: Buffer.from(bytes).toString('base64') });
      saved = true;
      return { structuredContent: { outcome: 'saved', path, ...file } };
    },
    get_wechat_original_handoff_progress(args) {
      progressReads++;
      assert.deepEqual(args, { ticket });
      return { structuredContent: saved ? { outcome: 'saved', path, ...file } : { outcome: 'ready', nextOffset: 0 } };
    },
  };
  const options = { tools, target, selection, commandEventId, expiresAt, batchBytes: batchedChunkBytes, resumable: true };
  assert.throws(() => runQuotedInboundHandoff({ ...options, batchBytes: undefined }), TypeError);
  const deliver = await runQuotedInboundHandoff(options);
  assert.equal(deliver.status, 'saved', JSON.stringify(deliver));
  assert.equal(Object.hasOwn(deliver, 'analysis'), false);

  const analyze = await runQuotedInboundHandoff({ ...options, analyzeBeforeHandoff: true });
  assert.equal(analyze.status, 'saved');
  assert.deepEqual(analyze.receipt, { path, ...file });
  assert.equal(analyze.analysis.status, 'ready');
  assert.equal(analyze.analysis.sha256, analyze.receipt.sha256);
  assert.equal(analyze.analysis.entries[0].name, 'latest.log');
  assert.match(analyze.analysis.entries[0].text, /activity restarted/u);

  const recoverTools = { ...tools };
  delete recoverTools.collect_private_original_batch;
  const recovered = await runQuotedInboundHandoff({ ...options, tools: recoverTools, recoverOnly: true });
  assert.deepEqual(recovered.receipt, deliver.receipt);
  assert.equal(batches, 1);
  assert.equal(progressReads, 3);
});

test('a completed image frees a slot before the slow ZIP finishes and preserves selection order', async () => {
  const target = { hostId: 'wei', projectId: 'project-fixture', threadId: 'original-thread', pageId: 'page_' + 'a'.repeat(32) };
  const commandEventId = randomUUID();
  const { privateKey } = generateKeyPairSync('ed25519');
  const at = Date.now();
  const expiresAt = at + 90_000;
  const entries = [
    { kind: 'archive', name: 'log.zip', mimeType: 'application/zip', bytes: zipSync({ 'app.log': strToU8('fixture') }) },
    ...[1, 2, 3].map(number => ({
      kind: 'image', name: 'image.png', mimeType: 'image/png', bytes: Uint8Array.of(number, 2, 3, 4),
    })),
    { kind: 'file', name: 'report.xlsx', mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      bytes: zipSync({ '[Content_Types].xml': strToU8('<Types/>') }) },
  ].map(({ kind, name, mimeType, bytes }, index) => {
    const selection = { eventId: randomUUID(), attachmentId: randomUUID() };
    const file = { name, byteCount: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
    const ticket = signInboundHandoffTicket(privateKey, { ...selection, ...target, ...file, issuedAt: at, expiresAt });
    return { selection, kind, file, mimeType, bytes, ticket, path: 'C:\\WEI\\private\\' + index + '\\' + name };
  });
  const selection = entries.map(({ selection: pair, kind }) => ({ ...pair, kind }));
  const saved = new Set();
  const uploads = [];
  const started = [];
  const { promise: waitForZip, resolve: releaseZip } = Promise.withResolvers();
  let temporarilyUnavailable = entries[2];
  const tools = {
    async read_personal_attachment(args) {
      const entry = entries.find(row => row.selection.eventId === args.eventId);
      assert.deepEqual(args, { ...entry.selection, offset: 0, expectedSha256: null });
      started.push(entry);
      if (entry === entries[0]) await waitForZip;
      return { structuredContent: { ...entry.file, attachmentId: entry.selection.attachmentId, mimeType: entry.mimeType,
        offset: 0, nextOffset: null }, content: [{ type: 'resource', resource: {
        uri: 'urn:dotbridge:private-attachment:' + entry.selection.attachmentId + '#0', mimeType: 'application/octet-stream',
        blob: Buffer.from(entry.bytes).toString('base64'),
      } }] };
    },
    authorize_personal_inbound_handoff(args) {
      assert.equal(args.eventId, commandEventId);
      const entry = entries.find(row => row.selection.eventId === args.originalEventId);
      assert.ok(entry);
      return { structuredContent: args.diagnosticStage
        ? { outcome: 'diagnostic_recorded', diagnosticStage: args.diagnosticStage }
        : entry === temporarilyUnavailable ? { outcome: 'unavailable' } : { outcome: 'authorized', ticket: entry.ticket } };
    },
    collect_private_original_batch(args) {
      const entry = entries.find(row => row.ticket === args.ticket);
      assert.deepEqual(args, { ticket: entry.ticket, offset: 0, data: Buffer.from(entry.bytes).toString('base64') });
      uploads.push(entry);
      saved.add(entry);
      return { structuredContent: { outcome: 'saved', path: entry.path, ...entry.file } };
    },
    get_wechat_original_handoff_progress(args) {
      const entry = entries.find(row => row.ticket === args.ticket);
      assert.ok(entry);
      return { structuredContent: saved.has(entry) ? { outcome: 'saved', path: entry.path, ...entry.file } :
        { outcome: 'ready', nextOffset: 0 } };
    },
  };
  const options = { tools, target, files: selection, commandEventId, expiresAt, batchBytes: batchedChunkBytes, resumable: true };
  await assert.rejects(runPrecedingFilesHandoff({ ...options, files: [...selection, { ...selection[1], eventId: randomUUID() }] }), TypeError);
  assert.deepEqual(started, []);

  const transfer = runPrecedingFilesHandoff(options);
  await new Promise(resolve => setImmediate(resolve));
  const nextStarted = started.includes(entries[2]) && saved.has(entries[1]) && !saved.has(entries[0]);
  releaseZip();
  const incomplete = await transfer;
  assert.ok(nextStarted, 'image B must start after image A saves and before the ZIP saves');
  assert.equal(incomplete.status, 'blocked');
  assert.deepEqual(incomplete.files.map(file => file.eventId), selection.map(file => file.eventId));
  assert.deepEqual(incomplete.files.map(file => file.status), ['saved', 'saved', 'blocked', 'saved', 'saved']);
  temporarilyUnavailable = undefined;
  const complete = await runPrecedingFilesHandoff(options);
  assert.equal(complete.status, 'saved');
  assert.deepEqual(complete.files.map(file => file.receipt.sha256), entries.map(entry => entry.file.sha256));
  assert.deepEqual(uploads.map(entry => entries.indexOf(entry)).sort(), [0, 1, 2, 3, 4]);
});

test('common files land byte-for-byte on WEI and a lost batch receipt renews the original ticket', async t => {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-common-transfer-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true });
  });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pageId = 'page_' + 'e'.repeat(32);
  const target = { hostId: 'local', projectId: 'fixture', threadId: 'original' };
  const commandEventId = randomUUID();
  const bytes = Buffer.alloc(batchedChunkBytes + 29, 0x7a);
  const entries = [
    ['工作表.xlsx', zipSync({ '[Content_Types].xml': bytes }, { level: 0 })],
    ['截图.webp', Buffer.from('RIFF\u0010\0\0\0WEBPVP8 \x04\0\0\0test', 'latin1')],
    ['运行.log', Buffer.from('2026-12-23 一条日志\n')],
  ].map(([name, payload]) => ({ eventId: randomUUID(), attachmentId: randomUUID(), data: Buffer.from(payload),
    name, byteCount: payload.length, sha256: createHash('sha256').update(payload).digest('hex'), ...commonAttachmentType(name) }));
  const signerCalls = new Map();
  const sheetOffsets = [];
  let restarted = false;
  const ticketFor = ticket => {
    const claims = verifyInboundHandoffTicket(publicKey, ticket);
    return claims?.pageId === pageId ? claims : null;
  };
  const receiver = () => createSignedOriginalCheckpoint({ directory, target, ticketFor,
    verifyPrivateDirectory: path => path === directory });
  let wei = receiver();
  const tools = {
    read_personal_attachment({ eventId, attachmentId, offset, expectedSha256 }) {
      const file = entries.find(entry => entry.eventId === eventId && entry.attachmentId === attachmentId);
      assert.ok(file);
      assert.equal(expectedSha256, offset ? file.sha256 : null);
      const end = Math.min(offset + 128 * 1024, file.byteCount);
      const { name, byteCount, mimeType, sha256 } = file;
      return { structuredContent: { attachmentId, name, byteCount, mimeType, sha256, offset,
        nextOffset: end < byteCount ? end : null }, content: [{ type: 'resource', resource: {
        uri: 'urn:dotbridge:private-attachment:' + attachmentId + '#' + offset, mimeType: 'application/octet-stream',
        blob: file.data.subarray(offset, end).toString('base64'),
      } }] };
    },
    authorize_personal_inbound_handoff({ eventId, originalEventId, diagnosticStage }) {
      assert.equal(eventId, commandEventId);
      const file = entries.find(entry => entry.eventId === originalEventId);
      assert.ok(file);
      if (diagnosticStage) return { structuredContent: { outcome: 'diagnostic_recorded', diagnosticStage } };
      const { attachmentId, name, byteCount, sha256 } = file;
      const count = signerCalls.get(originalEventId) ?? 0;
      signerCalls.set(originalEventId, count + 1);
      const issuedAt = Date.now() + count;
      const ticket = signInboundHandoffTicket(privateKey, { ...target, pageId, eventId: originalEventId, attachmentId,
        name, byteCount, sha256, issuedAt, expiresAt: issuedAt + 90_000 });
      return { structuredContent: { outcome: 'authorized', ticket } };
    },
    async collect_private_original_batch(args) {
      const claims = ticketFor(args.ticket);
      assert.ok(claims);
      const result = await wei.batch(args);
      if (claims.eventId === entries[0].eventId) {
        sheetOffsets.push(args.offset);
        if (args.offset === 0 && !restarted) {
          assert.deepEqual(result, { outcome: 'accepted', nextOffset: batchedChunkBytes });
          restarted = true;
          wei = receiver();
          return null;
        }
      }
      return { structuredContent: result };
    },
    async get_wechat_original_handoff_progress(args) {
      return { structuredContent: await wei.progress(args) };
    },
  };
  const filePairs = entries.map(({ eventId, attachmentId, kind }) => ({ eventId, attachmentId, kind }));
  const eventText = '#示例项目 请把前面的两份文件和一张图片交给原会话';
  const projectLabel = '示例项目';
  let matchCalls = 0;
  let waits = 0;
  Object.assign(tools, {
    record_personal_receipt({ eventId }) {
      assert.equal(eventId, commandEventId);
      return { structuredContent: { outcome: 'receipt_recorded', eventId } };
    },
    sourceMatch({ eventId }) {
      assert.equal(eventId, commandEventId);
      const expiresAt = Date.now() + 120_000;
      return { structuredContent: ++matchCalls === 1 ? { outcome: 'waiting_for_receipts', expiresAt } :
        { outcome: 'matched', projectLabel, matchKind: 'preceding_files', files: filePairs, expiresAt } };
    },
    get_wechat_original_intake_status() {
      return { structuredContent: { outcome: 'ready_for_signed_original', mode: 'seoul_signed_original',
        ...target, batchBytes: batchedChunkBytes, resumable: true } };
    },
  });
  const transferred = await runOwnerAttachmentHandoff({ tools, target: { ...target, pageId }, projectLabel,
    eventId: commandEventId, text: eventText, toolAliases: { match_personal_inbound_attachment: 'sourceMatch' },
    wait: async ms => { assert.equal(ms, 1000); waits++; } });
  assert.equal(transferred.status, 'saved', JSON.stringify(transferred));
  assert.equal(waits, 1);
  assert.equal(matchCalls, 2);
  assert.equal(transferred.eventId, commandEventId);
  assert.equal(transferred.matchKind, 'preceding_files');
  assert.equal(transferred.outerDigest, createHash('sha256').update(commandEventId + '\n' + eventText).digest('hex'));
  assert.deepEqual(sheetOffsets, [0, batchedChunkBytes]);
  assert.equal(signerCalls.get(entries[0].eventId), 2);
  for (const [index, file] of entries.entries()) {
    const { name, byteCount, sha256, path } = transferred.files[index];
    assert.deepEqual({ name, byteCount, sha256 }, { name: file.name, byteCount: file.byteCount, sha256: file.sha256 });
    assert.equal(extname(path), file.extension);
    assert.deepEqual(await readFile(path), file.data);
  }
});

test('parallel source reads pin the first response and wait for outstanding chunks before rejecting', async () => {
  const eventId = randomUUID();
  const attachmentId = randomUUID();
  const file = Buffer.alloc(4 * segmentedChunkBytes + 13, 0x3d);
  const sha256 = createHash('sha256').update(file).digest('hex');
  const pending = Promise.withResolvers();
  const offsets = [];
  let consumed = false;
  const attempt = receiveAttachmentOriginal(async args => {
    assert.equal(args.eventId, eventId);
    assert.equal(args.attachmentId, attachmentId);
    const { offset } = args;
    assert.equal(args.expectedSha256, offset ? sha256 : null);
    offsets.push(offset);
    if (offset) await pending.promise;
    const end = Math.min(offset + segmentedChunkBytes, file.length);
    return { structuredContent: { attachmentId, name: offset === segmentedChunkBytes ? 'other.txt' : 'report.txt',
      mimeType: 'text/plain', byteCount: file.length, sha256, offset, nextOffset: end < file.length ? end : null },
    content: [{ type: 'resource', resource: { uri: `urn:dotbridge:private-attachment:${attachmentId}#${offset}`,
      mimeType: 'application/octet-stream', blob: file.subarray(offset, end).toString('base64') } }] };
  }, { eventId, attachmentId }, { parallelReads: true, consume() { consumed = true; } });
  await new Promise(resolve => setImmediate(resolve));
  pending.resolve();
  assert.deepEqual(offsets, [0, 1, 2, 3, 4].map(index => index * segmentedChunkBytes));
  assert.deepEqual(await attempt, { outcome: 'rejected' });
  assert.equal(consumed, false);
});

test('a later match cannot extend the waiting receipt deadline across group head reads', async () => {
  const eventId = randomUUID();
  const target = { hostId: 'local', projectId: 'fixture', threadId: 'origin', pageId: 'page_' + 'e'.repeat(32) };
  const projectLabel = '示例项目';
  const start = 1_800_000_000_000;
  const deadline = start + 4000;
  let at = start;
  let matches = 0;
  let writes = 0;
  const reads = [];
  const files = Array.from({ length: 2 }, () => ({ eventId: randomUUID(), attachmentId: randomUUID(), kind: 'file' }));
  const head = Promise.withResolvers();
  const tools = {
    record_personal_receipt: ({ eventId }) => ({ structuredContent: { outcome: 'receipt_recorded', eventId } }),
    match_personal_inbound_attachment(args) {
      assert.deepEqual(args, { eventId });
      return { structuredContent: ++matches === 1 ? { outcome: 'waiting_for_receipts', expiresAt: deadline } :
        { outcome: 'matched', matchKind: 'preceding_files', projectLabel, files, expiresAt: start + 90_000 } };
    },
    get_wechat_original_intake_status: () => ({ structuredContent: { ...target,
      outcome: 'ready_for_signed_original', mode: 'seoul_signed_original', batchBytes: batchedChunkBytes, resumable: true } }),
    async read_personal_attachment({ eventId, attachmentId }) {
      reads.push(eventId);
      await head.promise;
      return { structuredContent: { attachmentId, name: 'fixture.txt', mimeType: 'text/plain', byteCount: 1,
        sha256: createHash('sha256').update('x').digest('hex'), offset: 0, nextOffset: null },
      content: [{ type: 'resource', resource: { uri: `urn:dotbridge:private-attachment:${attachmentId}#0`,
        mimeType: 'application/octet-stream', blob: 'eA==' } }] };
    },
    authorize_personal_inbound_handoff() { writes++; },
    get_wechat_original_handoff_progress() { writes++; },
    collect_private_original_batch() { writes++; },
  };
  const attempt = runOwnerAttachmentHandoff({ tools, target, projectLabel, eventId, text: '交给原会话',
    now: () => at, wait: async ms => { at += ms; } });
  await new Promise(resolve => setImmediate(resolve));
  at = deadline;
  head.resolve();
  assert.deepEqual(reads, files.map(file => file.eventId));
  assert.deepEqual(await attempt, { status: 'blocked', phase: 'window_expired' });
  assert.equal(writes, 0);
});
