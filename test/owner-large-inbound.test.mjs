import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomUUID } from 'node:crypto';
import { chmod, lstat, mkdtemp, open, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { attachmentChunkBytes, eventArtifactBytes, inboundOriginalBytes, largeInboundLifetimeMs }
  from '../offline/ilink/attachment-limits.mjs';
import { attachmentDownloadOutcome, createIlinkFileTransport } from '../offline/ilink/file-transport.mjs';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { openPrivateFileStore } from '../offline/ilink/private-file-store.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const start = 1_800_000_000_000;
const key = Buffer.alloc(16, 1);
const media = { encrypt_query_param: 'fixture-download', aes_key: key.toString('base64'), encrypt_type: 1 };

async function directoryFixture(t) {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-large-original-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true, force: true });
  });
  return directory;
}

test('an owner-only spool accepts its POSIX owner and refuses group access',
  { skip: typeof process.geteuid !== 'function' }, async t => {
    const directory = await directoryFixture(t);
    const store = openPrivateFileStore(directory, { now: () => start, eventArtifacts: true });
    try {
      const spool = store.openOwnerOriginals();
      const folder = join(directory, 'owner-originals');
      const info = await lstat(folder, { bigint: true });
      assert.equal(info.uid, BigInt(process.geteuid()));
      assert.equal(info.mode & 0o7777n, 0o700n);
      const ref = { id: randomUUID(), bindingKey: 'a'.repeat(64), direction: 'inbound' };
      assert.equal(spool.has(ref), false);
      await chmod(folder, 0o750);
      assert.throws(() => spool.has(ref), /Owner original spool unavailable/);
    } finally { store.close(); }
  });

function encrypted(contentLength, plaintext, hash, progress = () => {}) {
  const cipher = createCipheriv('aes-128-ecb', key, null);
  let offset = 0;
  const body = new ReadableStream({
    pull(controller) {
      if (offset === contentLength) {
        controller.enqueue(cipher.final());
        controller.close();
        return;
      }
      const bytes = plaintext.subarray(0, Math.min(plaintext.length, contentLength - offset));
      hash?.update(bytes);
      offset += bytes.length;
      progress(offset);
      controller.enqueue(cipher.update(bytes));
    },
  });
  const ciphertextLength = (Math.floor(contentLength / 16) + 1) * 16;
  return new Response(body, { headers: { 'content-length': String(ciphertextLength) } });
}

test('opt-in owner intake stages a 100 MiB file and serves bounded ranges and existing SQLite originals',
  { timeout: 30_000 }, async t => {
    const directory = await directoryFixture(t);
    const pairing = { pairingId: randomUUID(), botId: 'fixture-bot', scannerId: 'fixture-owner', botToken: 'fixture-token' };
    const binding = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
    const subscriptionId = 'sub_' + 'a'.repeat(64);
    let now = start;
    await writeFile(join(directory, 'owner-files.json'), JSON.stringify({ startsAt: start - 2000, subscriptionId,
      bindingKey: ownerAttachmentBindingKey(pairing) }), { mode: 0o600 });
    const outcomes = [];
    const context = { startedAt: start - 2000, pairingId: pairing.pairingId, readActiveSubscription: () => subscriptionId,
      ingressDiagnostic: (_phase, outcome) => outcomes.push(outcome) };
    const ordinary = (id, occurredAt, name, length) => ({ message_id: String(id), message_type: 1,
      from_user_id: pairing.scannerId, to_user_id: pairing.botId, create_time_ms: occurredAt,
      item_list: [{ type: 4, file_item: { file_name: name, len: String(length), media } }] });
    const published = [];
    const publish = value => { published.push(value); return true; };
    const original = ordinary(101, start - 1000, 'earlier.log', 5);
    const old = openAttachmentGray({ directory, loadBinding: () => pairing, now: () => now });
    assert.ok(old);
    try {
      const intake = old.createIntake({ request: () => encrypted(5, Buffer.from('older')), publish });
      assert.deepEqual(await intake.receive(original, context), { outcome: 'published' });
      assert.deepEqual(await intake.receive(ordinary(102, start - 950, 'large.log', inboundOriginalBytes), context),
        { outcome: 'rejected' });
    } finally { old.close(); }

    const openModern = () => openAttachmentGray({ directory, loadBinding: () => pairing, now: () => now, largeInbound: true });
    let modern = openModern();
    assert.ok(modern);
    try {
      const content = Buffer.alloc(64 * 1024, 65);
      const hash = createHash('sha256');
      const intake = modern.createIntake({
        request: () => encrypted(inboundOriginalBytes, content, hash, offset => {
          if (offset === content.length) now += 150_000;
        }),
        publish,
        classifyAttachment: true,
      });
      const received = await intake.receive(ordinary(102, start - 950, 'large.log', inboundOriginalBytes), context);
      assert.deepEqual(received, { outcome: 'published' }, outcomes.join(', '));
      const expectedSha256 = hash.digest('hex');
      const attachmentId = published[1].attachmentId;
      assert.equal(published[1].attachmentKind, 'archive');
      modern.close();
      modern = openModern();
      assert.ok(modern);
      assert.equal(await modern.resolveAttachmentReference({ binding, sourceId: '102', subscriptionId }), attachmentId);
      const request = { binding, grantId: 'fixture-grant', subscriptionId, attachmentId, stillAuthorized: () => true };
      assert.deepEqual(await modern.channel.describeInbound(request), {
        name: 'large.log', sha256: expectedSha256, byteCount: inboundOriginalBytes, expiresAt: now + largeInboundLifetimeMs,
      });
      assert.equal((await modern.channel.readAttachment(request)).isError, true);
      const initial = await modern.channel.readAttachmentChunk({ ...request, offset: 0, expectedSha256: null });
      assert.equal(initial.structuredContent.nextOffset, attachmentChunkBytes);
      assert.equal(Buffer.from(initial.content[0].resource.blob, 'base64').length, attachmentChunkBytes);
      const offset = inboundOriginalBytes - 10;
      const end = await modern.channel.readAttachmentChunk({ ...request, offset, expectedSha256, rangeBytes: 1024 * 1024 });
      assert.equal(end.structuredContent.nextOffset, null);
      assert.deepEqual(Buffer.from(end.content[0].resource.blob, 'base64'), content.subarray(0, 10));
      assert.equal((await modern.channel.readAttachmentChunk({ ...request, offset: 0, expectedSha256: null,
        rangeBytes: 512 })).isError, true);
      assert.equal((await modern.channel.readAttachmentChunk({ ...request, offset: 0, expectedSha256: null,
        stillAuthorized: () => false })).isError, true);
      const legacy = await modern.channel.readAttachmentChunk({ ...request, attachmentId: published[0].attachmentId,
        offset: 0, expectedSha256: null, rangeBytes: 1024 * 1024 });
      assert.equal(Buffer.from(legacy.content[0].resource.blob, 'base64').toString(), 'older');

      const spool = join(directory, 'owner-originals');
      const [path] = await readdir(spool);
      const handle = await open(join(spool, path), 'r+');
      try { await handle.write(Buffer.from([32]), 0, 1, offset); }
      finally { await handle.close(); }
      assert.equal(await modern.channel.describeInbound(request), null);
      assert.equal((await modern.channel.readAttachmentChunk({ ...request, offset, expectedSha256 })).isError, true);
      now += largeInboundLifetimeMs;
      assert.equal(await modern.channel.describeInbound(request), null);
      assert.deepEqual(await readdir(spool), []);
    } finally { modern?.close(); }
  });

test('partial or credential-bearing original writes do not leave readable files or consume the retry key', async t => {
  const directory = await directoryFixture(t);
  const store = openPrivateFileStore(directory, { now: () => start, eventArtifacts: true });
  try {
    const spool = store.openOwnerOriginals();
    const ref = { direction: 'inbound', bindingKey: 'a'.repeat(64), id: randomUUID() };
    const byteCount = eventArtifactBytes + 1;
    const stage = writeOriginal => spool.stage(ref, { name: 'example.log', byteCount, writeOriginal, stillAuthorized: () => true });
    assert.equal(await stage(write => { write(Buffer.alloc(10, 65)); return 10; }), null);
    assert.equal(spool.has(ref), false);
    assert.equal(await stage(write => {
      const initial = Buffer.alloc(64 * 1024, 32);
      initial.write('header');
      initial.write('password', initial.length - 8);
      write(initial);
      write(Buffer.from('=sample-value\n'));
      const block = Buffer.alloc(64 * 1024, 65);
      for (let offset = initial.length + 14; offset < byteCount; offset += block.length) {
        write(block.subarray(0, Math.min(block.length, byteCount - offset)));
      }
      return byteCount;
    }), null);
    assert.equal(spool.has(ref), false);
    assert.equal(spool.read(ref), null);
    assert.deepEqual(await readdir(join(directory, 'owner-originals')), []);
  } finally { store.close(); }
});

test('streaming FILE intake retains the trusted locator, declared size and original integrity gates', async () => {
  const length = eventArtifactBytes + 1;
  const item = { type: 4, file_item: { file_name: 'large.log', media, len: String(length), md5: '0'.repeat(32) } };
  const content = Buffer.alloc(64 * 1024, 65);
  let requests = 0;
  let written = 0;
  const transport = createIlinkFileTransport({
    request: () => { requests++; return encrypted(length, content); },
  });
  const receive = (input, bytes = length) => transport.downloadOriginalFile(input, { expectedFileBytes: bytes,
    write: data => { written += data.length; } });
  await assert.rejects(receive(item, length + 1), error => attachmentDownloadOutcome(error) === 'download_integrity_failed');
  await assert.rejects(receive({ type: 4, file_item: { ...item.file_item,
    media: { ...media, full_url: 'https://example.invalid/download' } } }));
  assert.equal(requests, 0);
  await assert.rejects(receive(item), error => attachmentDownloadOutcome(error) === 'download_integrity_failed');
  assert.equal(requests, 1);
  assert.equal(written, length);

  const shortened = createIlinkFileTransport({ request: () => new Response(Buffer.alloc(16)) });
  await assert.rejects(shortened.downloadOriginalFile(item, { expectedFileBytes: length, write() {} }),
    error => attachmentDownloadOutcome(error) === 'download_response_length');
});
