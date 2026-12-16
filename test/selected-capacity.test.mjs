import assert from 'node:assert/strict';
import { createDecipheriv, createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import { createOwnerAttachmentUpload } from '../host/owner-attachment-upload.mjs';
import { createSelectedResultApi } from '../host/selected-result-runtime.mjs';
import {
  attachmentChunkBytes, selectedOriginalBytes, selectedRetryBudgetMs, selectedUploadBudgetMs,
} from '../offline/ilink/attachment-limits.mjs';
import { createPeerAttachmentEgress } from '../offline/ilink/peer-attachment-egress.mjs';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { openPrivateFileStore } from '../offline/ilink/private-file-store.mjs';
import { createPickedFileHandoff } from '../picked-file-handoff.mjs';
import { createSelectedFileIngress } from '../selected-file-ingress.mjs';
import { createPeerFileClient, createPeerFileProtocol } from '../selected-file-ipc.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const MiB = 1024 * 1024;
const binding = { bindingKey: 'a'.repeat(64), grantId: 'test-grant',
  subscriptionId: 'sub_' + 'b'.repeat(64), sourceId: 'fixture-source' };
const fixture = (now, attributes) => ({ ...binding, eventId: randomUUID(), fileName: 'synthetic.zip',
  byteCount: 100 * MiB, sha256: 'c'.repeat(64), expiresAt: now + 30 * 60_000, ...attributes });
const request = token => new Request('http://127.0.0.1', { headers: { authorization: `Bearer ${token}` } });

test('100 MiB changes the selected-file capacity while owner and image authorization stays bounded', async t => {
  const now = 100_000_000;
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const api = createOwnerAttachmentUpload({ db, role: 'api', bindingKey: binding.bindingKey, now: () => now });
  assert.equal(selectedOriginalBytes, 100 * MiB);
  assert.equal(selectedUploadBudgetMs(27 * MiB), 722_789);
  assert.equal(selectedUploadBudgetMs(100 * MiB), 2_636_440);
  assert.equal(selectedRetryBudgetMs(100 * MiB), 7_200_000);
  assert.equal(api.begin(fixture(now, { byteCount: 100 * MiB + 1 })), null);
  assert.equal(api.begin(fixture(now, { byteCount: 8 * MiB + 1, fileName: 'synthetic.png' })), null);
  const image = api.begin(fixture(now, { byteCount: 8 * MiB, fileName: 'synthetic.png' }));
  assert.ok(image);
  assert.equal(image.expiresAt, now + 120_000);

  const huge = fixture(now);
  const ticket = api.begin(huge);
  assert.equal(ticket.expiresAt, huge.expiresAt);
  const permit = api.readForUpload(request(ticket.uploadToken));
  assert.equal(api.claim(permit), true);
  const second = api.begin(fixture(now, { byteCount: 128 }));
  const secondPermit = api.readForUpload(request(second.uploadToken));
  assert.equal(api.claim(secondPermit), false);
  const handoff = api.preparePeerHandoff(permit);
  assert.equal(handoff.expiresAt, huge.expiresAt);
  assert.equal(api.finish(handoff, 'failed'), true);
  assert.equal(api.claim(secondPermit), true);
});

test('100 MiB crosses the selected API, private IPC and encrypted Peer upload with one native acceptance', { timeout: 60_000 }, async t => {
  const pairing = { pairingId: randomUUID(), botId: 'fixture-bot', scannerId: 'fixture-owner', botToken: 'fixture-secret' };
  const bindingKey = ownerAttachmentBindingKey(pairing);
  const owner = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const api = createOwnerAttachmentUpload({ db, role: 'api', bindingKey });
  const peer = createOwnerAttachmentUpload({ db, role: 'peer', bindingKey });
  const handoff = createPickedFileHandoff({ enabled: true, readApprovedIntent: peer.readApprovedIntent });
  t.after(() => handoff.close());
  const storeDirectory = await mkdtemp(join(tmpdir(), 'dotbridge-selected-store-'));
  let store;
  t.after(async () => {
    store?.close();
    await rm(storeDirectory, { recursive: true, force: true });
  });
  store = openPrivateFileStore(storeDirectory, { eventArtifacts: true });
  let parameters, uploads = 0, nativeCalls = 0, originalDigest;
  const logs = [];
  const egress = createPeerAttachmentEgress({ store, loadPairing: () => pairing,
    readActiveSubscription: () => binding.subscriptionId, selectedResultLifetimeMs: 2 * 60 * 60_000,
    xiaozhiReturn: { readIntent: handoff.readIntent, readOriginal: handoff.readOriginal, isReserved: peer.isReserved,
      submitOnce: (scope, send) => send(peer.readApprovedIntent(scope), { stillAuthorized: () => peer.inFlight(scope) }) },
    async request(url, options) {
      if (url.pathname === '/ilink/bot/getuploadurl') {
        parameters = JSON.parse(options.body);
        assert.equal(parameters.rawsize, selectedOriginalBytes);
        return Response.json({ upload_param: 'fixture-slot-' + uploads });
      }
      if (url.pathname === '/c2c/upload') {
        uploads++;
        assert.equal(Number(options.headers['Content-Length']), selectedOriginalBytes + 16);
        if (uploads === 1) {
          const reader = options.body.getReader();
          assert.equal((await reader.read()).value.length, 65_536);
          await reader.cancel();
          return new Response(null, { status: 503 });
        }
        const decipher = createDecipheriv('aes-128-ecb', Buffer.from(parameters.aeskey, 'hex'), null);
        const digest = createHash('sha256');
        let size = 0;
        for await (const chunk of options.body) {
          size += chunk.byteLength;
          digest.update(decipher.update(chunk));
        }
        assert.equal(size, selectedOriginalBytes + 16);
        originalDigest = digest.update(decipher.final()).digest('hex');
        return new Response(null, { headers: { 'x-encrypted-param': 'fixture-native-locator' } });
      }
      assert.equal(url.pathname, '/ilink/bot/sendmessage');
      nativeCalls++;
      const message = JSON.parse(options.body).msg;
      assert.equal(message.to_user_id, pairing.scannerId);
      assert.equal(message.item_list[0].file_item.len, String(selectedOriginalBytes));
      assert.equal(message.item_list[0].file_item.media.encrypt_query_param, 'fixture-native-locator');
      return Response.json({ ret: 0, message_id: '789' });
    },
  });
  t.after(() => egress.close());
  const socketPath = process.platform === 'win32' ? '\\\\.\\pipe\\dotbridge-selected-' + randomUUID() : join(storeDirectory, 'stage.sock');
  const server = createPeerFileProtocol({ handoff, readApprovedIntent: peer.readApprovedIntent,
    async submitEventAttachment(scope, { signal }) {
      assert.ok(peer.inFlight(scope));
      const { bindingKey: scopedBinding, ...send } = scope;
      assert.equal(scopedBinding, bindingKey);
      return egress.sendEventAttachment({ ...send, binding: owner, stillAuthorized: () => peer.inFlight(scope) },
        { signal, diagnostic: row => logs.push(row) });
    },
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(socketPath, resolve); });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const stager = createPeerFileClient({ socketPath });
  const channel = createSelectedResultApi({ authority: { ...api, submitEnabled: true }, bindingKey,
    loadBinding: () => bindingKey, createStage: options => createSelectedFileIngress({ ...options,
      stageOriginal: stager.stageOriginal, discardOriginal: stager.discardOriginal }),
    createSubmit: () => stager.submit, createContext: () => async () => true,
  });
  t.after(() => channel.close());

  const chunk = Buffer.alloc(attachmentChunkBytes, 65);
  const firstChunk = Buffer.from(chunk);
  firstChunk.write('%PDF-1.4\n%');
  const hash = createHash('sha256');
  for (let offset = 0; offset < selectedOriginalBytes; offset += chunk.length) hash.update(offset ? chunk : firstChunk);
  const item = fixture(Date.now(), { bindingKey, fileName: 'synthetic.pdf', sha256: hash.digest('hex') });
  const scope = { ...binding, bindingKey, eventId: item.eventId, expiresAt: item.expiresAt };
  assert.ok(await egress.rememberReplyContext({ ...scope, binding: owner, observedAt: Date.now(), contextToken: 'fixture-context' }));
  assert.equal(await channel.reserveResult(scope, async () => scope), 'reserved');
  const ticket = await channel.beginUpload(item);
  assert.ok(ticket);
  const permit = api.readForUpload(request(ticket.uploadToken));
  const { byteCount, sha256, expiresAt, ...selection } = permit;
  const chunkBase64 = chunk.toString('base64');
  for (let offset = 0; offset < byteCount; offset += chunk.length) {
    const nextOffset = offset + chunk.length;
    const outcome = await channel.uploadChunk({ eventId: item.eventId, grantId: item.grantId,
      offset, chunkBase64: offset ? chunkBase64 : firstChunk.toString('base64'), uploadToken: ticket.uploadToken }, () => true);
    assert.deepEqual(outcome, { outcome: nextOffset === byteCount ? 'staged_not_sent' : 'receiving', nextOffset });
  }
  const received = await handoff.readIntent(selection);
  assert.equal(received.byteCount, selectedOriginalBytes);
  assert.equal(received.sha256, item.sha256);
  assert.equal(received.expiresAt, item.expiresAt);
  assert.equal(await channel.submitResult(scope, item.sha256, () => true), 'submitted');
  assert.equal(originalDigest, item.sha256);
  assert.equal(uploads, 2);
  assert.equal(await channel.submitResult(scope, item.sha256, () => true), 'duplicate');
  assert.equal(nativeCalls, 1);
  assert.ok(logs.some(row => row.code === 'upload_retry_scheduled' && row.httpStatus === 503));
  assert.equal(await handoff.readIntent(selection), null);
});
