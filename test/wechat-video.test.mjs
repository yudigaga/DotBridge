import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';

import { createOwnerAttachmentUpload } from '../host/owner-attachment-upload.mjs';
import { createSelectedResultApi } from '../host/selected-result-runtime.mjs';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { eventArtifactBytes, inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';
import { createPeerAttachmentEgress } from '../offline/ilink/peer-attachment-egress.mjs';
import { ownerIngressShape } from '../offline/ilink/peer-ingress-diagnostics.js';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { openPrivateFileStore } from '../offline/ilink/private-file-store.mjs';
import { createPickedFileHandoff } from '../picked-file-handoff.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const pairing = { pairingId: randomUUID(), botId: 'fixture-bot', scannerId: 'fixture-owner', botToken: 'fixture-token' };
const binding = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
const subscriptionId = 'sub_' + 'a'.repeat(64);
const bindingKey = ownerAttachmentBindingKey(pairing);
const grantId = 'fixture-grant';
const hash = (bytes, kind = 'sha256') => createHash(kind).update(bytes).digest('hex');
const allow = () => true;
const at = Date.now();
const box = (tag, ...data) => {
  const bytes = Buffer.concat([Buffer.alloc(4), Buffer.from(tag), ...data]);
  bytes.writeUInt32BE(bytes.length);
  return bytes;
};
const video = (size = 120, kind = 'vide') => Buffer.concat([
  box('ftyp', Buffer.from('isom\0\0\0\0mp42')), box('mdat', Buffer.alloc(size, 65)),
  box('moov', box('trak', box('mdia', box('hdlr', Buffer.alloc(8), Buffer.from(kind))))),
]);

async function directory(t) {
  const parent = await realpath(tmpdir());
  const root = await mkdtemp(join(parent, 'dotbridge-native-video-'));
  const resources = [];
  t.after(async () => {
    for (const resource of resources) resource.close();
    assert.equal(dirname(await realpath(root)), parent);
    await rm(root, { recursive: true, force: true });
  });
  return { root, resources };
}

function requestAdapter(workerRequest, options) {
  return createIlinkAdapter({ now: () => at, workerRequest,
    verifyDirect: message => ({ kind: 'live', chatType: 'direct', ...binding, message }),
    credentialStore: { load: () => ({ binding, enrollmentSourceId: '87', botToken: pairing.botToken }) },
    ...options });
}

const source = (id, item) => ({ message_id: id, message_type: 1, from_user_id: pairing.scannerId, to_user_id: pairing.botId,
  create_time_ms: at - 1000, context_token: 'synthetic-context', item_list: [item] });

async function incoming(t, bytes, largeInbound = false) {
  const { root, resources } = await directory(t);
  await writeFile(join(root, 'owner-files.json'), JSON.stringify({ startsAt: at - 2000, bindingKey, subscriptionId }),
    { mode: 0o600 });
  const gray = openAttachmentGray({ directory: root, now: () => at, loadBinding: () => pairing, largeInbound });
  resources.push(gray);
  const key = Buffer.alloc(16, 1);
  const cipher = createCipheriv('aes-128-ecb', key, null);
  const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
  const media = { encrypt_query_param: 'video-slot', aes_key: key.toString('base64'), encrypt_type: 1 };
  const item = { type: 5, video_item: { media, video_size: encrypted.length, video_md5: hash(bytes, 'md5') } };
  const published = [];
  const requests = [];
  const intake = gray.createIntake({ classifyAttachment: true,
    request: async (url, init) => {
      requests.push([url.pathname, init.method, new Headers(init.headers).has('Authorization')]);
      return new Response(encrypted);
    },
    publish: info => { published.push(info); return true; },
  });
  return { item, gray, requests, published, receive: (id, value = item, sender = pairing.scannerId) =>
    intake.receive({ ...source(id, value), from_user_id: sender }, {
      startedAt: at - 2000, pairingId: pairing.pairingId, readActiveSubscription: () => subscriptionId,
    }) };
}

test('native video receives one verified MP4 and resolves its quoted ID in the same binding', async t => {
  const bytes = video();
  const { item, gray, requests, published, receive } = await incoming(t, bytes);
  assert.equal(ownerIngressShape([item]), 'video');
  assert.equal((await receive('361')).outcome, 'published');
  assert.equal((await receive('361')).outcome, 'duplicate');
  assert.deepEqual(requests, [['/c2c/download', 'GET', false]]);
  const [{ attachmentId, attachmentKind }] = published;
  assert.equal(attachmentKind, 'file');
  const args = { attachmentId, binding, subscriptionId, grantId, stillAuthorized: allow, offset: 0, expectedSha256: null };
  const chunk = await gray.channel.readAttachmentChunk(args);
  assert.deepEqual(chunk.structuredContent, { attachmentId, name: 'video.mp4', byteCount: bytes.length,
    mimeType: 'video/mp4', offset: 0, nextOffset: null, sha256: hash(bytes) });
  assert.deepEqual(Buffer.from(chunk.content[0].resource.blob, 'base64'), bytes);
  assert.ok((await gray.channel.readAttachmentChunk({ ...args, stillAuthorized: () => false })).isError);
  const events = [];
  const adapter = requestAdapter((path, envelope) => {
    events.push(envelope);
    return Response.json({ ok: true, id: randomUUID() }, { status: 202 });
  }, { resolveAttachmentReference: ref => gray.resolveAttachmentReference({ ...ref, subscriptionId }) });
  assert.ok((await adapter.acceptInbound(source('362', { type: 1, text_item: { text: '请核对这个文件' },
    ref_msg: { svr_id: '361', message_item: item } }))).ok);
  assert.equal(events[0].attachmentReference, attachmentId);
  assert.doesNotMatch(JSON.stringify(events), /video-slot|aes_key/);
});

test('native video excludes mixed, foreign, oversized, malformed, mismatched and audio-only items', async t => {
  const { item, receive, published, requests } = await incoming(t, video());
  const mutate = extra => ({ ...item, video_item: { ...item.video_item, ...extra } });
  let id = 380;
  for (const value of [
    { ...item, text_item: { text: 'fixture' } }, { ...item, ref_msg: {} }, { ...item, file_item: {} },
    mutate({ video_size: inboundOriginalBytes + 32 }), mutate({ video_size: 23 }),
    mutate({ media: { ...item.video_item.media, full_url: 'https://invalid.example/file' } }),
  ]) assert.notEqual((await receive(String(id++), value)).outcome, 'published');
  await receive('405', item, 'other');
  assert.equal(requests.length, 0);
  await receive('406', mutate({ video_md5: '0'.repeat(32) }));
  await receive('407', mutate({ video_size: item.video_item.video_size + 16 }));
  assert.equal(published.length, 0);
  const audio = await incoming(t, video(40, 'soun'));
  assert.notEqual((await audio.receive('408')).outcome, 'published');
  assert.equal((await receive('409', mutate({ video_size: undefined }))).outcome, 'published');
});

test('native video validates the hint against the actual plaintext or ciphertext, including block boundaries', async t => {
  for (const bytes of [video(120), video(128)]) {
    const { item, receive, published, requests } = await incoming(t, bytes);
    const payload = video_size => ({ ...item, video_item: { ...item.video_item, video_size } });
    const cipher = item.video_item.video_size;
    let id = 700;
    for (const value of [-1, true, null, {}, 23, 101.25, '0xC0', '01', ' 192', '1e3', '9999999999', eventArtifactBytes + 1]) {
      assert.notEqual((await receive(String(id++),payload(value))).outcome,'published');
    }
    assert.equal(requests.length, 0);
    for (const value of [bytes.length, String(bytes.length), cipher, String(cipher), 0, '0']) {
      assert.equal((await receive(String(id++),payload(value))).outcome,'published');
    }
    for (const value of [bytes.length+1, cipher+16, bytes.length-1]) {
      if (value !== cipher) assert.notEqual((await receive(String(id++),payload(value))).outcome,'published');
    }
    assert.equal(published.length,6);
  }
});

test('streamed video uses the decrypted size and never publishes a mismatching positive hint', async t => {
  const bytes = video(eventArtifactBytes + 65);
  const { item, gray, published, receive } = await incoming(t, bytes, true);
  for (const extra of [1,0]) {
    const value = { ...item, video_item:{...item.video_item,video_size:String(bytes.length + extra)} };
    const result = await receive(String(860+extra),value);
    assert.equal(result.outcome === 'published',extra === 0);
  }
  assert.equal(published.length,1);
  const args = {binding,subscriptionId,grantId,attachmentId:published[0].attachmentId,
    stillAuthorized:allow,offset:bytes.length-32,expectedSha256:hash(bytes)};
  const part=await gray.channel.readAttachmentChunk(args);
  assert.deepEqual(Buffer.from(part.content[0].resource.blob,'base64'),bytes.subarray(-32));
});

test('owner spool commits actual plaintext length and digest after a bounded streaming download', async t => {
  const bytes = video(eventArtifactBytes + 65);
  const { gray, published, receive } = await incoming(t, bytes, true);
  assert.equal((await receive('551')).outcome, 'published');
  const offset = bytes.length - 52;
  const args = { attachmentId: published[0].attachmentId, binding, subscriptionId, grantId,
    stillAuthorized: allow, offset, expectedSha256: hash(bytes) };
  const chunk = await gray.channel.readAttachmentChunk(args);
  assert.equal(chunk.structuredContent.byteCount, bytes.length);
  assert.equal(chunk.structuredContent.nextOffset, null);
  assert.deepEqual(Buffer.from(chunk.content[0].resource.blob, 'base64'), bytes.subarray(offset));
});

async function outgoing(t, nativeVideo, { uncertain = false, bytes = video(), revoke = false } = {}) {
  const { root, resources } = await directory(t);
  const db = new DatabaseSync(':memory:');
  const store = openPrivateFileStore(root, { eventArtifacts: true });
  const api = createOwnerAttachmentUpload({ db, role: 'api', bindingKey });
  const peer = createOwnerAttachmentUpload({ db, role: 'peer', bindingKey });
  const handoff = createPickedFileHandoff({ enabled: true, readApprovedIntent: peer.readApprovedIntent, checkpoint: peer.checkpoint });
  const notices = [], uploads = [];
  let original;
  const egress = createPeerAttachmentEgress({ store, loadPairing: () => pairing,
    readActiveSubscription: () => subscriptionId,
    xiaozhiReturn: { readIntent: handoff.readIntent, readOriginal: handoff.readOriginal, isReserved: peer.isReserved,
      submitOnce: (scope, send) => send(peer.readApprovedIntent(scope), { stillAuthorized: () => peer.inFlight(scope) }) },
    request: async (url, options) => {
      if (url.pathname === '/ilink/bot/getuploadurl') {
        uploads.push(JSON.parse(options.body));
        return Response.json({ upload_param: 'fixture-slot' });
      }
      if (url.pathname === '/c2c/upload') {
        const decipher = createDecipheriv('aes-128-ecb', Buffer.from(uploads[0].aeskey, 'hex'), null);
        original = Buffer.concat([decipher.update(options.body), decipher.final()]);
        return new Response(null, { headers: { 'x-encrypted-param': 'fixture-locator' } });
      }
      notices.push(JSON.parse(options.body).msg);
      if (uncertain) throw new Error('fixture unavailable');
      return Response.json({ ret: 0, message_id: '787' });
    } });
  const channel = createSelectedResultApi({ authority: { ...api, submitEnabled: true }, bindingKey, loadBinding: () => bindingKey,
    createStage: () => () => assert.fail('unexpected direct file upload'),
    createContext: () => input => egress.hasContext(input),
    createSubmit: () => scope => {
      const { bindingKey: scoped, ...send } = scope;
      assert.equal(scoped, bindingKey);
      return egress.sendEventAttachment({ ...send, binding, stillAuthorized: () => !revoke && peer.inFlight(scope) });
    },
  });
  resources.push(channel, egress, handoff, store, db);
  const eventId = randomUUID();
  const sourceId = '654';
  const scope = { bindingKey, grantId, subscriptionId, sourceId, eventId, expiresAt: Date.now() + 60_000 };
  const adapter = requestAdapter(() => Response.json({ ok: true, id: eventId }, { status: 202 }),
    { rememberAttachmentContext: input => egress.rememberReplyContext({ ...input, subscriptionId }) });
  const text = '请把演示 MP4 发给我' + (nativeVideo ? '【原生视频】' : '');
  const ref = { svr_id: '521', message_item: { type: 1, text_item: { text: '【原生视频】' } } };
  assert.ok((await adapter.acceptInbound(source(sourceId, { type: 1, text_item: { text }, ...(!nativeVideo && { ref_msg: ref }) }))).ok);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(await channel.reserveResult(scope, () => scope), 'reserved');
  const sha256 = hash(bytes);
  const ticket = await channel.beginUpload({ ...scope, fileName: '演示.mp4', sha256, byteCount: bytes.length });
  assert.ok(ticket);
  assert.equal((await channel.uploadChunk({ grantId, eventId, uploadToken: ticket.uploadToken, offset: 0,
    chunkBase64: bytes.toString('base64') }, allow)).outcome, 'staged_not_sent');
  const outcome = await channel.submitResult(scope, sha256, allow);
  assert.equal(await channel.submitResult(scope, sha256, allow), 'duplicate');
  return { notices, uploads, original, outcome };
}

test('only an explicit outer instruction selects native video for the pinned MP4', async t => {
  for (const native of [true, false]) {
    const { notices, uploads, original, outcome } = await outgoing(t, native);
    assert.equal(outcome, 'submitted');
    assert.deepEqual(original, video());
    assert.equal(notices.length, 1);
    assert.deepEqual(uploads.map(it => it.media_type), [native ? 2 : 3]);
    const [item] = notices[0].item_list;
    if (native) {
      assert.equal(item.type, 5);
      assert.equal(item.video_item.video_size, (Math.floor(original.length / 16) + 1) * 16);
      assert.equal(item.video_item.media.encrypt_query_param, 'fixture-locator');
      assert.equal(item.file_item, undefined);
    } else {
      assert.equal(item.type, 4);
      assert.equal(item.file_item.file_name, '演示.mp4');
    }
  }
});

test('video submission stops on revocation, invalid content or an uncertain send', async t => {
  for (const input of [{ revoke: true }, { bytes: video(25, 'soun') }]) {
    const { outcome, uploads, notices } = await outgoing(t, true, input);
    assert.equal(outcome, 'rejected');
    assert.equal(uploads.length + notices.length, 0);
  }
  const result = await outgoing(t, true, { uncertain: true });
  assert.equal(result.outcome, 'unknown');
  assert.equal(result.notices.length, 1);
});
