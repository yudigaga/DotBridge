import assert from 'node:assert/strict';
import { createCipheriv, createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { zipSync } from 'fflate';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { verifyInboundHandoffTicketV2 } from '../runtime/inbound-handoff-ticket.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

const nativeId = '18446744073709551613';
const otherId = '18446744073709551614';
const outerText = '#示例 请把引用的演示视频交给示例项目的“录屏核验”原会话，列出文件名、字节数及全件 SHA-256，无需播放该视频或改动项目。';
const inbox = { hostId: 'synthetic-host', inboxId: 'synthetic-inbox' };
const digest = (bytes, name = 'sha256') => createHash(name).update(bytes).digest('hex');

function box(type, ...data) {
  const bytes = Buffer.concat([Buffer.alloc(4), Buffer.from(type), ...data]);
  bytes.writeUInt32BE(bytes.length);
  return bytes;
}

const mp4 = Buffer.concat([
  box('ftyp', Buffer.from('isom\0\0\0\0mp42')), box('mdat', Buffer.alloc(80, 65)),
  box('moov', box('trak', box('mdia', box('hdlr', Buffer.alloc(8), Buffer.from('vide'))))),
]);
const sheet = Buffer.from(zipSync({
  '[Content_Types].xml': Buffer.from('<Types/>'), 'xl/workbook.xml': Buffer.from('<workbook/>'),
}));

async function fixture(t) {
  const parent = await realpath(tmpdir());
  const directory = await mkdtemp(join(parent, 'dotbridge-video-quote-'));
  let gray;
  t.after(async () => {
    gray?.close();
    assert.equal(dirname(await realpath(directory)), parent);
    await rm(directory, { recursive: true, force: true });
  });
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const target = { hostId: inbox.hostId, projectId: randomUUID(), threadId: randomUUID() };
  let active = true;
  const f = await setupEventAuthorizationFixture(t, {
    enableAttachmentHandoff: true,
    inboundHandoffTicket: { inbox, privateKey, bindingActive: () => active },
    openPrivateAttachmentChannel(pairing) {
      gray = openAttachmentGray({ directory, loadBinding: () => pairing, largeInbound: true });
      return gray.channel;
    },
  });
  const { bindingKey, subscriptionId, pairing } = f;
  const startsAt = Date.now() - 1;
  await writeFile(join(directory, 'owner-files.json'), JSON.stringify({ bindingKey, subscriptionId, startsAt }), { mode: 0o600 });
  const binding = ownerPeerBinding({ accountId: pairing.botId, botId: pairing.botId, senderId: pairing.scannerId });
  const call = async (name, args) => (await f.rpc('tools/call', { name, arguments: args })).result.structuredContent;
  async function ack(eventId) {
    await f.verifyDelivery(eventId, 10_000);
    const delivery = await f.acknowledge(eventId);
    await until(async () => (await (await f.eventStatus(eventId)).json()).eventState === 'accepted', 10_000);
    return delivery.data;
  }
  let serial = 9100000000000000n;
  async function poll(item, messageId) {
    const envelope = { from_user_id: pairing.scannerId, to_user_id: pairing.botId, message_type: 1, message_state: 2,
      message_id: messageId, create_time_ms: Date.now(), context_token: 'fixture-context', item_list: [item] };
    const wire = JSON.stringify({ ret: 0, msgs: [envelope], get_updates_buf: 'fixture' })
      .replace(/("(?:message_id|msg_id|svr_id)":)"([0-9]+)"/gu, '$1$2');
    const api = createIlinkUpdateClient({ request: async () => new Response(wire) });
    const { messages: [message] } = await api.read({ botToken: pairing.botToken });
    return message;
  }
  const published = [];
  const diagnostics = [];
  const downloads = [];
  const key = Buffer.alloc(16, 19);
  const media = { encrypt_query_param: 'fixture', encrypt_type: 1, aes_key: Buffer.from(key.toString('hex')).toString('base64') };
  async function receive(bytes, messageId, itemId, videoSize) {
    const cipher = createCipheriv('aes-128-ecb', key, null);
    const encrypted = Buffer.concat([cipher.update(bytes), cipher.final()]);
    const md5 = digest(bytes, 'md5');
    const item = bytes === mp4
      ? { type: 5, video_item: { media, video_md5: md5, video_size: videoSize ?? encrypted.length, play_length: 3 } }
      : { type: 4, file_item: { file_name: 'fixture.xlsx', media, md5, len: String(bytes.length) } };
    const message = await poll({ ...item, msg_id: itemId }, messageId);
    assert.equal(message.item_list[0].msg_id, itemId);
    const intake = gray.createIntake({
      pairingKey: bindingKey, emit: row => diagnostics.push(row),
      classifyAttachment: true,
      request: async url => { downloads.push(url.pathname); return new Response(encrypted); },
      publish: async notice => {
        const response = await f.publishAttachment(notice);
        if (response.status !== 202) return false;
        const { id: eventId } = await response.json();
        await ack(eventId);
        published.push({ eventId, attachmentId: notice.attachmentId });
        return true;
      },
    });
    const outcome = await intake.receive(message, {
      startedAt: startsAt, pairingId: pairing.pairingId, readActiveSubscription: () => subscriptionId,
    });
    return outcome.outcome;
  }
  let currentSubscription = subscriptionId;
  const adapter = createIlinkAdapter({
    verifyDirect: message => ({ kind: 'live', chatType: 'direct', ...binding, message }),
    credentialStore: { load: () => ({ binding, enrollmentSourceId: '444', botToken: pairing.botToken }) },
    resolveAttachmentReference: ref => gray.resolveAttachmentReference({ ...ref, subscriptionId: currentSubscription }),
    workerRequest: (path, envelope) => { assert.equal(path, '/personal/inbound'); return f.inbound(envelope); },
  });
  async function quote(ref) {
    const command = await poll({ type: 1, text_item: { text: outerText }, ref_msg: ref }, String(serial++));
    const accepted = await adapter.acceptInbound(command);
    assert.equal(accepted.ok, true);
    const eventId = accepted.eventId;
    const data = await ack(eventId);
    assert.equal(data.quote, null);
    assert.equal(data.text, outerText);
    return { eventId, target, outerText };
  }
  const match = req => call('match_personal_inbound_attachment', req);
  async function verify(req, bytes) {
    const matched = await match(req);
    assert.equal(matched.matchKind, 'native_quote');
    assert.equal(matched.eventId, published[0].eventId);
    assert.equal(matched.attachmentId, published[0].attachmentId);
    assert.deepEqual(matched.target, target);
    assert.deepEqual(await match(req), matched);
    assert.equal((await match({ ...req, target: { ...target, threadId: randomUUID() } })).outcome, 'needs_attachment_target');
    const sign = { eventId: req.eventId, jobId: matched.jobId };
    const issued = await call('authorize_personal_inbound_handoff', sign);
    const claims = verifyInboundHandoffTicketV2(publicKey, issued.ticket);
    assert.equal(claims.attachmentId, matched.attachmentId);
    assert.equal(claims.name, bytes === mp4 ? 'video.mp4' : 'fixture.xlsx');
    assert.equal(claims.byteCount, bytes.length);
    assert.equal(claims.sha256, digest(bytes));
    const read = { eventId: matched.eventId, attachmentId: matched.attachmentId, commandEventId: req.eventId,
      jobId: matched.jobId, offset: 0, expectedSha256: null, rangeBytes: 1024 * 1024 };
    const response = await f.rpc('tools/call', { name: 'read_personal_attachment', arguments: read });
    assert.deepEqual(Buffer.from(response.result.content[0].resource.blob, 'base64'), bytes);
    active = false;
    assert.equal((await call('authorize_personal_inbound_handoff', sign)).outcome, 'unavailable');
  }
  return { downloads, receive, quote, verify, match, diagnostics,
    stale: () => { currentSubscription = 'sub_' + '0'.repeat(64); },
    restore: () => { currentSubscription = subscriptionId; } };
}

test('numeric plaintext video length reaches the original session through the bound quote', { timeout: 60_000 }, async t => {
  const f = await fixture(t);
  assert.notEqual(mp4.length % 16, 0);
  assert.equal(await f.receive(mp4, nativeId, undefined, mp4.length), 'published');
  assert.equal(f.diagnostics.length, 1);
  assert.equal(f.diagnostics[0].idSource,'message');
  assert.equal(f.diagnostics[0].sizeForm,'unaligned');
  assert.equal(f.diagnostics[0].outcome,'publish_accepted');
  const req = await f.quote({ svr_id: nativeId, message_item: { type: 5, video_item: {} } });
  await f.verify(req, mp4);
});

test('a native video with only an item ID binds through a NONE quote and a signed owner command', { timeout: 60_000 }, async t => {
  const f = await fixture(t);
  assert.equal(await f.receive(mp4, '0', nativeId), 'rejected');
  assert.equal(await f.receive(mp4, undefined, '0'), 'rejected');
  assert.equal(f.downloads.length, 0);
  assert.equal(await f.receive(mp4, undefined, nativeId, String(mp4.length)), 'published');
  assert.equal(f.diagnostics.at(-1).idSource,'item');
  assert.equal(f.diagnostics.at(-1).sizeForm,'string');
  assert.ok(f.diagnostics.every(row => Object.keys(row).sort().join() === 'at,idSource,outcome,sizeForm,stage'));
  assert.ok(!JSON.stringify(f.diagnostics).includes(nativeId));
  assert.equal(await f.receive(mp4, nativeId, nativeId), 'duplicate');
  assert.equal(await f.receive(sheet, otherId), 'published');
  const req = await f.quote({ message_item: { type: 0, msg_id: nativeId, button_item_list: [], at_bot_username_list: [] } });
  assert.equal((await f.match({ ...req, outerText: outerText + '!' })).outcome, 'needs_attachment_target');
  await f.verify(req, mp4);
  assert.equal(f.downloads.length, 2);
});

test('XLSX quote has no signed quote text and does not select the latest video on missing or ambiguous IDs',
  { timeout: 60_000 }, async t => {
    const f = await fixture(t);
    assert.equal(await f.receive(sheet, nativeId), 'published');
    assert.equal(await f.receive(mp4, otherId), 'published');
    for (const ref of [
      { message_item: { type: 0 } },
      { svr_id: nativeId, message_item: { type: 0, msg_id: otherId } },
    ]) {
      const req = await f.quote(ref);
      assert.equal((await f.match(req)).outcome, 'needs_attachment_target');
    }
    f.stale();
    const stale = await f.quote({ svr_id: nativeId });
    assert.equal((await f.match(stale)).outcome, 'needs_attachment_target');
    f.restore();
    const req = await f.quote({ svr_id: nativeId, message_item: { type: 0, msg_id: nativeId } });
    await f.verify(req, sheet);
    assert.equal(f.downloads.length, 2);
  });
