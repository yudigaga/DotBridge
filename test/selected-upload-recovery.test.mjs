import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { createOwnerAttachmentUpload } from '../host/owner-attachment-upload.mjs';
import { createSelectedResultApi } from '../host/selected-result-runtime.mjs';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

const digest = data => createHash('sha256').update(data).digest('hex');
const bindingKey = 'a'.repeat(64);
const scope = () => ({ eventId: randomUUID(), bindingKey, grantId: 'fixture-grant', sourceId: '1234',
  subscriptionId: 'sub_' + 'c'.repeat(64), expiresAt: Date.now() + 180_000 });
const file = { fileName: 'synthetic.zip', byteCount: 6, sha256: digest('abcdef') };
const rejected = { outcome: 'rejected' };
const allowed = () => true;
const chunk = (locator, offset, text) => ({ ...locator, offset, chunkBase64: Buffer.from(text).toString('base64') });
const rowCount = db => db.prepare('SELECT count(*) AS n FROM owner_attachment_chunks').get().n;
function channelFor(t, { db, key = bindingKey, now = Date.now, send, loadBinding = () => key }) {
  const api = createOwnerAttachmentUpload({ db, role: 'api', bindingKey: key, now });
  const channel = createSelectedResultApi({ authority: { ...api, submitEnabled: true }, bindingKey: key, loadBinding,
    createContext: () => async () => true, createSubmit: () => send ?? (() => assert.fail('unexpected submit')) });
  t.after(() => channel.close());
  return { api, channel };
}
async function begin(channel, item = scope()) {
  assert.equal(await channel.reserveResult(item, async () => item), 'reserved');
  const { uploadToken } = await channel.beginUpload({ ...item, ...file });
  return { eventId: item.eventId, grantId: item.grantId, uploadToken };
}
function memory(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  return db;
}

test('progress and replay require a live reservation, the original grant, event, token and binding', async t => {
  const db = memory(t);
  let binding = bindingKey;
  const { channel } = channelFor(t, { db, loadBinding: () => binding });
  const id = await begin(channel);
  assert.deepEqual(await channel.uploadProgress(id, allowed), { outcome: 'receiving', nextOffset: 0 });
  assert.deepEqual(await channel.uploadChunk(chunk(id, 1, 'b'), allowed), rejected);
  assert.deepEqual(await channel.uploadChunk(chunk(id, 0, 'abc'), allowed), { outcome: 'receiving', nextOffset: 3 });
  for (const other of [{ grantId: 'other' }, { eventId: randomUUID() }, { uploadToken: 'dbu_' + '0'.repeat(43) }]) {
    assert.deepEqual(await channel.uploadProgress({ ...id, ...other }, allowed), rejected);
    assert.deepEqual(await channel.uploadChunk(chunk({ ...id, ...other }, 0, 'abc'), allowed), rejected);
  }
  for (const [offset, text] of [[0, 'ab'], [0, 'abcx'], [1, 'bc'], [3, 'defg'], [4, 'ef']]) {
    assert.deepEqual(await channel.uploadChunk(chunk(id, offset, text), allowed), rejected);
  }
  assert.deepEqual(await channel.uploadProgress(id, () => false), rejected);
  assert.deepEqual(await channel.uploadChunk(chunk(id, 3, 'def'), () => false), rejected);
  binding = 'd'.repeat(64);
  assert.deepEqual(await channel.uploadProgress(id, allowed), rejected);
  const other = channelFor(t, { db, key: binding }).channel;
  assert.deepEqual(await other.uploadProgress(id, allowed), rejected);
  assert.deepEqual(await other.uploadChunk(chunk(id, 3, 'def'), allowed), rejected);
  binding = bindingKey;
  assert.deepEqual(await channel.uploadProgress(id, allowed), { outcome: 'receiving', nextOffset: 3 });
  db.exec('DELETE FROM owner_attachment_reservations');
  assert.deepEqual(await channel.uploadProgress(id, allowed), rejected);
  assert.deepEqual(await channel.uploadChunk(chunk(id, 3, 'def'), allowed), rejected);
  assert.equal(rowCount(db), 1);
});

test('an interrupted final check can only finish after replay of the identical final block', async t => {
  const db = memory(t);
  const { api, channel } = channelFor(t, { db });
  const id = await begin(channel);
  await channel.uploadChunk(chunk(id, 0, 'abc'), allowed);
  const permit = api.readChunkPermit(id.uploadToken, true);
  assert.equal(api.writeChunk(permit, 3, Buffer.from('def'), true), 'staging');
  channel.close();
  const restored = channelFor(t, { db }).channel;
  assert.deepEqual(await restored.uploadProgress(id, allowed), { outcome: 'receiving', nextOffset: 3 });
  assert.deepEqual(await restored.uploadChunk(chunk(id, 3, 'bad'), allowed), rejected);
  assert.deepEqual(await restored.uploadChunk(chunk(id, 3, 'def'), allowed), { outcome: 'staged_not_sent', nextOffset: 6 });
  assert.deepEqual(await restored.uploadChunk(chunk(id, 0, 'abc'), allowed), { outcome: 'receiving', nextOffset: 3 });
  assert.deepEqual(await restored.uploadProgress(id, allowed), { outcome: 'staged_not_sent', nextOffset: 6 });
});

test('failed verification, timer expiry and expiry during shutdown erase the private chunks', async t => {
  const db = memory(t);
  let at = Date.now();
  const { channel } = channelFor(t, { db, now: () => at });
  const bad = await begin(channel);
  assert.deepEqual(await channel.uploadChunk(chunk(bad, 0, 'abcxyz'), allowed), rejected);
  assert.equal(rowCount(db), 0);
  const expiring = await begin(channel, { ...scope(), expiresAt: at + 20 });
  await channel.uploadChunk(chunk(expiring, 0, 'abc'), allowed);
  assert.equal(rowCount(db), 1);
  at += 20;
  assert.deepEqual(await channel.uploadChunk(chunk(expiring, 3, 'def'), allowed), rejected);
  assert.deepEqual(await channel.uploadProgress(expiring, allowed), rejected);
  await until(() => rowCount(db) === 0);
  const pending = await begin(channel);
  await channel.uploadChunk(chunk(pending, 0, 'abc'), allowed);
  channel.close();
  assert.equal(rowCount(db), 1);
  at += 300_000;
  const next = channelFor(t, { db, now: () => at }).channel;
  assert.equal(rowCount(db), 0);
  assert.deepEqual(await next.uploadProgress(pending, allowed), rejected);
});

test('a changed checkpoint is rejected by the Peer and uncertain submissions cannot resume', async t => {
  const db = memory(t);
  const item = scope();
  let checks = 0, peer;
  const { channel } = channelFor(t, { db, async send(active) {
    checks++;
    const intent = peer.readApprovedIntent(active);
    assert.ok(peer.inFlight(active));
    assert.equal(await peer.checkpoint.read(intent), null);
    throw new Error('synthetic transport unavailable');
  } });
  peer = createOwnerAttachmentUpload({ db, role: 'peer', bindingKey });
  const id = await begin(channel, item);
  await channel.uploadChunk(chunk(id, 0, 'abcdef'), allowed);
  db.prepare('UPDATE owner_attachment_chunks SET payload=?').run(Buffer.from('changed'.slice(0, 6)));
  assert.equal(await channel.submitResult(item, file.sha256, allowed), 'unknown');
  assert.equal(checks, 1);
  assert.equal(rowCount(db), 0);
  assert.deepEqual(await channel.uploadProgress(id, allowed), rejected);
  assert.deepEqual(await channel.uploadChunk(chunk(id, 0, 'abcdef'), allowed), rejected);
  channel.close();
  const restored = channelFor(t, { db }).channel;
  assert.equal(await restored.submitResult(item, file.sha256, allowed), 'duplicate');
});

test('MCP progress reads the confirmed offset only for the original signed request', { timeout: 30_000 }, async t => {
  const db = memory(t);
  let channel, sends = 0;
  const methods = ['stage', 'beginUpload', 'uploadChunk', 'uploadProgress', 'reserveResult', 'submitResult'];
  const selectedResultDelivery = { mcpOnly: true, ...Object.fromEntries(methods.map(name =>
    [name, (...args) => channel[name](...args)])) };
  const f = await setupEventAuthorizationFixture(t, { selectedResultDelivery });
  channel = channelFor(t, { db, key: f.bindingKey, send() { sends++; return { outcome: 'submitted' }; } }).channel;
  const name = 'get_personal_attachment_upload_progress';
  const call = async (tool, args) => (await f.rpc('tools/call', { name: tool, arguments: args })).result;
  const tool = (await f.rpc('tools/list', {})).result.tools.find(item => item.name === name);
  assert.equal(tool.annotations.readOnlyHint, true);
  assert.deepEqual(tool.inputSchema.required.sort(), ['eventId', 'outerDigest', 'uploadToken']);
  const text = '请把刚才的测试附件发给我';
  const eventId = await f.accept(text);
  await f.acknowledge(eventId);
  await until(async () => (await (await f.eventStatus(eventId)).json()).eventState === 'accepted');
  const request = { eventId, outerDigest: digest(eventId + '\n' + text) };
  assert.equal((await call('reserve_personal_attachment_result', request)).structuredContent.outcome, 'reserved');
  const { uploadToken } = (await call('begin_personal_attachment_upload', { ...request, ...file })).structuredContent;
  const locator = { eventId, uploadToken };
  const first = { outcome: 'receiving', nextOffset: 3 };
  assert.deepEqual((await call('upload_personal_attachment_chunk', chunk(locator, 0, 'abc'))).structuredContent, first);
  const changes = () => db.prepare('SELECT total_changes() AS n').get().n;
  const before = changes();
  const query = { ...request, uploadToken };
  for (let i = 0; i < 2; i++) assert.deepEqual((await call(name, query)).structuredContent, first);
  assert.deepEqual((await call(name, { ...query, outerDigest: digest('other') })).structuredContent, rejected);
  const restore = f.changePairing();
  assert.deepEqual((await call(name, query)).structuredContent, rejected);
  restore();
  assert.equal(changes(), before);
  assert.equal(sends, 0);
  await call('upload_personal_attachment_chunk', chunk(locator, 3, 'def'));
  assert.deepEqual((await call(name, query)).structuredContent, { outcome: 'staged_not_sent', nextOffset: 6 });
  assert.equal((await call('submit_personal_attachment', { ...request, sha256: file.sha256 })).structuredContent.outcome, 'submitted');
  assert.deepEqual((await call(name, query)).structuredContent, rejected);
  assert.equal(sends, 1);
});
