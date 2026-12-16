import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';

import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const botId = 'fixture-bot';
const senderId = 'fixture-owner';
const now = 1_800_000_000_000;
const binding = ownerPeerBinding({ accountId: botId, botId, senderId });
const sourceId = '9007199254740993';
const quotedId = '18446744073709551615';
const enrollmentSourceId = '321';

function message(ref, id = sourceId) {
  return {
    message_id: id, message_type: 1, from_user_id: senderId, to_user_id: botId,
    context_token: 'fixture-context', create_time_ms: now,
    item_list: [{ type: 1, text_item: { text: '我希望也能看到这里的状态' }, ...(ref === undefined ? {} : { ref_msg: ref }) }],
  };
}

function fixture({ inbound, sendText, verifyDirect } = {}) {
  const input = [];
  const reports = [];
  const eventId = randomUUID();
  const claimId = randomUUID();
  const adapter = createIlinkAdapter({
    now: () => now, verifyDirect: verifyDirect ?? (message => ({ kind: 'live', chatType: 'direct', ...binding, message })),
    credentialStore: { load: () => ({ binding, botToken: 'fixture-token', enrollmentSourceId }) },
    sendText,
    async workerRequest(path, data) {
      if (path === '/personal/inbound') {
        input.push(data.message);
        return inbound?.() ?? Response.json({ ok: true, id: eventId }, { status: 202 });
      }
      if (path === '/personal/replies/claim') return Response.json({ eventId, claimId, sourceId, text: '合成回复' });
      if (path === '/personal/replies/check') return new Response(null, { status: 204 });
      assert.equal(path, '/personal/replies/result');
      reports.push(data);
      return Response.json({ ok: true });
    },
  });
  return { adapter, input, reports, eventId, claimId };
}

test('numeric iLink quote IDs round-trip losslessly and malformed quote IDs do not discard the owner update', async () => {
  const numeric = '{"svr_id":' + quotedId + ',"message_item":{"type":1,"msg_id":' + quotedId + '}}';
  const malformed = '{"svr_id":18446744073709551616,"message_id":"bad-id"}';
  const json = entry => JSON.stringify(entry).replace('"quote-fixture"', numeric).replace('"bad-quote-fixture"', malformed);
  const body = '{"ret":0,"msgs":[' + json(message('quote-fixture')) + ',' + json(message('bad-quote-fixture', '451')) + ']}';
  const client = createIlinkUpdateClient({ request: async () => new Response(body) });
  const { messages } = await client.read({ botToken: 'fixture-token' });
  const { adapter, input } = fixture();
  assert.equal((await adapter.acceptInbound(messages[0])).ok, true);
  assert.deepEqual(input[0].item_list[0].ref_msg, { svr_id: quotedId, message_item: { type: 1, msg_id: quotedId } });
  assert.equal((await adapter.acceptInbound(messages[1])).ok, true);
  assert.deepEqual(input[1].item_list[0].ref_msg, {});

  const invalidPrimary = createIlinkUpdateClient({
    request: async () => new Response(body.replace('"message_id":"' + sourceId + '"', '"message_id":18446744073709551616')),
  });
  await assert.rejects(invalidPrimary.read({ botToken: 'fixture-token' }), { message: 'updates_unavailable' });
});

test('unsupported quotes keep the outer text but an enrollment ID or challenge still rejects it', async () => {
  const { adapter, input } = fixture();
  const media = { message_item: { type: 2, image_item: { url: 'https://test.invalid/' } } };
  assert.equal((await adapter.acceptInbound(message(media))).ok, true);
  assert.deepEqual(input[0].item_list, [{ type: 1, text_item: message().item_list[0].text_item, ref_msg: {} }]);
  assert.deepEqual(await adapter.acceptInbound(message({ ...media, svr_id: enrollmentSourceId }, '452')),
    { ok: false, code: 'source_rejected' });
  assert.deepEqual(await adapter.acceptInbound(message({ message_item: { type: 1, text_item: { text: '点桥配对 fixture' } } }, '453')),
    { ok: false, code: 'source_rejected' });
  assert.equal(input.length, 1);
});

test('known quoted-request declines leave unrelated intake errors visible', async () => {
  const response = error => Response.json({ error }, { status: 409 });
  const quote = { svr_id: quotedId };
  for (const error of ['quote_unavailable', 'quote_project_conflict', 'manual_trigger_required', 'payload_too_large']) {
    const { adapter } = fixture({ inbound: () => response(error) });
    assert.deepEqual(await adapter.acceptInbound(message(quote)), { ok: false, code: 'source_rejected' });
    assert.deepEqual(await adapter.acceptInbound(message(undefined, '454')), { ok: false, code: 'intake_rejected' });
  }
  const { adapter } = fixture({ inbound: () => response('not_ready') });
  assert.deepEqual(await adapter.acceptInbound(message(quote)), { ok: false, code: 'intake_rejected' });
});

test('a valid native ID-only acceptance reaches the Worker reply cache report', async () => {
  for (const result of [{ message_id: quotedId }, {}, { message_id: sourceId }]) {
    const { adapter, reports, eventId, claimId } = fixture({ sendText: async () => result });
    assert.equal((await adapter.acceptInbound(message())).ok, true);
    await adapter.replyOnce();
    const expected = result.message_id === quotedId ? { outcome: 'submitted', replyId: quotedId } :
      result.message_id === undefined ? { outcome: 'submitted' } : { outcome: 'unknown' };
    assert.deepEqual(reports, [{ eventId, claimId, ...expected }]);
  }
});
