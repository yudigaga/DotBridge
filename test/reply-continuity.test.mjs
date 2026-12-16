import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const direct = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
const owner = ownerPeerBinding(direct);
const acceptedAt = 1_800_000_000_000;

function fixture({ binding = owner, permitted = true, receiptDelay = 0, onSend = () => ({ ret: 0 }) } = {}) {
  let at = acceptedAt - receiptDelay;
  const eventId = randomUUID();
  const reports = [];
  const sent = [];
  let checked = 0;
  let received = 0;
  let claimedEventId = eventId;
  let claimDelay = 0;
  const adapter = createIlinkAdapter({
    now: () => at,
    verifyDirect: input => input,
    credentialStore: { load: () => ({ binding, botToken: 'fixture-secret' }) },
    async workerRequest(path, data) {
      if (path === '/personal/inbound') {
        received++;
        at += receiptDelay;
        return Response.json({ ok: true, id: eventId }, { status: 202 });
      }
      if (path === '/personal/replies/claim') {
        at += claimDelay;
        return Response.json({ eventId: claimedEventId, claimId: randomUUID(), sourceId: '1001', text: '任务已开始' });
      }
      if (path === '/personal/replies/check') {
        checked++;
        return new Response(null, { status: permitted ? 204 : 409 });
      }
      assert.equal(path, '/personal/replies/result');
      reports.push(data.outcome);
      return Response.json({ ok: true });
    },
    sendText({ body }) {
      sent.push(body.msg);
      return onSend();
    },
  });
  return {
    sent, reports, checked: () => checked, received: () => received,
    accept(age = 0) {
      return adapter.acceptInbound({ kind: 'live', chatType: 'direct', ...binding, message: {
        message_id: '1001', message_type: 1, from_user_id: binding.senderId, to_user_id: binding.botId,
        create_time_ms: at - age, context_token: 'fixture-context',
        item_list: [{ type: 1, text_item: { text: '执行合成任务' } }],
      } });
    },
    reply(elapsed, { delay = 0, mismatched = false } = {}) {
      at = acceptedAt + elapsed;
      claimDelay = delay;
      claimedEventId = mismatched ? randomUUID() : eventId;
      return adapter.replyOnce();
    },
  };
}

test('owner replies retain the accepted context at 122 seconds and through a claim near expiry', async () => {
  for (const [elapsed, delay, age] of [[122_000, 0, 0], [299_999, 0, 119_600], [299_999, 1_500, 0]]) {
    const f = fixture({ receiptDelay: age ? 500 : 0 });
    assert.equal((await f.accept(age)).ok, true);
    assert.deepEqual(await f.reply(elapsed, { delay }), { outcome: 'submitted', reported: true });
    assert.equal(f.checked(), 1);
    assert.equal(f.sent.length, 1);
    assert.equal(f.sent[0].to_user_id, owner.senderId);
    assert.equal(f.sent[0].context_token, 'fixture-context');
    assert.deepEqual(f.reports, ['submitted']);
    await f.reply(elapsed + delay + 1);
    assert.equal(f.sent.length, 1);
  }
});

test('old input, non-owner late reply, expired and mismatched claims have no usable original', async () => {
  const stale = fixture();
  assert.deepEqual(await stale.accept(120_000), { ok: false, code: 'source_rejected' });
  assert.equal(stale.received(), 0);
  const cases = [
    { elapsed: 300_000 },
    { elapsed: 299_999, delay: 15_001 },
    { elapsed: 122_000, mismatched: true },
    { elapsed: 122_000, binding: { ...direct, conversationId: 'fixture-chat' } },
  ];
  for (const entry of cases) {
    const f = fixture(entry);
    assert.equal((await f.accept()).ok, true);
    assert.deepEqual(await f.reply(entry.elapsed, entry), { outcome: 'failed', reported: true });
    assert.equal(f.checked(), 0);
    assert.equal(f.sent.length, 0);
  }
});

test('late replies require a live permit and preserve rejected or uncertain provider outcomes', async () => {
  const denied = fixture({ permitted: false });
  assert.equal((await denied.accept()).ok, true);
  assert.deepEqual(await denied.reply(122_000), { outcome: 'not_permitted', reported: false });
  assert.equal(denied.checked(), 1);
  assert.equal(denied.sent.length, 0);
  for (const [outcome, onSend] of [['failed', () => ({ ret: -14 })], ['unknown', () => { throw new Error('lost response'); }]]) {
    const f = fixture({ onSend });
    assert.equal((await f.accept()).ok, true);
    assert.deepEqual(await f.reply(122_000), { outcome, reported: true });
    assert.deepEqual(f.reports, [outcome]);
    await f.reply(122_001);
    assert.equal(f.sent.length, 1);
  }
});
