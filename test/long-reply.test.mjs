import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { setImmediate, setTimeout } from 'node:timers/promises';

import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { createOneShotSender } from '../offline/ilink/once-adapter.js';
import { runPeerCli } from '../offline/ilink/peer-run.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const botId = 'fixture-bot';
const senderId = 'fixture-owner';
const sourceId = '1234';
const contextToken = 'fixture-context';
const peerBinding = ownerPeerBinding({ accountId: botId, botId, senderId });
const longText = 'a'.repeat(1599) + '👩🏽‍💻e\u0301\n' + '段'.repeat(1400);

async function fixture({
  text = longText, binding = peerBinding, allowSend = true, claimDelayMs = 0,
  eventId = randomUUID(), ready = true,
  onSend = async () => ({ ret: 0, message_id: '5678' }),
} = {}) {
  let now = 1_800_000_000_000;
  const claimId = randomUUID();
  const inbound = {
    kind: 'live', chatType: 'direct', ...binding,
    message: {
      message_id: sourceId, from_user_id: senderId, to_user_id: botId, message_type: 1,
      create_time_ms: now, context_token: contextToken,
      item_list: [{ type: 1, text_item: { text: '合成入站' } }],
    },
  };
  const calls = [];
  const attempts = [];
  const reports = [];
  let permits = 0;
  let isolationChecks = 0;
  const advance = (elapsed) => { now += elapsed; };
  const adapter = createIlinkAdapter({
    now: () => now,
    verifyDirect: () => inbound,
    credentialStore: { load: () => ({ binding, botToken: 'fixture-bot-token' }) },
    async workerRequest(path, data) {
      calls.push(path);
      if (path === '/personal/inbound') return Response.json({ ok: true, id: eventId }, { status: 202 });
      if (path === '/personal/replies/claim') {
        advance(claimDelayMs);
        return Response.json({ eventId, claimId, sourceId, text });
      }
      if (path === '/personal/replies/check') {
        permits++;
        return new Response(null, { status: allowSend && permits === 1 ? 204 : 409 });
      }
      assert.equal(path, '/personal/replies/result');
      reports.push(data);
      return Response.json({ ok: true });
    },
    async sendText(data) {
      attempts.push(data);
      return onSend(attempts.length, advance, data);
    },
    verifyUnknownReplyIsolation() { isolationChecks++; return ready; },
  });
  assert.deepEqual(await adapter.acceptInbound({}), { ok: true, eventId });
  return { adapter, eventId, claimId, attempts, calls, reports, isolationChecks: () => isolationChecks };
}

test('owner reply over the old claim limit is sent serially in Unicode-safe segments under one permit', async () => {
  let pending = 0;
  const f = await fixture({
    async onSend() {
      assert.equal(++pending, 1);
      await setImmediate();
      pending--;
      return { ret: 0, message_id: '5678' };
    },
  });
  assert.ok(Buffer.byteLength(JSON.stringify(longText)) > 4096);
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'submitted', reported: true });
  const messages = f.attempts.map(({ body }) => body.msg);
  const parts = messages.map(({ item_list }) => item_list[0].text_item.text);
  assert.ok(parts.length > 2);
  assert.equal(parts.join(''), longText);
  assert.equal(parts[0], 'a'.repeat(1599));
  assert.ok(parts[1].startsWith('👩🏽‍💻e\u0301\n'));
  assert.ok(parts.every((part) => Buffer.byteLength(part) <= 1600));
  assert.ok(messages.every((msg) => msg.to_user_id === senderId && msg.context_token === contextToken));
  assert.equal(new Set(messages.map((msg) => msg.client_id)).size, messages.length);
  assert.equal(f.calls.filter((path) => path === '/personal/replies/check').length, 1);
  assert.deepEqual(f.reports, [{ eventId: f.eventId, claimId: f.claimId, outcome: 'submitted' }]);
});

test('even the largest allowed owner reply preserves the complete text', async () => {
  const text = 'x'.repeat(6398);
  const f = await fixture({ text });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'submitted', reported: true });
  assert.deepEqual(f.attempts.map(({ body }) => body.msg.item_list[0].text_item.text.length), [1600, 1600, 1600, 1598]);
});

test('multipart client IDs are distinct by segment and stable for the event across claims', async () => {
  const eventId = randomUUID();
  const first = await fixture({ eventId });
  const second = await fixture({ eventId });
  const other = await fixture();
  for (const f of [first, second, other]) {
    assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'submitted', reported: true });
  }
  const ids = (f) => f.attempts.map(({ body }) => body.msg.client_id);
  assert.ok(ids(first).every((id) => /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u.test(id)));
  assert.notEqual(first.claimId, second.claimId);
  assert.deepEqual(ids(first), ids(second));
  assert.ok(ids(other).every((id) => !ids(first).includes(id)));
});

test('one grapheme larger than the segment cap is split at code point boundaries', async () => {
  const text = '😀' + '\u0301'.repeat(1000);
  const f = await fixture({ text });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'submitted', reported: true });
  const parts = f.attempts.map(({ body }) => body.msg.item_list[0].text_item.text);
  assert.equal(parts.join(''), text);
  assert.ok(parts.every((part) => part.isWellFormed() && Buffer.byteLength(part) <= 1600));
});

test('the owner reply size limit still covers serialized text, and an unowned route remains single-send', async () => {
  const oversized = await fixture({ text: '"'.repeat(3200) });
  assert.deepEqual(await oversized.adapter.replyOnce(), { outcome: 'invalid_claim', reported: false });
  assert.equal(oversized.attempts.length, 0);
  assert.ok(!oversized.calls.includes('/personal/replies/check'));

  const legacy = await fixture({
    text: '界'.repeat(600), binding: { accountId: botId, botId, senderId, conversationId: 'legacy-route' },
  });
  assert.deepEqual(await legacy.adapter.replyOnce(), { outcome: 'invalid_claim', reported: false });
  assert.equal(legacy.attempts.length, 0);
});

test('a single reply still retains its confirmed native reply ID', async () => {
  const f = await fixture({ text: '单条原样回复' });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'submitted', reported: true });
  assert.equal(f.attempts.length, 1);
  assert.equal(f.attempts[0].body.msg.item_list[0].text_item.text, '单条原样回复');
  assert.deepEqual(f.reports, [{ eventId: f.eventId, claimId: f.claimId, outcome: 'submitted', replyId: '5678' }]);
});

for (const [providerResponse, outcome] of [[{ ret: -14 }, 'failed'], [{ metadata: {} }, 'unknown'], [{}, 'unknown']]) {
  test(`a ${outcome} middle segment (${JSON.stringify(providerResponse)}) stops the reply and no part is retried`, async () => {
    const f = await fixture({ onSend: (number) => number === 2 ? providerResponse : { ret: 0 } });
    assert.deepEqual(await f.adapter.replyOnce(), { outcome, reported: true });
    assert.equal(f.attempts.length, 2);
    assert.deepEqual(f.reports, [{ eventId: f.eventId, claimId: f.claimId, outcome }]);
    assert.equal(f.isolationChecks(), 0);
    assert.deepEqual(await f.adapter.acceptInbound({}), { ok: false, code: 'duplicate' });
    await f.adapter.replyOnce();
    assert.equal(f.attempts.length, 2);
    assert.equal(f.calls.filter((path) => path === '/personal/replies/check').length, 1);
  });
}

test('a missing response body and a failed readiness check cannot release an empty acknowledgement', async () => {
  const sender = createOneShotSender({ request: async () => new Response(null, { status: 204 }) });
  const noBody = await fixture({ text: '单段', onSend: (_index, _advance, data) => sender(data) });
  assert.deepEqual(await noBody.adapter.replyOnce(), { outcome: 'unknown', reported: true });
  assert.equal(noBody.isolationChecks(), 0);
  assert.equal(noBody.reports[0].outcome, 'unknown');

  const unavailable = await fixture({ text: '单段', ready: false, onSend: () => ({}) });
  assert.deepEqual(await unavailable.adapter.replyOnce(), { outcome: 'unknown', reported: false });
  assert.equal(unavailable.isolationChecks(), 1);
  assert.equal(unavailable.attempts.length, 1);
  assert.deepEqual(unavailable.reports, []);
});

test('a multipart reply does not start a new segment after the claim lease expires', async () => {
  const f = await fixture({ onSend: (_number, advance) => { advance(15_000); return { ret: 0 }; } });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'failed', reported: true });
  assert.equal(f.attempts.length, 1);
  assert.equal(f.reports[0].outcome, 'failed');
  assert.ok(f.attempts[0].signal instanceof AbortSignal);
});

test('an in-flight segment shares the overall send budget and aborts the rest as unknown', async () => {
  const f = await fixture({
    claimDelayMs: 13_950,
    async onSend(_number, _advance, { signal }) {
      await setTimeout(80);
      assert.ok(signal.aborted);
      throw signal.reason;
    },
  });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'unknown', reported: true });
  assert.equal(f.attempts.length, 1);
  assert.deepEqual(f.reports, [{ eventId: f.eventId, claimId: f.claimId, outcome: 'unknown' }]);
  assert.equal(f.isolationChecks(), 0);
});

test('a denied permit does not start any delivery segment', async () => {
  const f = await fixture({ allowSend: false });
  assert.deepEqual(await f.adapter.replyOnce(), { outcome: 'not_permitted', reported: false });
  assert.equal(f.attempts.length, 0);
  assert.deepEqual(f.reports, []);
});

test('the service Peer passes the overall deadline through to the provider transport', { timeout: 3000 }, async () => {
  const origin = 'https://dotbridge.test';
  const eventId = randomUUID();
  const claimId = randomUUID();
  const bindingFingerprint = createHash('sha256').update(JSON.stringify(peerBinding)).digest('hex');
  const reports = [];
  const attempts = [];
  let now = 1_800_000_000_000;
  let polled = false;
  let paused = false;
  const status = () => ({ mode: paused ? 'off' : 'auto', repliesEnabled: !paused });
  const request = async (url, init) => {
    if (url.origin === 'https://ilinkai.weixin.qq.com') {
      if (url.pathname === '/ilink/bot/getupdates') {
        if (polled) return Response.json({ ret: 0, msgs: [] });
        polled = true;
        return Response.json({ ret: 0, get_updates_buf: 'fixture-cursor', msgs: [{
          message_id: sourceId, from_user_id: senderId, to_user_id: botId, message_type: 1,
          create_time_ms: ++now, context_token: contextToken,
          item_list: [{ type: 1, text_item: { text: '合成入站' } }],
        }] });
      }
      assert.equal(url.pathname, '/ilink/bot/sendmessage');
      attempts.push(JSON.parse(init.body).msg);
      await setTimeout(200);
      init.signal.throwIfAborted();
      return Response.json({ ret: 0 });
    }
    assert.equal(url.origin, origin);
    switch (url.pathname) {
      case '/personal/peer-readiness':
        return Response.json({ ...status(), bindingFingerprint, subscription: { id: 'sub_' + 'f'.repeat(64), expiresAt: now + 60_000 } });
      case '/personal/controls':
        if (init.method === 'POST') paused = true;
        return Response.json(status());
      case '/personal/inbound':
        return Response.json({ ok: true, id: eventId }, { status: 202 });
      case '/personal/replies/claim':
        now += 13_950;
        return Response.json({ eventId, claimId, sourceId, text: 'a'.repeat(2000) });
      case '/personal/replies/check':
        return new Response(null, { status: 204 });
      case '/personal/replies/result':
        reports.push(JSON.parse(init.body));
        return Response.json({ ok: true });
      default:
        assert.fail('unexpected fixture route');
    }
  };
  const stop = new AbortController();
  const code = await runPeerCli({
    args: ['service'], request, now: () => now, signal: stop.signal,
    environment: {
      DOTBRIDGE_PUBLIC_ORIGIN: origin, DOTBRIDGE_PEER_ORIGIN: origin, DOTBRIDGE_PEER_DM_CONFIRMED: '1',
      DOTBRIDGE_PEER_ADAPTER_KEY: 'a'.repeat(43), DOTBRIDGE_PEER_OPS_KEY: 'b'.repeat(43),
    },
    openStore: async () => ({ load: async () => ({ scannerId: senderId, botId, botToken: 'fixture-bot-token' }) }),
    openPollState: async () => ({ load: async () => ({ cursor: '', cooldownUntil: 0 }), save: async () => {} }),
    emit(row) { if (row.stage === 'reply' && row.outcome === 'submitted') stop.abort(); },
    pause: (ms, value, options) => setTimeout(Math.min(ms, 5), value, options),
  });
  assert.equal(code, 1);
  assert.equal(attempts.length, 1);
  assert.deepEqual(reports, [{ eventId, claimId, outcome: 'unknown' }]);
});
