import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { runPeerTrial } from '../offline/ilink/peer-run.js';
import { proactivePollDelay } from '../offline/ilink/proactive-dispatch.mjs';

const empty = () => new Response(null, { status: 204 });

test('the relay drains ready events immediately, makes one short follow-up on a miss and backs off on 429', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
  syncBuiltinESMExports();
  t.after(() => { t.mock.timers.reset(); syncBuiltinESMExports(); });
  const { runPersonalRelay } = await import('../relay/personal-run.js');
  const origin = 'https://fixture.test';
  const stop = new AbortController();
  const times = [];
  const base = Date.now();
  let sent = 0;
  const relay = runPersonalRelay({
    enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin: 'https://callback.test',
    relayToken: 'a'.repeat(42) + 'A', signal: stop.signal,
    makeSender: ({ beforeWrite }) => async (job, signal) => {
      assert.ok(await beforeWrite(job, signal));
      sent++;
      return { status: 204 };
    },
    async fetcher(url) {
      if (!url.endsWith('/claim')) return empty();
      times.push(Date.now() - base);
      if (times.length <= 2 || times.length === 5) return Response.json({
        id: randomUUID(), claimId: randomUUID(), expiresAt: Date.now() + 8_000,
        kind: 'event', headers: {}, url: 'https://callback.test', body: 'fixture',
      });
      if (times.length === 6) return new Response(null, { status: 429 });
      return empty();
    },
  });
  try {
    for (const ms of [0, 400, 2_500, 4_000, 2_500]) {
      t.mock.timers.tick(ms);
      await setImmediate();
    }
    assert.deepEqual(times, [0, 0, 0, 400, 2_900, 2_900, 6_900, 9_400]);
    assert.equal(sent, 3);
  } finally {
    stop.abort();
    await relay;
  }
});

test('the peer shortens only the poll after a submitted and recorded reply', async () => {
  const stop = new AbortController();
  const eventId = randomUUID();
  const sourceId = '1234';
  const waits = [];
  let polled = false;
  let claims = 0;
  let sent = 0;
  const run = await runPeerTrial({
    qrBinding: { botId: 'bot', scannerId: 'owner', botToken: 'fixture-token' },
    personalDmConfirmed: true, expiresAt: Date.now() + 10_000, signal: stop.signal,
    readControls: async () => ({ mode: 'auto', repliesEnabled: true }), pauseWorker: async () => true,
    async readUpdates({ signal }) {
      if (polled) return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
      polled = true;
      return { cursor: 'done', messages: [{ message_id: sourceId, message_type: 1, from_user_id: 'owner', to_user_id: 'bot',
        context_token: 'fixture-context', create_time_ms: Date.now() + 1, item_list: [{ type: 1, text_item: { text: '测试' } }] }] };
    },
    async workerRequest(path) {
      if (path === '/personal/inbound') return Response.json({ ok: true, id: eventId }, { status: 202 });
      if (path.endsWith('/claim')) return claims++ ? empty() : Response.json({ eventId, claimId: randomUUID(), sourceId, text: '回复' });
      if (path.endsWith('/check')) return empty();
      return Response.json({ ok: true });
    },
    async sendText() { sent++; return { ret: 0 }; },
    async pause(ms) {
      waits.push(ms);
      await setImmediate();
      if (waits.length === 3) stop.abort();
    },
  });
  assert.equal(run.outcome, 'stopped');
  assert.equal(sent, 1);
  assert.deepEqual(waits, [1_500, 500, 1_500]);
});

test('the proactive dispatcher retains its idle and unavailable backoffs except after confirmed submission', () => {
  assert.equal(proactivePollDelay({ outcome: 'submitted', reported: true }), 500);
  assert.equal(proactivePollDelay({ outcome: 'submitted', reported: false }), 3_000);
  for (const outcome of ['idle', 'cancelled', 'rejected', 'pending_confirmation']) {
    assert.equal(proactivePollDelay({ outcome, reported: true }), 3_000);
  }
  for (const outcome of ['claim_unavailable', 'context_unavailable']) {
    assert.equal(proactivePollDelay({ outcome }), 10_000);
  }
});
