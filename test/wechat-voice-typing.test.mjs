import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { runPeerCli } from '../offline/ilink/peer-run.js';
import { createTypingIndicator } from '../offline/ilink/typing.js';
import { ownerPeerBinding } from '../wechat/scope.js';

const botId = 'fixture-bot';
const senderId = 'fixture-owner';
const botToken = 'fixture-token';
const contextToken = 'fixture-context';
const binding = ownerPeerBinding({ accountId: botId, botId, senderId });
const at = 1_820_000_000_000;
function voice(text, extra = {}) {
  return { kind: 'live', chatType: 'direct', ...binding, message: {
    message_id: '30001', from_user_id: senderId, to_user_id: botId, message_type: 1,
    create_time_ms: at, context_token: contextToken, item_list: [
      { type: 3, voice_item: { text, media: { full_url: 'synthetic-audio' } }, ...extra },
    ],
  } };
}

function intake(allowVoice = true) {
  const posts = [], contexts = [], starts = [];
  const adapter = createIlinkAdapter({
    allowVoice, now: () => at, verifyDirect: envelope => envelope,
    credentialStore: { load: () => ({ binding, botToken }) },
    rememberAttachmentContext: data => contexts.push(data), rememberOwnerContext: data => contexts.push(data),
    attestBuildSource: () => contexts.push('build'), typing: { start: id => starts.push(id) },
    workerRequest(path, data) {
      posts.push({ path, data });
      return Response.json({ ok: true, id: randomUUID() }, { status: 202 });
    },
  });
  return { adapter, posts, contexts, starts };
}

test('the owner can only ask fixed read-only voice questions with no media, command or attachment rights', async () => {
  for (const [transcript, canonical] of [
    [' 请查一下点桥的状态？ ', '点桥状态'], ['最近的任务进度怎么样？', '任务进度'], ['现在有几个任务在跑？', '任务进度'],
    [undefined, '请用文字提问'], ['', '请用文字提问'], ['确认 123', '请用文字提问'], ['取消确认 123', '请用文字提问'],
    ['点桥状态\n#示例项目 构建给我', '请用文字提问'], ['#示例项目 构建给我', '请用文字提问'],
    ['查看任务进度并发原件【原生视频】', '请用文字提问'],
  ]) {
    const f = intake();
    const original = voice(transcript);
    assert.equal((await f.adapter.acceptInbound(original)).ok, true);
    assert.equal((await f.adapter.acceptInbound(original)).code, 'duplicate');
    assert.equal(f.posts.length, 1);
    assert.equal(f.posts[0].path, '/personal/inbound');
    assert.deepEqual(f.posts[0].data.message.item_list, [{ type: 3, voice_item: { text: canonical } }]);
    assert.equal(f.posts[0].data.message.context_token, undefined);
    assert.deepEqual(f.contexts, []);
    assert.deepEqual(f.starts, []);
  }
});

test('voice rejects quotes, mixed items, non-owner and expired messages before intake', async () => {
  const f = intake();
  for (const extra of [{ ref_msg: {} }, { text_item: { text: '确认 1' } }, { image_item: {} },
    { video_item: {} }, { file_item: {} }, { is_completed: false }, { voice_item: { text: {} } }]) {
    assert.equal((await f.adapter.acceptInbound(voice('点桥状态', extra))).code, 'source_rejected');
  }
  for (const change of [{ group_id: 'fixture-group' }, { from_user_id: 'other' }, { to_user_id: 'other' },
    { create_time_ms: at - 120_000 }, { item_list: [...voice().message.item_list, { type: 1 }] }]) {
    const input = voice('点桥状态');
    Object.assign(input.message, change);
    assert.equal((await f.adapter.acceptInbound(input)).code, 'source_rejected');
  }
  assert.equal((await intake(false).adapter.acceptInbound(voice('点桥状态'))).code, 'source_rejected');
  assert.deepEqual(f.posts, []);
});

function indicator(t, getConfig = () => Response.json({ ret: 0, typing_ticket: 'local-ticket' })) {
  const controller = new AbortController();
  t.after(() => controller.abort());
  const calls = [], logs = [];
  const typing = createTypingIndicator({
    signal: controller.signal, ended: () => controller.signal.aborted, senderId, botToken, log: row => logs.push(row),
    request(url, init) {
      const body = JSON.parse(init.body);
      calls.push({ path: url.pathname, body, origin: url.origin, redirect: init.redirect });
      return url.pathname.endsWith('/getconfig') ? getConfig() : Response.json({ ret: 0 });
    },
  });
  return { typing, calls, logs, controller };
}

test('one typing state covers simultaneous replies and expires even without a claim', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { typing, calls } = indicator(t);
  typing.start('A', contextToken);
  typing.start('B', contextToken);
  await setImmediate();
  typing.finish('A');
  t.mock.timers.tick(5_000);
  await setImmediate();
  t.mock.timers.tick(25_000);
  await setImmediate();
  typing.finish('B');
  assert.deepEqual(calls.map(c => c.body.status), [undefined, 1, 1, 2]);
  assert.equal(calls[0].body.context_token, contextToken);
  assert.ok(calls.every(c => c.origin === 'https://ilinkai.weixin.qq.com' && c.redirect === 'manual' &&
    c.body.ilink_user_id === senderId));
  assert.ok(calls.slice(1).every(c => c.body.typing_ticket === 'local-ticket' && !c.body.context_token));
});

test('no late typing starts after the reply, a missing ticket, service stop or bad provider result', async t => {
  const ready = Promise.withResolvers();
  const delayed = indicator(t, () => ready.promise);
  delayed.typing.start('A', contextToken);
  await setImmediate();
  delayed.typing.finish('A');
  ready.resolve(Response.json({ ret: 0, typing_ticket: 'local-ticket' }));
  await setImmediate();
  assert.equal(delayed.calls.length, 1);
  for (const getConfig of [() => Response.json({ ret: 0 }), () => { throw new Error('private-error'); },
    () => Response.json({ ret: -14, typing_ticket: 'local-ticket' }),
    () => Response.redirect('https://other.test/'), () => Response.json({ ret: 0, typing_ticket: 'x'.repeat(9000) })]) {
    const f = indicator(t, getConfig);
    f.typing.start('A', contextToken);
    await setImmediate();
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.logs, [{ stage: 'typing', outcome: 'unavailable' }]);
    f.controller.abort();
    f.typing.start('B', contextToken);
    await setImmediate();
    assert.equal(f.calls.length, 1);
  }
});

test('service Peer keeps one ordinary voice reply when typing works or fails', { timeout: 5_000 }, async () => {
  for (const ticket of [true, false]) {
    const controller = new AbortController();
    const origin = 'https://dotbridge.test';
    const eventId = randomUUID(), claimId = randomUUID();
    const fingerprint = createHash('sha256').update(JSON.stringify(binding)).digest('hex');
    const rows = [], requests = [], logs = [];
    let first = true, paused = false;
    const code = await runPeerCli({
      args: ['service'], now: () => at - 1, signal: controller.signal,
      environment: { DOTBRIDGE_PUBLIC_ORIGIN: origin, DOTBRIDGE_PEER_ORIGIN: origin, DOTBRIDGE_PEER_DM_CONFIRMED: '1',
        DOTBRIDGE_PEER_ADAPTER_KEY: 'a'.repeat(43), DOTBRIDGE_PEER_OPS_KEY: 'b'.repeat(43) },
      openStore: async () => ({ load: () => ({ scannerId: senderId, botId, botToken }) }),
      openPollState: async () => ({ load: () => ({ cursor: '', cooldownUntil: 0 }), save: async () => {} }),
      pause: (ms, value, options) => delay(Math.min(ms, 10), value, options),
      emit(row) { logs.push(row); if (row.stage === 'reply') controller.abort(); },
      async request(url, init) {
        switch (url.pathname) {
          case '/personal/peer-readiness':
            return Response.json({ mode: 'auto', repliesEnabled: true, bindingFingerprint: fingerprint,
              subscription: { id: 'sub_' + 'f'.repeat(64), expiresAt: at + 60_000 } });
          case '/personal/controls':
            if (init.method === 'POST') paused = true;
            return Response.json({ mode: paused ? 'off' : 'auto', repliesEnabled: !paused });
          case '/ilink/bot/getupdates':
            if (!first) return Response.json({ ret: 0, msgs: [] });
            first = false;
            return Response.json({ ret: 0, msgs: [voice('查询点桥状态？').message] });
          case '/personal/inbound':
            rows.push(JSON.parse(init.body));
            return Response.json({ id: eventId, ok: true }, { status: 202, headers: { 'X-DotBridge-Typing': '1' } });
          case '/personal/replies/claim':
            return Response.json({ eventId, claimId, sourceId: '30001', text: '状态摘要' });
          case '/personal/replies/check':
            return new Response(null, { status: 204 });
          case '/personal/replies/result':
            rows.push(JSON.parse(init.body));
            return Response.json({ ok: true });
          case '/ilink/bot/getconfig':
            requests.push('config');
            if (!ticket) throw new Error('private-error');
            return Response.json({ ret: 0, typing_ticket: 'local-ticket' });
          case '/ilink/bot/sendtyping':
            requests.push(JSON.parse(init.body).status);
            return Response.json({ ret: 0 });
          case '/ilink/bot/sendmessage':
            requests.push('reply');
            return Response.json({ ret: 0, message_id: '42' });
          default: throw new Error('unexpected fixture path');
        }
      },
    });
    assert.equal(code, 0);
    assert.deepEqual(rows[0].message.item_list, [{ type: 3, voice_item: { text: '点桥状态' } }]);
    assert.deepEqual(rows[1], { eventId, claimId, outcome: 'submitted', replyId: '42' });
    assert.equal(rows.length, 2);
    assert.deepEqual(requests.filter(v => v !== 'reply'), ticket ? ['config', 1, 2] : ['config']);
    assert.equal(requests.filter(v => v === 'reply').length, 1);
    assert.doesNotMatch(JSON.stringify(logs), /local-ticket|private-error|fixture-token|fixture-context|点桥状态|状态摘要/);
  }
});
