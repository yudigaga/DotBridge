import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { splitReply } from '../offline/ilink/reply-parts.js';
import { ownerPeerBinding } from '../wechat/scope.js';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

const checksum = '1f'.repeat(32);
const first = '结论\r\n' + '正常。'.repeat(153) + '\r\n\r\n';
const block = '\x60\x60\x60log\n' + ('line\n'.repeat(120)) + '\x60\x60\x60\n';
const second = block + 'SHA-256 ' + checksum + '\n🧑🏽‍💻';

test('reports preserve exact paragraphs, fenced code, table rows, identifiers and graphemes', () => {
  assert.deepEqual(splitReply(first + second), [first, second]);
  const row = '| Name | ' + '数据'.repeat(99) + ' |\n';
  const list = '1. ' + '说明'.repeat(150) + '\n';
  const text = list + row.repeat(5);
  assert.deepEqual(splitReply(text), [list + row, row + row, row + row]);
  for (const content of [
    '中'.repeat(522) + ' ' + checksum + ' 通过',
    'a'.repeat(1599) + '🧑🏽‍💻e\u0301\n' + '段'.repeat(1265),
    'K'.repeat(1800),
    'x'.repeat(1600) + '\n' + 'y'.repeat(1600) + '\r\n',
    ('x'.repeat(800) + '\n').repeat(7),
    '\x60\x60\x60\n' + ('状态\r\n'.repeat(600)) + '\x60\x60\x60',
  ]) {
    const parts = splitReply(content);
    assert.equal(parts.join(''), content);
    assert.ok(parts.length <= 8);
    assert.ok(parts.every(part => part.trim() && part.isWellFormed() && Buffer.byteLength(part) <= 1600));
    if (content.includes(checksum)) assert.ok(parts.some(p => p.includes(checksum)));
  }
});

test('partial or repeated IDs never generate an ambiguous segment map', async () => {
  for (const replies of [[{ ret: 0 }, { message_id: '42' }], [{ message_id: '42' }, { message_id: '42' }],
    [{ message_id: '42' }, {}]]) {
    const binding = ownerPeerBinding({ accountId: 'bot', botId: 'bot', senderId: 'owner' });
    const eventId = randomUUID(), claimId = randomUUID();
    const reports = [];
    const parts = [];
    const adapter = createIlinkAdapter({
      replyDiagnostic: row => { if (row.stage === 'reply_parts') parts.push(row); },
      credentialStore: { load: () => ({ binding, botToken: 'synthetic-token' }) },
      verifyDirect: () => ({ kind: 'live', chatType: 'direct', ...binding, message: {
        message_id: '1', from_user_id: 'owner', to_user_id: 'bot', message_type: 1,
        create_time_ms: Date.now(), context_token: 'synthetic-context', item_list: [{ type: 1, text_item: { text: '合成' } }],
      } }),
      sendText: () => replies.shift(),
      workerRequest(path, data) {
        if (path === '/personal/inbound') return Response.json({ ok: true, id: eventId }, { status: 202 });
        if (path === '/personal/replies/claim') return Response.json({ eventId, claimId, sourceId: '1', text: first + second });
        if (path === '/personal/replies/check') return new Response(null, { status: 204 });
        reports.push(data);
        return Response.json({ ok: true });
      },
    });
    const outcome = replies[1].message_id ? 'submitted' : 'unknown';
    const missing = !replies[0].message_id;
    assert.equal((await adapter.acceptInbound()).ok, true);
    assert.deepEqual(await adapter.replyOnce(), { outcome, reported: true });
    assert.deepEqual(parts.map(row=>row.outcome), outcome === 'submitted' ? [missing ? 'missing_id' : 'duplicate_id'] : []);
    assert.deepEqual(reports, [{ eventId, claimId, outcome }]);
    assert.equal(replies.length, 0);
  }
});

test('native ID-only references recover the selected segment across a local Worker restart', { timeout: 30_000 }, async t => {
  const f = await setupEventAuthorizationFixture(t);
  const key = f.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
  const { botId, scannerId: senderId, botToken } = f.pairing;
  const binding = ownerPeerBinding({ accountId: botId, botId, senderId });
  const ids = ['18000000000000000101', '18000000000000000102', '18000000000000000103'];
  const middle = '中'.repeat(532) + 'OK\n\n';
  assert.equal(Buffer.byteLength(middle), 1600);
  const sent = [], reports = [];
  const adapter = createIlinkAdapter({
    credentialStore: { load: () => ({ binding, botToken }) }, verifyDirect: event => event,
    workerRequest(path, data) {
      if (path === '/personal/replies/result') reports.push(data);
      return f.request(path, jsonPost(data, key));
    },
    sendText({ body }) {
      sent.push(body.msg.item_list[0].text_item.text);
      return { message_id: ids[sent.length - 1] };
    },
  });
  async function accept(text, id) {
    const input = f.input(text, id && { reference: { svr_id: id } });
    input.message.context_token = 'fixture-context';
    const { eventId } = await adapter.acceptInbound(input);
    assert.ok(eventId);
    const { data } = await f.acknowledge(eventId);
    await until(async () => (await (await f.eventStatus(eventId)).json()).eventState === 'accepted');
    return data;
  }
  const { eventId } = await accept('生成一份报告');
  const result = await f.rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId, text: first + middle + second } });
  assert.equal(result.result?.structuredContent?.outcome, 'reply_queued');
  assert.deepEqual(await adapter.replyOnce(), { outcome: 'submitted', reported: true });
  assert.deepEqual(sent, [first, middle, second]);
  assert.equal(reports.length, 1);
  assert.deepEqual(reports[0].replyParts, ids.map((replyId, index) => ({ replyId, length: sent[index].length })));
  assert.doesNotMatch(JSON.stringify(reports), /SHA-256|结论|line/);
  await f.restart();
  await f.arm();
  assert.equal((await accept('中间一段需要完整证据', ids[1])).quote, middle);
  assert.equal((await accept('解释这一项', ids[2])).quote, second);
  assert.equal((await accept('再说说第一部分', ids[0])).quote, first);
  assert.equal((await accept('未知引用', '277')).quote, null);
});
