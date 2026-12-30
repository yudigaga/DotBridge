import assert from 'node:assert/strict';
import test from 'node:test';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { createOneShotSender } from '../offline/ilink/once-adapter.js';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { ownerPeerBinding } from '../wechat/scope.js';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

function reportParts() {
  const paragraphs = Array.from({ length: 15 }, (_, i) =>
    '【' + String(i + 1).padStart(2, '0') + '】' + '段'.repeat(82) + (i === 7 ? 'abcdef01'.repeat(8) : '') + '\n\n');
  return [paragraphs.slice(0, 6).join(''), paragraphs.slice(6, 12).join(''), paragraphs.slice(12).join('').trimEnd()];
}

test('signed owner callbacks resolve only the exact referenced native reply part', { timeout: 90_000 }, async t => {
  const realNow = Date.now.bind(Date);
  let offset = 0;
  t.mock.method(Date, 'now', () => realNow() + offset);
  const f = await setupEventAuthorizationFixture(t);
  const { botId, scannerId: senderId, botToken } = f.pairing;
  const binding = ownerPeerBinding({ accountId: botId, botId, senderId });
  const ids = ['18000000000000000101', '18000000000000000102', '18000000000000000103'];
  const expected = reportParts();
  const middle = expected[1];
  assert.equal(Buffer.byteLength(middle), 1600);
  const sent = [], reports = [], inputs = [], diagnostics = [];
  const adapter = createIlinkAdapter({
    replyDiagnostic: row => diagnostics.push(row),
    credentialStore: { load: () => ({ binding, botToken }) },
    verifyDirect: envelope => envelope,
    resolveAttachmentReference: async () => null,
    workerRequest(path, data) {
      if (path === '/personal/replies/result') reports.push(data);
      if (path === '/personal/inbound') inputs.push(data);
      return f.request(path, jsonPost(data, f.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY));
    },
    sendText: createOneShotSender({ request: async (_url, { body }) => {
      const { msg } = JSON.parse(body);
      sent.push(msg.item_list[0].text_item.text);
      return new Response('{"message_id":' + ids[sent.length - 1] + '}');
    } }),
  });

  async function receive(text, reference, from = senderId) {
    const envelope = f.input(text, { reference });
    envelope.senderId = from;
    envelope.message.from_user_id = from;
    envelope.message.context_token = 'fixture-context';
    const body = JSON.stringify({ ret: 0, msgs: [envelope.message] }, (key, value) =>
      ['message_id', 'svr_id', 'msg_id'].includes(key) && /^\d{16,20}$/u.test(value) ? JSON.rawJSON(value) : value);
    const poll = createIlinkUpdateClient({ request: async () => new Response(body) });
    const { messages } = await poll.read({ botToken });
    return adapter.acceptInbound({ ...envelope, message: messages[0] });
  }
  async function acknowledged(text, reference) {
    const incoming = await receive(text, reference);
    assert.equal(incoming.ok, true, incoming.code);
    const { data } = await f.acknowledge(incoming.eventId);
    await until(async () => (await (await f.eventStatus(incoming.eventId)).json()).eventState === 'accepted');
    assert.equal(data.text, text);
    return data;
  }

  const { eventId } = await acknowledged('请生成合成编号报告');
  const result = await f.rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId, text: expected.join('') } });
  assert.equal(result.result?.structuredContent?.outcome, 'reply_queued');
  assert.deepEqual(await adapter.replyOnce(), { outcome: 'submitted', reported: true });
  assert.deepEqual(sent, expected);
  assert.equal(reports.length, 1);
  assert.deepEqual(reports[0].replyParts, ids.map((replyId, index) => ({ replyId, length: expected[index].length })));
  assert.doesNotMatch(JSON.stringify(reports), /段|abcdef01/);
  const id = ids[1];
  const placeholder = { type: 0, msg_id: id, is_completed: true, button_item_list: [], at_bot_username_list: [] };
  const inline = text => ({ svr_id: id, message_item: { type: 1, msg_id: id, text_item: { text } } });
  const parts = diagnostics.filter(row => row.stage === 'reply_parts');
  assert.equal(parts.length, 1);
  assert.deepEqual([parts[0].total,parts[0].withId,parts[0].unique,parts[0].outcome],[3,3,3,'complete']);
  offset = 129_539;
  const count = inputs.length;
  assert.deepEqual(await receive('引用追问', { svr_id: id }, 'another-owner'), { ok: false, code: 'source_rejected' });
  assert.equal(inputs.length, count);

  const cases = [
    ['server ID', { svr_id: id }, middle],
    ['NONE with inert fields', { svr_id: id, message_item: placeholder }, middle],
    ['NONE with item ID only', { message_item: { type: 0, msg_id: id } }, middle],
    ['blank server ID and padded item ID', { svr_id: ' ', message_item: { type: 1, msg_id: ' ' + id + ' ' } }, middle],
    ['padded server ID', { svr_id: '\t' + id + ' ' }, middle],
    ['inline without trailing line breaks', inline(middle.trimEnd()), middle],
    ['untyped text with the exact ID', { svr_id: id, message_item: { msg_id:id, text_item:{ text:middle } } }, middle],
    ['a short prefix alone cannot authenticate a quote', inline(middle.slice(0,40)), null],
    ['different server and item IDs', { svr_id: id, message_item: { type: 1, msg_id: ids[0] } }, null],
    ['mismatching inline content', inline('确认 123'), null],
    ['NONE with extra payload', { svr_id: id, message_item: { ...placeholder, text_item: { text: '确认 123' } } }, null],
    ['unrecorded ID', { svr_id: '18000000000000000104' }, null],
  ];
  for (const [label, reference, wanted] of cases) {
    await t.test(label, async () => {
      const { quote } = await acknowledged('只看我这次引用的微信', reference);
      assert.ok(quote === wanted, label);
      assert.equal(inputs.at(-1).attachmentReference, undefined);
    });
  }
  offset = 301_000;
  const expired = await acknowledged('已过期的引用', { svr_id: id, message_item: placeholder });
  assert.equal(expired.quote, null);
  assert.equal(sent.length, 3);
  assert.ok(diagnostics.some(row => row.stage === 'reference_projection' && row.outcome === 'conflicting_ids'));
  assert.ok(diagnostics.some(row => row.stage === 'reference_projection' && row.type === 'none' && row.itemId));
  const records = JSON.stringify(diagnostics);
  assert.ok([...ids,botToken,'fixture-context','只看我这次引用','abcdef01'].every(v=>!records.includes(v)));
});
