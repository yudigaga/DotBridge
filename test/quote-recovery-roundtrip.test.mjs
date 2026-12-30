import assert from 'node:assert/strict';
import test from 'node:test';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

test('empty acknowledgements do not clear the circuit for other isolated unknown results',
  { timeout: 45_000 }, async t => {
    const fixture = await setupEventAuthorizationFixture(t);
    const adapterKey = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
    const { botId, scannerId: senderId, botToken } = fixture.pairing;
    const binding = { accountId: botId, botId, senderId, routeKind: 'owner-peer' };
    let calls = 0;
    const adapter = createIlinkAdapter({
      verifyDirect: message => message, credentialStore: { load: () => ({ binding, botToken }) },
      workerRequest: (path, data) => fixture.request(path, jsonPost(data, adapterKey)),
      verifyUnknownReplyIsolation: () => true,
      sendText() { calls++; return calls === 2 ? {} : { metadata: {} }; },
    });
    for (let i = 1; i <= 4; i++) {
      const envelope = fixture.input('合成问题');
      envelope.message.context_token = 'fixture-context';
      const { eventId } = await adapter.acceptInbound(envelope);
      await fixture.acknowledge(eventId);
      const args = { eventId, text: '合成回复' };
      assert.equal((await fixture.rpc('tools/call', { name: 'queue_personal_reply', arguments: args }))
        .result.structuredContent.outcome, 'reply_queued');
      await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
      const result = await adapter.replyOnce();
      assert.equal(result.outcome, 'unknown');
      assert.equal(result.reported, true);
      assert.equal(i === 4 ? result.circuitOpen : result.isolated, true);
      assert.equal((await (await fixture.eventStatus(eventId)).json()).replyState, 'unknown');
      assert.equal((await adapter.replyOnce()).outcome, 'idle');
    }
    const controls = await fixture.request('/personal/controls', {
      headers: { Authorization: 'Bearer ' + fixture.peerEnvironment.DOTBRIDGE_PEER_OPS_KEY },
    });
    assert.equal((await controls.json()).mode, 'off');
    assert.equal(calls, 4);
  });

test('empty acknowledgement reports require an authenticated, active and spent reply permit', { timeout: 30_000 }, async t => {
  const fixture = await setupEventAuthorizationFixture(t);
  const adapterKey = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
  const post = (path, data, key = adapterKey) => fixture.request('/personal/replies/' + path, jsonPost(data, key));
  const eventId = await fixture.accept('合成问题');
  await fixture.acknowledge(eventId);
  const reply = await fixture.rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId, text: '合成回答' } });
  assert.equal(reply.result.structuredContent.outcome, 'reply_queued');
  await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
  const { claimId } = await (await post('claim', {})).json();
  const ref = { eventId, claimId };
  const result = { ...ref, outcome: 'isolated_empty_v3', reason: 'empty_object' };
  assert.equal((await post('result', result)).status, 409);
  assert.equal((await post('check', ref)).status, 204);
  assert.equal((await post('result', result, fixture.peerEnvironment.DOTBRIDGE_PEER_OPS_KEY)).status, 401);
  assert.equal((await post('result', { ...result, reason: 'network_error' })).status, 400);
  assert.equal((await post('result', { ...result, replyId: '123' })).status, 400);
  assert.equal((await post('result', { ...result, claimId: eventId })).status, 409);
  const reports = await Promise.all([post('result', result), post('result', result)]);
  assert.deepEqual(reports.map(r => r.status).sort(), [200, 409]);
  assert.equal((await (await fixture.eventStatus(eventId)).json()).replyState, 'unknown');
  assert.equal((await post('check', ref)).status, 409);
  assert.equal((await post('claim', {})).status, 204);
});

test('the bound Peer reads exact native quote IDs and still answers when a quote has no usable text',
  { timeout: 45_000 }, async t => {
    const fixture = await setupEventAuthorizationFixture(t);
    const adapterKey = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
    const { botId, scannerId: senderId, botToken } = fixture.pairing;
    const nativeId = '18446744073709551600';
    const sent = [];
    const diagnostics = [];
    const adapter = createIlinkAdapter({
      verifyDirect: message => message,
      credentialStore: { load: () => ({ binding: { accountId: botId, botId, senderId, routeKind: 'owner-peer' }, botToken }) },
      workerRequest: (path, data) => fixture.request(path, jsonPost(data, adapterKey)),
      replyDiagnostic: row => diagnostics.push(row),
      sendText({ body }) {
        sent.push(body.msg.item_list[0].text_item.text);
        return { message_id: sent.length === 1 ? nativeId : '117' };
      },
    });
    const incoming = (text, options) => {
      const envelope = fixture.input(text, options);
      envelope.message.context_token = 'fixture-context';
      return envelope;
    };
    async function accept(envelope) {
      const result = await adapter.acceptInbound(envelope);
      assert.equal(result.ok, true, result.code);
      return result.eventId;
    }
    async function reply(eventId, text) {
      const queued = await fixture.rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId, text } });
      assert.equal(queued.result?.structuredContent?.outcome, 'reply_queued');
      await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
      assert.deepEqual(await adapter.replyOnce(), { outcome: 'submitted', reported: true });
    }

    const event = await accept(incoming('请给我一个合成示例'));
    await fixture.acknowledge(event);
    const original = '这是一段可引用的合成回复。';
    await reply(event, original);
    assert.equal(diagnostics[0].receiptKind, 'native_id');
    assert.equal(diagnostics[0].outcome, 'submitted');
    assert.doesNotMatch(JSON.stringify(diagnostics), new RegExp(nativeId + '|' + original));

    const followup = incoming('我想继续了解这件事', { reference: { svr_id: nativeId } });
    const poll = createIlinkUpdateClient({ request: async () => new Response(
      JSON.stringify({ ret: 0, msgs: [followup.message] }).replace('"' + nativeId + '"', nativeId),
      { headers: { 'content-type': 'application/json' } }) });
    const result = await poll.read({ botToken });
    const quoted = await accept({ ...followup, message: result.messages[0] });
    assert.deepEqual((await fixture.acknowledge(quoted)).data, { eventId: quoted, text: '我想继续了解这件事', quote: original });
    await reply(quoted, '这条回复带上了已核实的引用。');

    const missing = await accept(incoming('这件事我还想继续了解', {
      reference: { message_item: { type: 2, image_item: { mid_size: 128 } } },
    }));
    assert.deepEqual((await fixture.acknowledge(missing)).data, { eventId: missing, text: '这件事我还想继续了解', quote: null });
    await reply(missing, '我可以先按这条正文回答。');
    assert.equal(sent.length, 3);
  });
