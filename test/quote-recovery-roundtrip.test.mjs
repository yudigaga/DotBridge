import assert from 'node:assert/strict';
import test from 'node:test';
import { createIlinkAdapter } from '../offline/ilink/adapter.js';
import { createIlinkUpdateClient } from '../offline/ilink/update-client.js';
import { setupEventAuthorizationFixture } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

test('the bound Peer reads exact native quote IDs and still answers when a quote has no usable text',
  { timeout: 45_000 }, async t => {
    const fixture = await setupEventAuthorizationFixture(t);
    const adapterKey = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
    const { botId, scannerId: senderId, botToken } = fixture.pairing;
    const nativeId = '18446744073709551600';
    const sent = [];
    const adapter = createIlinkAdapter({
      verifyDirect: message => message,
      credentialStore: { load: () => ({ binding: { accountId: botId, botId, senderId, routeKind: 'owner-peer' }, botToken }) },
      workerRequest: (path, data) => fixture.request(path, jsonPost(data, adapterKey)),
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
      assert.deepEqual(await adapter.replyOnce(), { outcome: 'submitted', reported: true });
    }

    const event = await accept(incoming('请给我一个合成示例'));
    await fixture.acknowledge(event);
    const original = '这是一段可引用的合成回复。';
    await reply(event, original);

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
