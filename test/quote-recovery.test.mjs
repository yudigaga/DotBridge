import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import test from 'node:test';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

test('bound auto text can reply with or without a usable quote', { timeout: 45_000 }, async t => {
  const traces = [];
  const log = console.info.bind(console);
  t.mock.method(console, 'info', line => {
    if (typeof line === 'string' && line.startsWith('{"component":"dotbridge.personal_inbound"')) {
      traces.push(JSON.parse(line));
    } else log(line);
  });
  const fixture = await setupEventAuthorizationFixture(t, { enableOwnerFileIntent: true, selectedResultDelivery: {
    mcpOnly: true,
    stage: () => assert.fail('an unresolved quote must not stage a file'),
    beginUpload: () => assert.fail('an unresolved quote must not create an upload'),
    reserveResult: () => assert.fail('an unresolved quote must not reserve an attachment'),
    submitResult: () => assert.fail('an unresolved quote must not send an attachment'),
  } });
  const rpc = async (name, args) => (await fixture.rpc('tools/call', { name, arguments: args })).result;
  const adapter = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;

  async function finishReply(eventId, text, replyId) {
    assert.equal((await rpc('queue_personal_reply', { eventId, text })).structuredContent.outcome, 'reply_queued');
    await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
    const claim = await fixture.request('/personal/replies/claim', jsonPost({}, adapter));
    assert.equal(claim.status, 200);
    const scope = { eventId, claimId: (await claim.json()).claimId };
    assert.equal((await fixture.request('/personal/replies/check', jsonPost(scope, adapter))).status, 204);
    const result = { ...scope, outcome: 'submitted', ...(replyId === undefined ? {} : { replyId }) };
    assert.equal((await fixture.request('/personal/replies/result', jsonPost(result, adapter))).status, 200);
  }

  const original = await fixture.accept('说明当前项目权限');
  await fixture.acknowledge(original);
  await finishReply(original, '现在只可以查看指定项目。');

  const replyText = '我希望微信有这个权限';
  const missing = { svr_id: '101021' };
  const first = await fixture.accept(replyText, { reference: missing });
  assert.deepEqual((await fixture.acknowledge(first)).data, { eventId: first, text: replyText, quote: null });
  const explanation = '我暂时无法取得引用原文。';
  await finishReply(first, explanation, '101022');

  const context = await fixture.accept('请解释上一句', { reference: { svr_id: '101022' } });
  assert.deepEqual((await fixture.acknowledge(context)).data, {
    eventId: context, text: '请解释上一句', quote: explanation,
  });
  await finishReply(context, '引用原文'.repeat(150), '101023');

  const fileText = '把引用里的文件发给我';
  const marker = await fixture.accept(fileText, { reference: {} });
  assert.deepEqual((await fixture.acknowledge(marker)).data, { eventId: marker, text: fileText, quote: null });
  const outerDigest = createHash('sha256').update(marker + '\n' + fileText).digest('hex');
  assert.equal((await rpc('reserve_personal_attachment_result', { eventId: marker, outerDigest })).isError, true);
  assert.equal((await rpc('begin_personal_attachment_upload', { eventId: marker, outerDigest,
    fileName: 'sample.zip', byteCount: 1, sha256: 'a'.repeat(64) })).isError, true);
  assert.equal((await rpc('submit_personal_attachment', { eventId: marker, outerDigest, sha256: 'a'.repeat(64) })).isError, true);
  assert.equal(await fixture.readAuthorization(marker), null);

  const overflow = await fixture.accept(replyText, { reference: { svr_id: '101023' } });
  assert.deepEqual((await fixture.acknowledge(overflow)).data, { eventId: overflow, text: replyText, quote: null });
  await until(() => traces.length === 3);
  assert.deepEqual(traces, [first, marker, overflow].map(eventId => ({ component: 'dotbridge.personal_inbound',
    trace: createHash('sha256').update('dotbridge:personal-receipt:v1\n' + eventId).digest('hex').slice(0, 16),
    outcome: 'quote_unavailable_text_accepted',
  })));

  async function expectRejection(text, reference, error) {
    const response = await fixture.inbound(fixture.input(text, { reference }));
    assert.equal(response.status, 409);
    assert.equal((await response.json()).error, error);
  }
  await expectRejection('#示例项目 构建给我', {}, 'quote_unavailable');
  await expectRejection('#fixture-project 发文件 release-103', {}, 'quote_unavailable');
  await expectRejection('长'.repeat(600), {}, 'payload_too_large');
  await expectRejection(replyText, { message_item: { type: 4 } }, 'unsupported_media');
  const ownerOps = fixture.peerEnvironment.DOTBRIDGE_PEER_OPS_KEY;
  assert.equal((await fixture.request('/personal/controls', jsonPost({ mode: 'manual', repliesEnabled: true }, ownerOps))).status, 200);
  await delay(15);
  await expectRejection('为什么被拦截', missing, 'quote_unavailable');
  await expectRejection(replyText, {}, 'manual_trigger_required');
});
