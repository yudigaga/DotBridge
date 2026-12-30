import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import test from 'node:test';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';
import { jsonPost } from './fixtures/standalone-https.mjs';

const component = 'dotbridge.personal_receipt';
const method = 'record_personal_receipt';
const request = eventId => ({ name: method, arguments: { eventId } });
const denied = { isError: true, content: [{ type: 'text', text: 'Action unavailable for this event.' }] };

function traceFor(eventId) {
  return createHash('sha256').update('dotbridge:personal-receipt:v1\n' + eventId).digest('hex').slice(0, 16);
}

test('receipt diagnostics classify the real HTTPS MCP result privately', { timeout: 30_000 }, async t => {
  const realNow = Date.now.bind(Date);
  let offset = 0;
  t.mock.method(Date, 'now', () => realNow() + offset);
  const logs = [];
  const info = console.info.bind(console);
  t.mock.method(console, 'info', (...args) => {
    if (typeof args[0] === 'string' && args[0].startsWith(`{"component":"${component}"`)) {
      const row = JSON.parse(args[0]);
      if (row.outcome !== 'window_expired') logs.push(row);
    } else info(...args);
  });
  const fixture = await setupEventAuthorizationFixture(t);
  const wrongGrant = await fixture.otherAccess();
  const noReply = await fixture.otherAccess('personal:subscribe');
  const receipt = async (eventId, options) => (await fixture.rpc('tools/call', request(eventId), options)).result;

  fixture.holdDeliveries();
  const first = await fixture.accept('Private fixture message for an accepted receipt');
  await fixture.verifyDelivery(first);
  const queued = await fixture.accept('Private fixture message for a queued receipt');
  assert.equal((await (await fixture.eventStatus(queued)).json()).eventState, 'queued');
  assert.deepEqual(await receipt(queued), denied);
  await until(() => logs.length === 1);

  assert.deepEqual(await receipt(first, { token: wrongGrant }), denied);
  await until(() => logs.length === 2);
  assert.equal((await fixture.rpcResponse('tools/call', request(first), { token: noReply })).status, 403);
  assert.equal((await fixture.rpc('tools/call', request('not-a-uuid'))).error.code, -32602);

  const payload = { eventId: first, outcome: 'receipt_recorded' };
  const recorded = { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload };
  assert.deepEqual(await receipt(first), recorded);
  await until(() => logs.length === 3);
  assert.deepEqual(await receipt(first), recorded);

  fixture.releaseDelivery(first);
  await fixture.verifyDelivery(queued);
  fixture.releaseDelivery(queued);
  await until(async () => (await (await fixture.eventStatus(queued)).json()).eventState === 'accepted');
  offset = 301_000;
  assert.deepEqual(await receipt(queued), denied);
  await until(() => logs.length === 4);

  const missing = randomUUID();
  assert.deepEqual(await receipt(missing), denied);
  await until(() => logs.length === 5);

  assert.ok(logs.every(row => row.stage === 'receipt' && Number.isSafeInteger(row.at)));
  assert.deepEqual(logs.map(({ stage, at, ...row }) => row), [
    { component, trace: traceFor(queued), outcome: 'rejected', reason: 'event_not_delivered' },
    { component, trace: traceFor(first), outcome: 'rejected', reason: 'grant_mismatch' },
    { component, trace: traceFor(first), outcome: 'recorded', reason: 'receipt_recorded' },
    { component, trace: traceFor(queued), outcome: 'rejected', reason: 'event_expired' },
    { component, trace: traceFor(missing), outcome: 'rejected', reason: 'event_missing' },
  ]);
});

test('one task receipt queues one acknowledgement and waits for callback acceptance', { timeout: 30_000 }, async t => {
  const logs = [];
  const info = console.info.bind(console);
  t.mock.method(console, 'info', line => {
    if (typeof line === 'string' && line.startsWith('{"component":"dotbridge.personal_')) logs.push(JSON.parse(line));
    else info(line);
  });
  const fixture = await setupEventAuthorizationFixture(t);
  const tools = (await fixture.rpc('tools/list', {})).result.tools;
  const receiptTool = tools.find(tool => tool.name === method);
  assert.equal(receiptTool.inputSchema.properties.acknowledgeTask.const, true);
  assert.equal(receiptTool.annotations.readOnlyHint, false);
  const adapter = fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY;
  const post = (path, body = {}) => fixture.request('/personal/replies/' + path, jsonPost(body, adapter));
  const call = async (name, args, options) => (await fixture.rpc('tools/call', { name, arguments: args }, options)).result;
  fixture.holdDeliveries();
  const eventId = await fixture.accept('Private synthetic request for a long task');
  await fixture.verifyDelivery(eventId);
  const args = { eventId, acknowledgeTask: true };
  assert.deepEqual(await call(method, args, { token: await fixture.otherAccess() }), denied);
  const results = await Promise.all([call(method, args), call(method, args)]);
  assert.deepEqual(results.map(r => r.structuredContent.duplicate).sort(), [false, true]);
  assert.ok(results.every(r => r.structuredContent.replyState === 'queued'));
  assert.deepEqual(await call('queue_personal_reply', { eventId, text: 'Duplicate private response' }), denied);
  assert.equal((await post('claim')).status, 204);
  fixture.releaseDelivery(eventId);
  await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
  const claim = await (await post('claim')).json();
  assert.equal(claim.eventId, eventId);
  assert.equal(claim.text, '收到，正在核实你的请求。');
  const ref = { eventId, claimId: claim.claimId };
  assert.equal((await post('check', ref)).status, 204);
  assert.equal((await post('result', { ...ref, outcome: 'submitted' })).status, 200);
  assert.equal((await call(method, args)).structuredContent.replyState, 'submitted');
  assert.equal((await post('claim')).status, 204);
  const trace = traceFor(eventId);
  await until(() => logs.some(row => row.trace === trace && row.outcome === 'submitted'));
  const stages = logs.filter(row => row.trace === trace && row.outcome !== 'rejected');
  assert.deepEqual(stages.map(row => [row.stage, row.outcome]), [
    ['inbound', 'accepted'], ['receipt', 'recorded'], ['reply', 'queued'], ['callback', 'accepted'],
    ['reply', 'claimed'], ['reply', 'permitted'], ['reply', 'submitted'],
  ]);
  assert.ok(stages.every(row => Number.isSafeInteger(row.at)));
  assert.doesNotMatch(JSON.stringify(logs), /Private|fixture-|Duplicate private response|收到|[a-f0-9]{8}-[a-f0-9]{4}/);
});

test('a rejected callback cancels the early acknowledgement before it can be sent', { timeout: 30_000 }, async t => {
  const fixture = await setupEventAuthorizationFixture(t);
  fixture.holdDeliveries();
  const eventId = await fixture.accept('Private synthetic request');
  await fixture.verifyDelivery(eventId);
  const args = { eventId, acknowledgeTask: true };
  const reply = await fixture.rpc('tools/call', { name: method, arguments: args });
  assert.equal(reply.result.structuredContent.replyState, 'queued');
  fixture.releaseDelivery(eventId, 422);
  await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'failed');
  assert.equal((await (await fixture.eventStatus(eventId)).json()).replyState, 'canceled');
  const claim = await fixture.request('/personal/replies/claim', jsonPost({}, fixture.peerEnvironment.DOTBRIDGE_PEER_ADAPTER_KEY));
  assert.equal(claim.status, 204);
});
