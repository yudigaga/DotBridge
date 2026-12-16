import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import test from 'node:test';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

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
      logs.push(JSON.parse(args[0]));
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

  assert.deepEqual(logs, [
    { component, trace: traceFor(queued), outcome: 'rejected', reason: 'event_not_delivered' },
    { component, trace: traceFor(first), outcome: 'rejected', reason: 'grant_mismatch' },
    { component, trace: traceFor(first), outcome: 'recorded', reason: 'receipt_recorded' },
    { component, trace: traceFor(queued), outcome: 'rejected', reason: 'event_expired' },
    { component, trace: traceFor(missing), outcome: 'rejected', reason: 'event_missing' },
  ]);
});
