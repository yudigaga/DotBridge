import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { authorizationTool, buildCommand, setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

const toolNames = (reply) => reply.result.tools.map(({ name }) => name);
const argumentsFor = (eventId) => ({ name: authorizationTool, arguments: { eventId } });
const minute = 60_000;

test('disabled by default while the existing receipt and reply remain discoverable', { timeout: 30_000 }, async (t) => {
  const fixture = await setupEventAuthorizationFixture(t, { enabled: false });
  assert.deepEqual(toolNames(await fixture.rpc('tools/list')), ['record_personal_receipt', 'queue_personal_reply']);
  assert.equal(await fixture.readAuthorization(randomUUID()), null);
  assert.equal((await fixture.rpcResponse('tools/list', {}, { token: null })).status, 401);
});

test('rejects ordinary text, quotes, historical and mismatched ingress, wrong grant and revoked grants', { timeout: 30_000 }, async (t) => {
  const fixture = await setupEventAuthorizationFixture(t);
  const other = await fixture.otherAccess();
  const noReply = await fixture.otherAccess('personal:subscribe');
  assert(!toolNames(await fixture.rpc('tools/list', {}, { token: noReply })).includes(authorizationTool));
  const ordinary = await fixture.accept('#示例项目 查进度');
  await fixture.acknowledge(ordinary);
  const quoted = await fixture.accept(buildCommand, { reference: { svr_id: 'no-conversation-reference' } });
  await fixture.acknowledge(quoted);
  const valid = await fixture.accept(buildCommand);
  await fixture.acknowledge(valid);
  await until(() => fixture.readAuthorization(valid));
  for (const eventId of [ordinary, quoted, randomUUID()]) {
    const failure = await fixture.rpc('tools/call', argumentsFor(eventId));
    assert.equal(failure.result.isError, true);
    assert.equal(failure.result.structuredContent, undefined);
  }
  assert.equal((await fixture.rpc('tools/call', { name: authorizationTool, arguments: { eventId: valid, projectId: 'other' } })).error.code, -32602);
  assert.equal((await fixture.rpc('tools/call', argumentsFor(valid), { token: other })).result.isError, true);
  assert.equal((await fixture.rpcResponse('tools/call', argumentsFor(valid), { token: noReply })).status, 403);
  const wrongBot = fixture.input(buildCommand);
  wrongBot.message.to_user_id = 'fixture-wrong-bot';
  assert.equal((await fixture.inbound(wrongBot)).status, 409);
  assert.equal((await fixture.inbound(fixture.input(buildCommand, { occurredAt: Date.now() - 3 * minute }))).status, 409);
  assert.equal((await fixture.revoke()).status, 200);
  assert.equal((await fixture.rpcResponse('tools/call', argumentsFor(valid))).status, 401);
});

test('an acknowledged event with failed callback cannot produce authorization', { timeout: 30_000 }, async (t) => {
  const fixture = await setupEventAuthorizationFixture(t);
  fixture.holdDeliveries();
  const eventId = await fixture.accept(buildCommand);
  await fixture.acknowledge(eventId);
  fixture.releaseDelivery(eventId, 422);
  await until(async () => (await fixture.rpc('tools/call', {
    name: 'record_personal_receipt', arguments: { eventId },
  })).result?.isError);
  assert.equal(await fixture.readAuthorization(eventId), null);
});

test('preserves authorization through pre-expiry renewals, expires it at two hours, and rejects revived lease IDs', { timeout: 35_000 }, async (t) => {
  const realNow = Date.now.bind(Date);
  let offset = 0;
  t.mock.method(Date, 'now', () => realNow() + offset);
  const fixture = await setupEventAuthorizationFixture(t);
  const id = await fixture.accept(buildCommand);
  await fixture.acknowledge(id);
  const evidence = await until(() => fixture.readAuthorization(id));
  for (const after of [59, 118]) {
    offset = after * minute;
    await fixture.refreshAccess();
    assert.equal((await fixture.subscribe()).result.id, fixture.subscriptionId);
    assert.deepEqual(await fixture.readAuthorization(id), evidence);
  }
  offset = 121 * minute;
  assert.equal(await fixture.readAuthorization(id), null);
  const next = await fixture.accept(buildCommand);
  await fixture.acknowledge(next);
  await until(() => fixture.readAuthorization(next));
  assert.deepEqual((await fixture.stopSubscription()).result, {});
  assert.equal((await fixture.subscribe()).result.id, fixture.subscriptionId);
  assert.equal((await fixture.arm()).status, 200);
  assert.equal(await fixture.readAuthorization(next), null);
});

test('reads only the acknowledged build event after signed delivery succeeds, survives restart and rejects a changed pairing', { timeout: 30_000 }, async (t) => {
  const fixture = await setupEventAuthorizationFixture(t);
  assert.ok(toolNames(await fixture.rpc('tools/list')).includes(authorizationTool));
  assert.equal((await fixture.rpcResponse('tools/call', { name: authorizationTool, arguments: { eventId: randomUUID() } },
    { token: null })).status, 401);
  fixture.holdDeliveries();
  const occurredAt = Date.now();
  const sourceId = '9007199254740993';
  const eventId = await fixture.accept(buildCommand, { sourceId, occurredAt });
  const delivery = await fixture.verifyDelivery(eventId);
  assert.equal(delivery.data.text, buildCommand);
  assert.equal(await fixture.readAuthorization(eventId), null);
  await fixture.acknowledge(eventId);
  assert.equal(await fixture.readAuthorization(eventId), null);
  fixture.releaseDelivery(eventId);
  const expected = {
    eventId, kind: 'project-build', bindingKey: fixture.bindingKey, subscriptionId: fixture.subscriptionId,
    grantId: fixture.grantId, sourceId, acceptedAt: occurredAt, expiresAt: occurredAt + 2 * 60 * 60_000,
  };
  assert.deepEqual(await until(() => fixture.readAuthorization(eventId)), expected);
  assert.equal((await fixture.inbound(fixture.input(buildCommand, { sourceId, occurredAt }))).status, 409);
  await fixture.restart();
  assert.deepEqual(await fixture.readAuthorization(eventId), expected);
  fixture.changePairing();
  assert.equal(await fixture.readAuthorization(eventId), null);
  assert.ok(toolNames(await fixture.rpc('tools/list')).includes('queue_personal_reply'));
});
