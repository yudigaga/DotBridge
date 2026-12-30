import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { taskResumeFixture } from './fixtures/task-resume.mjs';
import { createBridgeHealth } from '../runtime/bridge-health.mjs';

const tool = 'get_personal_bridge_status';
const read = async (f, source) => {
  const response = await f.call(tool, source);
  assert.ok(response.result?.structuredContent, response.error?.message ?? response.result?.content?.[0]?.text);
  return response.result.structuredContent;
};

test('stale authenticated activity becomes unknown and expired leases are distinguished from missing ones', t => {
  const health = createBridgeHealth();
  const at = Date.now();
  t.mock.method(Date, 'now', () => at);
  for (const source of ['relay', 'peer', 'dispatch']) health.observe(source);
  const row = { at, inbound: at + 60_000, due: at, replies: true, active: 2, receiveFiles: true, sendFiles: false };
  const fresh = health.snapshot(row);
  assert.equal(fresh.subscriptions.inbound.remainingSeconds, 60);
  assert.equal(fresh.subscriptions.due.state, 'expired');
  const stale = health.snapshot({ ...row, at: at + 30_000, due: null });
  assert.equal(stale.subscriptions.due.state, 'missing');
  for (const source of ['peer','relay','dispatch']) {
    assert.deepEqual(fresh[source], { state: 'observed', observedAt: at });
    assert.deepEqual(stale[source], { state: 'unknown', observedAt: at });
  }
  assert.equal(stale.attachments.peerActivity, 'unknown');
});

test('status is a scoped observation of task counts, leases, activity and bounded errors', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const adapter = f.replyAdapter(async () => ({}), () => {});
  const first = await f.accept('执行合成检查', undefined, adapter);
  await f.call('record_personal_receipt', {eventId: first.eventId, acknowledgeTask:true});
  assert.equal((await adapter.replyOnce()).outcome, 'unknown');
  const opened = await f.track({ action:'open', ...first, projectId:randomUUID(), threadId:randomUUID(), reportEveryMinutes:0 });
  assert.equal(opened.result.structuredContent.created, true);
  assert.equal((await f.proactive('claim')).status,204);
  const source = await f.accept('点桥状态');
  assert.ok((await f.call(tool,source)).result.isError);
  await f.call('record_personal_receipt', {eventId:source.eventId});
  const result = await read(f,source);
  assert.equal(result.tasks.active,1);
  assert.equal(result.messaging.state,'enabled');
  assert.equal(result.subscriptions.due.state,'active');
  assert.equal(result.subscriptions.inbound.state,'active');
  assert.ok(result.subscriptions.due.remainingSeconds > 0);
  for (const name of ['peer','relay','dispatch']) assert.equal(result[name].state,'observed');
  assert.equal(result.attachments.sendConfigured,true);
  assert.equal(result.attachments.receiveConfigured,false);
  assert.equal(result.lastIssue.reason,'empty_reply_receipt');
  assert.doesNotMatch(JSON.stringify(result),/fixture|点桥状态|threadId|watchId|grantId|binding|token|http:|https:/i);
  assert.equal(await f.replyState(source.eventId),'none');
  assert.ok((await f.call(tool,source,await f.otherAccess())).result.isError);
  assert.equal((await f.call(tool,{...source,projectId:randomUUID()})).error.code,-32602);
  assert.ok((await f.call(tool,{...source,outerDigest:'a'.repeat(64)})).result.isError);
  await f.restart();
  const reopened = await read(f,source);
  assert.equal(reopened.tasks.active,1);
  assert.equal(reopened.lastIssue,null);
  assert.equal(reopened.dispatch.state,'unknown');
  await f.unsubscribe(f.due);
  const next = await f.accept('点桥状态');
  await f.call('record_personal_receipt',{eventId:next.eventId});
  const reduced = await read(f,next);
  assert.equal(reduced.subscriptions.due.state,'missing');
  assert.equal(reduced.tasks.active,null);
  f.changeBinding();
  assert.ok((await f.call(tool,next)).result.isError);
});
