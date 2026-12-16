import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { dueEvent, taskResumeFixture } from './fixtures/task-resume.mjs';
import { eventName } from './fixtures/standalone-https.mjs';

const testOptions = { timeout: 45_000 };

function success(result) {
  assert.ok(!result.error && !result.result?.isError && result.result?.structuredContent,
    result.error?.message ?? result.result?.content?.[0]?.text);
  return result.result.structuredContent;
}

function denied(result) {
  assert.ok(result.error || result.result?.isError === true, 'Unauthorized tracking operation unexpectedly succeeded');
}

async function request(f, reportEveryMinutes = 10) {
  const source = await f.accept('请核对这个合成项目的进度，完成后给我结果');
  return { action: 'open', ...source, projectId: randomUUID(), threadId: randomUUID(), reportEveryMinutes };
}

async function acknowledge(f, { eventId }) {
  const receipt = success(await f.call('record_personal_receipt', { eventId }));
  assert.deepEqual(receipt, { eventId, outcome: 'receipt_recorded' });
}

async function follow(f, interval) {
  const open = await request(f, interval);
  await acknowledge(f, open);
  const { watchId } = success(await f.track(open));
  const turnId = randomUUID();
  success(await f.track({ action: 'bind', watchId, turnId }));
  return { watchId, turnId };
}

test('separate signed task events survive restart, expire unclaimed wakes and deliver one final result', testOptions, async t => {
  const f = await taskResumeFixture(t);
  const events = await f.rpc('events/list', {});
  assert.deepEqual(events.result.events.map(item => item.name).sort(), [eventName, dueEvent].sort());
  assert.ok((await f.rpc('tools/list', {})).result.tools.some(tool => tool.name === 'track_personal_task'));
  await f.subscribe(f.due);
  assert.notEqual(f.due.id, f.ordinary.id);
  assert.equal(f.ordinary.verifications, 1);
  assert.equal(f.due.verifications, 1);
  const open = await request(f);
  denied(await f.track(open));
  await acknowledge(f, open);
  denied(await f.track({ ...open, outerDigest: '0'.repeat(64) }));
  for (const reportEveryMinutes of [-1, 1, 5.5, 1441]) denied(await f.track({ ...open, reportEveryMinutes }));
  const { watchId, marker, created } = success(await f.track(open));
  assert.ok(watchId && marker && created);
  const repeat = success(await f.track(open));
  assert.equal(repeat.created, false);
  assert.equal(repeat.watchId, watchId);
  assert.equal(repeat.marker, marker);
  denied(await f.track({ ...open, threadId: randomUUID() }));
  denied(await f.track({ ...open, projectId: randomUUID() }));
  const turnId = randomUUID();
  const bind = { action: 'bind', watchId, turnId };
  denied(await f.track({ action: 'finish', watchId, turnId: null, status: 'completed', text: '禁止未绑定即完成' }));
  success(await f.track(bind));
  denied(await f.track({ ...bind, turnId: randomUUID() }));
  await f.subscribe(f.ordinary);
  await f.rotateDueKey();
  assert.equal(f.due.verifications, 2);
  await f.restart();
  const state = success(await f.track({ action: 'status', watchId }));
  assert.equal(state.state, 'active');
  assert.equal(state.marker, marker);
  assert.equal(state.projectId, open.projectId);
  assert.equal(state.threadId, open.threadId);
  assert.equal(state.turnId, turnId);
  assert.equal(state.reportEveryMinutes, 10);

  await f.dueNow(watchId);
  const first = await f.nextWake(0);
  assert.equal(first.data.watchId, watchId);
  assert.notEqual(first.data.wakeId, open.eventId);
  await f.waitForIdle();
  assert.equal(success(await f.track({ action: 'status', watchId })).state, 'active');
  denied(await f.call('record_personal_receipt', { eventId: first.eventId }));
  denied(await f.call('queue_personal_reply', { eventId: first.eventId, text: 'invalid' }));
  await f.overdueWithinThrottle(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 1);
  await f.dueNow(watchId);
  const second = await f.nextWake(1);
  assert.equal(second.data.watchId, watchId);
  assert.notEqual(second.data.wakeId, first.data.wakeId);
  await f.waitForIdle();
  denied(await f.track({ action: 'claim', ...first.data }));
  denied(await f.track({ action: 'claim', ...second.data, watchId: randomUUID() }));
  const claims = await Promise.all([f.track({ action: 'claim', ...second.data }), f.track({ action: 'claim', ...second.data })]);
  assert.equal(claims.filter(reply => reply.result?.structuredContent?.turnId === turnId).length, 1);
  assert.equal(claims.filter(reply => reply.result?.isError).length, 1);
  const claim = success(claims.find(reply => reply.result?.structuredContent?.turnId === turnId));
  assert.equal(claim.marker, marker);
  assert.equal(claim.threadId, open.threadId);
  assert.equal(claim.projectId, open.projectId);
  const finish = { action: 'finish', watchId, turnId, status: 'completed', text: '合成项目核对完成。' };
  denied(await f.track({ ...finish, turnId: randomUUID() }));
  assert.equal((await f.proactive('claim')).status, 204);
  const finals = await Promise.all([f.track(finish), f.track(finish)]);
  for (const final of finals) assert.equal(success(final).state, 'completed');
  assert.equal(finals.filter(final => success(final).duplicate === true).length, 1);
  const sent = await f.proactive('claim');
  assert.equal(sent.status, 200);
  const { requestId, claimToken, text } = await sent.json();
  assert.equal(requestId, 'wxjob.' + watchId + '.final');
  assert.equal(text, finish.text);
  const ref = { requestId, claimToken };
  assert.equal((await f.proactive('check', ref)).status, 204);
  assert.equal((await f.proactive('result', { ...ref, outcome: 'pending_confirmation' })).status, 204);
  await f.restart();
  assert.equal(success(await f.track(finish)).duplicate, true);
  denied(await f.track({ ...finish, text: '更换结束结果' }));
  assert.equal(success(await f.call('get_personal_proactive_status', { requestId })).status, 'pending_confirmation');
  assert.equal((await f.proactive('claim')).status, 204);
  const closed = success(await f.track({ action: 'status', watchId }));
  assert.equal(closed.state, 'completed');
  assert.equal(closed.delivery, 'pending_confirmation');
  await f.waitForIdle();
  assert.equal(f.ordinary.deliveries.length, 1);
  assert.equal(f.due.deliveries.length, 2);
});

test('stopping the due subscription invalidates the watch and leaves ordinary replies available', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId, turnId } = await follow(f, 0);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  await f.waitForIdle();
  assert.deepEqual((await f.unsubscribe(f.due)).result, {});
  denied(await f.track({ action: 'claim', ...wake.data }));
  denied(await f.track({ action: 'finish', watchId, turnId, status: 'completed', text: '过期' }));
  assert.equal((await f.proactive('claim')).status, 204);
  assert.equal((await f.controls()).mode, 'auto');
  const plain = await f.accept('普通问题');
  await acknowledge(f, plain);
  const response = success(await f.call('queue_personal_reply', { eventId: plain.eventId, text: '可以回答。' }));
  assert.equal(response.outcome, 'reply_queued');
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

test('a different grant or a changed binding cannot resume a private job', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId, turnId } = await follow(f, 0);
  const foreign = await f.otherAccess();
  denied(await f.track({ action: 'status', watchId }, foreign));
  const finish = { action: 'finish', watchId, turnId, status: 'completed', text: '合成终态' };
  denied(await f.track(finish, foreign));
  assert.equal(success(await f.track({ action: 'status', watchId })).state, 'active');
  f.changeBinding();
  denied(await f.track(finish));
  await f.dueNow(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 0);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('revocation before the next due time suppresses the wake after restart', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId } = await follow(f, 0);
  assert.equal((await f.revoke()).status, 200);
  await f.restart();
  await f.dueNow(watchId);
  await f.waitForIdle();
  assert.equal(f.due.deliveries.length, 0);
  assert.equal(f.ordinary.deliveries.length, 1);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('a signed follow-up identifies active jobs and adjusts only its intended watch', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const original = await request(f, 0);
  await acknowledge(f, original);
  const { watchId } = success(await f.track(original));
  const turnId = randomUUID();
  success(await f.track({ action: 'bind', watchId, turnId }));
  const other = await follow(f, 0);
  const started = { action: 'progress', watchId, turnId, phase: 'started', text: '合成项目开始处理。' };
  denied(await f.track({ ...started, turnId: other.turnId }));
  const notice = success(await f.track(started));
  assert.equal(notice.delivery, 'queued');
  denied(await f.track(started));
  denied(await f.track({ ...started, phase: 'progress' }));
  const first = await f.proactive('claim');
  assert.equal(first.status, 200);
  const { requestId, claimToken } = await first.json();
  assert.equal(requestId, notice.requestId);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'submitted' })).status, 204);
  assert.equal((await f.proactive('claim')).status, 204);

  await f.restart();
  const change = await f.accept('这个项目每十分钟发一次进度');
  const list = { action: 'list', ...change };
  denied(await f.track(list));
  await acknowledge(f, change);
  denied(await f.track({ ...list, outerDigest: '1'.repeat(64) }));
  const visible = success(await f.track(list)).watches;
  assert.deepEqual(visible.map(item => item.watchId).sort(), [watchId, other.watchId].sort());
  const schedule = { action: 'schedule', watchId, ...change, reportEveryMinutes: 10 };
  denied(await f.track({ ...schedule, eventId: original.eventId, outerDigest: original.outerDigest }));
  assert.equal(success(await f.track(schedule)).reportEveryMinutes, 10);
  assert.equal(success(await f.track(schedule)).reportEveryMinutes, 10);
  denied(await f.track({ ...schedule, watchId: other.watchId }));
  denied(await f.track({ ...schedule, reportEveryMinutes: 5 }));
  assert.equal(success(await f.track({ action: 'status', watchId: other.watchId })).reportEveryMinutes, 0);
  denied(await f.track({ ...started, phase: 'progress' }));
  await f.reportNow(watchId);
  const progress = { ...started, phase: 'progress', text: '合成任务还在运行。' };
  const receipt = success(await f.track(progress));
  assert.equal(receipt.delivery, 'queued');
  assert.notEqual(receipt.requestId, notice.requestId);
  denied(await f.track(progress));
  const queued = await f.proactive('claim');
  assert.equal(queued.status, 200);
  assert.equal((await queued.json()).requestId, receipt.requestId);
  assert.equal((await f.proactive('claim')).status, 204);
  const interruption = { action: 'finish', watchId, turnId, status: 'interrupted', text: '已中断。' };
  assert.equal(success(await f.track(interruption)).state, 'interrupted');
  denied(await f.track({ ...interruption, status: 'completed' }));
  assert.equal(success(await f.track(interruption)).duplicate, true);
  assert.equal((await f.proactive('claim')).status, 200);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('a wake can report a block before native dispatch and cannot restart a completed watch', testOptions, async t => {
  const f = await taskResumeFixture(t, { attachments: false });
  const stale = await request(f);
  await acknowledge(f, stale);
  await f.subscribe(f.due);
  denied(await f.track(stale));
  const original = await request(f, 0);
  await acknowledge(f, original);
  const { watchId, marker } = success(await f.track(original));
  await f.restart();
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  const claim = success(await f.track({ action: 'claim', ...wake.data }));
  assert.equal(claim.turnId, null);
  assert.equal(claim.marker, marker);
  const stop = { action: 'finish', watchId, turnId: null, status: 'blocked', text: '任务尚未转交，请查验。' };
  assert.equal(success(await f.track(stop)).state, 'blocked');
  assert.equal(success(await f.track(original)).created, false);
  denied(await f.track({ action: 'bind', watchId, turnId: randomUUID() }));
  denied(await f.track({ action: 'claim', ...wake.data }));
  assert.equal((await f.proactive('claim')).status, 200);
  assert.equal((await f.proactive('claim')).status, 204);
});

test('an HTTP 410 task callback terminates only its own subscription', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const { watchId } = await follow(f, 0);
  f.dueResponses.push(410);
  await f.dueNow(watchId);
  const wake = await f.nextWake(0);
  await f.waitForIdle();
  denied(await f.track({ action: 'claim', ...wake.data }));
  assert.equal((await f.controls()).mode, 'auto');
  const plain = await f.accept('普通消息仍可转发');
  await acknowledge(f, plain);
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

test('one signed callback wakes two independent tasks, each with a single claim', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const first = await follow(f, 0);
  const second = await follow(f, 10);
  await f.dueNow(first.watchId, second.watchId);
  const wake = await f.nextWake(0);
  const { wakeId, watchId, additionalWatchIds } = wake.data;
  assert.deepEqual([watchId, ...additionalWatchIds].sort(), [first.watchId, second.watchId].sort());
  for (const job of [first, second]) {
    const claim = { action: 'claim', watchId: job.watchId, wakeId };
    assert.equal(success(await f.track(claim)).turnId, job.turnId);
    denied(await f.track(claim));
    const finish = { action: 'finish', ...job, status: 'completed', text: '本项完成。' };
    assert.equal(success(await f.track(finish)).state, 'completed');
  }
  const requests = new Set();
  for (let index = 0; index < 2; index++) {
    const message = await f.proactive('claim');
    assert.equal(message.status, 200);
    requests.add((await message.json()).requestId);
  }
  assert.equal(requests.size, 2);
  assert.equal((await f.proactive('claim')).status, 204);
  await f.waitForIdle();
  assert.equal(f.ordinary.deliveries.length, 2);
  assert.equal(f.due.deliveries.length, 1);
});

test('a restart between task and outbox commits recovers one terminal notice and no superseded progress', testOptions, async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const job = await follow(f, 10);
  const prefix = 'wxjob.' + job.watchId;
  f.blockOutbox();
  const start = { ...job, action: 'progress', phase: 'started', text: '任务开始' };
  assert.equal((await f.track(start)).error?.code, -32603);
  assert.deepEqual(await f.pendingNotices(), [prefix + '.progress.0']);
  const finish = { ...job, action: 'finish', text: '执行已结束，结果未交付。', status: 'failed' };
  assert.equal((await f.track(finish)).error?.code, -32603);
  const status = { action: 'status', watchId: job.watchId };
  assert.equal(success(await f.track(status)).state, 'failed');
  assert.deepEqual(await f.pendingNotices(), [prefix + '.final']);
  assert.equal((await f.proactive('claim')).status, 204);
  await f.restartWithOutboxRestored();
  await f.waitForIdle();
  assert.deepEqual(await f.pendingNotices(), []);
  const message = await f.proactive('claim');
  assert.equal(message.status, 200);
  const { requestId, claimToken, text } = await message.json();
  assert.equal(requestId, prefix + '.final');
  assert.equal(text, finish.text);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'pending_confirmation' })).status, 204);
  await f.restart();
  assert.equal(success(await f.track(status)).delivery, 'pending_confirmation');
  assert.equal(success(await f.track(finish)).duplicate, true);
  assert.equal((await f.proactive('claim')).status, 204);
  assert.equal(f.due.deliveries.length, 0);
  assert.equal(f.ordinary.deliveries.length, 1);
});
