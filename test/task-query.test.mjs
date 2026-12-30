import assert from 'node:assert/strict';
import test from 'node:test';
import { randomUUID } from 'node:crypto';
import { taskResumeFixture } from './fixtures/task-resume.mjs';

const tool = 'get_personal_tasks';

function success(response) {
  assert.ok(response.result?.structuredContent, response.error?.message ?? response.result?.content?.[0]?.text);
  return response.result.structuredContent;
}

function unavailable(response) {
  assert.ok(response.error || response.result?.isError);
}

async function incoming(f, text) {
  const source = await f.accept(text);
  success(await f.call('record_personal_receipt', { eventId: source.eventId }));
  return source;
}

async function startJob(f, projectId) {
  const source = await incoming(f, '核实合成项目的结果');
  const threadId = randomUUID();
  const { watchId } = success(await f.track({ action: 'open', ...source, projectId, threadId, reportEveryMinutes: 0 }));
  const turnId = randomUUID();
  success(await f.track({ action: 'bind', watchId, turnId }));
  return { watchId, turnId };
}

const finish = (f, job) => f.track({ action: 'finish', ...job, status: 'completed', text: '合成任务已完成' });

test('a signed follow-up finds completed work without a watch ID and never spends its reply', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const projectId = randomUUID();
  const job = await startJob(f, projectId);
  const before = Date.now();
  const result = success(await finish(f, job));
  const after = Date.now();
  assert.equal(result.delivery, 'queued');
  const query = await incoming(f, '刚才那个完成了吗？');
  const first = success(await f.call(tool, query));
  assert.deepEqual(first.active, []);
  assert.equal(first.recent.length, 1);
  const [item] = first.recent;
  assert.equal(item.watchId, job.watchId);
  assert.equal(item.turnId, job.turnId);
  assert.equal(item.projectId, projectId);
  assert.equal(item.state, 'completed');
  assert.equal(item.delivery, 'queued');
  assert.ok(item.finishedAt >= before && item.finishedAt <= after);
  assert.deepEqual(success(await f.call(tool, query)), first);
  assert.equal(await f.replyState(query.eventId), 'none');
  assert.equal((await f.rpc('tools/list', {})).result.tools.find(row => row.name === tool).annotations.readOnlyHint, true);
  const claim = await f.proactive('claim');
  const {requestId, claimToken} = await claim.json();
  assert.equal(requestId, result.requestId);
  assert.equal((await f.proactive('check', { requestId, claimToken })).status, 204);
  assert.equal((await f.proactive('result', { requestId, claimToken, outcome: 'submitted' })).status, 204);
  await f.restart();
  const sent = success(await f.call(tool, query)).recent[0];
  assert.deepEqual(sent, { ...item, delivery: 'submitted' });
  assert.equal((await f.proactive('claim')).status, 204);
  assert.doesNotMatch(JSON.stringify(first), /合成任务|grantId|binding|marker|scopeDigest|outerDigest/);
});

test('task summaries return active jobs and the five most recently finished, filtered before limiting', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const projectId = randomUUID();
  const other = randomUUID();
  const initial = await incoming(f, '查询任务');
  assert.deepEqual(success(await f.call(tool, initial)), { active: [], recent: [] });
  const jobs = [];
  for (let i = 0; i < 6; i++) {
    const job = await startJob(f, i ? other : projectId);
    success(await finish(f, job));
    jobs.unshift(job.watchId);
  }
  const running = await startJob(f, other);
  const query = await incoming(f, '哪些项目在进行？');
  const all = success(await f.call(tool, query));
  assert.deepEqual(all.active.map(row => row.watchId), [running.watchId]);
  assert.deepEqual(all.recent.map(row => row.watchId), jobs.slice(0, 5));
  const filtered = success(await f.call(tool, { ...query, projectId }));
  assert.deepEqual(filtered.active, []);
  assert.deepEqual(filtered.recent.map(row => row.watchId), jobs.slice(5));
  assert.ok(all.active.every(row => row.state === 'active' && row.reportEveryMinutes === 0));
  assert.equal(success(await f.track({ action: 'status', watchId:running.watchId })).turnId, running.turnId);
  assert.deepEqual(success(await f.call(tool, initial)), { active: [], recent: [] });
});

test('unacknowledged, altered, cross-grant and stale task queries cannot read private history', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const query = await f.accept('查询任务');
  unavailable(await f.call(tool, query));
  success(await f.call('record_personal_receipt', { eventId: query.eventId }));
  unavailable(await f.call(tool, { ...query, outerDigest: '0'.repeat(64) }));
  unavailable(await f.call(tool, { ...query, projectId: null }));
  unavailable(await f.call(tool, { ...query, action: 'open' }));
  unavailable(await f.call(tool, query, await f.otherAccess()));
  f.changeBinding();
  unavailable(await f.call(tool, query));
});

test('expired follow-ups and cancelled task subscriptions cannot read task summaries', async t => {
  const f = await taskResumeFixture(t);
  await f.subscribe(f.due);
  const query = await incoming(f, '查询任务');
  success(await f.call(tool, query));
  const later = Date.now() + 301_000;
  const clock = t.mock.method(Date, 'now', () => later);
  unavailable(await f.call(tool, query));
  clock.mock.restore();
  const next = await incoming(f, '查询任务');
  await f.unsubscribe(f.due);
  unavailable(await f.call(tool, next));
});
