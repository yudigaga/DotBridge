import assert from 'node:assert/strict';
import test from 'node:test';
import { discoverAttachmentDestination } from '../runtime/inbound-handoff-routing.mjs';

const hostId = 'fixture-host';
const project = (projectId, label) => ({ hostId, projectKind: 'local', projectId, label });
const thread = (projectId, id, title) => ({ hostId, kind: 'codex', projectId, id, title });
const selected = (projectId, threadId) => ({ outcome: 'selected', target: { hostId, projectId, threadId } });
const dotbridge = project('dotbridge', 'DotBridge');
const portal = project('portal', '传送门');
const review = thread('dotbridge', 'directory-review', '目录交件回归');
const portalReview = thread('portal', 'portal-review', '内部验收');

test('a leading portal trigger permits a distinct explicit project or unique thread', () => {
  const projectCommand = '#传送门 将这份文件转交给 DotBridge 项目的「目录交件回归」会话';
  const threadCommand = '#传送门 将这份文件转交给「目录交件回归」会话';
  for (const projects of [[dotbridge], [dotbridge, portal]]) {
    for (const command of [projectCommand, threadCommand]) {
      assert.deepEqual(discoverAttachmentDestination(command, projects, [review, portalReview]),
        selected('dotbridge', 'directory-review'));
    }
  }
});

test('an actual portal project stays selectable and unrelated project tags cannot override it', () => {
  const projects = [dotbridge, portal];
  const threads = [review, portalReview];
  assert.deepEqual(discoverAttachmentDestination('#传送门 把这份文件交给原会话', projects, threads),
    selected('portal', 'portal-review'));
  assert.deepEqual(discoverAttachmentDestination('#传送门 把这份文件交给「内部验收」会话', projects, threads),
    selected('portal', 'portal-review'));
  assert.deepEqual(discoverAttachmentDestination('#DotBridge 把这份文件交给传送门项目的内部验收会话', projects, threads),
    { outcome: 'ambiguous_destination' });
  assert.deepEqual(discoverAttachmentDestination('#传送门 把这份文件交给原会话', [dotbridge], [review]),
    { outcome: 'unavailable' });
});

test('abbreviated quote analysis resolves a named destination and rejects self or competing destinations', () => {
  const projects = [dotbridge, portal];
  const threads = [review, portalReview];
  for (const command of [
    '#传送门 将给 DotBridge 项目的「目录交件回归」会话分析',
    '将这份文件给 DotBridge 项目的「目录交件回归」会话检查一下',
  ]) {
    assert.deepEqual(discoverAttachmentDestination(command, projects, threads), selected('dotbridge', 'directory-review'));
  }
  assert.deepEqual(discoverAttachmentDestination('#传送门 请给我们分析', projects, threads), { outcome: 'unavailable' });
  assert.deepEqual(discoverAttachmentDestination('#传送门 给目录交件回归分析，再给内部验收检查', projects, threads),
    { outcome: 'ambiguous_destination' });
});
