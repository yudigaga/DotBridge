import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdtemp, realpath, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { runOwnerAttachmentHandoff } from '../host/owner-attachment-handoff.mjs';
import { createWeiFileCheckpoint } from '../host/wei/wei-file-checkpoint.mjs';
import { inboundOriginalBytes } from '../offline/ilink/attachment-limits.mjs';
import { readTool } from '../offline/ilink/dot-private-attachments.mjs';
import { createDurableNamespace } from '../runtime/durable.mjs';
import { verifyInboundHandoffTicket, verifyInboundHandoffTicketV2 } from '../runtime/inbound-handoff-ticket.mjs';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

const inbox = { hostId: 'fixture-wei', inboxId: 'fixture-owner-inbox' };
const nativeTarget = () => ({ hostId: inbox.hostId, projectId: randomUUID(), threadId: randomUUID() });

test('a signed group command pins its exact native target and an inbox ticket covers one original', { timeout: 45_000 }, async t => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const target = nativeTarget();
  const files = new Map();
  const fixture = await setupEventAuthorizationFixture(t, {
    enableAttachmentHandoff: true,
    inboundHandoffTicket: { inbox, privateKey, bindingActive: () => true },
    openPrivateAttachmentChannel: ({ botId, scannerId }) => ({
      tools: [readTool()],
      canUse: ({ binding }) => binding.botId === botId && binding.senderId === scannerId,
      verifyInbound: args => files.has(args.attachmentId),
      async describeInbound(args) { return await args.stillAuthorized() ? files.get(args.attachmentId) : null; },
    }),
  });
  const { result: { tools } } = await fixture.rpc('tools/list', {});
  const { inputSchema } = tools.find(tool => tool.name === 'read_personal_attachment');
  assert.deepEqual(Object.keys(inputSchema).sort(), ['additionalProperties', 'properties', 'required', 'type']);
  assert.deepEqual(inputSchema.required, ['eventId', 'attachmentId']);
  assert.equal(inputSchema.additionalProperties, false);
  assert.deepEqual(Object.keys(inputSchema.properties).sort(),
    ['attachmentId', 'commandEventId', 'eventId', 'expectedSha256', 'jobId', 'offset', 'rangeBytes']);
  assert.deepEqual(inputSchema.properties.rangeBytes.enum, [128 * 1024, 1024 * 1024]);
  const call = async (name, args) => (await fixture.rpc('tools/call', { name, arguments: args })).result.structuredContent;
  const expected = [];
  for (const [name, kind] of [['fixture.zip', 'archive'], ['fixture.png', 'image']]) {
    const attachmentId = randomUUID();
    files.set(attachmentId, { name, byteCount: 8, sha256: 'a'.repeat(64), expiresAt: Date.now() + 60_000 });
    const response = await fixture.publishAttachment({ attachmentId, occurredAt: Date.now(), attachmentKind: kind });
    assert.equal(response.status, 202);
    const { id: eventId } = await response.json();
    await fixture.acknowledge(eventId);
    await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
    expected.push({ eventId, attachmentId, kind });
  }
  const outerText = '#传送门 请把上面的1个日志和1张图片，发给 示例文档';
  const command = await fixture.inbound(fixture.input(outerText));
  assert.equal(command.status, 202);
  const { id: eventId } = await command.json();
  await fixture.acknowledge(eventId);
  await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
  const request = { eventId, outerText, target };
  assert.equal((await call('match_personal_inbound_attachment', { eventId, resumeOnly: true })).outcome, 'unavailable');
  const incomplete = await fixture.rpc('tools/call', { name: 'match_personal_inbound_attachment', arguments: { eventId } });
  assert.equal(incomplete.error.code, -32602);
  const wrongHost = { ...request, target: { ...target, hostId: 'other-host' } };
  const edited = { ...request, outerText: '请把上面的1个日志和1张图片，发给 示例应用里的发布走查' };
  for (const invalid of [wrongHost, edited]) {
    assert.equal((await call('match_personal_inbound_attachment', invalid)).outcome, 'needs_attachment_target');
  }
  const matched = await call('match_personal_inbound_attachment', request);
  assert.equal(matched.matchKind, 'preceding_files');
  assert.deepEqual(matched.target, target);
  assert.deepEqual(matched.inbox, inbox);
  assert.deepEqual(matched.files.map(({ jobId, ...file }) => file), expected);
  const [first, second] = matched.files;
  assert.notEqual(first.jobId, second.jobId);
  assert.equal((await call('match_personal_inbound_attachment', { ...request, target: nativeTarget() })).outcome, 'needs_attachment_target');
  assert.equal((await call('match_personal_inbound_attachment', edited)).outcome, 'needs_attachment_target');
  assert.deepEqual(await call('match_personal_inbound_attachment', request), matched);
  assert.deepEqual(await call('match_personal_inbound_attachment', { eventId, resumeOnly: true }), matched);
  const wrong = await call('authorize_personal_inbound_handoff', { eventId, jobId: first.jobId, originalEventId: second.eventId });
  assert.equal(wrong.outcome, 'unavailable');
  const result = await call('authorize_personal_inbound_handoff', { eventId, jobId: first.jobId, originalEventId: first.eventId });
  const claims = verifyInboundHandoffTicketV2(publicKey, result.ticket);
  assert.deepEqual(claims, { ...inbox, eventId: first.eventId, attachmentId: first.attachmentId, name: 'fixture.zip',
    byteCount: 8, sha256: 'a'.repeat(64), issuedAt: claims.issuedAt, expiresAt: claims.expiresAt,
    commandEventId: eventId, jobId: first.jobId });
});

test('signed natural quote streams 100 MiB after restart and event expiry, and resumes a lost receiver reply', { timeout: 180_000 }, async t => {
  const target = nativeTarget();
  let bindingActive = true;
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const attachmentId = randomUUID();
  const batch = Buffer.alloc(1024 * 1024, 7);
  const hash = createHash('sha256');
  for (let start = 0; start < inboundOriginalBytes; start += batch.length) hash.update(batch);
  const file = { name: 'fixture.zip', byteCount: inboundOriginalBytes,
    sha256: hash.digest('hex'), expiresAt: Date.now() + 30 * 60_000 };
  const reads = [];
  const fixture = await setupEventAuthorizationFixture(t, {
    enableAttachmentHandoff: true,
    inboundHandoffTicket: { inbox, privateKey, bindingActive: () => bindingActive },
    openPrivateAttachmentChannel: ({ botId, scannerId }) => ({
      tools: [readTool()],
      canUse: ({ binding }) => binding.botId === botId && binding.senderId === scannerId,
      verifyInbound: args => args.attachmentId === attachmentId,
      async describeInbound(args) {
        return args.attachmentId === attachmentId && await args.stillAuthorized() ? file : null;
      },
      async readAttachmentChunk(args) {
        assert.equal(await args.stillAuthorized(), true);
        reads.push(args.rangeBytes);
        const end = Math.min(file.byteCount, args.offset + batch.length);
        const { name, byteCount, sha256 } = file;
        return {
          structuredContent: { name, byteCount, sha256, offset: args.offset, attachmentId,
            nextOffset: end === byteCount ? null : end, mimeType: 'application/zip' },
          content: [{ type: 'resource', resource: { uri: `urn:dotbridge:private-attachment:${attachmentId}#${args.offset}`,
            mimeType: 'application/octet-stream', blob: batch.subarray(0, end - args.offset).toString('base64') } }],
        };
      },
    }),
  });
  const call = async (name, args) => (await fixture.rpc('tools/call', { name, arguments: args })).result;
  const upload = await fixture.publishAttachment({ attachmentId, occurredAt: Date.now(), attachmentKind: 'archive' });
  assert.equal(upload.status, 202, await upload.clone().text());
  const { id: eventId } = await upload.json();
  await fixture.acknowledge(eventId);
  await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
  for (const text of ['#传送门 请别给示例应用里的发布走查会话分析。', '这份日志已经给示例应用里的发布走查会话分析过。']) {
    const note = fixture.input(text, { reference: {} });
    note.attachmentReference = attachmentId;
    const response = await fixture.inbound(note);
    assert.equal(response.status, 202, await response.clone().text());
    const { id } = await response.json();
    await fixture.acknowledge(id);
    const ignored = await call('match_personal_inbound_attachment', { eventId: id, outerText: text, target });
    assert.equal(ignored.structuredContent.outcome, 'needs_attachment_target');
  }
  const outerText = '#传送门，这是最新日志，将给示例应用里的发布走查会话分析。';
  const input = fixture.input(outerText, { reference: {} });
  input.attachmentReference = attachmentId;
  const command = await fixture.inbound(input);
  assert.equal(command.status, 202, await command.clone().text());
  const { id: commandEventId } = await command.json();
  await fixture.acknowledge(commandEventId);
  await until(async () => (await (await fixture.eventStatus(commandEventId)).json()).eventState === 'accepted');
  const request = { eventId: commandEventId, outerText, target };
  const { structuredContent: matched } = await call('match_personal_inbound_attachment', request);
  assert.equal(matched.matchKind, 'native_quote');
  assert.equal(matched.eventId, eventId);
  assert.equal(matched.attachmentId, attachmentId);
  assert.deepEqual(matched.target, target);
  assert.deepEqual(matched.inbox, inbox);
  assert.ok(matched.expiresAt > Date.now() + 5 * 60_000);
  const sign = { eventId: commandEventId, jobId: matched.jobId };
  const { structuredContent: issued } = await call('authorize_personal_inbound_handoff', sign);
  const claims = verifyInboundHandoffTicketV2(publicKey, issued.ticket);
  assert.equal(verifyInboundHandoffTicket(publicKey, issued.ticket), null);
  assert.equal(claims.commandEventId, commandEventId);
  assert.equal(claims.jobId, matched.jobId);
  assert.equal(claims.hostId, inbox.hostId);
  assert.equal(claims.inboxId, inbox.inboxId);
  assert.equal(claims.byteCount, inboundOriginalBytes);
  assert.ok(claims.expiresAt - claims.issuedAt <= 90_000);
  const read = { eventId, attachmentId, commandEventId, jobId: matched.jobId, offset: inboundOriginalBytes - batch.length,
    expectedSha256: file.sha256, rangeBytes: batch.length };
  const { jobId, ...incompleteRead } = read;
  const rejectedRead = await fixture.rpc('tools/call', { name: 'read_personal_attachment', arguments: incompleteRead });
  assert.equal(rejectedRead.error.code, -32602);
  const returned = await call('read_personal_attachment', read);
  assert.equal(returned.structuredContent.nextOffset, null);
  assert.deepEqual(Buffer.from(returned.content[0].resource.blob, 'base64'), batch);
  assert.deepEqual(reads, [batch.length]);
  const legacy = await call('read_personal_attachment', { eventId, attachmentId, offset: 0, expectedSha256: null });
  assert.equal(legacy.isError, true);

  await fixture.restart();
  const resumed = await call('match_personal_inbound_attachment', { eventId: commandEventId, resumeOnly: true });
  assert.deepEqual(resumed.structuredContent, matched);
  const changed = await call('match_personal_inbound_attachment', { ...request, target: { ...target, threadId: randomUUID() } });
  assert.equal(changed.structuredContent.outcome, 'needs_attachment_target');

  const temporaryRoot = await realpath(tmpdir());
  const received = await mkdtemp(join(temporaryRoot, 'dotbridge-routed-original-'));
  t.after(async () => {
    assert.equal(dirname(await realpath(received)), temporaryRoot);
    await rm(received, { recursive: true, force: true });
  });
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 6 * 60_000 });
  const receiver = () => createWeiFileCheckpoint({ directory: received, publicKey, inbox,
    verifyPrivateDirectory: path => path === received });
  let checkpoint = receiver();
  const sent = [];
  const routeTools = Object.fromEntries(['record_personal_receipt', 'match_personal_inbound_attachment',
    'read_personal_attachment', 'authorize_personal_inbound_handoff'].map(name => [name, async args => {
    if (name === 'match_personal_inbound_attachment') assert.equal(args.resumeOnly, true);
    return call(name, args);
  }]));
  const tools = { ...routeTools,
    get_wechat_original_intake_status: () => ({ structuredContent: { outcome: 'ready_for_signed_original',
      mode: 'seoul_signed_original', ...inbox, maxBytes: inboundOriginalBytes,
      batchBytes: batch.length, resumable: true } }),
    get_wechat_original_handoff_progress: async args => ({ structuredContent: await checkpoint.progress(args) }),
    async collect_private_original_batch(args) {
      const status = await checkpoint.batch(args);
      assert.ok(status);
      sent.push(args.offset);
      if (sent.length === 1) {
        checkpoint = receiver();
        t.mock.timers.tick(1);
        return null;
      }
      return { structuredContent: status };
    },
  };
  const saved = await runOwnerAttachmentHandoff({ tools, authoritativeRouting: true, eventId: commandEventId,
    text: outerText, resolveDestination: () => assert.fail('expired event must resume its frozen target') });
  assert.equal(saved.status, 'saved', JSON.stringify(saved));
  assert.deepEqual(saved.target, matched.target);
  assert.equal(saved.files[0].byteCount, inboundOriginalBytes);
  assert.equal(saved.files[0].sha256, file.sha256);
  assert.deepEqual(sent, Array.from({ length: 100 }, (_, index) => index * batch.length));
  assert.equal((await stat(saved.files[0].path)).size, inboundOriginalBytes);
  const physicalHash = createHash('sha256');
  for await (const bytes of createReadStream(saved.files[0].path)) physicalHash.update(bytes);
  assert.equal(physicalHash.digest('hex'), file.sha256);
  const readsBeforeRevocation = reads.length;

  const reopened = await call('match_personal_inbound_attachment', { eventId: commandEventId, resumeOnly: true });
  assert.deepEqual(reopened.structuredContent, matched);
  bindingActive = false;
  assert.equal((await call('authorize_personal_inbound_handoff', sign)).structuredContent.outcome, 'unavailable');
  assert.equal((await call('read_personal_attachment', read)).isError, true);
  assert.equal(reads.length, readsBeforeRevocation);
});

test('a frozen job survives continuous lease renewal and one watch opens after payload expiry and restart', async t => {
  const { PersonalStore } = await import('../runtime/v21-worker.mjs');
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'dotbridge-inbound-watch-'));
  const scope = { grantId: 'fixture-grant', sourceSubscription: 'sub_' + '1'.repeat(64), bindingKey: 'fixture-pairing',
    ownerKeyVersion: '2'.repeat(64) };
  const option = { Store: PersonalStore, directory, namespace: 'messages', env: {
    DOTBRIDGE_INBOUND_HANDOFF_TICKET: { routed: true, inbox, maxBytes: inboundOriginalBytes, jobLifetimeMs: 60 * 60_000 },
  } };
  const target = nativeTarget();
  const eventId = randomUUID();
  const file = { eventId: randomUUID(), attachmentId: randomUUID(), byteCount: 7, name: 'fixture.zip', sha256: 'a'.repeat(64) };
  const open = { action: 'open', eventId, projectId: target.projectId, threadId: target.threadId, reportEveryMinutes: 0,
    outerDigest: createHash('sha256').update(eventId + '\n把这份日志交给示例会话').digest('hex') };
  const now = Date.now();
  const firstLease = now + 30_000;
  const renewedLease = now + 10 * 60_000;
  const retainUntil = now + 120 * 60_000;
  file.expiresAt = retainUntil;

  let database = createDurableNamespace(option);
  t.after(async () => { await database.close(); await rm(directory, { recursive: true, force: true }); });
  let store = database.getByName('fixture');
  const digest = createHash('sha256').update(JSON.stringify('fixture')).digest('hex');
  const db = new DatabaseSync(join(directory, `messages-${digest}.sqlite`));
  try {
    db.prepare(`UPDATE personal_state SET mode='auto', replies_enabled=1, grant_id=?, subscription_id=?, expires_at=?,
      owner_key_version=?, callback_url=?, signing_key=?, verified_at=?`)
      .run(scope.grantId, scope.sourceSubscription, firstLease, scope.ownerKeyVersion,
        'https://example.invalid/messages', 'whsec_' + 'a'.repeat(44), now);
    const event = db.prepare(`INSERT INTO personal_events
      (id, message_key, grant_id, occurred_at, payload_until, retain_until, event_state, received)
      VALUES (?, ?, ?, ?, ?, ?, 'accepted', 1)`);
    event.run(file.eventId, file.eventId, scope.grantId, now, now + 5 * 60_000, retainUntil);
    event.run(eventId, eventId, scope.grantId, now, now + 5 * 60_000, retainUntil);
    db.prepare('INSERT INTO personal_attachment_events (event_id, attachment_id) VALUES (?, ?)').run(file.eventId, file.attachmentId);
    db.prepare(`INSERT INTO personal_attachment_handoffs (command_event_id, subscription_id, quoted_attachment_id, attachment_event_id)
      VALUES (?, ?, ?, ?)`).run(eventId, scope.sourceSubscription, file.attachmentId, file.eventId);
    db.prepare(`INSERT INTO personal_inbound_handoff_routes (command_event_id, subscription_id, outer_digest, route) VALUES (?, ?, ?, 'null')`)
      .run(eventId, scope.sourceSubscription, open.outerDigest);
    db.prepare(`INSERT INTO personal_task_sources (event_id, pairing_key, subscription_id, outer_digest, expires_at, can_open)
      VALUES (?, ?, ?, ?, ?, 0)`).run(eventId, scope.bindingKey, scope.sourceSubscription, open.outerDigest, now + 5 * 60_000);
    db.prepare(`INSERT INTO personal_task_subscription
      (singleton, subscription_id, source_subscription, grant_id, pairing_key, callback_url, signing_key, owner_key_version, expires_at, verified_at, revision)
      VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`).run('fixture-watch-subscription', scope.sourceSubscription, scope.grantId, scope.bindingKey,
      'https://example.invalid/tasks', 'fixture-signing-key', scope.ownerKeyVersion, retainUntil, now);
  } finally { db.close(); }

  const freeze = await store.freezeInboundTarget(eventId, scope.grantId, scope.sourceSubscription, open.outerDigest, target);
  assert.deepEqual(freeze, { target, inbox });
  assert.equal(await store.trackTask(scope, open, null, freeze), null);
  const jobs = await store.freezeRoutedInboundJobs(eventId, scope.grantId, scope.sourceSubscription, [file]);
  assert.equal(jobs.eventId, file.eventId);
  assert.ok(jobs.expiresAt >= now + 60 * 60_000 && jobs.expiresAt <= Date.now() + 60 * 60_000);
  const liveJob = () => store.routedInboundJob(eventId, scope.grantId, scope.sourceSubscription, jobs.jobId);
  const resume = () => store.routedInboundMatch(eventId, scope.grantId, scope.sourceSubscription);
  assert.equal((await liveJob()).job.expiresAt, firstLease);
  t.mock.timers.enable({ apis: ['Date'], now: now + 10_000 });
  const { subscription, revision } = await store.subscriptionSnapshot();
  assert.equal((await store.subscribe({ ...subscription, expectedRevision: revision, expiresAt: renewedLease })).ok, true);
  t.mock.timers.setTime(now + 6 * 60_000);
  assert.deepEqual(await resume(), jobs);
  assert.equal((await liveJob()).job.expiresAt, renewedLease);

  assert.equal(await store.trackTask(scope, open), null);
  assert.equal(await store.trackTask(scope, { ...open, outerDigest: '0'.repeat(64) }, null, freeze), null);
  assert.equal(await store.trackTask(scope, { ...open, threadId: randomUUID() }, null, freeze), null);
  assert.equal(await store.trackTask(scope, open, null, { ...freeze, inbox: { ...inbox, inboxId: 'other-inbox' } }), null);
  const [created, replay] = await Promise.all([store.trackTask(scope, open, null, freeze), store.trackTask(scope, open, null, freeze)]);
  assert.equal(created.created, true);
  assert.equal(replay.created, false);
  assert.equal(created.watchId, replay.watchId);
  assert.equal(created.projectId, target.projectId);
  assert.equal(created.threadId, target.threadId);
  const existing = await store.routedInboundMatch(eventId, scope.grantId, scope.sourceSubscription);
  assert.equal(existing.expiresAt, jobs.expiresAt);

  await database.close();
  database = createDurableNamespace(option);
  store = database.getByName('fixture');
  const verified = await store.inboundHandoffTarget(eventId, scope.grantId, scope.sourceSubscription);
  assert.deepEqual(verified, freeze);
  assert.deepEqual(await store.trackTask(scope, open, null, verified), replay);
  t.mock.timers.setTime(renewedLease);
  assert.equal(await liveJob(), null);
  assert.equal(await resume(), null);
  assert.equal(await store.trackTask(scope, open, null, verified), null);
  const expired = await store.subscriptionSnapshot();
  assert.equal((await store.subscribe({ ...subscription, expectedRevision: expired.revision, expiresAt: retainUntil })).ok, true);
  assert.equal((await store.setControls({ mode: 'auto', repliesEnabled: true })).ok, true);
  assert.equal(await liveJob(), null);
  assert.equal(await resume(), null);
});
