import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { readTool } from '../offline/ilink/dot-private-attachments.mjs';
import { createDurableNamespace } from '../runtime/durable.mjs';
import { signInboundHandoffTicket, verifyInboundHandoffTicket } from '../runtime/inbound-handoff-ticket.mjs';
import { directImageFixture, fixturePdf, fixtureZip } from './attachment-fixtures.mjs';
import { setupEventAuthorizationFixture, until } from './fixtures/event-authorization.mjs';

const projectLabel = '示例交接';
const target = { hostId: 'fixture-wei', projectId: 'fixture-project', threadId: 'fixture-original',
  pageId: 'page_' + 'a'.repeat(32) };
const authorize = 'authorize_personal_inbound_handoff';
const match = 'match_personal_inbound_attachment';
const unavailable = { outcome: 'unavailable' };

test('the signed project command matches the native file quote without an intake reservation', { timeout: 60_000 }, async t => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const files = new Map();
  const fixture = await setupEventAuthorizationFixture(t, {
    enableAttachmentHandoff: true,
    inboundHandoffTicket: { ...target, projectLabel, privateKey, bindingActive: () => true },
    openPrivateAttachmentChannel: ({ botId, scannerId }) => ({
      tools: [readTool()],
      canUse: ({ binding }) => binding.botId === botId && binding.senderId === scannerId,
      verifyInbound: ({ attachmentId }) => files.has(attachmentId),
      async describeInbound({ attachmentId, stillAuthorized }) {
        return await stillAuthorized() ? files.get(attachmentId) : null;
      },
      async readAttachmentChunk({ attachmentId, offset, stillAuthorized }) {
        if (!await stillAuthorized()) return { isError: true, content: [] };
        const { bytes, ...metadata } = files.get(attachmentId);
        return { structuredContent: { ...metadata, attachmentId, offset, nextOffset: null,
          mimeType: 'application/zip' }, content: [{ type: 'resource', resource: {
          uri: `urn:dotbridge:private-attachment:${attachmentId}#${offset}`,
          mimeType: 'application/octet-stream', blob: bytes.toString('base64'),
        } }] };
      },
    }),
  });
  const call = async (name, args, token) => (await fixture.rpc('tools/call', { name, arguments: args },
    token ? { token } : undefined)).result;
  async function publish() {
    const attachmentId = randomUUID();
    const bytes = Buffer.from(`private fixture ${attachmentId}`);
    files.set(attachmentId, { name: 'fixture.zip', bytes, byteCount: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'), expiresAt: Date.now() + 90_000 });
    const response = await fixture.publishAttachment({ attachmentId, occurredAt: Date.now(), attachmentKind: 'archive' });
    assert.equal(response.status, 202, await response.clone().text());
    const { id: eventId } = await response.json();
    await fixture.acknowledge(eventId);
    await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
    return { eventId, attachmentId };
  }
  async function quote(text, attachmentId) {
    const input = fixture.input(text, { reference: {} });
    input.attachmentReference = attachmentId;
    const response = await fixture.inbound(input);
    assert.equal(response.status, 202, await response.clone().text());
    return (await response.json()).id;
  }

  for (const text of [
    '#示例交接，将此份文件交给原会话',
    '#示例交接，这是最新日志，将给原会话分析',
    '#示例交接：我要复查重启，你分析这份文件后交给原会话定位原因',
  ]) {
    const selected = await publish();
    await publish();
    const commandEventId = await quote(text, selected.attachmentId);
    assert.deepEqual((await call(match, { eventId: commandEventId })).structuredContent, unavailable);
    const delivery = await fixture.acknowledge(commandEventId);
    assert.equal(delivery.data.text, text);
    assert.deepEqual((await call(authorize, { eventId: commandEventId })).structuredContent, unavailable);
    const otherGrant = await fixture.otherAccess('personal:subscribe personal:reply');
    assert.deepEqual((await call(match, { eventId: commandEventId }, otherGrant)).structuredContent, unavailable);
    const result = (await call(match, { eventId: commandEventId })).structuredContent;
    assert.deepEqual(result, { outcome: 'matched', matchKind: 'native_quote', ...selected,
      projectLabel, expiresAt: result.expiresAt });
    assert.ok(Number.isSafeInteger(result.expiresAt) && result.expiresAt > Date.now());
    assert.deepEqual((await call(authorize, { eventId: selected.eventId })).structuredContent, unavailable);
    const diagnosticStage = 'program_started';
    assert.deepEqual((await call(authorize, { eventId: commandEventId, diagnosticStage })).structuredContent,
      { outcome: 'diagnostic_recorded', diagnosticStage });
    const handedOff = (await call(authorize, { eventId: commandEventId })).structuredContent;
    assert.equal(handedOff.outcome, 'authorized');
    const ticket = verifyInboundHandoffTicket(publicKey, handedOff.ticket, Date.now());
    assert.equal(ticket.eventId, selected.eventId);
    assert.equal(ticket.attachmentId, selected.attachmentId);
    assert.equal(ticket.threadId, target.threadId);
    assert.equal(ticket.sha256, files.get(selected.attachmentId).sha256);
    assert.ok(ticket.expiresAt <= result.expiresAt);
    const secondQuote = await quote(text, selected.attachmentId);
    await fixture.acknowledge(secondQuote);
    assert.deepEqual((await call(match, { eventId: secondQuote })).structuredContent, unavailable);
  }

  const other = await publish();
  const otherText = '#别的项目 把此日志交给原会话';
  const otherCommand = await quote(otherText, other.attachmentId);
  assert.equal((await fixture.acknowledge(otherCommand)).data.text, otherText);
  assert.deepEqual((await call(match, { eventId: otherCommand })).structuredContent, unavailable);
  assert.deepEqual((await call(authorize, { eventId: otherCommand })).structuredContent, unavailable);
  const correctCommand = await quote('#示例交接 将此日志交给原会话', other.attachmentId);
  await fixture.acknowledge(correctCommand);
  const correctMatch = (await call(match, { eventId: correctCommand })).structuredContent;
  assert.deepEqual(correctMatch, {
    outcome: 'matched', matchKind: 'native_quote', ...other, projectLabel,
    expiresAt: correctMatch.expiresAt,
  });
  const correctTicket = (await call(authorize, { eventId: correctCommand })).structuredContent;
  assert.equal(correctTicket.outcome, 'authorized');
  assert.equal(verifyInboundHandoffTicket(publicKey, correctTicket.ticket, Date.now()).attachmentId, other.attachmentId);
  const noQuote = await fixture.accept('#示例交接 这是刚才的文件，请交给原会话');
  await fixture.acknowledge(noQuote);
  assert.notEqual((await call(match, { eventId: noQuote })).structuredContent.outcome, 'matched');
  assert.deepEqual((await call(authorize, { eventId: noQuote })).structuredContent, unavailable);
});

test('a fixed project can bind a file held by an unrelated legacy quote and open one watch', async t => {
  const { PersonalStore } = await import('../runtime/v21-worker.mjs');
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'dotbridge-legacy-quote-'));
  const namespace = 'messages';
  const objectName = 'fixture';
  const grantId = 'fixture-grant';
  const subscriptionId = 'fixture-subscription';
  const scope = { grantId, sourceSubscription: subscriptionId, bindingKey: 'fixture-pairing', ownerKeyVersion: 'fixture-owner-key' };
  const oldCommandId = randomUUID();
  const correctCommandId = randomUUID();
  const oldText = '#别的项目 把此日志交给原会话';
  const correctText = '#示例交接 把此日志交给原会话';
  const batchText = '#示例交接 将上边的两份日志和三张图片发给原会话';
  const outerDigest = (id, text) => createHash('sha256').update(id + '\n' + text).digest('hex');
  const open = { action: 'open', eventId: correctCommandId, outerDigest: outerDigest(correctCommandId, correctText),
    projectId: target.projectId, threadId: target.threadId, reportEveryMinutes: 0 };
  const batchEventId = randomUUID();
  const batchOpen = { ...open, eventId: batchEventId, outerDigest: outerDigest(batchEventId, batchText) };
  const batchFiles = ['archive', 'image', 'image', 'archive', 'image']
    .map(kind => ({ eventId: randomUUID(), attachmentId: randomUUID(), kind }));
  const file = { eventId: randomUUID(), attachmentId: randomUUID() };
  const now = Date.now();
  let dbNamespace = createDurableNamespace({ Store: PersonalStore, env: {}, directory, namespace });
  t.after(async () => { await dbNamespace.close(); await rm(directory, { recursive: true, force: true }); });
  const legacy = dbNamespace.getByName(objectName);
  const storageDigest = createHash('sha256').update(JSON.stringify(objectName)).digest('hex');
  const databasePath = join(directory, `${namespace}-${storageDigest}.sqlite`);
  const db = new DatabaseSync(databasePath);
  try {
    db.prepare(`UPDATE personal_state SET mode='auto', replies_enabled=1, grant_id=?, subscription_id=?, expires_at=?, owner_key_version=?`)
      .run(grantId, subscriptionId, now + 90_000, scope.ownerKeyVersion);
    const insertEvent = db.prepare(`INSERT INTO personal_events
      (id, message_key, grant_id, text, occurred_at, payload_until, retain_until, event_state, received)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'accepted', 1)`);
    insertEvent.run(file.eventId, file.eventId, grantId, null, now, now + 90_000, now + 180_000);
    insertEvent.run(oldCommandId, oldCommandId, grantId, oldText, now, now + 90_000, now + 180_000);
    insertEvent.run(correctCommandId, correctCommandId, grantId, correctText, now, now + 90_000, now + 180_000);
    db.prepare('INSERT INTO personal_attachment_events (event_id, attachment_id) VALUES (?, ?)').run(file.eventId, file.attachmentId);
    const addQuote = db.prepare(`INSERT INTO personal_attachment_handoffs
      (command_event_id, subscription_id, quoted_attachment_id, project_label) VALUES (?, ?, ?, ?)`);
    addQuote.run(oldCommandId, subscriptionId, file.attachmentId, null);
    addQuote.run(correctCommandId, subscriptionId, file.attachmentId, projectLabel);
    db.prepare(`INSERT INTO personal_task_subscription
      (singleton, subscription_id, source_subscription, grant_id, pairing_key, callback_url, signing_key, owner_key_version,
        expires_at, verified_at, revision) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`)
      .run('task-subscription', subscriptionId, grantId, scope.bindingKey, 'https://example.invalid/tasks', 'fixture-signing-key',
        scope.ownerKeyVersion, now + 90_000, now);
    const addTask = db.prepare(`INSERT INTO personal_task_sources
      (event_id, pairing_key, subscription_id, outer_digest, expires_at, can_open) VALUES (?, ?, ?, ?, ?, 0)`);
    addTask.run(oldCommandId, scope.bindingKey, subscriptionId, outerDigest(oldCommandId, oldText), now + 90_000);
    addTask.run(correctCommandId, scope.bindingKey, subscriptionId, open.outerDigest, now + 90_000);
    const addFile = db.prepare(`INSERT INTO personal_attachment_events
      (event_id, attachment_id, attachment_kind, subscription_id) VALUES (?, ?, ?, ?)`);
    for (const member of batchFiles) {
      insertEvent.run(member.eventId, member.eventId, grantId, null, now, now + 90_000, now + 180_000);
      addFile.run(member.eventId, member.attachmentId, member.kind, subscriptionId);
    }
    insertEvent.run(batchEventId, batchEventId, grantId, null, now, now + 90_000, now + 180_000);
    db.prepare(`INSERT INTO personal_attachment_handoffs
      (command_event_id, subscription_id, project_label, preceding_archives, preceding_images) VALUES (?, ?, ?, 2, 3)`)
      .run(batchEventId, subscriptionId, projectLabel);
    addTask.run(batchEventId, scope.bindingKey, subscriptionId, batchOpen.outerDigest, now + 90_000);
  } finally { db.close(); }
  assert.equal((await legacy.attachmentHandoff(oldCommandId, grantId, subscriptionId, file)).outcome, 'matched');
  await dbNamespace.close();
  dbNamespace = createDurableNamespace({ Store: PersonalStore,
    env: { DOTBRIDGE_INBOUND_HANDOFF_TICKET: { projectLabel, ...target } }, directory, namespace });
  const configured = dbNamespace.getByName(objectName);
  assert.deepEqual(await configured.attachmentHandoff(oldCommandId, grantId, subscriptionId), unavailable);
  assert.equal((await configured.attachmentHandoff(correctCommandId, grantId, subscriptionId)).outcome, 'matched');
  assert.deepEqual(await configured.attachmentHandoff(correctCommandId, grantId, subscriptionId, undefined, true), unavailable);
  assert.equal(await configured.trackTask(scope, open), null);
  assert.equal((await configured.attachmentHandoff(correctCommandId, grantId, subscriptionId, file)).outcome, 'matched');
  assert.deepEqual(await configured.attachmentHandoff(correctCommandId, grantId, subscriptionId, undefined, true), {
    outcome: 'matched', matchKind: 'native_quote', ...file, projectLabel, expiresAt: now + 90_000,
  });
  assert.equal(await configured.trackTask(scope, { ...open, eventId: oldCommandId, outerDigest: outerDigest(oldCommandId, oldText) }), null);
  assert.equal(await configured.trackTask(scope, { ...open, outerDigest: '0'.repeat(64) }), null);
  assert.equal(await configured.trackTask(scope, { ...open, projectId: 'other-project' }), null);
  assert.equal(await configured.trackTask(scope, { ...open, threadId: 'other-thread' }), null);
  assert.equal(await configured.trackTask({ ...scope, sourceSubscription: 'other-subscription' }, open), null);
  const [first, replay] = await Promise.all([configured.trackTask(scope, open), configured.trackTask(scope, open)]);
  assert.equal(first.created, true);
  assert.equal(replay.created, false);
  assert.equal(first.watchId, replay.watchId);
  assert.equal(await configured.trackTask(scope, batchOpen), null);
  const testDatabase = new DatabaseSync(databasePath);
  try {
    const changeSubscription = testDatabase.prepare('UPDATE personal_attachment_events SET subscription_id = ? WHERE event_id = ?');
    changeSubscription.run('different-subscription', batchFiles[0].eventId);
    assert.deepEqual(await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId), unavailable);
    changeSubscription.run(subscriptionId, batchFiles[0].eventId);
    const acknowledgeMember = testDatabase.prepare('UPDATE personal_events SET received = ? WHERE id = ?');
    acknowledgeMember.run(0, batchFiles[0].eventId);
    assert.deepEqual(await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId),
      { outcome: 'waiting_for_receipts', expiresAt: now + 90_000, files: batchFiles });
    assert.deepEqual(await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId, void 0, true), unavailable);
    assert.equal(await configured.trackTask(scope, batchOpen), null);
    acknowledgeMember.run(1, batchFiles[0].eventId);
  } finally { testDatabase.close(); }
  const tentative = await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId);
  assert.deepEqual(tentative, {
    outcome: 'matched', matchKind: 'preceding_files', files: batchFiles, projectLabel, expiresAt: now + 90_000,
  });
  assert.equal(await configured.trackTask(scope, batchOpen), null);
  const changed = [...batchFiles].reverse();
  assert.deepEqual(await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId, changed), unavailable);
  assert.deepEqual(await configured.precedingAttachmentHandoff(batchEventId, grantId, subscriptionId, batchFiles), tentative);
  assert.equal(await configured.trackTask(scope, { ...batchOpen, threadId: 'other-thread' }), null);
  const [batchFirst, batchReplay] = await Promise.all([configured.trackTask(scope, batchOpen), configured.trackTask(scope, batchOpen)]);
  assert.equal(batchFirst.created, true);
  assert.equal(batchReplay.created, false);
  assert.equal(batchFirst.watchId, batchReplay.watchId);
});

test('signed exact-count commands freeze and authorize only the requested preceding files and images', { timeout: 90_000 }, async t => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const staged = new Map();
  const unavailableId = new Set();
  const fixture = await setupEventAuthorizationFixture(t, {
    enableAttachmentHandoff: true,
    inboundHandoffTicket: { ...target, projectLabel, privateKey, bindingActive: () => true },
    openPrivateAttachmentChannel: ({ botId, scannerId }) => ({
      tools: [readTool()],
      canUse: ({ binding }) => binding.botId === botId && binding.senderId === scannerId,
      verifyInbound: ({ attachmentId }) => staged.has(attachmentId) && !unavailableId.has(attachmentId),
      async describeInbound({ attachmentId, stillAuthorized }) {
        return await stillAuthorized() && !unavailableId.has(attachmentId) ? staged.get(attachmentId) : null;
      },
    }),
  });
  const call = async (name, args, token) => (await fixture.rpc('tools/call', { name, arguments: args },
    token ? { token } : undefined)).result.structuredContent;
  async function accepted(eventId) {
    await until(async () => (await (await fixture.eventStatus(eventId)).json()).eventState === 'accepted');
  }
  async function acknowledged(eventId) {
    const delivered = await fixture.acknowledge(eventId);
    await accepted(eventId);
    return delivered;
  }
  async function publish(kind, index, acknowledgeNow = true) {
    const attachmentId = randomUUID();
    const { name, bytes } = kind === 'file' ? { name: 'report.pdf', bytes: fixturePdf(`Synthetic report ${index}`) }
      : kind === 'archive' ? { name: 'fixture.zip', bytes: fixtureZip(Buffer.from(`Synthetic log ${index}\n`)) }
      : { name: 'image.png', bytes: directImageFixture({ level: index % 10 }).bytes };
    staged.set(attachmentId, { name, byteCount: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'), expiresAt: Date.now() + 180_000 });
    const response = await fixture.publishAttachment({ attachmentId, occurredAt: Date.now(), attachmentKind: kind });
    assert.equal(response.status, 202, await response.clone().text());
    const { id: eventId } = await response.json();
    if (acknowledgeNow) await acknowledged(eventId);
    else await accepted(eventId);
    return { eventId, attachmentId, kind };
  }
  const originals = [];
  for (const kind of ['image', 'archive', 'image', 'archive', 'image']) {
    originals.push(await publish(kind, originals.length, originals.length !== 2));
  }
  const text = '#示例交接，将上边的２个日志和三张图片发给原会话分析';
  const eventId = await fixture.accept(text);
  assert.equal((await acknowledged(eventId)).data.text, text);
  const member = originals[1];
  const ticketArgs = { eventId, originalEventId: member.eventId };
  const waiting = await call(match, { eventId });
  assert.deepEqual(waiting, { outcome: 'waiting_for_receipts', expiresAt: waiting.expiresAt });
  assert.ok(waiting.expiresAt > Date.now());
  assert.deepEqual(await call(authorize, ticketArgs), unavailable);
  unavailableId.add(originals[2].attachmentId);
  assert.deepEqual(await call(match, { eventId }), unavailable);
  assert.deepEqual(await call(authorize, ticketArgs), unavailable);
  unavailableId.clear();
  await acknowledged(originals[2].eventId);
  const [first, duplicate] = await Promise.all([call(match, { eventId }), call(match, { eventId })]);
  assert.deepEqual(first, { outcome: 'matched', matchKind: 'preceding_files', projectLabel, expiresAt: first.expiresAt, files: originals });
  assert.ok(first.expiresAt > Date.now());
  assert.deepEqual(duplicate, first);
  assert.deepEqual(await call(authorize, { eventId }), unavailable);
  assert.deepEqual(await call(authorize, { eventId, originalEventId: randomUUID() }), unavailable);
  const otherGrant = await fixture.otherAccess('personal:subscribe personal:reply');
  assert.deepEqual(await call(authorize, ticketArgs, otherGrant), unavailable);
  assert.deepEqual(await call(authorize, { ...ticketArgs, diagnosticStage: 'program_started' }),
    { outcome: 'diagnostic_recorded', diagnosticStage: 'program_started' });
  for (const selected of [originals[0], member]) {
    const rescued = await call(authorize, { eventId, originalEventId: selected.eventId });
    assert.equal(rescued.outcome, 'authorized');
    const claims = verifyInboundHandoffTicket(publicKey, rescued.ticket, Date.now());
    assert.equal(claims.eventId, selected.eventId);
    assert.equal(claims.attachmentId, selected.attachmentId);
    assert.equal(claims.sha256, staged.get(selected.attachmentId).sha256);
    assert.ok(claims.expiresAt <= first.expiresAt && claims.expiresAt - claims.issuedAt <= 90_000);
  }
  unavailableId.add(member.attachmentId);
  assert.deepEqual(await call(authorize, ticketArgs), unavailable);
  unavailableId.clear();
  const quoted = fixture.input('#示例交接 将这张图片发给原会话', { reference: {} });
  quoted.attachmentReference = originals[0].attachmentId;
  const quotedResponse = await fixture.inbound(quoted);
  assert.equal(quotedResponse.status, 202, await quotedResponse.clone().text());
  const { id: quotedId } = await quotedResponse.json();
  await acknowledged(quotedId);
  assert.deepEqual(await call(match, { eventId: quotedId }), unavailable);
  const otherImage = await publish('image', 6);
  await publish('archive', 7);
  await publish('image', 8);
  const shortCount = await fixture.accept('#示例交接 将上面的一个日志和一张图片发给原会话');
  await acknowledged(shortCount);
  assert.deepEqual(await call(match, { eventId: shortCount }), unavailable);
  assert.deepEqual(await call(authorize, { eventId: shortCount, originalEventId: otherImage.eventId }), unavailable);
  assert.deepEqual(await call(authorize, { eventId, originalEventId: otherImage.eventId }), unavailable);
  assert.deepEqual(await call(match, { eventId }), first);

  async function group(kinds, text) {
    const files = [];
    for (const [index, kind] of kinds.entries()) files.push(await publish(kind, index));
    const commandEventId = await fixture.accept(text);
    assert.equal((await acknowledged(commandEventId)).data.text, text);
    return { files, commandEventId, result: await call(match, { eventId: commandEventId }) };
  }
  const generic = await group(['archive', 'image', 'file'], '#示例交接 将上边的两份文件和一张图片发给原会话');
  assert.deepEqual(generic.result.files, generic.files);
  const pdf = generic.files.find(member => member.kind === 'file');
  const pdfTicket = await call(authorize, { eventId: generic.commandEventId, originalEventId: pdf.eventId });
  assert.equal(pdfTicket.outcome, 'authorized');
  const pdfClaims = verifyInboundHandoffTicket(publicKey, pdfTicket.ticket, Date.now());
  assert.equal(pdfClaims.attachmentId, pdf.attachmentId);
  assert.equal(pdfClaims.name, 'report.pdf');
  const wrongKind = await group(['archive', 'archive', 'image'], '#示例交接 将上边的1个日志、1份文件和1张图片发给原会话');
  assert.deepEqual(wrongKind.result, unavailable);
  const disjoint = await group(['archive', 'file', 'image'], '#示例交接 将上边的1个日志、1份文件和1张图片发给原会话');
  assert.deepEqual(disjoint.result.files, disjoint.files);
});

test('The ticket service signs and verifies the exact names of common attachments under the original ticket scope', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const now = Date.now();
  const claims = { ...target, eventId: randomUUID(), attachmentId: randomUUID(), byteCount: 1,
    sha256: createHash('sha256').update(Buffer.from([42])).digest('hex'), issuedAt: now, expiresAt: now + 90_000 };
  for (const name of ['复查表.xlsx', '复查图片.webp', '现场日志.log', '论文.pdf', '日志备份.tar.gz']) {
    const authorized = { ...claims, name };
    assert.deepEqual(verifyInboundHandoffTicket(publicKey, signInboundHandoffTicket(privateKey, authorized), now), authorized);
  }
  for (const name of ['../report.xlsx', 'credentials.log', 'CON.webp', 'attachment.apk']) {
    assert.throws(() => signInboundHandoffTicket(privateKey, { ...claims, name }), TypeError);
  }
});
