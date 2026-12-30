import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readdir, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { ownerAttachmentBindingKey } from '../../offline/ilink/personal-file-bridge.mjs';
import { createIlinkAdapter } from '../../offline/ilink/adapter.js';
import { runPersonalRelay } from '../../relay/personal-run.js';
import { runRelay } from '../../relay/run.js';
import { createStandalone } from '../../runtime/server.mjs';
import { ownerPeerBinding } from '../../wechat/scope.js';
import { authorize, callbackOrigin, certificate, eventName, jsonPost, key, loopback, origin, redirect } from './standalone-https.mjs';
import { until } from './event-authorization.mjs';

export const dueEvent = 'dotbridge.personal_task.due';
const scopes = 'personal:subscribe personal:reply personal:proactive';
const sha = value => createHash('sha256').update(value).digest('hex');
const unexpectedAttachment = () => assert.fail('Task notifications do not request attachment access');

export async function taskResumeFixture(t, { attachments = true } = {}) {
  const parent = await mkdtemp(join(await realpath(tmpdir()), 'dotbridge-watch-'));
  const directory = join(parent, 'state');
  const tls = await certificate(parent);
  const keys = { owner: key(), adapter: key(), relay: key(), peerOps: key(), proactiveDispatch: key(), ops: key() };
  const binding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
  const pairing = { pairingId: randomUUID(), botId: binding.botId, scannerId: binding.senderId, botToken: 'fixture-token' };
  const fingerprint = sha(JSON.stringify([pairing.pairingId, ownerPeerBinding(binding)]));
  const bindingKey = ownerAttachmentBindingKey(pairing);
  let activeBinding = bindingKey;
  const subscriptions = new Map([eventName, dueEvent].map(name => [name, {
    name, url: callbackOrigin + '/' + name, key: randomBytes(32), deliveries: [], verifications: 0,
  }]));
  const ordinary = subscriptions.get(eventName);
  const due = subscriptions.get(dueEvent);
  const dueResponses = [];
  let pendingCallback;
  let app, fetcher, relayStop, relayTask, relayError;
  let relayCycles = 0;

  function callback({ beforeWrite }) {
    return async (job, signal) => {
      try {
        const sub = [...subscriptions.values()].find(row => row.url === job.url);
        assert.ok(sub, 'Unexpected callback destination');
        const headers = new Headers(job.headers);
        const signed = [headers.get('webhook-id'), headers.get('webhook-timestamp'), job.body].join('.');
        const signingKeys = [sub.key];
        if (sub.previous && job.kind === 'event') signingKeys.push(sub.previous);
        const signatures = signingKeys.map(secret => 'v1,' + createHmac('sha256', secret).update(signed).digest('base64'));
        assert.equal(headers.get('webhook-signature'), signatures.join(' '));
        if (!await beforeWrite(job, signal)) return { status: 409 };
        const body = JSON.parse(job.body);
        if (job.kind === 'verification') {
          assert.equal(body.type, 'verification');
          sub.verifications++;
          return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
        }
        assert.equal(job.kind, 'event');
        assert.equal(body.name, sub.name);
        assert.equal(headers.get('x-mcp-subscription-id'), sub.id);
        assert.equal(headers.get('webhook-id'), body.eventId);
        if (sub === due) {
          const expected = ['wakeId', 'watchId'];
          if (body.data.additionalWatchIds) {
            expected.unshift('additionalWatchIds');
            assert.ok(Array.isArray(body.data.additionalWatchIds) && body.data.additionalWatchIds.length > 0);
          }
          assert.deepEqual(Object.keys(body.data).sort(), expected);
          assert.equal(body.data.wakeId, body.eventId);
        } else {
          assert.equal(body.data.eventId, body.eventId);
        }
        sub.deliveries.push(body);
        if (sub === ordinary && pendingCallback) await pendingCallback.promise;
        return { status: sub === due ? dueResponses.shift() ?? 204 : 204 };
      } catch (error) {
        relayError ??= error;
        throw error;
      }
    };
  }

  async function boot() {
    app = await createStandalone({
      config: { origin, callbackOrigin, redirect, binding, keys }, tls, directory,
      allowBusiness: true, allowProactive: true, proactiveBindingFingerprint: fingerprint,
      loadEventAuthorizationBinding: async () => activeBinding,
      selectedResultDelivery: attachments ? { mcpOnly: true, stage: unexpectedAttachment, beginUpload: unexpectedAttachment,
        reserveResult: unexpectedAttachment, submitResult: unexpectedAttachment } : undefined,
    });
    await new Promise((resolve, reject) => {
      app.server.once('error', reject);
      app.server.listen(0, '127.0.0.1', resolve);
    });
    fetcher = loopback(app.server.address().port, tls.cert);
    relayStop = new AbortController();
    relayTask = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin,
      relayToken: keys.relay, signal: relayStop.signal, makeSender: callback,
      async fetcher(path, options) {
        const response = await fetcher(path, options);
        if (new URL(path, origin).pathname === '/relay/claim' && response.status === 204) relayCycles++;
        return response;
      },
      runner: options => runRelay({ ...options, idlePollMs: 250 }),
    });
  }
  async function stop() {
    pendingCallback?.resolve();
    relayStop?.abort();
    await relayTask;
    await app?.close();
  }
  t.after(async () => {
    try { await stop(); } finally { await rm(parent, { recursive: true, force: true }); }
    if (relayError) throw relayError;
  });
  await boot();
  const grant = await authorize(fetcher, keys.owner, scopes);
  async function rpc(method, params, token = grant.access) {
    const response = await fetcher('/mcp', jsonPost({ jsonrpc: '2.0', id: 1, method, params }, token));
    const body = await response.json();
    if (relayError) throw relayError;
    return body;
  }
  const call = (name, args, token) => rpc('tools/call', { name, arguments: args }, token);
  const subscription = sub => ({ name: sub.name, arguments: {},
    delivery: { mode: 'webhook', url: sub.url, secret: 'whsec_' + sub.key.toString('base64') } });
  async function subscribe(sub) {
    const answer = await rpc('events/subscribe', subscription(sub));
    assert.ok(answer.result?.id, JSON.stringify(answer.error));
    if (sub.id) assert.equal(answer.result.id, sub.id);
    sub.id = answer.result.id;
  }
  await subscribe(ordinary);
  const controls = await fetcher('/personal/controls', jsonPost({ mode: 'auto', repliesEnabled: true }, keys.peerOps));
  assert.equal(controls.status, 200);
  await delay(15);
  let serial = 9007199254740992n;
  async function accept(text, reference, adapter) {
    const message = { message_id: String(serial++), message_type: 1, message_state: 2, create_time_ms: Date.now(),
      from_user_id: binding.senderId, to_user_id: binding.botId,
      item_list: [{ type: 1, text_item: { text }, ...(reference === undefined ? {} : { ref_msg: reference }) }] };
    const envelope = { kind: 'live', chatType: 'direct', routeKind: 'owner-peer', ...binding, message };
    let eventId;
    if (adapter) {
      message.context_token = 'fixture-context';
      const result = await adapter.acceptInbound(envelope);
      assert.equal(result.ok, true);
      eventId = result.eventId;
    } else {
      const response = await fetcher('/personal/inbound', jsonPost(envelope, keys.adapter));
      assert.equal(response.status, 202);
      eventId = (await response.json()).id;
    }
    const expected = pendingCallback ? 'sending' : 'accepted';
    await until(async () => {
      if (relayError) throw relayError;
      const info = await fetcher('/personal/status/' + eventId, { headers: { Authorization: 'Bearer ' + keys.ops } });
      return info.status === 200 && (await info.json()).eventState === expected &&
        ordinary.deliveries.some(body => body.eventId === eventId);
    }, 5_000);
    const deliveries = ordinary.deliveries.filter(body => body.eventId === eventId);
    assert.equal(deliveries.length, 1);
    return { eventId, outerDigest: sha(eventId + '\n' + deliveries[0].data.text) };
  }
  async function database(fn) {
    const files = (await readdir(directory)).filter(name => /^messages-.*\.sqlite$/u.test(name));
    assert.equal(files.length, 1);
    const db = new DatabaseSync(join(directory, files[0]), { timeout: 2_000 });
    try { return fn(db); } finally { db.close(); }
  }
  function outboxQuery(query) {
    const db = new DatabaseSync(join(directory, 'proactive.sqlite'), { timeout: 2_000 });
    try { db.exec(query); } finally { db.close(); }
  }
  return {
    rpc, call, accept, subscribe, due, ordinary, dueResponses,
    acceptVoice(text, { extra = {}, sourceId = String(serial++), fields = {} } = {}) {
      const message = { message_id: sourceId, message_type: 1, create_time_ms: Date.now(),
        from_user_id: binding.senderId, to_user_id: binding.botId,
        item_list: [{ type: 3, voice_item: { text }, ...extra }], ...fields };
      return fetcher('/personal/inbound', jsonPost({ kind: 'live', chatType: 'direct', routeKind: 'owner-peer',
        ...binding, message }, keys.adapter));
    },
    holdCallback() { pendingCallback = Promise.withResolvers(); },
    releaseCallback() {
      pendingCallback.resolve();
      pendingCallback = undefined;
    },
    async rotateDueKey() {
      due.previous = due.key;
      due.key = randomBytes(32);
      await subscribe(due);
    },
    track: (args, token) => call('track_personal_task', args, token),
    unsubscribe: sub => rpc('events/unsubscribe', subscription(sub)),
    otherAccess: async () => (await authorize(fetcher, keys.owner, scopes)).access,
    restart: async () => { await stop(); await boot(); },
    blockOutbox() {
      // Leave the task transaction committed while the independent outbox refuses its first write.
      outboxQuery("CREATE TRIGGER fixture_interrupt BEFORE INSERT ON proactive_outbox BEGIN SELECT RAISE(ABORT,'outbox unavailable'); END");
    },
    async restartWithOutboxRestored() {
      await stop();
      outboxQuery('DROP TRIGGER fixture_interrupt');
      await boot();
    },
    blockNoticeRemoval: () => database(db => db.exec(
      "CREATE TRIGGER fixture_notice BEFORE DELETE ON personal_task_notices BEGIN SELECT RAISE(ABORT,'notice removal unavailable'); END")),
    async restartWithRemovalRestored() {
      await stop();
      await database(db => db.exec('DROP TRIGGER fixture_notice'));
      await boot();
    },
    pendingNotices: () => database(db => db.prepare('SELECT request_id FROM personal_task_notices').all()
      .map(row => row.request_id)),
    changeBinding() { activeBinding = sha(randomUUID()); },
    controls: async () => (await fetcher('/personal/controls', { headers: { Authorization: 'Bearer ' + keys.peerOps } })).json(),
    replyAdapter(sendText, replyDiagnostic) {
      return createIlinkAdapter({
        verifyDirect: envelope => envelope, credentialStore: { load: () => ({ binding: ownerPeerBinding(binding), botToken: pairing.botToken }) },
        workerRequest: (path, data) => fetcher(path, jsonPost(data, keys.adapter)),
        verifyUnknownReplyIsolation: async () => {
          const response = await fetcher('/personal/peer-readiness', { headers: { Authorization: 'Bearer ' + keys.peerOps } });
          const state = await response.json();
          return state.mode === 'auto' && state.repliesEnabled && state.subscription.id === ordinary.id;
        },
        sendText, replyDiagnostic,
      });
    },
    replyState: async eventId => (await (await fetcher('/personal/status/' + eventId,
      { headers: { Authorization: 'Bearer ' + keys.ops } })).json()).replyState,
    async submitQuestion(eventId) {
      const reply = (route, body = {}) => fetcher('/personal/replies/' + route, jsonPost(body, keys.adapter));
      const claim = await (await reply('claim')).json();
      assert.equal(claim.eventId, eventId);
      const ref = { eventId, claimId: claim.claimId };
      assert.equal((await reply('check', ref)).status, 204);
      assert.equal((await reply('result', { ...ref, outcome: 'submitted', replyId: String(serial++) })).status, 200);
      assert.equal((await reply('claim')).status, 204);
      return claim.text;
    },
    proactive: (route, data = {}) => fetcher('/personal/proactive/' + route,
      jsonPost({ bindingFingerprint: fingerprint, ...data }, keys.proactiveDispatch)),
    revoke: () => fetcher('/oauth/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token_type_hint: 'refresh_token', token: grant.refresh, client_id: grant.clientId }).toString() }),
    dueNow: (...watchIds) => database(db => {
      db.exec('BEGIN IMMEDIATE');
      db.exec('UPDATE personal_task_subscription SET last_wake=0');
      const due = db.prepare('UPDATE personal_task_watches SET next_due=0 WHERE watch_id=?');
      for (const id of watchIds) assert.equal(due.run(id).changes, 1);
      db.exec('COMMIT');
    }),
    reportNow: watchId => database(db => {
      const updated = db.prepare('UPDATE personal_task_watches SET report_at=? WHERE watch_id=?').run(Date.now() - 1000, watchId);
      assert.equal(updated.changes, 1);
    }),
    overdueWithinThrottle: watchId => database(db => {
      assert.equal(db.prepare('UPDATE personal_task_watches SET next_due=0 WHERE watch_id=?').run(watchId).changes, 1);
    }),
    waitForIdle: async () => {
      const current = relayCycles;
      await until(() => {
        if (relayError) throw relayError;
        return relayCycles >= current + 3;
      }, 6_000);
    },
    nextWake: index => until(() => {
      if (relayError) throw relayError;
      return due.deliveries[index];
    }, 12_000),
  };
}
