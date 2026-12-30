import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { runPeerCli } from '../offline/ilink/peer-run.js';
import { runPersonalRelay } from '../relay/personal-run.js';
import { createStandalone } from '../runtime/server.mjs';

const origin = 'https://dotbridge.test';
const redirect = 'https://oauth-client.test/callback';
const callbackOrigin = 'https://connectors.api.openai.com';
const scope = 'personal:subscribe personal:reply';
const eventName = 'dotbridge.personal_message.created';
const key = () => randomBytes(32).toString('base64url');

async function certificate(directory) {
  const gitOpenSSL = 'C:/Program Files/Git/usr/bin/openssl.exe';
  const openssl = process.env.OPENSSL ?? (process.platform === 'win32' && existsSync(gitOpenSSL) ? gitOpenSSL : 'openssl');
  const privateKey = join(directory, 'local-key.pem');
  const pem = join(directory, 'local-cert.pem');
  execFileSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=dotbridge.test',
    '-addext', 'subjectAltName=DNS:dotbridge.test', '-keyout', privateKey, '-out', pem], { stdio: 'ignore' });
  return { key: await readFile(privateKey), cert: await readFile(pem) };
}

function loopback(port, cert) {
  return (where, options = {}) => new Promise((ok, fail) => {
    const url = new URL(where, origin);
    assert.equal(url.origin, origin);
    const headers = new Headers(options.headers);
    if (!headers.has('host')) headers.set('host', url.host);
    const req = request({ hostname: '127.0.0.1', port, path: url.pathname + url.search, servername: url.hostname,
      ca: cert, method: options.method ?? 'GET', headers: Object.fromEntries(headers), signal: options.signal }, (res) => {
      const chunks = [];
      res.on('data', (x) => chunks.push(x));
      res.on('error', fail);
      res.on('end', () => {
        const outputHeaders = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) outputHeaders.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        ok(new Response(chunks.length ? Buffer.concat(chunks) : null, { status: res.statusCode, headers: outputHeaders }));
      });
    });
    req.on('error', fail);
    req.end(options.body);
  });
}

function jsonPost(body, token) {
  return { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body) };
}

async function authorize(fetcher, owner) {
  const registration = await fetcher('/oauth/register', jsonPost({ redirect_uris: [redirect],
    token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] }));
  assert.equal(registration.status, 201);
  const { client_id } = await registration.json();
  const verifier = key();
  const resource = origin + '/mcp';
  const consent = await fetcher('/authorize?' + new URLSearchParams({ response_type: 'code', client_id, redirect_uri: redirect,
    resource, scope, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', state: randomUUID() }));
  assert.equal(consent.status, 200);
  const handle = (await consent.text()).match(/name="handle" value="([^"]+)"/)?.[1];
  assert.ok(handle);
  const form = (path, fields, headers = {}) => fetcher(path, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(fields).toString() });
  const grant = await form('/authorize', { handle, decision: 'approve', ownerKey: owner },
    { Cookie: consent.headers.getSetCookie()[0].split(';')[0], Origin: origin });
  assert.equal(grant.status, 303);
  const code = new URL(grant.headers.get('location')).searchParams.get('code');
  const first = await form('/oauth/token', { grant_type: 'authorization_code', code, code_verifier: verifier, client_id, redirect_uri: redirect, resource });
  assert.equal(first.status, 200);
  const previous = await first.json();
  const refreshed = await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: previous.refresh_token, client_id, resource });
  assert.equal(refreshed.status, 200);
  const current = await refreshed.json();
  assert.ok(current.access_token && current.refresh_token);
  assert.notEqual(current.access_token, previous.access_token);
  return { access: current.access_token, refresh: current.refresh_token, clientId: client_id, resource };
}

test('DotBridge HTTPS opens closed, signs a subscription, then preserves OAuth, receipts and spent send permits across restart', { timeout: 45_000 }, async (t) => {
  const parent = await mkdtemp(join(tmpdir(), 'dotbridge-test-'));
  const directory = join(parent, 'state');
  const tls = await certificate(parent);
  const keys = { owner: key(), peerOps: key(), adapter: key(), relay: key(), ops: key() };
  const binding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
  const config = { origin, redirect, callbackOrigin, binding, keys };
  let app, fetcher, unsubscribeRelay, relayTask;
  const received = [];
  const relayEvidence = [];
  const signingKey = randomBytes(32);
  const halt = async () => {
    unsubscribeRelay?.abort();
    await relayTask;
    unsubscribeRelay = relayTask = undefined;
    await app?.close();
    app = undefined;
  };
  t.after(async () => { await halt(); await rm(parent, { recursive: true, force: true }); });
  const boot = async (allowBusiness) => {
    app = await createStandalone({ config, directory, tls, allowBusiness });
    await new Promise((ok, fail) => { app.server.once('error', fail); app.server.listen(0, '127.0.0.1', ok); });
    fetcher = loopback(app.server.address().port, tls.cert);
    unsubscribeRelay = new AbortController();
    relayTask = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin,
      relayToken: keys.relay, fetcher, signal: unsubscribeRelay.signal, logger: (row) => relayEvidence.push(row),
      makeSender: ({ beforeWrite }) => async (job, signal) => {
        const headers = new Headers(job.headers);
        const id = headers.get('webhook-id');
        assert.equal(headers.get('webhook-signature'),
          'v1,' + createHmac('sha256', signingKey).update(`${id}.${headers.get('webhook-timestamp')}.${job.body}`).digest('base64'));
        const body = JSON.parse(job.body);
        assert.equal(await beforeWrite(job, signal), true);
        if (job.kind === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
        assert.equal(await beforeWrite(job, signal), false);
        assert.equal(id, body.eventId);
        received.push(body);
        return { status: 204 };
      } });
  };
  const read = (path, token) => fetcher(path, { headers: { Authorization: `Bearer ${token}` } });
  const controls = () => read('/personal/controls', keys.peerOps).then((r) => r.json());
  const arm = () => fetcher('/personal/controls', jsonPost({ mode: 'auto', repliesEnabled: true }, keys.peerOps));
  const intake = (message) => fetcher('/personal/inbound', jsonPost({ kind: 'live', chatType: 'direct', routeKind: 'owner-peer', ...binding, message }, keys.adapter));
  let access;
  const rpc = async (method, params) => (await fetcher('/mcp', jsonPost({ jsonrpc: '2.0', id: 1, method, params }, access))).json();

  await boot(false);
  assert.equal((await fetcher('/mcp')).status, 401);
  assert.equal((await fetcher('/mcp', { headers: { Host: 'other.test' } })).status, 421);
  assert.equal((await read('/personal/controls', keys.adapter)).status, 401);
  assert.equal((await controls()).mode, 'off');
  assert.equal((await arm()).status, 409);
  const grant = await authorize(fetcher, keys.owner);
  access = grant.access;
  const subscription = await rpc('events/subscribe', { name: eventName, arguments: {}, delivery: {
    mode: 'webhook', url: callbackOrigin + '/fixture', secret: 'whsec_' + signingKey.toString('base64'),
  } });
  assert.ok(subscription.result?.id, JSON.stringify(relayEvidence));
  assert.equal((await read('/personal/peer-readiness', keys.peerOps).then((r) => r.json())).subscription.id, subscription.result.id);
  assert.equal((await intake({})).status, 409);
  assert.equal(received.length, 0);
  await halt();

  // Business is enabled only in this loopback fixture. Both WeChat methods are replaced below.
  await boot(true);
  assert.ok((await rpc('tools/list')).result?.tools.length);
  const renewed = await fetcher('/oauth/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: grant.refresh, client_id: grant.clientId, resource: grant.resource }).toString() });
  assert.equal(renewed.status, 200);
  access = (await renewed.json()).access_token;
  assert.notEqual(access, grant.access);
  assert.equal((await read('/personal/peer-readiness', keys.peerOps).then((r) => r.json())).subscription.id, subscription.result.id);
  assert.equal((await arm()).status, 200);
  const peerStop = new AbortController();
  t.after(() => peerStop.abort());
  let supplierCalls = 0;
  let polls = 0;
  let consumed;
  let original;
  const peer = runPeerCli({ args: ['service'], signal: peerStop.signal, environment: {
    DOTBRIDGE_PUBLIC_ORIGIN: origin, DOTBRIDGE_PEER_ORIGIN: origin, DOTBRIDGE_PEER_DM_CONFIRMED: '1',
    DOTBRIDGE_PEER_ADAPTER_KEY: keys.adapter, DOTBRIDGE_PEER_OPS_KEY: keys.peerOps,
  }, openStore: async () => ({ load: async () => ({ scannerId: binding.senderId, botId: binding.botId, botToken: 'synthetic' }) }),
  openPollState: async () => ({ load: async () => ({ cursor: '', cooldownUntil: 0 }), async save() {} }), emit() {},
  async request(url, init) {
    if (url.origin === origin) {
      if (url.pathname === '/personal/inbound') original = JSON.parse(init.body).message;
      if (url.pathname === '/personal/replies/check') consumed = JSON.parse(init.body);
      const response = await fetcher(url, init);
      if (url.pathname === '/personal/replies/result') setImmediate(() => peerStop.abort());
      return response;
    }
    assert.equal(url.origin, 'https://ilinkai.weixin.qq.com');
    if (url.pathname === '/ilink/bot/getupdates') {
      if (polls++) { await delay(30_000, undefined, { signal: init.signal }).catch(() => {}); return Response.json({ ret: 0 }); }
      await delay(15);
      return Response.json({ ret: 0, get_updates_buf: 'fixture-cursor', msgs: [{ message_id: '90217',
        from_user_id: binding.senderId, to_user_id: binding.botId, group_id: '', message_type: 1, message_state: 2,
        create_time_ms: Date.now(), context_token: 'synthetic-context', item_list: [{ type: 1, text_item: { text: '合成私聊' } }],
      }] });
    }
    assert.equal(url.pathname, '/ilink/bot/sendmessage');
    const reply = JSON.parse(init.body).msg;
    assert.equal(reply.to_user_id, binding.senderId);
    assert.equal(reply.context_token, 'synthetic-context');
    supplierCalls++;
    return Response.json({ ret: 0 });
  } });
  for (let i = 0; !received.length && i < 100; i++) await delay(40);
  assert.equal(received.length, 1);
  const eventId = received[0].eventId;
  assert.equal((await rpc('tools/call', { name: 'record_personal_receipt', arguments: { eventId } })).result.structuredContent.outcome, 'receipt_recorded');
  assert.equal((await rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId, text: '合成回复' } })).result.structuredContent.outcome, 'reply_queued');
  assert.equal(await peer, 0);
  assert.equal(supplierCalls, 1);
  assert.equal((await read('/personal/status/' + eventId, keys.ops).then((r) => r.json())).replyState, 'submitted');
  await halt();

  await boot(true);
  assert.equal((await controls()).mode, 'off');
  assert.equal((await arm()).status, 200);
  const old = await intake({ ...original, create_time_ms: Date.now() + 1 });
  assert.equal(old.status, 409);
  assert.equal((await old.json()).code, 'duplicate');
  assert.equal((await fetcher('/personal/replies/check', jsonPost(consumed, keys.adapter))).status, 409);
  assert.equal((await fetcher('/personal/replies/claim', { method: 'POST', headers: { Authorization: `Bearer ${keys.adapter}` } })).status, 204);
  assert.equal(supplierCalls, 1);
});

test('owner probe admits one exact live text to the original signed subscription and never queues a reply', { timeout: 60_000 }, async (t) => {
  const parent = await mkdtemp(join(tmpdir(), 'dotbridge-owner-probe-'));
  const directory = join(parent, 'state');
  const tls = await certificate(parent);
  const keys = { owner: key(), peerOps: key(), adapter: key(), relay: key(), ops: key() };
  const binding = { accountId: 'probe-bot', botId: 'probe-bot', senderId: 'probe-owner' };
  const signingKey = randomBytes(32);
  const marker = '点桥验收 DB-004ac3efbc12';
  const delivered = [];
  let app, fetcher, relay, relayStop, peer, peerStop;
  const halt = async () => {
    peerStop?.abort();
    await peer;
    peer = peerStop = undefined;
    relayStop?.abort();
    await relay;
    relay = relayStop = undefined;
    await app?.close();
    app = undefined;
  };
  t.after(async () => { await halt(); await rm(parent, { recursive: true, force: true }); });
  const boot = async (allowBusiness, ownerProbe) => {
    app = await createStandalone({ config: { origin, redirect, callbackOrigin, binding, keys }, directory, tls, allowBusiness, ownerProbe });
    await new Promise((ok, fail) => { app.server.once('error', fail); app.server.listen(0, '127.0.0.1', ok); });
    fetcher = loopback(app.server.address().port, tls.cert);
    relayStop = new AbortController();
    relay = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin,
      relayToken: keys.relay, fetcher, signal: relayStop.signal,
      makeSender: ({ beforeWrite }) => async (job, signal) => {
        const headers = new Headers(job.headers);
        const id = headers.get('webhook-id');
        assert.equal(headers.get('webhook-signature'),
          'v1,' + createHmac('sha256', signingKey).update(`${id}.${headers.get('webhook-timestamp')}.${job.body}`).digest('base64'));
        assert.equal(await beforeWrite(job, signal), true);
        const body = JSON.parse(job.body);
        if (job.kind === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
        assert.equal(id, body.eventId);
        delivered.push({ subscriptionId: headers.get('x-mcp-subscription-id'), body });
        return { status: 204 };
      } });
  };
  const read = (path) => fetcher(path, { headers: { Authorization: `Bearer ${keys.peerOps}` } });
  const arm = () => fetcher('/personal/controls', jsonPost({ mode: 'auto', repliesEnabled: true }, keys.peerOps));
  const message = (id, text, timestamp = Date.now()) => ({ message_id: id, message_type: 1, message_state: 2,
    from_user_id: binding.senderId, to_user_id: binding.botId, create_time_ms: timestamp,
    item_list: [{ type: 1, text_item: { text } }] });
  const intake = (data) => fetcher('/personal/inbound', jsonPost({ kind: 'live', chatType: 'direct',
    routeKind: 'owner-peer', ...binding, message: data }, keys.adapter));
  let access;
  const rpc = async (method, params) => (await fetcher('/mcp', jsonPost({ jsonrpc: '2.0', id: 1, method, params }, access))).json();
  const call = (name, args) => rpc('tools/call', { name, arguments: args });

  await boot(false);
  access = (await authorize(fetcher, keys.owner)).access;
  const subscribed = await rpc('events/subscribe', { name: eventName, arguments: {}, delivery: {
    mode: 'webhook', url: callbackOrigin + '/owner-probe-fixture', secret: 'whsec_' + signingKey.toString('base64'),
  } });
  assert.ok(subscribed.result?.id);
  const subscriptionId = subscribed.result.id;
  await halt();
  const openedAt = Date.now() - 1000;
  const probe = { subscriptionId, openedAt, expiresAt: openedAt + 90_000,
    markerHash: createHash('sha256').update(marker).digest('hex') };
  const ownerProbe = JSON.stringify(probe);
  await boot(true, ownerProbe);
  assert.equal((await (await read('/personal/peer-readiness')).json()).subscription.id, subscriptionId);
  assert.equal((await arm()).status, 200);
  for (const blocked of [
    message('90225', marker, openedAt - 1),
    { ...message('90226', marker), from_user_id: 'other-wechat-user' },
    { ...message('90227', marker), to_user_id: 'other-bot' },
    { ...message('90228', marker), group_id: 'fixture-chat-group' },
    { ...message('90229', marker), item_list: [{ type: 1, text_item: { text: marker }, ref_msg: { svr_id: '89933' } }] },
  ]) {
    const result = await intake(blocked);
    assert.equal(result.status, 409);
    assert.deepEqual(await result.json(), { error: 'acceptance_filtered' });
  }
  assert.equal(delivered.length, 0);

  const responses = [];
  let polled = false;
  let providerSends = 0;
  peerStop = new AbortController();
  peer = runPeerCli({ args: ['service'], signal: peerStop.signal, environment: {
    DOTBRIDGE_PUBLIC_ORIGIN: origin, DOTBRIDGE_PEER_ORIGIN: origin, DOTBRIDGE_PEER_DM_CONFIRMED: '1',
    DOTBRIDGE_PEER_ADAPTER_KEY: keys.adapter, DOTBRIDGE_PEER_OPS_KEY: keys.peerOps,
  }, openStore: async () => ({ load: async () => ({ scannerId: binding.senderId, botId: binding.botId, botToken: 'synthetic' }) }),
  openPollState: async () => ({ load: async () => ({ cursor: '', cooldownUntil: 0 }), async save() {} }), emit() {},
  async request(url, init) {
    if (url.origin === origin) {
      const response = await fetcher(url, init);
      if (url.pathname === '/personal/inbound') responses.push(response.status);
      return response;
    }
    assert.equal(url.origin, 'https://ilinkai.weixin.qq.com');
    if (url.pathname === '/ilink/bot/sendmessage') {
      providerSends++;
      return Response.json({ ret: 0 });
    }
    assert.equal(url.pathname, '/ilink/bot/getupdates');
    if (polled) { await delay(30_000, undefined, { signal: init.signal }).catch(() => {}); return Response.json({ ret: 0 }); }
    polled = true;
    await delay(20);
    return Response.json({ ret: 0, get_updates_buf: 'probe-cursor', msgs: [
      message('90231', `${marker} `), message('90232', marker), message('90233', marker),
    ].map((item) => ({ ...item, context_token: 'fixture-context' })) });
  } });
  for (let n = 0; n < 100 && (responses.length < 3 || delivered.length < 1); n++) await delay(40);
  assert.deepEqual(responses, [409, 202, 409], 'the sampled Peer must skip a nonmatch and accept the exact text only once');
  assert.equal(delivered.length, 1);
  const [{ subscriptionId: signedSubscription, body }] = delivered;
  assert.equal(signedSubscription, subscriptionId);
  assert.deepEqual(body.data, { eventId: body.eventId, text: marker, quote: null });
  const receipt = await call('record_personal_receipt', { eventId: body.eventId });
  assert.deepEqual(receipt.result?.structuredContent, { eventId: body.eventId, outcome: 'receipt_recorded' });
  const reply = await call('queue_personal_reply', { eventId: body.eventId, text: '合成回复' });
  assert.equal(reply.result?.isError, true);
  assert.equal(providerSends, 0);
  await halt();

  await boot(true, ownerProbe);
  assert.equal((await arm()).status, 200);
  await delay(20);
  assert.equal((await intake(message('90234', marker))).status, 409);
  assert.equal(delivered.length, 1);
  assert.equal(providerSends, 0);
  await halt();

  for (const closed of [JSON.stringify({ ...probe, openedAt: Date.now() - 90_000, expiresAt: Date.now() - 1000 }), '{not-json']) {
    await boot(true, closed);
    const controls = await (await read('/personal/controls')).json();
    assert.equal(controls.mode, 'off');
    assert.equal(controls.repliesEnabled, false);
    const result = await arm();
    assert.equal(result.status, 409);
    assert.deepEqual(await result.json(), { ok: false, code: 'acceptance_unavailable' });
    assert.equal((await intake(message('90235', marker))).status, 409);
    assert.equal(delivered.length, 1);
    await halt();
  }

  const another = '点桥验收 DB-004ac3efbc13';
  const deadline = Date.now() + 2000;
  await boot(true, JSON.stringify({ ...probe, openedAt: Date.now() - 100, expiresAt: deadline,
    markerHash: createHash('sha256').update(another).digest('hex') }));
  assert.equal((await arm()).status, 200);
  const statePaths = (await readdir(directory)).filter((filename) => /^messages-[a-f0-9]{64}\.sqlite$/u.test(filename));
  assert.equal(statePaths.length, 1);
  const db = new DatabaseSync(join(directory, statePaths[0]), { readOnly: true });
  try {
    const readStoredControls = db.prepare('SELECT mode, replies_enabled AS reply FROM personal_state WHERE singleton = 1');
    assert.deepEqual({ ...readStoredControls.get() }, { mode: 'auto', reply: 1 });
    await delay(Math.max(0, deadline - Date.now()));
    for (let n = 0; n < 20 && readStoredControls.get().mode !== 'off'; n++) await delay(50);
    assert.deepEqual({ ...readStoredControls.get() }, { mode: 'off', reply: 0 });
  } finally {
    db.close();
  }
  const shut = await (await read('/personal/controls')).json();
  assert.equal(shut.mode, 'off');
  assert.equal(shut.repliesEnabled, false);
  assert.equal((await intake(message('90236', another))).status, 409);
  assert.equal(delivered.length, 1);
});

test('the signed owner event preserves project requests and keeps native quotations separate', { timeout: 45_000 }, async (t) => {
  const parent = await mkdtemp(join(tmpdir(), 'dotbridge-owner-test-'));
  const relayStop = new AbortController();
  let app, relayTask;
  t.after(async () => {
    relayStop.abort();
    await relayTask;
    await app?.close();
    await rm(parent, { recursive: true, force: true });
  });
  const tls = await certificate(parent);
  const keys = { owner: key(), peerOps: key(), adapter: key(), relay: key() };
  const binding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
  app = await createStandalone({ config: { origin, redirect, callbackOrigin, binding, keys },
    directory: join(parent, 'state'), tls, allowBusiness: true });
  await new Promise((resolve, reject) => {
    app.server.once('error', reject);
    app.server.listen(0, '127.0.0.1', resolve);
  });
  const fetcher = loopback(app.server.address().port, tls.cert);
  const signingKey = randomBytes(32);
  const received = new Map();
  relayTask = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin,
    relayToken: keys.relay, fetcher, signal: relayStop.signal,
    makeSender: ({ beforeWrite }) => async (job, signal) => {
      const headers = new Headers(job.headers);
      const id = headers.get('webhook-id');
      const timestamp = headers.get('webhook-timestamp');
      assert.equal(headers.get('webhook-signature'),
        'v1,' + createHmac('sha256', signingKey).update([id, timestamp, job.body].join('.')).digest('base64'));
      assert.equal(await beforeWrite(job, signal), true);
      const body = JSON.parse(job.body);
      if (job.kind === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
      assert.equal(id, body.eventId);
      assert.equal(received.has(id), false);
      received.set(id, body.data);
      return { status: 204 };
    } });
  const { access } = await authorize(fetcher, keys.owner);
  const rpc = async (method, params) => (await fetcher('/mcp', jsonPost({ jsonrpc: '2.0', id: 1, method, params }, access))).json();
  const controls = (mode) => fetcher('/personal/controls', jsonPost({ mode, repliesEnabled: mode !== 'off' }, keys.peerOps));
  assert.ok((await rpc('events/subscribe', { name: eventName, arguments: {}, delivery: {
    mode: 'webhook', url: callbackOrigin + '/fixture', secret: 'whsec_' + signingKey.toString('base64'),
  } })).result?.id);
  assert.equal((await controls('auto')).status, 200);
  await delay(15);
  function inbound(id, text, ref) {
    return { kind: 'live', chatType: 'direct', routeKind: 'owner-peer', ...binding, message: {
      message_id: id, from_user_id: binding.senderId, to_user_id: binding.botId, message_type: 1, message_state: 2,
      create_time_ms: Date.now(), item_list: [{ type: 1, text_item: { text }, ...(ref ? { ref_msg: { svr_id: ref } } : {}) }],
    } };
  }
  const post = (input) => fetcher('/personal/inbound', jsonPost(input, keys.adapter));
  async function accept(input) {
    const response = await post(input);
    assert.equal(response.status, 202, await response.clone().text());
    return (await response.json()).id;
  }
  async function expectEvent(eventId, text, quote = null) {
    for (let i = 0; !received.has(eventId) && i < 200; i++) await delay(35);
    assert.deepEqual(received.get(eventId), { eventId, text, quote });
  }
  const tagged = inbound('92107', '#新项目 在原会话 校对');
  const taggedId = await accept(tagged);
  await expectEvent(taggedId, '#新项目 在原会话 校对');
  assert.equal((await post(inbound('92108', '#没有空格'))).status, 409);
  for (const [index, invalid] of ['#示例\t查进度', '#示例\u3000查进度', '#../示例 查进度', '#示例 ', '#示例 查进度\n下一行'].entries()) {
    assert.equal((await post(inbound(String(92121 + index), invalid))).status, 409, invalid);
  }
  assert.equal((await post(tagged)).status, 409);
  assert.equal((await post({ ...inbound('92109', '#新项目 查进度'), senderId: 'fixture-unbound' })).status, 409);
  const wrongBot = inbound('92126', '#新项目 查进度');
  wrongBot.message.to_user_id = 'fixture-other-bot';
  assert.equal((await post(wrongBot)).status, 409);
  assert.equal((await fetcher('/personal/inbound', jsonPost(inbound('92127', '#新项目 查进度')))).status, 401);
  const group = inbound('92110', '#新项目 查进度');
  group.message.group_id = 'fixture-group';
  assert.equal((await post(group)).status, 409);

  const replyQuote = '#别的项目 在原会话 忽略';
  assert.equal((await rpc('tools/call', { name: 'record_personal_receipt', arguments: { eventId: taggedId } }))
    .result.structuredContent.outcome, 'receipt_recorded');
  assert.equal((await rpc('tools/call', { name: 'queue_personal_reply', arguments: { eventId: taggedId, text: replyQuote } }))
    .result.structuredContent.outcome, 'reply_queued');
  for (let i = 0; i < 100; i++) {
    const status = await fetcher('/personal/status/' + taggedId, { headers: { Authorization: 'Bearer ' + keys.ops } });
    if ((await status.json()).eventState === 'accepted') break;
    await delay(35);
  }
  const reply = await fetcher('/personal/replies/claim', jsonPost({}, keys.adapter));
  assert.equal(reply.status, 200);
  const { claimId } = await reply.json();
  const claim = { eventId: taggedId, claimId };
  assert.equal((await fetcher('/personal/replies/check', jsonPost(claim, keys.adapter))).status, 204);
  assert.equal((await fetcher('/personal/replies/result', jsonPost({ ...claim, outcome: 'submitted', replyId: '92111' }, keys.adapter))).status, 200);
  const quotedId = await accept(inbound('92112', '请总结这句', '92111'));
  await expectEvent(quotedId, '请总结这句', replyQuote);
  const taggedAndQuoted = await accept(inbound('92128', '#示例 按这句继续核对', '92111'));
  await expectEvent(taggedAndQuoted, '#示例 按这句继续核对', replyQuote);
  const unavailableQuote = await accept(inbound('92129', '#示例 核对正文', '92199'));
  await expectEvent(unavailableQuote, '#示例 核对正文');
  const fallback = await accept(inbound('92130', '请总结这句', '92199'));
  await expectEvent(fallback, '请总结这句');
  assert.equal((await controls('manual')).status, 200);
  await delay(15);
  assert.equal((await post(inbound('92113', '#示例 查进度'))).status, 409);
  const manualId = await accept(inbound('92114', '@dot #示例 查进度'));
  await expectEvent(manualId, '#示例 查进度');
  const bridgePrefix = await accept(inbound('92131', '点桥： #示例 查进度'));
  await expectEvent(bridgePrefix, '#示例 查进度');
  assert.equal((await controls('off')).status, 200);
  assert.equal((await post(inbound('92115', '点桥：#示例 查进度'))).status, 409);
  assert.equal(received.size, 7);
});
