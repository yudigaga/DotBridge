import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { openOwnerContext } from '../offline/ilink/owner-context.mjs';
import { runPersonalRelay } from '../relay/personal-run.js';
import { createStandalone } from '../runtime/server.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';

const dispatchEntry = new URL('../offline/ilink/proactive-dispatch.mjs', import.meta.url);
const dispatcher = await import(dispatchEntry).catch((error) => {
  if (error.code === 'ERR_MODULE_NOT_FOUND' && error.url === dispatchEntry.href) return {};
  throw error;
});
const origin = 'https://dotbridge.test';
const redirect = 'https://oauth-client.test/callback';
const subscribe = 'personal:subscribe';
const reply = 'personal:reply';
const proactive = 'personal:proactive';
const keys = () => randomBytes(32).toString('base64url');
const ownerBinding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
const contextToken = 'fixture-existing-context';
const jsonPost = (body, token) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
  body: JSON.stringify(body),
});

test('the formal dispatcher provides the host entry point', () => {
  assert.equal(typeof dispatcher.dispatchProactiveOnce, 'function');
});

async function tlsFor(root) {
  const git = 'C:/Program Files/Git/usr/bin/openssl.exe';
  const openssl = process.env.OPENSSL ?? (process.platform === 'win32' && existsSync(git) ? git : 'openssl');
  const key = join(root, 'local-key.pem');
  const cert = join(root, 'local-cert.pem');
  execFileSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=dotbridge.test',
    '-addext', 'subjectAltName=DNS:dotbridge.test', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  return { key: await readFile(key), cert: await readFile(cert) };
}

function loopback(port, certificate) {
  return (where, options = {}) => new Promise((resolve, reject) => {
    const url = new URL(where, origin);
    assert.equal(url.origin, origin);
    const headers = new Headers(options.headers);
    headers.set('Host', url.host);
    const req = request({
      hostname: '127.0.0.1', port, path: url.pathname + url.search, servername: url.hostname, ca: certificate,
      method: options.method ?? 'GET', headers: Object.fromEntries(headers), signal: options.signal, agent: false,
    }, (res) => {
      const items = [];
      res.on('data', (x) => items.push(x));
      res.on('error', reject);
      res.on('end', () => {
        const headers = new Headers();
        for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        resolve(new Response(items.length ? Buffer.concat(items) : null, { status: res.statusCode, headers }));
      });
    });
    req.on('error', reject);
    req.end(options.body);
  });
}

async function authorize(fetcher, owner, scope) {
  const registered = await fetcher('/oauth/register', jsonPost({
    redirect_uris: [redirect], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'],
  }));
  assert.equal(registered.status, 201);
  const { client_id } = await registered.json();
  const verifier = keys();
  const resource = origin + '/mcp';
  const consent = await fetcher('/authorize?' + new URLSearchParams({
    response_type: 'code', client_id, redirect_uri: redirect, scope, resource,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256',
    state: randomUUID(),
  }));
  assert.equal(consent.status, 200);
  const handle = (await consent.text()).match(/name="handle" value="([^"]+)"/u)?.[1];
  assert.ok(handle);
  const form = (path, fields, headers = {}) => fetcher(path, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(fields).toString(),
  });
  const approved = await form('/authorize', { handle, decision: 'approve', ownerKey: owner }, {
    Cookie: consent.headers.getSetCookie()[0].split(';')[0], Origin: origin,
  });
  assert.equal(approved.status, 303);
  const code = new URL(approved.headers.get('location')).searchParams.get('code');
  const token = await form('/oauth/token', {
    grant_type: 'authorization_code', code, code_verifier: verifier, client_id, redirect_uri: redirect, resource,
  });
  assert.equal(token.status, 200);
  return (await token.json()).access_token;
}

test('the signed owner probe receives a receipt while independent proactive dispatch is in flight', { timeout: 40_000 }, async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'dotbridge-proactive-roundtrip-'));
  let app, relayStop, relayTask;
  const providerStarted = Promise.withResolvers();
  const releaseProvider = Promise.withResolvers();
  const signedEvent = Promise.withResolvers();
  const stop = async () => {
    relayStop?.abort();
    await relayTask;
    await app?.close();
    app = undefined;
  };
  t.after(async () => { releaseProvider.resolve(); await stop(); await rm(root, { recursive: true, force: true }); });
  const tls = await tlsFor(root);
  const serverState = join(root, 'server');
  const stateParent = join(root, 'peer');
  await mkdir(stateParent, { mode: 0o700 });
  const qr = {
    pairingId: randomUUID(), botId: ownerBinding.botId, scannerId: ownerBinding.senderId,
    botToken: 'fixture-private-token',
  };
  assert.equal(await (await openQrCredentialStore(stateParent)).create(qr), true);
  assert.equal(await (await openOwnerContext(stateParent, qr)).save({
    binding: ownerBinding, chatType: 'direct', observedAt: Date.now() - 23 * 60 * 60 * 1000, contextToken,
  }), true);
  const config = {
    origin, redirect, callbackOrigin: 'https://connectors.api.openai.com', binding: ownerBinding,
    keys: { owner: keys(), peerOps: keys(), adapter: keys(), relay: keys(), ops: keys(), proactiveDispatch: keys() },
  };
  const callback = config.callbackOrigin + '/fixture-owner-probe';
  const signingKey = randomBytes(32);
  const marker = '点桥验收 DB-7e6a8e43ad10';
  const eventName = 'dotbridge.personal_message.created';
  const subscriptionId = 'sub_' + createHash('sha256').update(JSON.stringify(['owner', callback, eventName, {}])).digest('hex');
  const openedAt = Date.now();
  const ownerProbe = JSON.stringify({ subscriptionId, markerHash: createHash('sha256').update(marker).digest('hex'),
    openedAt, expiresAt: openedAt + 120_000 });
  const proactiveBindingFingerprint = createHash('sha256')
    .update(JSON.stringify([qr.pairingId, ownerPeerBinding(ownerBinding)]), 'utf8').digest('hex');
  let fetcher, requestNumber = 0;
  async function boot() {
    app = await createStandalone({
      config, directory: serverState, tls, allowBusiness: true, allowProactive: true, proactiveBindingFingerprint, ownerProbe,
    });
    await new Promise((resolve, reject) => {
      app.server.once('error', reject);
      app.server.listen(0, '127.0.0.1', resolve);
    });
    fetcher = loopback(app.server.address().port, tls.cert);
    relayStop = new AbortController();
    relayTask = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin: config.callbackOrigin,
      relayToken: config.keys.relay, fetcher, signal: relayStop.signal,
      makeSender: ({ beforeWrite }) => async (job, signal) => {
        assert.equal(job.url, callback);
        const headers = new Headers(job.headers);
        const id = headers.get('webhook-id');
        assert.equal(headers.get('x-mcp-subscription-id'), subscriptionId);
        assert.equal(headers.get('webhook-signature'),
          'v1,' + createHmac('sha256', signingKey).update(`${id}.${headers.get('webhook-timestamp')}.${job.body}`).digest('base64'));
        assert.equal(await beforeWrite(job, signal), true);
        const body = JSON.parse(job.body);
        if (job.kind === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
        assert.equal(id, body.eventId);
        signedEvent.resolve(body);
        return { status: 204 };
      },
    });
  }
  const sent = [];
  const provider = async (url, options) => {
    if (url.origin === origin) return fetcher(url, options);
    assert.equal(url.href, 'https://ilinkai.weixin.qq.com/ilink/bot/sendmessage');
    assert.equal(options.method, 'POST');
    assert.equal(options.redirect, 'manual');
    sent.push(JSON.parse(options.body).msg);
    if (sent.length === 1) {
      providerStarted.resolve();
      await releaseProvider.promise;
    }
    return new Response(sent.length === 1 ? '{"message_id":"1000"}' : '{}', { status: 200 });
  };
  const work = (request = provider) => dispatcher.dispatchProactiveOnce({
    stateParent, origin, trustedOrigin: origin, dispatchKey: config.keys.proactiveDispatch, request,
  });
  const rpc = (method, params, token) => fetcher('/mcp', jsonPost({
    jsonrpc: '2.0', id: ++requestNumber, method, params,
  }, token));
  const call = (name, args, token) => rpc('tools/call', { name, arguments: args }, token);
  const intake = (text, messageId) => fetcher('/personal/inbound', jsonPost({ kind: 'live', chatType: 'direct',
    ...ownerPeerBinding(ownerBinding), message: { message_id: messageId, message_type: 1, create_time_ms: Date.now(),
      from_user_id: ownerBinding.senderId, to_user_id: ownerBinding.botId, item_list: [{ type: 1, text_item: { text } }] },
  }, config.keys.adapter));
  const extract = async (response) => {
    assert.equal(response.status, 200);
    const { result } = await response.json();
    return result?.structuredContent ?? JSON.parse(result.content[0].text);
  };

  await boot();
  const old = await authorize(fetcher, config.keys.owner, [subscribe, reply].join(' '));
  const verified = await authorize(fetcher, config.keys.owner, [subscribe, reply, proactive].join(' '));
  const subscriptionRequest = { name: eventName, arguments: {}, delivery: {
    mode: 'webhook', url: callback, secret: 'whsec_' + signingKey.toString('base64'),
  } };
  const subscribed = await rpc('events/subscribe', subscriptionRequest, old);
  assert.equal((await subscribed.json()).result?.id, subscriptionId);
  const competingRenewal = await rpc('events/subscribe', subscriptionRequest, verified);
  const renewalError = (await competingRenewal.json()).error;
  assert.equal(renewalError.code, -32015);
  assert.equal(renewalError.data.reason, 'subscription_changed');
  const originalRenewal = await rpc('events/subscribe', subscriptionRequest, old);
  assert.equal((await originalRenewal.json()).result?.id, subscriptionId);
  assert.equal((await fetcher('/personal/controls', jsonPost({ mode: 'auto', repliesEnabled: true }, config.keys.peerOps))).status, 200);
  const submit = { requestId: 'fixture-saved-task.run-001', text: '合成定时任务结果' };
  const denied = await call('queue_personal_proactive', submit, old);
  assert.equal(denied.status, 200);
  const deniedResult = (await denied.json()).result;
  assert.equal(deniedResult.isError, true);
  assert.match(JSON.stringify(deniedResult._meta?.['mcp/www_authenticate']), /personal:proactive/u);
  assert.equal((await rpc('tools/list', {}, undefined)).status, 401);
  assert.deepEqual(sent, []);
  assert.equal((await extract(await call('queue_personal_proactive', submit, verified))).status, 'queued');
  assert.equal((await fetcher('/personal/proactive/claim',
    jsonPost({ bindingFingerprint: proactiveBindingFingerprint }, config.keys.adapter))).status, 401);
  const running = work();
  try {
    await Promise.race([providerStarted.promise, running.then(() => assert.fail('dispatch ended before reaching the provider'))]);
    assert.equal((await intake(marker + ' extra', '90220')).status, 409);
    const accepted = await intake(marker, '90221');
    assert.equal(accepted.status, 202);
    const { id: eventId } = await accepted.json();
    const event = await Promise.race([signedEvent.promise, delay(12_000, null, { signal: t.signal, ref: false })]);
    assert.ok(event);
    assert.equal(event.eventId, eventId);
    assert.equal(event.name, eventName);
    assert.equal(event.data.text, marker);
    assert.equal(event.data.quote, null);
    assert.equal((await extract(await call('record_personal_receipt', { eventId }, old))).outcome, 'receipt_recorded');
    const normalReply = await call('queue_personal_reply', { eventId, text: '应在验收窗口禁用的普通回复' }, old);
    assert.equal((await normalReply.json()).result?.isError, true);
    assert.equal((await intake(marker, '90222')).status, 409);
    assert.equal((await extract(await call('get_personal_proactive_status', { requestId: submit.requestId }, verified))).status,
      'pending_confirmation');
  } finally {
    releaseProvider.resolve();
    await running;
  }
  const accepted = await extract(await call('get_personal_proactive_status', { requestId: submit.requestId }, verified));
  assert.equal(accepted.status, 'submitted');
  assert.equal(accepted.reason, 'provider_status_absent');
  assert.ok(Number.isSafeInteger(accepted.recordedAt));
  assert.equal((await extract(await call('queue_personal_proactive', submit, verified))).status, 'submitted');
  await work();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].to_user_id, ownerBinding.senderId);
  assert.equal(sent[0].context_token, contextToken);
  assert.equal(sent[0].item_list[0].text_item.text, submit.text);

  const uncertain = { requestId: 'fixture-saved-task.run-002', text: '合成定时任务后续结果' };
  assert.equal((await extract(await call('queue_personal_proactive', uncertain, verified))).status, 'queued');
  await work();
  const pending = await extract(await call('get_personal_proactive_status', { requestId: uncertain.requestId }, verified));
  assert.equal(pending.status, 'pending_confirmation');
  assert.equal(pending.reason, 'provider_status_absent');
  await stop();
  await boot();
  assert.deepEqual(await extract(await call('get_personal_proactive_status', { requestId: uncertain.requestId }, verified)), pending);
  assert.equal((await extract(await call('queue_personal_proactive', uncertain, verified))).status, 'pending_confirmation');
  await work();
  assert.equal(sent.length, 2);

  const cancelled = { requestId: 'fixture-saved-task.run-003', text: '合成定时任务预检查' };
  assert.equal((await extract(await call('queue_personal_proactive', cancelled, verified))).status, 'queued');
  const interrupted = await work(async (url, options) => {
    const response = await provider(url, options);
    if (url.pathname === '/personal/proactive/check' && response.status === 204) throw new Error('fixture lost check');
    return response;
  });
  assert.equal(interrupted.reported, true);
  const beforeSend = await extract(await call('get_personal_proactive_status', { requestId: cancelled.requestId }, verified));
  assert.equal(beforeSend.status, 'cancelled');
  assert.equal(beforeSend.reason, 'check_unavailable');
  assert.equal((await extract(await call('queue_personal_proactive', cancelled, verified))).status, 'cancelled');
  await work();
  assert.equal(sent.length, 2);
});
