import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { createStandalone } from '../../runtime/server.mjs';
import { ownerAttachmentBindingKey } from '../../offline/ilink/personal-file-bridge.mjs';
import { runPersonalRelay } from '../../relay/personal-run.js';
import { authorize, callbackOrigin, certificate, eventName, jsonPost, key, loopback, origin, redirect } from './standalone-https.mjs';

export const authorizationTool = 'read_personal_event_authorization';
export const buildCommand = '#示例项目 构建给我';

export async function until(read, timeoutMs = 2000) {
  for (let index = 0; index * 20 < timeoutMs; index++) {
    const observed = await read();
    if (observed) return observed;
    await delay(20);
  }
  assert.fail('expected event evidence was unavailable');
}

export async function setupEventAuthorizationFixture(t, {
  enabled = true, buildDelegation, peerBuildDelegation, buildFileDelivery, openPrivateAttachmentChannel, buildDeliveryPort = 0,
  enableOwnerFileIntent = false, enableAttachmentHandoff = false, selectedResultDelivery, inboundHandoffTicket,
} = {}) {
  const parent = await mkdtemp(join(await realpath(tmpdir()), 'dotbridge-event-authorization-'));
  const directory = join(parent, 'state');
  const tls = await certificate(parent);
  const executor = peerBuildDelegation ? await certificate(parent, { client: true }) : undefined;
  const privateExecutorTls = executor ? { localAddress: '127.0.0.1',
    peerSpkiSha256: createHash('sha256').update(new X509Certificate(executor.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('hex'),
  } : undefined;
  const keys = { owner: key(), peerOps: key(), adapter: key(), relay: key(), ops: key() };
  const binding = { accountId: 'fixture-bot', botId: 'fixture-bot', senderId: 'fixture-owner' };
  const pairing = { pairingId: randomUUID(), botId: binding.botId, scannerId: binding.senderId, botToken: 'fixture-bot-token' };
  const bindingKey = ownerAttachmentBindingKey(pairing);
  let currentBindingKey = bindingKey;
  let app, fetcher, executorFetcher, deliveryFetcher, relayStop, relayTask, grant;
  const signingKey = randomBytes(32);
  const received = new Map();
  const deliveries = new Map();
  let hold = false;
  const callbackUrl = callbackOrigin + '/event-authorization-fixture';
  const stop = async () => {
    for (const release of deliveries.values()) release(204);
    relayStop?.abort();
    await relayTask;
    await app?.close();
  };
  t.after(async () => { await stop(); await rm(parent, { recursive: true, force: true }); });

  async function boot(active) {
    app = await createStandalone({
      config: { origin, redirect, callbackOrigin, binding, keys },
      directory, tls: executor ? { ...tls, ca: executor.cert, requestCert: true, rejectUnauthorized: false } : tls, allowBusiness: true,
      loadEventAuthorizationBinding: active ? async () => currentBindingKey : undefined,
      buildDelegation, buildFileDelivery, peerBuildDelegation: executor ? { ...peerBuildDelegation, privateExecutorTls } : undefined,
      privateAttachmentChannel: openPrivateAttachmentChannel?.(pairing),
      enableAttachmentHandoff,
      inboundHandoffTicket,
      enableOwnerFileIntent,
      selectedResultDelivery,
    });
    await new Promise((resolve, reject) => {
      app.server.once('error', reject);
      app.server.listen(0, '127.0.0.1', resolve);
    });
    fetcher = loopback(app.server.address().port, tls.cert);
    const deliveryPort = app.listenBuildDelivery && await app.listenBuildDelivery(buildDeliveryPort);
    deliveryFetcher = deliveryPort && loopback(deliveryPort, tls.cert);
    if (executor) executorFetcher = loopback(app.server.address().port, tls.cert, executor);
    relayStop = new AbortController();
    relayTask = runPersonalRelay({ enabled: true, workerOrigin: origin, trustedOrigin: origin, callbackOrigin,
      relayToken: keys.relay, fetcher, signal: relayStop.signal,
      makeSender: ({ beforeWrite }) => async (job, signal) => {
        assert.equal(job.url, callbackUrl);
        const headers = new Headers(job.headers);
        const signed = [headers.get('webhook-id'), headers.get('webhook-timestamp'), job.body].join('.');
        assert.equal(headers.get('webhook-signature'), 'v1,' + createHmac('sha256', signingKey).update(signed).digest('base64'));
        assert.equal(await beforeWrite(job, signal), true);
        const body = JSON.parse(job.body);
        if (job.kind === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
        assert.equal(body.eventId, headers.get('webhook-id'));
        assert.equal(received.has(body.eventId), false);
        received.set(body.eventId, body);
        const status = hold ? await new Promise((resolve) => { deliveries.set(body.eventId, resolve); }) : 204;
        deliveries.delete(body.eventId);
        return { status };
      },
    });
  }
  async function rpcResponse(method, params, { token = grant.access, headers } = {}) {
    const request = jsonPost({ jsonrpc: '2.0', id: 1, method, params }, token);
    return fetcher('/mcp', { ...request, headers: { ...request.headers, ...headers } });
  }
  const rpc = async (method, params, options) => (await rpcResponse(method, params, options)).json();
  const delivery = {
    mode: 'webhook', url: callbackUrl, secret: 'whsec_' + signingKey.toString('base64'),
  };
  const subscribe = () => rpc('events/subscribe', { name: eventName, arguments: {}, delivery });
  const stopSubscription = () => rpc('events/unsubscribe', { name: eventName, arguments: {}, delivery });
  const arm = () => fetcher('/personal/controls', jsonPost({ mode: 'auto', repliesEnabled: true }, keys.peerOps));
  await boot(enabled);
  grant = await authorize(fetcher, keys.owner);
  const subscription = await subscribe();
  assert.ok(subscription.result?.id, JSON.stringify(subscription));
  assert.equal((await arm()).status, 200);
  await delay(15);
  let nextSourceId = 9007199254740992n;
  function input(text, { sourceId = String(nextSourceId++), reference, occurredAt = Date.now() } = {}) {
    return { kind: 'live', chatType: 'direct', routeKind: 'owner-peer', ...binding, message: {
      message_id: sourceId, from_user_id: binding.senderId, to_user_id: binding.botId, message_type: 1, message_state: 2,
      create_time_ms: occurredAt,
      item_list: [{ type: 1, text_item: { text }, ...(reference === undefined ? {} : { ref_msg: reference }) }],
    } };
  }
  const inbound = (body) => fetcher('/personal/inbound', jsonPost(body, keys.adapter));
  async function accept(text, options) {
    const response = await inbound(input(text, options));
    assert.equal(response.status, 202, await response.clone().text());
    return (await response.json()).id;
  }
  async function acknowledge(eventId) {
    const delivery = await until(() => received.get(eventId));
    const response = await rpc('tools/call', { name: 'record_personal_receipt', arguments: { eventId } });
    assert.match(response.result?.content?.[0]?.text ?? '', /receipt_recorded/);
    return delivery;
  }
  const readAuthorization = async (eventId) => (await rpc('tools/call', {
    name: authorizationTool, arguments: { eventId },
  })).result?.structuredContent ?? null;
  return {
    rpc, rpcResponse, input, inbound, accept, acknowledge, readAuthorization, bindingKey, pairing, arm, subscribe, stopSubscription,
    certificate: tls.cert,
    peerEnvironment: { DOTBRIDGE_PUBLIC_ORIGIN: origin, DOTBRIDGE_PEER_ORIGIN: origin, DOTBRIDGE_PEER_DM_CONFIRMED: '1',
      DOTBRIDGE_PEER_ADAPTER_KEY: keys.adapter, DOTBRIDGE_PEER_OPS_KEY: keys.peerOps },
    publishAttachment: (data) => fetcher('/personal/attachments/inbound', jsonPost(data, keys.adapter)),
    request: (path, options) => fetcher(path, options),
    executorRequest: (path, options) => executorFetcher(path, options),
    deliveryRequest: deliveryFetcher || undefined,
    eventStatus: (eventId) => fetcher('/personal/status/' + eventId, { headers: { Authorization: 'Bearer ' + keys.ops } }),
    subscriptionId: subscription.result.id,
    get grantId() { return grant.access.split(':')[1]; },
    get ownerFileIntent() { return app.ownerFileIntent; },
    restart: async (active = enabled) => { await stop(); await boot(active); },
    holdDeliveries: () => { hold = true; },
    releaseDelivery: (eventId, status = 204) => { deliveries.get(eventId)(status); },
    verifyDelivery: (eventId, timeoutMs) => until(() => received.get(eventId), timeoutMs),
    changePairing() {
      const previous = currentBindingKey;
      currentBindingKey = ownerAttachmentBindingKey({ ...pairing, pairingId: randomUUID() });
      return () => { currentBindingKey = previous; };
    },
    otherAccess: async (scope) => (await authorize(fetcher, keys.owner, scope)).access,
    refreshAccess: async () => {
      const renewed = await fetcher('/oauth/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: grant.refresh,
          client_id: grant.clientId, resource: grant.resource }).toString() });
      assert.equal(renewed.status, 200);
      const body = await renewed.json();
      grant = { ...grant, access: body.access_token, refresh: body.refresh_token };
    },
    revoke: () => fetcher('/oauth/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token_type_hint: 'refresh_token', token: grant.refresh, client_id: grant.clientId }).toString() }),
  };
}
