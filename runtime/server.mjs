import { readFileSync, mkdirSync, lstatSync, realpathSync } from 'node:fs';
import { createHash, KeyObject } from 'node:crypto';
import { createServer } from 'node:https';
import { registerHooks } from 'node:module';
import { isAbsolute, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { selectedFileStage } from '../host/selected-result-runtime.mjs';
import { createDurableNamespace } from './durable.mjs';
import { createOAuthKV, createRateLimit } from './kv.mjs';
import { workerConfig } from './config.mjs';
import { verifyPeerBuildSource } from '../offline/ilink/peer-build-source.mjs';
import { readPeerBuildProof } from './peer-build-notice.mjs';
import { buildDeliveryPrefix } from './build-delivery-proof.mjs';
import { createBuildDeliveryEndpoint, prepareBuildDelivery } from './build-delivery-endpoint.mjs';
import { inboundHandoffTicketTtlMs, isInboundHandoffInbox, signInboundHandoffTicket, signInboundHandoffTicketV2 } from './inbound-handoff-ticket.mjs';
import { inboundOriginalBytes, largeInboundLifetimeMs } from '../offline/ilink/attachment-limits.mjs';
import { matchesKeys } from '../src/http.js';

const workerModule = new URL('./v21-worker.mjs', import.meta.url);
const shim = new URL('./worker-shim.mjs', import.meta.url).href;
const expectedDigest = '481f6635d9eaee0be9b12c951c0cc74f89a9bcefec2360e6630aeaff95409d6f';
if (createHash('sha256').update(readFileSync(workerModule)).digest('hex') !== expectedDigest) throw new Error('worker_bundle_hash_mismatch');
const workerDependencies = {
  'workflow-status.mjs': 'a1e24c45666f873af35077c9107d4f55ca7c2c81be0a39bb7d450b99eb60b8b7',
  'task-state.mjs': 'f38a9e0a7e3648c4773ff7825a3c5effdcdf63a036a585a920dd92b275028335',
  'task-notices.mjs': '555b1dce9e91d4979b91705bf435f930d32a87b50d867954b247a2eadba0cb8d',
  'bridge-health.mjs': '471232ebc3c55b0b75e0a5ac91f2b5992b43b4d1875d9a02c8d59366a10577ed',
  'attachment-commands.mjs': '0e37bc3cc4d155854a8e9a956c9cc9463af27e8fa3dad1ebe1edb6c3110103bc',
};
for (const [name, expected] of Object.entries(workerDependencies)) {
  const bytes = readFileSync(new URL(name, import.meta.url));
  if (createHash('sha256').update(bytes).digest('hex') !== expected) throw new Error('worker_bundle_hash_mismatch');
}
const { createProactiveOutbox } = await import('./proactive-outbox.mjs');
const { createBridgeHealth } = await import('./bridge-health.mjs');
const hook = registerHooks({
  resolve(specifier, context, next) {
    return specifier === 'cloudflare:workers' && context.parentURL === workerModule.href
      ? { url: shim, shortCircuit: true } : next(specifier, context);
  },
});
let worker;
try { worker = await import(workerModule.href); } finally { hook.deregister(); }

const privateControls = '/personal/controls';
const capacity = 64 * 1024;

function parseOwnerProbe(raw) {
  try {
    const value = typeof raw === 'string' && JSON.parse(raw);
    if (value && Object.keys(value).length === 4 &&
        typeof value.subscriptionId === 'string' && /^sub_[a-f0-9]{64}$(?![\s\S])/u.test(value.subscriptionId) &&
        typeof value.markerHash === 'string' && /^[a-f0-9]{64}$(?![\s\S])/u.test(value.markerHash) &&
        Number.isSafeInteger(value.openedAt) && value.openedAt > 0 &&
        Number.isSafeInteger(value.expiresAt) && value.expiresAt > value.openedAt &&
        value.expiresAt - value.openedAt <= 300_000) return value;
  } catch { /* An invalid probe stays closed. */ }
  return null;
}

function secureDirectory(path) {
  if (!isAbsolute(path) || resolve(path) !== path) throw new Error('state_directory_invalid');
  mkdirSync(path, { mode: 0o700, recursive: true });
  const st = lstatSync(path);
  if (!st.isDirectory() || realpathSync(path) !== path || (process.getuid &&
      (st.uid !== process.getuid() || (st.mode & 0o077) !== 0))) throw new Error('state_directory_unavailable');
}

async function readBody(request, limit = capacity) {
  if (Number(request.headers['content-length']) > limit) throw new Error('request_too_large');
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > limit) throw new Error('request_too_large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

function errorResponse(res, status) {
  res.writeHead(status, { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: status === 500 ? 'unavailable' : 'request_rejected' }));
}

const delegationIds = ['taskId', 'executorId', 'projectId', 'threadId', 'approvalId'];
function configureBuildDelegation(policy, serialize) {
  if (!policy || !delegationIds.every((key) => typeof policy[key] === 'string' &&
      /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(policy[key])) ||
      !Number.isSafeInteger(policy.readyAt) || policy.readyAt <= 0 ||
      typeof policy.authenticateIssuer !== 'function' || typeof policy.authenticateExecutor !== 'function') return;
  const { taskId, executorId, projectId, threadId, approvalId, readyAt, authenticateIssuer, authenticateExecutor,
    readCompletedArtifactIdentifiers } = policy;
  return Object.freeze({ taskId, executorId, projectId, threadId, approvalId, readyAt,
    authenticateIssuer, authenticateExecutor, serialize, readCompletedArtifactIdentifiers });
}

function configurePeerBuild(policy, serialize, origin) {
  const { executorId, projectId, threadId, approvalId, readyAt, peerPublicKey, authenticatePickup,
    authenticateExecutor, readCompletedArtifactIdentifiers, deliveryOnly, deliveryPolicyId, requirePeerNotice } = policy;
  if (![executorId, projectId, threadId, approvalId].every(value => typeof value === 'string' &&
        /^[A-Za-z0-9_.:-]{1,128}$(?![\s\S])/u.test(value)) ||
      !Number.isSafeInteger(readyAt) || readyAt <= 0 || peerPublicKey?.type !== 'public' ||
      peerPublicKey.asymmetricKeyType !== 'ed25519' || typeof authenticatePickup !== 'function' ||
      typeof authenticateExecutor !== 'function' || (readCompletedArtifactIdentifiers !== undefined &&
      typeof readCompletedArtifactIdentifiers !== 'function')) throw new Error('peer_build_configuration_invalid');
  const audience = Object.freeze({ publicKey: peerPublicKey, executorId, projectId, threadId, approvalId, origin });
  return Object.freeze({ source: 'peer', executorId, projectId, threadId, approvalId, readyAt, serialize,
    deliveryOnly, deliveryPolicyId, requirePeerNotice,
    authenticatePickup, authenticateExecutor, readCompletedArtifactIdentifiers,
    verifySource(delivery, scope, proof) {
      return verifyPeerBuildSource(audience, { delivery, bindingKey: scope.bindingKey, subscriptionId: scope.subscriptionId, proof });
    },
    readNotice(delivery, scope, encoded) {
      const proof = readPeerBuildProof(audience, encoded);
      return proof && verifyPeerBuildSource(audience, { delivery, bindingKey: scope.bindingKey,
        subscriptionId: scope.subscriptionId, proof: proof.proof }) ? proof.notice : null;
    } });
}

export async function createStandalone({
  config, directory, tls, allowBusiness = false, allowProactive = false, proactiveBindingFingerprint, ownerProbe,
  privateAttachmentChannel, enableAttachmentHandoff = false, loadEventAuthorizationBinding, buildDelegation, peerBuildDelegation, buildFileDelivery,
  inboundHandoffTicket, enableOwnerFileIntent = false, selectedResultDelivery, diagnostic = () => {}, isHttpsReady = () => true,
}) {
  const env = workerConfig(config);
  env.DOTBRIDGE_HEALTH = createBridgeHealth();
  const selected = allowBusiness && ownerProbe === undefined ? selectedResultDelivery : undefined;
  if (selected && typeof selected.stage !== 'function') throw new Error('selected_result_ingress_unavailable');
  if (selected?.channel) env.DOTBRIDGE_XIAOZHI_RETURN_CHANNEL = selected.channel;
  if (selected?.beginUpload) env.DOTBRIDGE_XIAOZHI_UPLOAD = selected.beginUpload;
  if (selected?.uploadChunk) env.DOTBRIDGE_XIAOZHI_CHUNK = selected.uploadChunk;
  if (selected?.mcpOnly) env.DOTBRIDGE_XIAOZHI_MCP_ONLY = true;
  if (selected?.submitResult) env.DOTBRIDGE_OWNER_ATTACHMENT_SUBMIT = selected;
  if (ownerProbe !== undefined) env.DOTBRIDGE_OWNER_PROBE = parseOwnerProbe(ownerProbe);
  if (allowBusiness && ownerProbe === undefined && privateAttachmentChannel) {
    env.DOTBRIDGE_ATTACHMENT_CHANNEL = privateAttachmentChannel;
    if (enableAttachmentHandoff) env.DOTBRIDGE_ATTACHMENT_HANDOFF = true;
  }
  if (inboundHandoffTicket !== undefined) {
    const pinned = inboundHandoffTicket;
    const routed = matchesKeys(pinned, ['privateKey', 'bindingActive', 'inbox']);
    if (!allowBusiness || ownerProbe !== undefined || enableAttachmentHandoff !== true ||
        typeof privateAttachmentChannel?.describeInbound !== 'function' ||
        (routed ? !isInboundHandoffInbox(pinned.inbox) :
        (!matchesKeys(pinned, ['projectLabel', 'hostId', 'projectId', 'threadId', 'pageId', 'privateKey', 'bindingActive']) ||
        typeof pinned.projectLabel !== 'string' || !/^[^\s]+$/u.test(pinned.projectLabel) || pinned.projectLabel.length > 120 ||
        !['hostId', 'projectId', 'threadId'].every(key => typeof pinned[key] === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/u.test(pinned[key])) ||
        typeof pinned.pageId !== 'string' || !/^page_[a-f0-9]{32}$/u.test(pinned.pageId))) ||
        !(pinned.privateKey instanceof KeyObject) || pinned.privateKey.type !== 'private' || pinned.privateKey.asymmetricKeyType !== 'ed25519' ||
        typeof pinned.bindingActive !== 'function') throw new Error('inbound_handoff_ticket_configuration_invalid');
    const { projectLabel, hostId, projectId, threadId, pageId, privateKey, bindingActive } = pinned;
    env.DOTBRIDGE_INBOUND_HANDOFF_TICKET = Object.freeze(routed ? {
      routed: true, bindingActive, ttlMs: inboundHandoffTicketTtlMs, maxBytes: inboundOriginalBytes,
      jobLifetimeMs: largeInboundLifetimeMs,
      inbox: Object.freeze({ hostId: pinned.inbox.hostId, inboxId: pinned.inbox.inboxId }),
      sign: claims => signInboundHandoffTicketV2(privateKey, claims),
    } : { projectLabel, hostId, projectId, threadId, pageId,
      bindingActive, ttlMs: inboundHandoffTicketTtlMs, sign: claims => signInboundHandoffTicket(privateKey, claims) });
  }
  if (allowBusiness && ownerProbe === undefined && typeof loadEventAuthorizationBinding === 'function') {
    env.DOTBRIDGE_EVENT_AUTHORIZATION_BINDING = loadEventAuthorizationBinding;
  }
  let ownerFileIntentListener, ownerFileIntentClosed = false;
  if (enableOwnerFileIntent === true) {
    if (!env.DOTBRIDGE_EVENT_AUTHORIZATION_BINDING) throw new Error('owner_file_intent_binding_required');
    env.DOTBRIDGE_OWNER_FILE_INTENT = Object.freeze({
      notify(locator) {
        const listener = ownerFileIntentListener;
        if (!listener || ownerFileIntentClosed) return;
        void Promise.resolve().then(() => {
          if (ownerFileIntentListener === listener && !ownerFileIntentClosed) return listener(locator);
        }).catch(() => diagnostic('owner_file_intent_listener_unavailable'));
      },
    });
  }
  secureDirectory(directory);
  const jobs = new Set();
  let writes = Promise.resolve();
  const resources = [];

  // OAuth mutations and delegation decisions share the same ordering on this host.
  function serialize(operation) {
    const result = writes.then(operation);
    writes = result.then(() => {}, () => {});
    return result;
  }
  let privateSocketIdentity;
  let deliveryPolicy;
  if (buildFileDelivery !== undefined) {
    if (!buildFileDelivery || peerBuildDelegation !== undefined || buildDelegation !== undefined ||
        !env.DOTBRIDGE_EVENT_AUTHORIZATION_BINDING) throw new Error('build_delivery_configuration_invalid');
    deliveryPolicy = prepareBuildDelivery(buildFileDelivery);
    env.DOTBRIDGE_BUILD_DELEGATION = configurePeerBuild({ ...deliveryPolicy.target, deliveryOnly: true,
      authenticatePickup: () => null, authenticateExecutor: () => null }, serialize, config.origin);
  } else if (peerBuildDelegation !== undefined) {
    if (!peerBuildDelegation || buildDelegation !== undefined || !env.DOTBRIDGE_EVENT_AUTHORIZATION_BINDING) {
      throw new Error('peer_build_configuration_invalid');
    }
    const policy = peerBuildDelegation;
    if (!policy.privateExecutorTls || tls?.requestCert !== true || tls.rejectUnauthorized !== false ||
        !tls.ca || policy.authenticatePickup !== undefined || policy.authenticateExecutor !== undefined) {
      throw new Error('peer_build_tls_configuration_invalid');
    }
    const { createPrivateExecutorTls } = await import('./private-executor-tls.mjs');
    const { executorId, projectId, threadId } = policy;
    privateSocketIdentity = createPrivateExecutorTls({ ...policy.privateExecutorTls, executorId, projectId, threadId });
    env.DOTBRIDGE_BUILD_DELEGATION = configurePeerBuild({ ...policy,
      authenticatePickup: () => null, authenticateExecutor: () => null }, serialize, config.origin);
  } else if (env.DOTBRIDGE_EVENT_AUTHORIZATION_BINDING && buildDelegation) {
    env.DOTBRIDGE_BUILD_DELEGATION = configureBuildDelegation(buildDelegation, serialize);
  }

  async function cleanup() {
    ownerFileIntentClosed = true;
    ownerFileIntentListener = undefined;
    await writes;
    await Promise.allSettled([...jobs]);
    for (const resource of resources.reverse()) await resource.close();
    selected?.close?.();
  }

  try {
    env.OAUTH_KV = createOAuthKV(join(directory, 'oauth.sqlite'));
    resources.push(env.OAUTH_KV);
    env.OAUTH_RATE_LIMITER = createRateLimit(join(directory, 'rate.sqlite'), { limit: 30, periodMs: 60_000 });
    resources.push(env.OAUTH_RATE_LIMITER);
    env.DOTBRIDGE_STORE = createDurableNamespace({ Store: worker.PersonalStore, env, directory, namespace: 'messages' });
    resources.push(env.DOTBRIDGE_STORE);
    env.CALLBACK_RELAY = createDurableNamespace({ Store: worker.RelayMailbox, env, directory, namespace: 'relay' });
    resources.push(env.CALLBACK_RELAY);
    if (allowBusiness && allowProactive === true && env.PROACTIVE_DISPATCH_KEY_SHA256 && typeof proactiveBindingFingerprint === 'string' &&
        /^[a-f0-9]{64}$(?![\s\S])/u.test(proactiveBindingFingerprint)) {
      try {
        const outbox = createProactiveOutbox(join(directory, 'proactive.sqlite'));
        resources.push(outbox);
        env.DOTBRIDGE_PROACTIVE_OUTBOX = outbox;
        env.DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT = proactiveBindingFingerprint;
      } catch {
        diagnostic('proactive_outbox_unavailable');
      }
    }
    const closed = { ...env, PERSONAL_FORWARDING_ALLOWED: 'false', PERSONAL_REPLY_ALLOWED: 'false' };
    const dispatch = (request, runtimeEnv) => worker.default.fetch(request, runtimeEnv, {
      waitUntil(operation) {
        const job = Promise.resolve(operation).catch(() => diagnostic('background_failed')).finally(() => jobs.delete(job));
        jobs.add(job);
      },
      passThroughOnException() {},
    });
    if (!allowBusiness || ownerProbe !== undefined) {
      const stopped = await dispatch(new Request(new URL(privateControls, config.origin), {
        method: 'POST', headers: { Authorization: `Bearer ${config.keys.peerOps}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'off', repliesEnabled: false }),
      }), closed);
      const state = await stopped.json();
      if (stopped.status !== 200 || state.mode !== 'off' || state.repliesEnabled !== false) throw new Error('closed_state_unavailable');
    }

    const authority = deliveryPolicy && worker.createBuildDeliveryAuthority(env);
    const ownerFileIntent = env.DOTBRIDGE_OWNER_FILE_INTENT && worker.createOwnerFileIntentSource(env);
    if (enableOwnerFileIntent === true && !ownerFileIntent) throw new Error('owner_file_intent_source_unavailable');
    if (deliveryPolicy && !authority) throw new Error('build_delivery_authority_unavailable');
    const delivery = authority && createBuildDeliveryEndpoint({ origin: config.origin, adapterKey: config.keys.adapter,
      authority, policy: deliveryPolicy });
    const expectedHost = new URL(config.origin).host;
    const tlsOptions = { minVersion: 'TLSv1.2', ...tls, maxHeaderSize: 16_384,
      headersTimeout: 10_000, requestTimeout: 30_000 };
    const handler = (deliveryOnly) => async (incoming, outgoing) => {
      try {
        if (!isHttpsReady()) return errorResponse(outgoing, 503);
        if (incoming.headers.host !== expectedHost || !incoming.url?.startsWith('/') || incoming.url.startsWith('//')) {
          return errorResponse(outgoing, 421);
        }
        const url = new URL(incoming.url, config.origin);
        if (url.origin !== config.origin) return errorResponse(outgoing, 421);
        const headers = new Headers();
        for (let i = 0; i < incoming.rawHeaders.length; i += 2) headers.append(incoming.rawHeaders[i], incoming.rawHeaders[i + 1]);
        const method = incoming.method;
        let response;
        if (deliveryOnly) {
          if (!url.pathname.startsWith(buildDeliveryPrefix) || !incoming.url.startsWith(buildDeliveryPrefix)) {
            return errorResponse(outgoing, 404);
          }
          response = await delivery(incoming, headers, readBody);
        } else if (url.pathname === selectedFileStage) {
          if (!selected || selected.mcpOnly || incoming.url !== selectedFileStage || method !== 'POST' || headers.has('Origin')) {
            return errorResponse(outgoing, 404);
          }
          const upload = new AbortController();
          outgoing.once('close', () => upload.abort());
          response = await selected.stage(new Request(url, { method, headers, body: Readable.toWeb(incoming),
            duplex: 'half', signal: upload.signal }), permit => worker.selectedUploadAllowed(env, permit));
        } else {
          if (url.pathname.startsWith(buildDeliveryPrefix)) return errorResponse(outgoing, 404);
          const bodyLimit = url.pathname === '/mcp' && selected?.uploadChunk ? 192 * 1024 : capacity;
          const body = method === 'GET' || method === 'HEAD' ? undefined : await readBody(incoming, bodyLimit);
          const request = new Request(url, { method, headers, body });

          // Registration/refresh/revocation sequences use the same DB and must not interleave.
          // Subscribe can wait for the separate callback relay, so its requests stay concurrent.
          const oauth = url.pathname === '/authorize' || url.pathname.startsWith('/oauth/');
          const business = url.pathname.startsWith('/personal/') && method !== 'GET';
          let requestEnv = !allowBusiness && business ? closed : env;
          if (privateSocketIdentity && url.pathname.startsWith('/personal/build-delegations/')) {
            requestEnv = { ...requestEnv, DOTBRIDGE_BUILD_DELEGATION: {
              ...requestEnv.DOTBRIDGE_BUILD_DELEGATION, ...privateSocketIdentity(incoming.socket) } };
          }
          const serve = () => dispatch(request, requestEnv);
          response = await (oauth ? serialize(serve) : serve());
        }
        const head = Object.fromEntries(response.headers);
        if (response.headers.has('set-cookie')) head['set-cookie'] = response.headers.getSetCookie();
        outgoing.writeHead(response.status, head);
        outgoing.end(method === 'HEAD' ? undefined : Buffer.from(await response.arrayBuffer()));
      } catch (error) {
        if (outgoing.headersSent) outgoing.destroy();
        else if (error?.message === 'request_too_large') errorResponse(outgoing, 413);
        else { diagnostic('request_failed'); errorResponse(outgoing, 500); }
      }
    };
    const server = createServer(tlsOptions, handler(false));
    const deliveryServer = delivery ? createServer(tlsOptions, handler(true)) : undefined;
    let closing;
    return {
      server,
      ...(ownerFileIntent && { ownerFileIntent: Object.freeze({
        async readVerifiedIntent(locator) {
          if (ownerFileIntentClosed) return null;
          const result = await ownerFileIntent.readVerifiedIntent(locator);
          return ownerFileIntentClosed ? null : result;
        },
        subscribeVerifiedIntent(listener) {
          if (ownerFileIntentClosed || ownerFileIntentListener || typeof listener !== 'function') {
            throw new Error('owner_file_intent_listener_unavailable');
          }
          ownerFileIntentListener = listener;
          return () => { if (ownerFileIntentListener === listener) ownerFileIntentListener = undefined; };
        },
      }) }),
      ...(deliveryServer && {
        listenBuildDelivery(port) {
          if (closing || !Number.isInteger(port) || port < 0 || port > 65535) {
            throw new Error('build_delivery_port_invalid');
          }
          return new Promise((resolve, reject) => {
            const failed = (error) => reject(error);
            deliveryServer.once('error', failed);
            try {
              deliveryServer.listen(port, '127.0.0.1', () => {
                deliveryServer.removeListener('error', failed);
                resolve(deliveryServer.address().port);
              });
            } catch (error) {
              deliveryServer.removeListener('error', failed);
              reject(error);
            }
          });
        },
      }),
      close() {
        if (!closing) closing = (async () => {
          try {
            await Promise.all([server, deliveryServer].filter(listener => listener?.listening)
              .map(listener => new Promise((done, fail) => listener.close((error) => error ? fail(error) : done()))));
          } finally {
            await cleanup();
          }
        })();
        return closing;
      },
    };
  } catch (error) {
    await cleanup();
    throw error;
  }
}
