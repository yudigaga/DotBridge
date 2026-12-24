import { resolve } from 'node:path';
import { createHash, createPrivateKey } from 'node:crypto';
import { readBuildDeliveryConfig, readPinnedBuildPublicKey } from './build-delivery-config.mjs';
import { credential } from './config.mjs';
import { createStandalone } from './server.mjs';
import { openAttachmentGray } from '../offline/ilink/attachment-gray.mjs';
import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { ownerAttachmentBindingKey } from '../offline/ilink/personal-file-bridge.mjs';
import { ownerPeerBinding } from '../wechat/scope.js';
import { createSelectedResultApi, loadSelectedResultAuthority } from '../host/selected-result-runtime.mjs';
import { matchesKeys } from '../src/http.js';

function inboundHandoffOptions(env, reader, qrStore, paired, allowBusiness) {
  const enabled = env.DOTBRIDGE_INBOUND_HANDOFF_TICKET;
  const v2 = env.DOTBRIDGE_ATTACHMENT_HANDOFF_V2;
  if (![undefined, '0', '1'].includes(v2) || (v2 === '1') !== (enabled === '2')) {
    throw new Error('inbound_handoff_ticket_configuration_invalid');
  }
  if (enabled === undefined || enabled === '0') return undefined;
  if (!['1', '2'].includes(enabled) || !allowBusiness || env.DOTBRIDGE_OWNER_PROBE !== undefined ||
      env.DOTBRIDGE_ATTACHMENT_HANDOFF !== '1') {
    throw new Error('inbound_handoff_ticket_configuration_invalid');
  }
  const bindingKey = ownerAttachmentBindingKey(paired);
  const bindingActive = async () => ownerAttachmentBindingKey(await qrStore.load()) === bindingKey;
  const privateKey = createPrivateKey(reader('inbound-handoff-signing-key', 4096));
  if (enabled === '2') {
    const installation = JSON.parse(reader('inbound-handoff-inbox', 4096));
    if (!bindingKey || !matchesKeys(installation, ['bindingKey', 'hostId', 'inboxId']) ||
        installation.bindingKey !== bindingKey) throw new Error('inbound_handoff_inbox_invalid');
    const { hostId, inboxId } = installation;
    return { privateKey, bindingActive, inbox: { hostId, inboxId } };
  }
  const config = JSON.parse(reader('inbound-handoff-ticket-config', 4096));
  if (!bindingKey || !matchesKeys(config, ['projectLabel', 'hostId', 'projectId', 'threadId', 'pageId', 'bindingKey']) ||
      config.bindingKey !== bindingKey) throw new Error('inbound_handoff_ticket_configuration_invalid');
  const { projectLabel, hostId, projectId, threadId, pageId } = config;
  return { projectLabel, hostId, projectId, threadId, pageId, privateKey, bindingActive };
}

function buildDeliveryOptions(env, reader, bindingKey, allowBusiness) {
  const enabled = env.DOTBRIDGE_BUILD_DELIVERY;
  if (enabled === undefined || enabled === '0') return undefined;
  if (enabled !== '1' || !allowBusiness || !bindingKey || env.DOTBRIDGE_OWNER_PROBE !== undefined) {
    throw new Error('build_delivery_configuration_invalid');
  }
  const config = readBuildDeliveryConfig(reader('build-delivery-config', 4096), bindingKey);
  const peerPublicKey = readPinnedBuildPublicKey(reader('build-delivery-peer-public-key'), config.peerSpkiSha256);
  const publicKey = readPinnedBuildPublicKey(reader('build-delivery-producer-public-key'), config.producerSpkiSha256);
  return {
    executorId: config.executorId, projectId: config.projectId, threadId: config.threadId, approvalId: config.approvalId,
    readyAt: config.readyAt, verification: config.verification, peerPublicKey, requirePeerNotice: true,
    producers: [{ kind: 'host', producerId: config.producerId, publicKey }],
  };
}

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
}

async function main(env) {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('unsafe_tls_configuration');
  const reader = (name, limit) => credential(env.CREDENTIALS_DIRECTORY, name, limit);
  const port = Number(env.DOTBRIDGE_HTTPS_PORT ?? 443);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('https_port_invalid');
  const qrStore = await openQrCredentialStore(env.DOTBRIDGE_ILINK_STATE_PARENT);
  const paired = await qrStore.load();
  if (!paired) throw new Error('owner_binding_unavailable');
  const binding = { accountId: paired.botId, botId: paired.botId, senderId: paired.scannerId };
  const keys = { owner: reader('owner-key'), peerOps: reader('peer-ops-key'), adapter: reader('adapter-key'), relay: reader('relay-token') };
  try { keys.ops = reader('ops-key'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const allowBusiness = env.DOTBRIDGE_ALLOW_BUSINESS === '1';
  const allowProactive = env.DOTBRIDGE_ALLOW_PROACTIVE === '1';
  const eventBindingKey = env.DOTBRIDGE_EVENT_AUTHORIZATION === '1' && ownerAttachmentBindingKey(paired);
  const loadEventAuthorizationBinding = eventBindingKey ? async () => {
    const current = ownerAttachmentBindingKey(await qrStore.load());
    return current === eventBindingKey ? current : null;
  } : undefined;
  const buildFileDelivery = buildDeliveryOptions(env, reader, eventBindingKey, allowBusiness);
  const inboundHandoffTicket = inboundHandoffOptions(env, reader, qrStore, paired, allowBusiness);
  const selectedLifetime = new AbortController();
  let selectedResultDelivery;
  if (allowBusiness && env.DOTBRIDGE_OWNER_PROBE === undefined && eventBindingKey) {
    try {
      const authority = loadSelectedResultAuthority(env, { role: 'api', bindingKey: eventBindingKey,
        signal: selectedLifetime.signal });
      if (authority) selectedResultDelivery = createSelectedResultApi({ authority, directory: env.DOTBRIDGE_ATTACHMENT_GRAY_DIR,
        bindingKey: eventBindingKey, loadBinding: loadEventAuthorizationBinding, signal: selectedLifetime.signal });
    } catch { console.error('dotbridge selected_result_authority_unavailable'); }
  }
  let accepting = !buildFileDelivery;
  let proactiveBindingFingerprint;
  if (allowBusiness && allowProactive) {
    const canonical = ownerPeerBinding(binding);
    if (canonical && typeof paired.pairingId === 'string') {
      const current = createHash('sha256').update(JSON.stringify([paired.pairingId, canonical]), 'utf8').digest('hex');
      if (current === env.DOTBRIDGE_PROACTIVE_BINDING_FINGERPRINT) {
        proactiveBindingFingerprint = current;
        try { keys.proactiveDispatch = reader('proactive-dispatch-key'); }
        catch { console.error('dotbridge proactive_dispatch_credential_unavailable'); }
      }
    }
  }
  const tls = { key: reader('tls-key', 8192), cert: reader('tls-chain', 65536) };
  const gray = allowBusiness && env.DOTBRIDGE_OWNER_PROBE === undefined && env.DOTBRIDGE_ATTACHMENT_GRAY_DIR
    ? await openAttachmentGray({ directory: env.DOTBRIDGE_ATTACHMENT_GRAY_DIR, loadBinding: () => qrStore.load(),
      largeInbound: Boolean(inboundHandoffTicket?.inbox) })
    : null;
  const app = await createStandalone({
    config: {
      origin: env.DOTBRIDGE_PUBLIC_ORIGIN, redirect: env.DOTBRIDGE_OAUTH_REDIRECT_URI, callbackOrigin: env.DOTBRIDGE_CALLBACK_ORIGIN,
      binding, keys,
    },
    directory: resolve(env.DOTBRIDGE_SQLITE_DIRECTORY ?? '/var/lib/dotbridge'),
    tls,
    allowBusiness,
    allowProactive,
    loadEventAuthorizationBinding,
    proactiveBindingFingerprint,
    ownerProbe: env.DOTBRIDGE_OWNER_PROBE,
    privateAttachmentChannel: gray?.channel,
    enableAttachmentHandoff: env.DOTBRIDGE_ATTACHMENT_HANDOFF === '1',
    inboundHandoffTicket,
    selectedResultDelivery,
    buildFileDelivery,
    isHttpsReady: () => accepting,
    diagnostic: (code) => console.error(`dotbridge ${code}`),
  }).catch((error) => { selectedResultDelivery?.close(); gray?.close(); throw error; });
  const startup = (async () => {
    await listen(app.server, port, env.DOTBRIDGE_HTTPS_BIND ?? '127.0.0.1');
    if (buildFileDelivery) await app.listenBuildDelivery(19443);
  })();
  let stopping;
  const stop = () => {
    accepting = false;
    selectedLifetime.abort();
    return stopping ??= startup.catch(() => {})
      .then(() => app.close()).finally(() => gray?.close()).catch(() => { process.exitCode = 1; });
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    await startup;
  } catch (error) {
    console.error('dotbridge https_listener_failed');
    await stop();
    throw error;
  }
  if (stopping) return;
  accepting = true;
  app.server.once('error', () => { console.error('dotbridge https_listener_failed'); process.exitCode = 1; stop(); });
  if (buildFileDelivery) console.info('dotbridge build_delivery_loopback_ready');
  console.info(allowBusiness ? 'dotbridge https_ready' : 'dotbridge https_closed_ready');
}

await main(process.env).catch(() => { console.error('dotbridge startup_failed'); process.exitCode = 1; });
