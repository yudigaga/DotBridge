import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { credential } from './config.mjs';
import { createStandalone } from './server.mjs';
import { openQrCredentialStore } from '../offline/ilink/credential-store.js';
import { ownerPeerBinding } from '../wechat/scope.js';

async function main(env) {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('unsafe_tls_configuration');
  const reader = (name, limit) => credential(env.CREDENTIALS_DIRECTORY, name, limit);
  const port = Number(env.DOTBRIDGE_HTTPS_PORT ?? 443);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('https_port_invalid');
  const paired = await (await openQrCredentialStore(env.DOTBRIDGE_ILINK_STATE_PARENT)).load();
  if (!paired) throw new Error('owner_binding_unavailable');
  const binding = { accountId: paired.botId, botId: paired.botId, senderId: paired.scannerId };
  const keys = { owner: reader('owner-key'), peerOps: reader('peer-ops-key'), adapter: reader('adapter-key'), relay: reader('relay-token') };
  try { keys.ops = reader('ops-key'); } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const allowBusiness = env.DOTBRIDGE_ALLOW_BUSINESS === '1';
  const allowProactive = env.DOTBRIDGE_ALLOW_PROACTIVE === '1';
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
  const app = await createStandalone({
    config: {
      origin: env.DOTBRIDGE_PUBLIC_ORIGIN, redirect: env.DOTBRIDGE_OAUTH_REDIRECT_URI, callbackOrigin: env.DOTBRIDGE_CALLBACK_ORIGIN,
      binding, keys,
    },
    directory: resolve(env.DOTBRIDGE_SQLITE_DIRECTORY ?? '/var/lib/dotbridge'),
    tls: { key: reader('tls-key', 8192), cert: reader('tls-chain', 65536) },
    allowBusiness,
    allowProactive,
    proactiveBindingFingerprint,
    ownerProbe: env.DOTBRIDGE_OWNER_PROBE,
    diagnostic: (code) => console.error(`dotbridge ${code}`),
  });
  const stop = () => app.close().catch(() => { process.exitCode = 1; });
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  app.server.once('error', () => { console.error('dotbridge https_listener_failed'); process.exitCode = 1; stop(); });
  app.server.listen(port, env.DOTBRIDGE_HTTPS_BIND ?? '127.0.0.1', () => {
    console.info(env.DOTBRIDGE_ALLOW_BUSINESS === '1' ? 'dotbridge https_ready' : 'dotbridge https_closed_ready');
  });
}

await main(process.env).catch(() => { console.error('dotbridge startup_failed'); process.exitCode = 1; });
